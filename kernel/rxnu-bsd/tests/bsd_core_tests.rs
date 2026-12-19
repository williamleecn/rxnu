#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::commpage::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::*;
use rxnu_bsd::proc::*;
use rxnu_bsd::shared_region::*;
use rxnu_bsd::user_images::*;
use rxnu_bsd::vfs::*;
use alloc::sync::Arc;
use rxnu_apfs::ApfsVolume;
use rxnu_mach::{
    IpcSpace,
    MachMessage,
    PortName,
};

extern crate alloc;

#[test]
fn test_commpage64_v14_layout() {
    let ram = 1024u64 * 1024 * 1024;
    let page = build_commpage64_bytes(ram, 4, 0x1234);
    assert_eq!(&page[0..16], b"commpage 64-bit\0");
    let caps64 = u64::from_le_bytes(page[0x10..0x18].try_into().unwrap());
    let caps32 = u32::from_le_bytes(page[0x20..0x24].try_into().unwrap());
    assert_eq!(caps32, caps64 as u32);
    assert_ne!(caps64 & (K_HAS_SSE2 | K_HAS_SSE4_2 | K_64_BIT | K_CACHE_64), 0);
    assert_eq!(caps64 & (K_IS_TRANSLATED | K_UP | K_SLOW), 0);
    assert_eq!(page[0x17] & 0x40, 0);
    let ver = u16::from_le_bytes([page[0x1E], page[0x1F]]);
    assert_eq!(ver, 14);
    assert_eq!(page[COMM_PAGE_NCPUS_OFFSET], 4);
    assert_eq!(u16::from_le_bytes([page[0x26], page[0x27]]), 64);
    assert_eq!(&page[0x34..0x38], &[4, 4, 4, 1]);
    assert_eq!(u64::from_le_bytes(page[0x38..0x40].try_into().unwrap()), ram);
    assert_eq!(
        u32::from_le_bytes(page[0x40..0x44].try_into().unwrap()),
        CPUFAMILY_INTEL_NEHALEM
    );
    assert_eq!(page[0x4C], 0);
    assert_eq!(page[0x4D], 12);
    assert_eq!(page[0x4E], 12);
    let gen = u32::from_le_bytes([page[0x68], page[0x69], page[0x6A], page[0x6B]]);
    assert_eq!(gen, 2);
    assert!(u64::from_le_bytes(page[0xC8..0xD0].try_into().unwrap()) >= 1_733_700_000_000_000);
    assert_eq!(u64::from_le_bytes(page[0xD0..0xD8].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(page[0x100..0x108].try_into().unwrap()), 0x1234);
    assert_eq!(page[0x108], 0);
}

#[test]
fn test_vfs_execve_macho_dyld_and_shared_region_slide() {
    let vfs = RamFs::new(false);
    populate_standard_system_ramfs(&vfs).unwrap();

    let proc = BsdProcess::spawn_new(1001, 501, vfs, false);
    let launch = proc
        .execve_from_vfs(
            PATH_IOKIT_DIAG,
            &[PATH_IOKIT_DIAG, "--ahci"],
            &["PATH=/sbin:/usr/bin"],
        )
        .expect("execve /sbin/iokit_diag");

    assert_eq!(launch.mh_execute_header_vaddr, 0x0000_0001_0001_0000);
    assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
    assert_eq!(launch.entry_rip, DYLD_LINK_BASE + 0x200);
    assert_eq!(launch.initial_user_rsp & 0xF, 0);

    {
        let mut vm = proc.task.vm.lock();
        assert_eq!(
            proc.shared_region.lock().check_np(&mut vm, DYLD_LINK_BASE + 0x1040),
            Err(Errno::Einval)
        );
    }
    let cache_fd = proc.fds.lock().open(PATH_DYLD_SHARED_CACHE, O_RDONLY).unwrap();
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(DYLD_LINK_BASE + 0x1050, &cache_fd.to_le_bytes())
            .unwrap();
        let fds = proc.fds.lock();
        proc.shared_region
            .lock()
            .map_and_slide_2_np(
                &mut vm,
                &fds,
                1,
                DYLD_LINK_BASE + 0x1050,
                2,
                DYLD_LINK_BASE + 0x1060,
            )
            .expect("BSD #536 shared_region_map_and_slide_2_np");

        let slid_data = vm
            .read_user_bytes(SHARED_REGION_BASE_X86_64 + 0x0020_1000, 16)
            .unwrap();
        let rebased_ptr = u64::from_le_bytes(slid_data[0..8].try_into().unwrap());
        let magic = u64::from_le_bytes(slid_data[8..16].try_into().unwrap());
        assert_eq!(rebased_ptr, SHARED_REGION_BASE_X86_64 + 0x0020_1008);
        assert_eq!(magic, SHARED_CACHE_TAG_MAGIC);
    }
}

#[test]
fn test_kqueue_qos_user_and_machport_and_apfs_mount() {
    let apfs_img = build_macintosh_hd_apfs_container();
    let vol = ApfsVolume::mount_container_volume0(apfs_img).unwrap();
    let vfs = RamFs::new(false);
    let mounted = vfs.mount_apfs_volume(&vol, true).unwrap();
    assert_eq!(mounted, 5);
    assert!(vfs.read_file_bytes("/sbin/launchd").is_ok());
    assert!(vfs.read_file_bytes("/Volumes/MacintoshHD/sbin/gfx_compositor").is_ok());

    let mut ipc = IpcSpace::new(1);
    let port = ipc.allocate_receive_port();
    let kq = KqueueInstance::new();

    let reg = [
        KeventQosWire {
            ident: 0x77,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_ENABLE,
            qos: 0x21,
            udata: 0x1111,
            ..Default::default()
        },
        KeventQosWire {
            ident: port.raw() as u64,
            filter: EVFILT_MACHPORT,
            flags: EV_ADD | EV_ENABLE,
            qos: 0x21,
            udata: 0x2222,
            ..Default::default()
        },
    ];
    assert!(kq.process_qos_changes_and_poll(&ipc, &reg, 4).is_empty());

    ipc.post_message(
        port,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 777,
            remote_port: port,
            local_port: PortName::NULL,
            payload: alloc::vec![1, 2, 3, 4],
        },
    )
    .unwrap();
    let trig = [KeventQosWire {
        ident: 0x77,
        filter: EVFILT_USER,
        fflags: NOTE_TRIGGER,
        ..Default::default()
    }];
    let ready = kq.process_qos_changes_and_poll(&ipc, &trig, 4);
    assert_eq!(ready.len(), 2);
}

#[test]
fn test_pipe_dup2_pty_and_signal_ucontext() {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let (rfd, wfd) = fds.alloc_pipe_pair().unwrap();
    assert_eq!(fds.write(wfd, b"HELLO_PIPE").unwrap(), 10);
    fds.dup2(rfd, 12).unwrap();
    let mut buf = [0u8; 10];
    assert_eq!(fds.read(12, &mut buf).unwrap(), 10);
    assert_eq!(&buf, b"HELLO_PIPE");

    let mfd = fds.open("/dev/ptmx", O_RDWR).unwrap();
    let sfd = fds.open("/dev/ttys000", O_RDWR).unwrap();
    fds.write(mfd, b"ls\n").unwrap();
    let mut sbuf = [0u8; 3];
    assert_eq!(fds.read(sfd, &mut sbuf).unwrap(), 3);
    assert_eq!(&sbuf, b"ls\n");
    let mut echo_buf = [0u8; 4];
    assert_eq!(fds.read(mfd, &mut echo_buf).unwrap(), 4);
    assert_eq!(&echo_buf, b"ls\r\n");

    let mut orig_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(0x100010333, 0x7fff5fbf0000, 77, 0xabcd000);
    orig_ctx.fxsave.set_xmm_u128(7, 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210);
    let wire = rxnu_bsd::signal::UContextWire {
        ctx: orig_ctx,
        prev_blocked_mask: 0x12,
    }
    .encode();
    assert_eq!(wire.len(), 688);
    let decoded = rxnu_bsd::signal::UContextWire::decode(&wire, 0xabcd000, 0).unwrap();
    assert_eq!(decoded.ctx.rip, 0x100010333);
    assert_eq!(decoded.prev_blocked_mask, 0x12);
    assert_eq!(
        decoded.ctx.fxsave.xmm_u128(7),
        0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210
    );
}
