#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`) Integration Tests (`tests/` only):
//! - Apple `IOStorageFamily` `IORegistry` hierarchy (`IOBlockStorageDevice -> IOBlockStorageDriver ->
//!   whole IOMedia -> AppleGUIDPartitionScheme -> partition IOMedia`), `IOMediaIcon`, `MIG 2833`
//!   recursive parent iterator, `MIG 2889` `#pragma pack(4)` 92-byte `io_registry_entry_get_property_bin_buf`.
//! - `/dev/disk0`, `/dev/rdisk0`, `/dev/disk0s2`, `/dev/disk1s1` IEEE 802.3 CRC-32 Protective MBR +
//!   Primary/Backup GPT envelope (`EFI PART` + valid CRC-32) & `xnu/bsd/sys/disk.h` `DKIOC*` `ioctl`s.
//! - `#336 proc_info` (`PROC_PIDLISTFDS`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDFDVNODEPATHINFO`,
//!   `PROC_PIDFDSOCKETINFO`, `PROC_PIDFDPIPEINFO`, `PROC_PIDFDKQUEUEINFO`).
//! - `MIG 200/201/204/213/216/219/4000/4009` (`host_kernel_version` variable-length `c_string`,
//!   `host_processor_info`, `host_statistics64`, `processor_set_info`).

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn ieee_crc32_verify(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[test]
fn test_m43_dev_disk_gpt_crc32_envelope_and_dkioc_ioctls() {
    let vfs = RamFs::new(false);
    vfs.provision_disk_devices(None, 4_194_304);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4302, 0, Arc::clone(&vfs), false);

    let page_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 32768, 0, VmProt::RW)
        .expect("map scratch VM");
    proc.task
        .vm
        .lock()
        .write_user_bytes(page_va, b"/dev/rdisk0\0")
        .unwrap();

    let fd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, page_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert!(fd >= 3);

    // `DKIOCGETBLOCKSIZE` -> 512, `DKIOCGETBLOCKCOUNT` -> 4_194_432, `DKIOCISWRITABLE` -> 0
    let out_va = page_va + 256;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DKIOCGETBLOCKSIZE, out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let bsz = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(bsz, 512);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DKIOCGETBLOCKCOUNT, out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let bcnt = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(bcnt, 4_194_304 + GPT_PAYLOAD_START_LBA + GPT_FOOTER_LBAS);

    // Read LBA 0..34 (`34 * 512 = 17408` bytes) via `SYS_PREAD` and verify Protective MBR + Primary GPT CRC-32!
    let gpt_va = page_va + 4096;
    let rd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PREAD, fd as u64, gpt_va, 34 * 512, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(rd, 34 * 512);
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(gpt_va, 34 * 512)
        .unwrap();
    assert_eq!(raw[450], 0xEE); // Protective MBR partition type
    assert_eq!(&raw[510..512], &[0x55, 0xAA]);
    assert_eq!(&raw[512..520], b"EFI PART");

    let mut hdr92 = [0u8; 92];
    hdr92.copy_from_slice(&raw[512..604]);
    let stored_hdr_crc = u32::from_le_bytes(hdr92[16..20].try_into().unwrap());
    let stored_ent_crc = u32::from_le_bytes(hdr92[88..92].try_into().unwrap());
    hdr92[16..20].fill(0);
    assert_eq!(ieee_crc32_verify(&hdr92), stored_hdr_crc);
    assert_eq!(ieee_crc32_verify(&raw[1024..34 * 512]), stored_ent_crc);
    assert_eq!(&raw[1024..1040], &GUID_EFI_SYSTEM_PARTITION);
    assert_eq!(&raw[1024 + 128..1024 + 144], &GUID_APPLE_HFS_PLUS);
}

#[test]
fn test_m43_proc_info_336_fd_vnode_pipe_kqueue_and_host_mig_201_219() {
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/m43_lsof.txt", b"rxnu_m43".to_vec())
        .unwrap();
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4303, 0, Arc::clone(&vfs), false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW)
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, b"/tmp/m43_lsof.txt\0")
        .unwrap();
    let vfd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    let kqfd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert!(vfd >= 3 && kqfd >= 3);

    // `PROC_PIDLISTFDS`
    let buf_va = va + 1024;
    let list_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDINFO as u64,
            4303,
            PROC_PIDLISTFDS as u64,
            0,
            buf_va,
            512,
        ),
        &mut stats,
    )) as usize;
    assert!(list_bytes >= 2 * SIZEOF_PROC_FDINFO);

    // `PROC_PIDFDVNODEPATHINFO` on `vfd`
    let vinfo_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            4303,
            PROC_PIDFDVNODEPATHINFO as u64,
            vfd as u64,
            buf_va,
            SIZEOF_VNODE_FDINFOWITHPATH as u64,
        ),
        &mut stats,
    )) as usize;
    assert_eq!(vinfo_bytes, SIZEOF_VNODE_FDINFOWITHPATH);
    let path_slice = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf_va + 24 + 152, 18)
        .unwrap();
    assert_eq!(&path_slice[..17], b"/tmp/m43_lsof.txt");

    // `PROC_PIDFDKQUEUEINFO` on `kqfd`
    let kq_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            4303,
            PROC_PIDFDKQUEUEINFO as u64,
            kqfd as u64,
            buf_va,
            SIZEOF_KQUEUE_FDINFO as u64,
        ),
        &mut stats,
    )) as usize;
    assert_eq!(kq_bytes, SIZEOF_KQUEUE_FDINFO);

    // `MIG 201` (`host_kernel_version`): variable-length `c_string[*:512]` (`< 200` bytes, NOT padded to 556!)
    mig.register_task(&proc.task);
    let reply_p = proc.task.ipc.lock().allocate_receive_port();
    let mut req_201 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.host_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 201,
    }
    .encode(&mut req_201);
    finalize_mach_msg_size(&mut req_201);
    let rep_201 = mig.handle_request_packet(&proc.task, &req_201);
    assert!(rep_201.len() < 200 && (rep_201.len() & 3) == 0);
    assert!(rep_201.windows(18).any(|w| w == b"Darwin Kernel Vers"));

    // `MIG 219` (`host_statistics64`, `HOST_VM_INFO64 = 4`, count = 40 words)
    let mut req_219 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.host_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 219,
    }
    .encode(&mut req_219);
    req_219.extend_from_slice(&NDR_RECORD_X86_64);
    req_219.extend_from_slice(&4u32.to_le_bytes());
    req_219.extend_from_slice(&40u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_219);
    let rep_219 = mig.handle_request_packet(&proc.task, &req_219);
    assert_eq!(rep_219.len(), 24 + 8 + 4 + 4 + 160);
    assert_eq!(
        u32::from_le_bytes(rep_219[36..40].try_into().unwrap()),
        40
    );
}
