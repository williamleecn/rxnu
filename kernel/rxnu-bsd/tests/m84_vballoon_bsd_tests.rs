//! Stage M84 (`v15.4.0`) — Host Integration Tests for BSD `/dev/vballoon0` VirtIO Dynamic Memory
//! Balloon (`VBALLOON_IOC_GET_INFO`, `VBALLOON_IOC_INFLATE_PAGES`, `VBALLOON_IOC_DEFLATE_PAGES`,
//! `VBALLOON_IOC_JETSAM_RELIEF`) and `sysctl kern.virtio_balloon_summary` (`[1, 165]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_SYSCTL,
};
use rxnu_bsd::vballoon_consts::{
    VballoonInfoWire, DEV_VBALLOON0_PATH, KERN_VIRTIO_BALLOON_SUMMARY_OID, VBALLOON_INFO_WIRE_LEN,
    VBALLOON_IOC_DEFLATE_PAGES, VBALLOON_IOC_GET_INFO, VBALLOON_IOC_INFLATE_PAGES,
    VBALLOON_IOC_JETSAM_RELIEF, VIRTIO_BALLOON_VTD_DOMAIN,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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

fn query_vballoon_info(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    fd: u64,
    info_va: u64,
    stats: &mut SyscallStats,
) -> VballoonInfoWire {
    assert!(matches!(
        router.dispatch(
            proc,
            &bsd_frame(SYS_IOCTL, fd, VBALLOON_IOC_GET_INFO, info_va, 0, 0, 0),
            stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(info_va, VBALLOON_INFO_WIRE_LEN)
        .unwrap();
    VballoonInfoWire::decode(&raw).expect("24-byte VballoonInfoWire decode")
}

#[test]
fn test_m84_dev_vballoon0_inflate_deflate_jetsam_relief_and_sysctl_summary() {
    assert_eq!(VBALLOON_IOC_GET_INFO, 0x4018_4201);
    assert_eq!(VBALLOON_IOC_INFLATE_PAGES, 0x8004_4202);
    assert_eq!(VBALLOON_IOC_DEFLATE_PAGES, 0x8004_4203);
    assert_eq!(VBALLOON_IOC_JETSAM_RELIEF, 0xC004_4204);
    assert_eq!(VBALLOON_INFO_WIRE_LEN, 24);
    assert_eq!(VIRTIO_BALLOON_VTD_DOMAIN, 17);
    assert_eq!(KERN_VIRTIO_BALLOON_SUMMARY_OID, 165);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8401, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let info_va = va + 0x40;
    let inflate_va = va + 0x80;
    let deflate_va = va + 0x90;
    let relief_va = va + 0xA0;

    {
        let mut vm = proc.task.vm.lock();
        let mut path_bytes = DEV_VBALLOON0_PATH.as_bytes().to_vec();
        path_bytes.push(0);
        vm.write_user_bytes(path_va, &path_bytes).unwrap();
        vm.write_user_bytes(inflate_va, &12u32.to_le_bytes())
            .unwrap();
        vm.write_user_bytes(deflate_va, &4u32.to_le_bytes())
            .unwrap();
        vm.write_user_bytes(relief_va, &8u32.to_le_bytes()).unwrap();
    }

    // 1. Open `"/dev/vballoon0"` (`O_RDWR`).
    let vb_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/vballoon0, O_RDWR) failed: {:?}", other),
    };

    // 2. `ioctl(VBALLOON_IOC_GET_INFO = 0x4018_4201)` (24 bytes, `vtd_domain == 17`).
    let info0 = query_vballoon_info(&router, &proc, vb_fd, info_va, &mut stats);
    assert_eq!(info0.vtd_domain, 17);
    assert_eq!(info0.current_pages, 0);
    assert_eq!(info0.peak_pages, 0);
    assert_eq!(info0.reclaimed_bytes, 0);

    // 3. Inflate `12` pages via `VBALLOON_IOC_INFLATE_PAGES (0x8004_4202)`
    //    -> `current_pages == 12`, `reclaimed_bytes == 49152`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, vb_fd, VBALLOON_IOC_INFLATE_PAGES, inflate_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let info_inflated = query_vballoon_info(&router, &proc, vb_fd, info_va, &mut stats);
    assert_eq!(info_inflated.vtd_domain, 17);
    assert_eq!(info_inflated.current_pages, 12);
    assert_eq!(info_inflated.peak_pages, 12);
    assert_eq!(info_inflated.reclaimed_bytes, 49_152);

    // 4. Deflate `4` pages via `VBALLOON_IOC_DEFLATE_PAGES (0x8004_4203)`
    //    -> `current_pages == 8`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, vb_fd, VBALLOON_IOC_DEFLATE_PAGES, deflate_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let info_deflated = query_vballoon_info(&router, &proc, vb_fd, info_va, &mut stats);
    assert_eq!(info_deflated.current_pages, 8);
    assert_eq!(info_deflated.peak_pages, 12);
    assert_eq!(info_deflated.reclaimed_bytes, 32_768);

    // 5. Trigger `VBALLOON_IOC_JETSAM_RELIEF (0xC004_4204)` reclaiming `8` pages
    //    -> `current_pages == 0`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, vb_fd, VBALLOON_IOC_JETSAM_RELIEF, relief_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let reclaimed_pages = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(relief_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(reclaimed_pages, 8);

    let info_relieved = query_vballoon_info(&router, &proc, vb_fd, info_va, &mut stats);
    assert_eq!(info_relieved.current_pages, 0);
    assert_eq!(info_relieved.peak_pages, 12);
    assert_eq!(info_relieved.reclaimed_bytes, 0);

    // 6. Verify `sysctl` `[1, 165]` (`kern.virtio_balloon_summary`) contains
    //    `vtd_domain=17`, `cur_pages=0`, `peak_pages=12`, `jetsam_reliefs=1`.
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_VIRTIO_BALLOON_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "vtd_domain=17",
        "cur_pages=0",
        "peak_pages=12",
        "jetsam_reliefs=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, vb_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
