//! Stage M79 (`v14.4.0`) — Host Integration Tests for BSD `/dev/hvc0` VirtIO Multi-Port
//! Character/TTY Console (`VCON_IOC_GET_INFO`, `TIOCSWINSZ`/`TIOCGWINSZ`, `VCON_IOC_SET_LOOPBACK`,
//! Non-Blocking Ring `write`/`read` + `EAGAIN`), and `sysctl kern.virtio_console_summary` (`[1, 160]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_READ, SYS_SYSCTL,
    SYS_WRITE,
};
use rxnu_bsd::tty_consts::{TIOCGWINSZ, TIOCSWINSZ};
use rxnu_bsd::vconsole_consts::{
    VconInfoWire, DEV_HVC0_PATH, KERN_VIRTIO_CONSOLE_SUMMARY_OID, VCON_INFO_WIRE_LEN,
    VCON_IOC_GET_INFO, VCON_IOC_SET_LOOPBACK, VIRTIO_CONSOLE_VTD_DOMAIN,
};
use rxnu_bsd::vfs::{RamFs, O_NONBLOCK, O_RDWR};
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

#[test]
fn test_m79_dev_hvc0_get_info_winsize_loopback_nonblock_io_and_sysctl_summary() {
    assert_eq!(VCON_IOC_GET_INFO, 0x4010_5601);
    assert_eq!(VCON_IOC_SET_LOOPBACK, 0x8004_5602);
    assert_eq!(TIOCSWINSZ, 0x8008_7467);
    assert_eq!(TIOCGWINSZ, 0x4008_7468);
    assert_eq!(VCON_INFO_WIRE_LEN, 16);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7901, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3780_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let info_va = va + 0x40;
    let ws_set_va = va + 0x80;
    let ws_get_va = va + 0xA0;
    let loopback_va = va + 0xC0;
    let tx_va = va + 0x100;
    let rx_va = va + 0x140;

    {
        let mut vm = proc.task.vm.lock();
        let mut path_bytes = DEV_HVC0_PATH.as_bytes().to_vec();
        path_bytes.push(0);
        vm.write_user_bytes(path_va, &path_bytes).unwrap();

        let mut ws_in = [0u8; 8];
        ws_in[0..2].copy_from_slice(&48u16.to_le_bytes()); // rows = 48
        ws_in[2..4].copy_from_slice(&160u16.to_le_bytes()); // cols = 160
        vm.write_user_bytes(ws_set_va, &ws_in).unwrap();

        vm.write_user_bytes(loopback_va, &1u32.to_le_bytes())
            .unwrap();
        vm.write_user_bytes(tx_va, b"HVC0_M79_FRAME").unwrap();
    }

    // 1. Open `/dev/hvc0` with `O_RDWR | O_NONBLOCK`
    let open_flags = (O_RDWR | O_NONBLOCK) as u64;
    let hvc_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, open_flags, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/hvc0, O_RDWR | O_NONBLOCK) failed: {:?}", other),
    };

    // 2. `ioctl(VCON_IOC_GET_INFO = 0x4010_5601)` (16 bytes, `vtd_domain == 16`)
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, hvc_fd, VCON_IOC_GET_INFO, info_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let raw_info = proc
        .task
        .vm
        .lock()
        .read_user_bytes(info_va, VCON_INFO_WIRE_LEN)
        .unwrap();
    let info = VconInfoWire::decode(&raw_info).expect("16-byte VconInfoWire decode");
    assert_eq!(info.vtd_domain, VIRTIO_CONSOLE_VTD_DOMAIN);
    assert_eq!(info.vtd_domain, 16);
    assert!(info.max_ports >= 1);

    // 3. `TIOCSWINSZ (0x8008_7467)` (`rows = 48, cols = 160`) + `TIOCGWINSZ (0x4008_7468)`
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, hvc_fd, TIOCSWINSZ, ws_set_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, hvc_fd, TIOCGWINSZ, ws_get_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let ws_out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ws_get_va, 8)
        .unwrap();
    let out_rows = u16::from_le_bytes([ws_out[0], ws_out[1]]);
    let out_cols = u16::from_le_bytes([ws_out[2], ws_out[3]]);
    assert_eq!((out_rows, out_cols), (48, 160));

    // 4. `VCON_IOC_SET_LOOPBACK (0x8004_5602)` (`1u32`), `SYS_WRITE` `b"HVC0_M79_FRAME"`,
    //    `SYS_READ` 14 bytes, and non-blocking `SYS_READ` on empty ring -> `EAGAIN` (`35`).
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, hvc_fd, VCON_IOC_SET_LOOPBACK, loopback_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_WRITE, hvc_fd, tx_va, 14, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(14)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_READ, hvc_fd, rx_va, 64, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(14)
    ));
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(rx_va, 14).unwrap(),
        b"HVC0_M79_FRAME"
    );

    let eagain_code = Errno::Eagain.code();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_READ, hvc_fd, rx_va, 64, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(c) if c == eagain_code
    ));

    // 5. `sysctl kern.virtio_console_summary` (`[1, 160]`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_VIRTIO_CONSOLE_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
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
        "vtd_domain=16",
        "cols=160",
        "rows=48",
        "loopback=1",
        "tx_frames=1",
        "rx_frames=1",
        "tx_bytes=14",
        "rx_bytes=14",
        "winsize_ops=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, hvc_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
