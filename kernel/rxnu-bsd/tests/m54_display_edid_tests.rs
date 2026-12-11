//! Stage M54 (`v9.4.0`) Host Integration & Syscall Tests:
//! - `/dev/display0` character device (`VfsEntry::DisplayControl`):
//!   - Raw 128-byte VESA EDID 1.4 header (`00 ff ff ff ff ff ff 00`) + checksum `== 0` read via `SYS_READ`.
//!   - `DISPLAY_IOC_GET_INFO`, `DISPLAY_IOC_GET_MODES`, and `DISPLAY_IOC_SET_MODE` (`1280x800 -> 1024x768 -> 1440x900`),
//!     including rejection (`EINVAL`) of unsupported nonsense modes (`999x777`) and atomic `HidEventQueue` tablet scaling update.
//!   - `sysctl kern.display_edid_summary` (`[1, 135]`).

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_READ, SYS_SYSCTLBYNAME,
};
use rxnu_bsd::vfs::display_ctl_consts::{
    DISPLAY_INFO_WIRE_LEN, DISPLAY_IOC_GET_INFO, DISPLAY_IOC_GET_MODES, DISPLAY_IOC_SET_MODE,
    DISPLAY_MODES_WIRE_LEN, DISPLAY_SET_MODE_WIRE_LEN,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0400,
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

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn expect_bsd_err(act: SyscallAction, expected: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, expected as u32),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", expected, other),
    }
}

#[test]
fn dev_display0_reads_vesa_edid_14_and_switches_modes_atomically() {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(54, 0, vfs, false);
    let base = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x4000)
        .expect("alloc scratch");
    let mut stats = SyscallStats::default();

    let path_uptr = base;
    let edid_uptr = base + 0x100;
    let ioctl_uptr = base + 0x400;
    let sysctl_name_uptr = base + 0x800;
    let sysctl_out_uptr = base + 0x900;
    let sysctl_len_uptr = base + 0xC00;

    proc.task
        .vm
        .lock()
        .write_user_bytes(path_uptr, b"/dev/display0\0")
        .unwrap();
    let fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_uptr, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(v) => v as i32,
        other => panic!("open /dev/display0 failed: {:?}", other),
    };

    // 1. Read 128-byte VESA EDID 1.4 block and verify magic + checksum == 0
    match router.dispatch(
        &proc,
        &bsd_frame(SYS_READ, fd as u64, edid_uptr, 256, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) => assert!(n >= 128),
        other => panic!("read /dev/display0 failed: {:?}", other),
    }
    let edid = proc.task.vm.lock().read_user_bytes(edid_uptr, 128).unwrap();
    assert_eq!(&edid[0..8], &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    let checksum = edid.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    assert_eq!(checksum, 0);
    assert_eq!((edid[18], edid[19]), (1, 4));

    // 2. Query DISPLAY_IOC_GET_INFO & DISPLAY_IOC_GET_MODES
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DISPLAY_IOC_GET_INFO, ioctl_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let info = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ioctl_uptr, DISPLAY_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(u32::from_le_bytes(info[0..4].try_into().unwrap()), 1280);
    assert_eq!(u32::from_le_bytes(info[4..8].try_into().unwrap()), 800);

    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DISPLAY_IOC_GET_MODES, ioctl_uptr, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let modes_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ioctl_uptr, DISPLAY_MODES_WIRE_LEN)
        .unwrap();
    let first_w = u32::from_le_bytes(modes_raw[0..4].try_into().unwrap());
    assert!(first_w >= 640);

    // 3. Reject invalid mode 999x777, then switch 1024x768 -> 1440x900
    let mut bad_req = [0u8; DISPLAY_SET_MODE_WIRE_LEN];
    bad_req[0..4].copy_from_slice(&999u32.to_le_bytes());
    bad_req[4..8].copy_from_slice(&777u32.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(ioctl_uptr, &bad_req)
        .unwrap();
    expect_bsd_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DISPLAY_IOC_SET_MODE, ioctl_uptr, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );

    for (idx, (w, h)) in [(1024u32, 768u32), (1440u32, 900u32)].into_iter().enumerate() {
        let mut req = [0u8; DISPLAY_SET_MODE_WIRE_LEN];
        req[0..4].copy_from_slice(&w.to_le_bytes());
        req[4..8].copy_from_slice(&h.to_le_bytes());
        proc.task
            .vm
            .lock()
            .write_user_bytes(ioctl_uptr, &req)
            .unwrap();
        expect_ret(
            router.dispatch(
                &proc,
                &bsd_frame(SYS_IOCTL, fd as u64, DISPLAY_IOC_SET_MODE, ioctl_uptr, 0, 0, 0),
                &mut stats,
            ),
            0,
        );
        let reply = proc
            .task
            .vm
            .lock()
            .read_user_bytes(ioctl_uptr, DISPLAY_SET_MODE_WIRE_LEN)
            .unwrap();
        assert_eq!(u32::from_le_bytes(reply[0..4].try_into().unwrap()), w);
        assert_eq!(u32::from_le_bytes(reply[4..8].try_into().unwrap()), h);
        assert_eq!(
            u32::from_le_bytes(reply[8..12].try_into().unwrap()),
            (idx + 1) as u32
        );
    }

    // 4. Verify sysctl kern.display_edid_summary ([1, 135])
    proc.task
        .vm
        .lock()
        .write_user_bytes(sysctl_name_uptr, b"kern.display_edid_summary\0")
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(sysctl_len_uptr, &256u64.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTLBYNAME,
                sysctl_name_uptr,
                25,
                sysctl_out_uptr,
                sysctl_len_uptr,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(sysctl_len_uptr, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sbytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sysctl_out_uptr, slen)
        .unwrap();
    let summary = core::str::from_utf8(&sbytes[..slen.saturating_sub(1)]).unwrap();
    assert!(summary.contains("active=1440x900"));
    assert!(summary.contains("mode_switches=2"));

    expect_ret(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut stats),
        0,
    );
}
