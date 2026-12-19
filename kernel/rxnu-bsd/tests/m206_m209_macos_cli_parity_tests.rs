#![forbid(unsafe_code)]

//! Wave 2 Integration Track 1 (`M206`–`M207`) — Native macOS `x86_64` CLI (`top`, `ps`, `go`,
//! `python3`) `proc_info`, `sysctl`, `TIOCGWINSZ`, `bsdthread_register`, `sigaltstack`, and
//! `sigreturn` Parity Tests (Part 1: `01..02`).

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_top_ps::darwin_rdev_for_dev_path;
use rxnu_bsd::macos_cli_top_ps_consts::{
    DARWIN_DEV_CONSOLE, SIZEOF_KINFO_PROC_X86_64, SIZEOF_PROC_BSDINFO, SIZEOF_PROC_BSDSHORTINFO,
    SIZEOF_PROC_TASKALLINFO, SIZEOF_PROC_TASKINFO, darwin_pts_dev_t,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SYS_IOCTL, SYS_PROC_INFO, SYS_STAT64, SYS_SYSCTL, SYS_SYSCTLBYNAME, SyscallStats,
    XnuSyscallRouter,
};
use rxnu_bsd::tty_consts::TIOCGWINSZ;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn make_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn bsd_frame_with_rsp(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    rsp: u64,
) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_1200,
        user_rsp: rsp,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    bsd_frame_with_rsp(num, a0, a1, a2, a3, a4, a5, 0x0000_7FFF_5FBF_F000)
}

fn alloc_scratch(proc: &Arc<BsdProcess>, bytes: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, bytes, 0xFFF, VmProt::RW)
        .unwrap()
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_errno(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, err.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}

#[test]
fn test_w2_01_top_ps_proc_info_sysctl_winsize_and_dev_bbrpace_tty_isolation() {
    let vfs = RamFs::new(true);
    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20601, 0, Arc::clone(&vfs), false);
    *proc.comm.lock() = String::from("/usr/bin/top");
    *proc.exec_path.lock() = String::from("/usr/bin/top");
    *proc.cmdline_args.lock() = vec![String::from("top"), String::from("-l"), String::from("1")];

    let sc = alloc_scratch(&proc, 0x10000);

    // 1. `#336 proc_info`: NULL buffer with non-zero size -> EFAULT; sizing + payload parity.
    expect_errno(
        router.dispatch(&proc, &bsd_frame(SYS_PROC_INFO, 2, 20601, 3, 0, 0, 136), &mut stats),
        Errno::Efault,
    );
    let list_bytes = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PROC_INFO, 1, 1, 0, 0, 0, 0),
        &mut stats,
    ));
    assert!(list_bytes >= 4 && (list_bytes % 4) == 0);

    for (flavor, expected_sz) in [
        (3u64, SIZEOF_PROC_BSDINFO),
        (4u64, SIZEOF_PROC_TASKINFO),
        (2u64, SIZEOF_PROC_TASKALLINFO),
        (13u64, SIZEOF_PROC_BSDSHORTINFO),
    ] {
        let got = expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_PROC_INFO, 2, 20601, flavor, 0, sc, expected_sz as u64),
            &mut stats,
        ));
        assert_eq!(got, expected_sz as i64);
    }
    let path_len = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PROC_INFO, 2, 20601, 11, 0, sc + 0x400, 1024),
        &mut stats,
    ));
    assert_eq!(path_len, "/usr/bin/top".len() as i64);

    // 2. `sysctlbyname("hw.memsize")` -> `[6, 24]` 8-byte u64 >= 2 GiB, `KERN_PROC` & `KERN_PROCARGS2`.
    let name_va = sc + 0x1000;
    let out_va = sc + 0x1100;
    let len_va = sc + 0x1080;
    write_cstr(&proc, name_va, "hw.memsize");
    proc.task.vm.lock().write_user_bytes(len_va, &8u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTLBYNAME, name_va, "hw.memsize".len() as u64, out_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let mem_b = proc.task.vm.lock().read_user_bytes(out_va, 8).unwrap();
    let memsize = u64::from_le_bytes(mem_b.try_into().unwrap());
    assert!(memsize >= 2 * 1024 * 1024 * 1024);

    let mib_va = sc + 0x1200;
    let kp_va = sc + 0x2000;
    let mib_kp = [1i32, 14, 1, 20601];
    let mut mib_raw = Vec::new();
    for v in mib_kp {
        mib_raw.extend_from_slice(&v.to_le_bytes());
    }
    proc.task.vm.lock().write_user_bytes(mib_va, &mib_raw).unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &4096u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 4, kp_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let kp_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    assert_eq!(kp_len, SIZEOF_KINFO_PROC_X86_64);

    let mib_pa = [1i32, 49, 20601];
    let mut pa_raw = Vec::new();
    for v in mib_pa {
        pa_raw.extend_from_slice(&v.to_le_bytes());
    }
    proc.task.vm.lock().write_user_bytes(mib_va, &pa_raw).unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &1024u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 3, kp_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let argc = i32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(kp_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(argc, 3);

    // 3. `TIOCGWINSZ`: NULL pointer -> EFAULT, unset PTY -> 25x80 fallback.
    expect_errno(
        router.dispatch(&proc, &bsd_frame(SYS_IOCTL, 0, TIOCGWINSZ, 0, 0, 0, 0), &mut stats),
        Errno::Efault,
    );
    let ws_va = sc + 0x1500;
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, 0, TIOCGWINSZ, ws_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let ws = proc.task.vm.lock().read_user_bytes(ws_va, 8).unwrap();
    assert_eq!(u16::from_le_bytes([ws[0], ws[1]]), 25);
    assert_eq!(u16::from_le_bytes([ws[2], ws[3]]), 80);

    // 4. `/bin/ps` `TTY = bbrpace` regression check: distinct non-zero `st_rdev` across `/dev/*`.
    let mut rdev_of = |path: &str| -> u32 {
        write_cstr(&proc, sc + 0x3000, path);
        assert_eq!(
            expect_ok(router.dispatch(
                &proc,
                &bsd_frame(SYS_STAT64, sc + 0x3000, sc + 0x3200, 0, 0, 0, 0),
                &mut stats,
            )),
            0
        );
        let st = proc.task.vm.lock().read_user_bytes(sc + 0x3200, 144).unwrap();
        u32::from_le_bytes(st[24..28].try_into().unwrap())
    };
    let r_console = rdev_of("/dev/console");
    let r_tty = rdev_of("/dev/tty");
    let r_ttys000 = rdev_of("/dev/ttys000");
    let r_bbrpace = darwin_rdev_for_dev_path("/dev/bbrpace", 0xABCD_1234, 0o020666);
    assert_eq!(r_console, DARWIN_DEV_CONSOLE);
    assert_eq!(r_ttys000, darwin_pts_dev_t(0));
    assert_ne!(r_console, r_tty);
    assert_ne!(r_bbrpace, 0);
    assert_ne!(r_bbrpace, r_console);
    assert_ne!(r_bbrpace, r_tty);
    assert_ne!(r_bbrpace, r_ttys000);
}
