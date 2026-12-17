//! Wave 2 Integration Track 1 (`M206`–`M207`) — Native macOS `x86_64` CLI (`top`, `ps`, `go`, `python3`)
//! Syscall, Thread, Signal, Kqueue, and `mincore` Parity Tests in `rxnu-bsd`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{EVFILT_USER, EV_ADD, EV_CLEAR, EV_ENABLE, EV_ERROR, KeventQosWire, NOTE_TRIGGER};
use rxnu_bsd::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY;
use rxnu_bsd::macos_cli_go_py_consts::{DARWIN24_PTHREAD_FEATURES_DEFAULT, DARWIN_MCONTEXT64_WIRE_LEN, DARWIN_UCONTEXT64_WIRE_LEN, DarwinMContext64, DarwinStackT, DarwinUContext64, F_GETNOSIGPIPE_DARWIN, F_SETNOSIGPIPE_DARWIN, NOTE_FFAND, NOTE_FFCOPY, NOTE_FFOR, PTHREAD_INIT_DATA_MIN_WIRE_LEN, PthreadRegistrationDataWire, SA_64REGSET, SA_ONSTACK, SA_SIGINFO, SA_USERTRAMP, SS_DISABLE, SS_ONSTACK, UC_FLAVOR_64};
use rxnu_bsd::macos_cli_top_ps::darwin_rdev_for_dev_path;
use rxnu_bsd::macos_cli_top_ps_consts::{DARWIN_DEV_CONSOLE, SIZEOF_KINFO_PROC_X86_64, SIZEOF_PROC_BSDINFO, SIZEOF_PROC_BSDSHORTINFO, SIZEOF_PROC_TASKALLINFO, SIZEOF_PROC_TASKINFO, darwin_pts_dev_t};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{SIGPIPE, SigActionEntry, SignalDisposition};
use rxnu_bsd::syscall::{SYS_BSDTHREAD_REGISTER, SYS_CLOSE, SYS_FCNTL, SYS_IOCTL, SYS_KEVENT64, SYS_KQUEUE, SYS_PIPE, SYS_PROC_INFO, SYS_PTHREAD_KILL, SYS_SIGALTSTACK, SYS_SIGRETURN, SYS_STAT64, SYS_SYSCTL, SYS_SYSCTLBYNAME, SYS_WRITE, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::tty_consts::TIOCGWINSZ;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore_consts::VM_MINCORE_MAX_PAGES;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SavedRing3Context, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{IpcPort, KernelObject};
use rxnu_mig_iokit::IokitMigServer;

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

#[test]
fn test_w2_02_go_py_bsdthread_register_noncustom_create_sigaltstack_ucontext64_and_pthread_kill() {
    let vfs = RamFs::new(false);
    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20602, 501, Arc::clone(&vfs), false);
    let sc = alloc_scratch(&proc, 0x20000);
    let fake_rsp = sc + 0x1000;

    // 1. `#366 bsdthread_register` with 44-byte `_pthread_registration_data` + 7th stack arg.
    let init_va = sc + 0x100;
    let init_wire = PthreadRegistrationDataWire {
        version: PTHREAD_INIT_DATA_MIN_WIRE_LEN as u64,
        dispatch_queue_offset: 0x70,
        main_qos: 0,
        tsd_offset: 0xE0,
        return_zero: 99,
        mach_thread_self_offset: 0xF8,
        stack_addr_hint: 0,
    };
    proc.task.vm.lock().write_user_bytes(init_va, &init_wire.encode()).unwrap();
    proc.task.vm.lock().write_user_bytes(fake_rsp + 8, &0xE0u64.to_le_bytes()).unwrap();

    let feat = expect_ok(router.dispatch(
        &proc,
        &bsd_frame_with_rsp(
            SYS_BSDTHREAD_REGISTER,
            0x1_0000_4000,
            0x1_0000_4100,
            4096,
            init_va,
            PTHREAD_INIT_DATA_MIN_WIRE_LEN as u64,
            0x70,
            fake_rsp,
        ),
        &mut stats,
    ));
    assert_eq!(feat as u32, DARWIN24_PTHREAD_FEATURES_DEFAULT);

    // 2. Non-`PTHREAD_START_CUSTOM` (`flags = 0, pthread_arg = 0`) kernel stack + `pthread_t` planner.
    let planned = GLOBAL_MACOS_CLI_GO_PY_PARITY
        .plan_bsdthread_create(proc.pid, 0x1_0000_5000, 0xCAFE, 0, 0, 0, 0x33, 0)
        .unwrap();
    assert!(planned.kernel_stack_vma.is_some());
    assert_eq!(planned.tsd_self_slot_va, planned.pthread_va + 0xE0);
    assert_eq!(planned.mach_port_slot_va, planned.pthread_va + 0xF8);
    assert_eq!(planned.entry_ctx.user_gs_base, planned.pthread_va + 0xE0);

    // 3. `#53 sigaltstack` (`32 KiB` Go `gsignal` stack) + `#328 __pthread_kill(thread_port, SIGURG=16)`.
    let alt_base = sc + 0x8000;
    let alt_size = 0x8000u64;
    let ss_in_va = sc + 0x200;
    let ss_out_va = sc + 0x240;
    let new_ss = DarwinStackT::new(alt_base, alt_size, 0);
    proc.task.vm.lock().write_user_bytes(ss_in_va, &new_ss.encode()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame_with_rsp(SYS_SIGALTSTACK, ss_in_va, ss_out_va, 0, 0, 0, 0, fake_rsp),
            &mut stats,
        )),
        0
    );
    let prev_ss = DarwinStackT::decode(
        &proc.task.vm.lock().read_user_bytes(ss_out_va, DarwinStackT::SIZE).unwrap(),
    )
    .unwrap();
    assert_ne!(prev_ss.ss_flags & SS_DISABLE, 0);

    let worker_tid = proc.alloc_tid();
    let worker_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
            tid: worker_tid,
            pid: proc.pid,
        }))
        .unwrap();

    proc.signals
        .lock()
        .set_action(
            16,
            SigActionEntry {
                handler_rip: 0x1_0000_6000,
                tramp_rip: 0x1_0000_6100,
                sa_mask: 0,
                sa_flags: SA_ONSTACK | SA_SIGINFO | SA_USERTRAMP | SA_64REGSET,
            },
        )
        .unwrap();

    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_PTHREAD_KILL, worker_port.raw() as u64, 16, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert!(!proc.signals.lock().has_deliverable_for_thread(proc.pid, proc.main_tid()));
    assert!(proc.signals.lock().has_deliverable_for_thread(proc.pid, worker_tid));
    let disp = proc
        .signals
        .lock()
        .take_next_disposition_for_thread(proc.pid, worker_tid)
        .unwrap();
    assert!(matches!(disp, SignalDisposition::InvokeHandler { sig: 16, .. }));

    // 4. Build `ucontext64_t` (`56B`) + `__darwin_mcontext64` (`712B`) on `sigaltstack` & `#184 sigreturn`.
    let mut saved = SavedRing3Context::new_entry(0x1_0000_2222, fake_rsp, 0x77, 0);
    saved.rax = 0x1234_5678;
    let built = GLOBAL_MACOS_CLI_GO_PY_PARITY
        .build_signal_delivery_frame(
            proc.pid,
            proc.main_tid(),
            16,
            SA_ONSTACK | SA_SIGINFO | SA_USERTRAMP | SA_64REGSET,
            0,
            0,
            0x1_0000_6000,
            0x1_0000_6100,
            0,
            0,
            0,
            0,
            &saved,
        )
        .unwrap();
    assert!(built.switched_to_altstack);
    assert_eq!(built.infostyle, UC_FLAVOR_64);
    assert!(built.entry_ctx.rsp >= alt_base && built.entry_ctx.rsp < alt_base + alt_size);

    // Mutate `mcontext.ss.rip` (simulating Go `doSigPreempt` injecting `asyncPreempt`) and invoke `#184 sigreturn`.
    let mut mctx = DarwinMContext64::decode(&built.mcontext_bytes).unwrap();
    mctx.ss.rip = 0x1_0000_9999;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(built.mcontext_va, &mctx.encode()).unwrap();
        vm.write_user_bytes(built.ucontext_va, &built.ucontext_bytes).unwrap();
    }
    let uctx_chk = DarwinUContext64::decode(&built.ucontext_bytes).unwrap();
    assert_eq!(uctx_chk.uc_mcsize as usize, DARWIN_MCONTEXT64_WIRE_LEN);
    assert_eq!(built.ucontext_bytes.len(), DARWIN_UCONTEXT64_WIRE_LEN);
    assert_ne!(uctx_chk.uc_stack.ss_flags & SS_ONSTACK, 0);

    let act = router.dispatch(
        &proc,
        &bsd_frame(SYS_SIGRETURN, built.ucontext_va, UC_FLAVOR_64 as u64, 0, 0, 0, 0),
        &mut stats,
    );
    match act {
        SyscallAction::SwitchToRing3Context(restored) => {
            assert_eq!(restored.rip, 0x1_0000_9999);
            assert_eq!(restored.rax, 0x1234_5678);
        }
        other => panic!("expected SwitchToRing3Context, got {:?}", other),
    }
}

#[test]
fn test_w2_03_go_py_evfilt_user_note_ff_kevent64_timeout_nosigpipe_and_1gib_mincore() {
    assert_eq!(VM_MINCORE_MAX_PAGES, 262_144);

    let vfs = RamFs::new(false);
    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20603, 501, Arc::clone(&vfs), false);
    let sc = alloc_scratch(&proc, 0x8000);
    let rsp = sc + 0x1000;

    // 1. `EVFILT_USER` (`-10`) `NOTE_FFCOPY` / `NOTE_FFOR` / `NOTE_FFAND` / `EV_CLEAR` & `ENOENT`.
    let kq_fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats));
    let kq = proc.fds.lock().get_kqueue(kq_fd as i32).unwrap();
    let ipc = proc.task.ipc.lock();

    // Unregistered non-`EV_ADD` touch returns `EV_ERROR` with `ENOENT`.
    let err_ev = kq.process_qos_changes_and_poll(
        &ipc,
        &[KeventQosWire {
            ident: 0x99,
            filter: EVFILT_USER,
            fflags: NOTE_TRIGGER,
            ..Default::default()
        }],
        4,
    );
    assert_eq!(err_ev.len(), 1);
    assert_ne!(err_ev[0].flags & EV_ERROR, 0);
    assert_eq!(err_ev[0].data, Errno::Enoent.code() as i64);

    assert!(
        kq.process_qos_changes_and_poll(
            &ipc,
            &[KeventQosWire {
                ident: 0x42,
                filter: EVFILT_USER,
                flags: EV_ADD | EV_ENABLE | EV_CLEAR,
                fflags: NOTE_FFCOPY | 0x00AA_0055,
                ..Default::default()
            }],
            4,
        )
        .is_empty()
    );
    let fired = kq.process_qos_changes_and_poll(
        &ipc,
        &[
            KeventQosWire {
                ident: 0x42,
                filter: EVFILT_USER,
                fflags: NOTE_FFOR | 0x0000_0F00,
                ..Default::default()
            },
            KeventQosWire {
                ident: 0x42,
                filter: EVFILT_USER,
                fflags: NOTE_FFAND | 0x000F_FFFF | NOTE_TRIGGER,
                ..Default::default()
            },
        ],
        4,
    );
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].fflags, 0x000A_0F55);
    drop(ipc);

    // 2. `#369 kevent64` 7th stack argument `timeout` validation (`EINVAL` on bad `tv_nsec`, `0` on short poll).
    let ts_va = sc + 0x2000;
    proc.task.vm.lock().write_user_bytes(rsp + 8, &ts_va.to_le_bytes()).unwrap();
    let mut bad_ts = [0u8; 16];
    bad_ts[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(ts_va, &bad_ts).unwrap();
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame_with_rsp(SYS_KEVENT64, kq_fd as u64, 0, 0, sc + 0x3000, 4, 0, rsp),
            &mut stats,
        ),
        Errno::Einval,
    );

    let mut short_ts = [0u8; 16];
    short_ts[8..16].copy_from_slice(&10_000i64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(ts_va, &short_ts).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame_with_rsp(SYS_KEVENT64, kq_fd as u64, 0, 0, sc + 0x3000, 4, 0, rsp),
            &mut stats,
        )),
        0
    );

    // 3. `F_SETNOSIGPIPE (73)` / `F_GETNOSIGPIPE (74)` suppressing `SIGPIPE` on broken pipe `write`.
    let (rfd, wfd) = match router.dispatch(&proc, &bsd_frame(SYS_PIPE, 0, 0, 0, 0, 0, 0), &mut stats) {
        SyscallAction::ReturnDualToUser(r, w) => (r as u64, w),
        other => panic!("expected pipe dual return, got {:?}", other),
    };
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_CLOSE, rfd, 0, 0, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, wfd, F_SETNOSIGPIPE_DARWIN as u64, 1, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, wfd, F_GETNOSIGPIPE_DARWIN as u64, 0, 0, 0, 0),
            &mut stats,
        )),
        1
    );
    write_cstr(&proc, sc + 0x4000, "ping");
    expect_errno(
        router.dispatch(&proc, &bsd_frame(SYS_WRITE, wfd, sc + 0x4000, 4, 0, 0, 0), &mut stats),
        Errno::Epipe,
    );
    assert_eq!(proc.signals.lock().pending_mask & (1u32 << (SIGPIPE - 1)), 0);
}

#[test]
fn test_darwin_sigurg_sigreturn_preserves_avx_ymm_hi128() {
    let parity = rxnu_bsd::macos_cli_go_py::MacOsCliGoPyParitySubsystem::new();
    let mut ctx = SavedRing3Context::new_entry(0x1_0001_2340, 0x7FFF_5000, 0, 0xCAFE_1000);
    ctx.fxsave.set_xmm_u128(3, 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10);
    ctx.ymm_hi.set_ymm_hi_u128(3, 0xA1A2_A3A4_A5A6_A7A8_B1B2_B3B4_B5B6_B7B8);
    ctx.ymm_hi.set_ymm_hi_u128(14, 0xF0E1_D2C3_B4A5_9687_7869_5A4B_3C2D_1E0F);

    let built = parity
        .build_signal_delivery_frame(
            77,
            1,
            rxnu_bsd::macos_cli_go_py_consts::DARWIN_SIGURG,
            SA_SIGINFO | SA_64REGSET,
            0,
            0,
            0x1_0000_4000,
            0x7FF8_0010_0000,
            0,
            0,
            0,
            0,
            &ctx,
        )
        .expect("signal frame build");
    assert_eq!(built.entry_ctx.ymm_hi, rxnu_hal::arch::AvxYmmHiArea::ZERO);

    let (restored, _) = parity
        .restore_from_sigreturn(
            &built.ucontext_bytes,
            &built.mcontext_bytes,
            0xCAFE_1000,
            0,
            UC_FLAVOR_64,
        )
        .expect("sigreturn restore");
    assert_eq!(
        restored.fxsave.xmm_u128(3),
        0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10
    );
    assert_eq!(
        restored.ymm_hi.ymm_hi_u128(3),
        0xA1A2_A3A4_A5A6_A7A8_B1B2_B3B4_B5B6_B7B8
    );
    assert_eq!(
        restored.ymm_hi.ymm_hi_u128(14),
        0xF0E1_D2C3_B4A5_9687_7869_5A4B_3C2D_1E0F
    );
}
