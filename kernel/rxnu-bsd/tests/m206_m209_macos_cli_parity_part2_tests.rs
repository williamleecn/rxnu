#![forbid(unsafe_code)]

//! Wave 2 Integration Track 1 (`M206`–`M207`) — Native macOS `x86_64` CLI (`go`, `python3`)
//! `EVFILT_USER` `NOTE_FF*`, `kevent64`, `F_SETNOSIGPIPE`, `mincore`, and `SIGURG` AVX `YMM`
//! Preservation Tests (Part 2: `03..04`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    KeventQosWire, EVFILT_USER, EV_ADD, EV_CLEAR, EV_ENABLE, EV_ERROR, NOTE_TRIGGER,
};
use rxnu_bsd::macos_cli_go_py_consts::{
    F_GETNOSIGPIPE_DARWIN, F_SETNOSIGPIPE_DARWIN, NOTE_FFAND, NOTE_FFCOPY, NOTE_FFOR, SA_64REGSET,
    SA_SIGINFO, UC_FLAVOR_64,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::SIGPIPE;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_FCNTL, SYS_KEVENT64, SYS_KQUEUE, SYS_PIPE,
    SYS_WRITE,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore_consts::VM_MINCORE_MAX_PAGES;
use rxnu_hal::arch::{
    encode_xnu_syscall, SavedRing3Context, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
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
