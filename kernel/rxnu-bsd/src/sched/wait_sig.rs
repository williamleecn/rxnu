//! Recoverable User-Mode CPU Exception -> Signal Handler / Process Termination Bridge &
//! Signal Frame Construction Helper for `rxnu-bsd::sched`.

use super::*;
use crate::signal::{
    cpu_exception_to_darwin_signal, sig_bit, SigActionEntry, SignalDisposition, UContextWire,
};
use rxnu_hal::arch::UserExceptionAction;

/// Builds a Ring 3 signal handler entry context (`UContextWire` pushed below `saved_ctx.rsp`),
/// supporting both direct RXNU signal handlers and native Darwin `libsystem_platform.dylib` `_sigtramp`!
pub(crate) fn build_ring3_signal_handler_context(
    proc: &BsdProcess,
    signo: u32,
    act: &SigActionEntry,
    saved_ctx: SavedRing3Context,
) -> Option<SavedRing3Context> {
    let cr3 = proc.cr3_phys();
    let gs_now = saved_ctx.user_gs_base;
    let prev_mask = {
        let mut sigs = proc.signals.lock();
        let pm = sigs.blocked_mask;
        let next_mask = pm | act.sa_mask | sig_bit(signo);
        sigs.set_blocked_mask(next_mask);
        pm
    };
    let uctx_bytes = UContextWire {
        ctx: saved_ctx,
        prev_blocked_mask: prev_mask,
    }
    .encode();
    let uctx_va = (saved_ctx
        .rsp
        .saturating_sub((UContextWire::SIZE as u64) + 256))
        & !0xFu64;
    let siginfo_va = (uctx_va.saturating_sub(112)) & !0xFu64;
    let sig_rsp = (siginfo_va.saturating_sub(16)) & !0xFu64;

    let mut siginfo = [0u8; 104];
    siginfo[0..4].copy_from_slice(&(signo as i32).to_le_bytes());

    {
        let mut vm = proc.task.vm.lock();
        if vm.write_user_bytes(uctx_va, &uctx_bytes).is_err() {
            proc.signals.lock().set_blocked_mask(prev_mask);
            return None;
        }
        let _ = vm.write_user_bytes(siginfo_va, &siginfo);
    }

    let is_native = proc.task.is_single_user_null_bootstrap();
    if is_native && act.tramp_rip != 0 {
        let mut sig_ctx = SavedRing3Context::new_entry(
            act.tramp_rip,
            sig_rsp - 8,
            act.handler_rip,
            cr3,
        );
        sig_ctx.rsi = 1; // UC_TRAD
        sig_ctx.rdx = signo as u64;
        sig_ctx.rcx = siginfo_va;
        sig_ctx.r8 = uctx_va;
        sig_ctx.user_gs_base = gs_now;
        Some(sig_ctx)
    } else {
        let mut sig_ctx = SavedRing3Context::new_entry(
            act.handler_rip,
            sig_rsp - 8,
            signo as u64,
            cr3,
        );
        sig_ctx.rsi = uctx_va;
        sig_ctx.rdx = siginfo_va;
        sig_ctx.user_gs_base = gs_now;
        Some(sig_ctx)
    }
}

/// Hardware IDT user-mode exception callback (`CS & 3 == 3`): converts `#DE`/`#UD`/`#GP`/`#PF`
/// into the exact Darwin signal (`SIGFPE`/`SIGILL`/`SIGSEGV`) and either invokes the process's
/// registered signal handler or terminates ONLY the faulting process without crashing the kernel!
pub(super) fn preempt_user_exception_bridge(
    vector: u8,
    error_code: u64,
    fault_addr: u64,
    interrupted_ctx: &SavedRing3Context,
) -> UserExceptionAction {
    let signo = cpu_exception_to_darwin_signal(vector);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return UserExceptionAction::Unhandled;
    };
    let cur = sched.current_idx;
    if cur >= sched.tasks.len() {
        return UserExceptionAction::Unhandled;
    }
    let proc = Arc::clone(&sched.tasks[cur].proc);
    let _ = proc.signals.lock().post_signal(signo);
    let disp = proc.signals.lock().take_next_disposition();

    if let Some(SignalDisposition::InvokeHandler { sig, action }) = disp {
        if let Some(mut sig_ctx) =
            build_ring3_signal_handler_context(&proc, sig, &action, *interrupted_ctx)
        {
            sig_ctx.rflags |= 0x200;
            sched.tasks[cur].ctx = sig_ctx;
            return UserExceptionAction::SwitchTo(sig_ctx);
        }
    }

    let mut reg_strs = alloc::string::String::new();
    {
        let mut vm = proc.task.vm.lock();
        for (rn, rv) in [
            ("rax", interrupted_ctx.rax),
            ("rdi", interrupted_ctx.rdi),
            ("rsi", interrupted_ctx.rsi),
            ("rdx", interrupted_ctx.rdx),
            ("rbx", interrupted_ctx.rbx),
            ("r12", interrupted_ctx.r12),
            ("r13", interrupted_ctx.r13),
            ("r14", interrupted_ctx.r14),
            ("r15", interrupted_ctx.r15),
        ] {
            if rv >= 0x1000 {
                if let Ok(s) = vm.read_user_cstring(rv, 160) {
                    if s.len() >= 4 && s.bytes().all(|b| (0x20..=0x7E).contains(&b) || b == b'\n') {
                        reg_strs.push_str(&alloc::format!(" {}='{}'", rn, s));
                    }
                }
            }
        }
    }
    rxnu_hal::kprintln!(
        "[rxnu-bsd] User exception vec={} (err=0x{:x}, addr=0x{:x}, rip=0x{:x}) in pid={} ('{}') -> fatal signal {}{}",
        vector,
        error_code,
        fault_addr,
        interrupted_ctx.rip,
        proc.pid,
        proc.comm.lock().as_str(),
        signo,
        reg_strs
    );
    match sched.terminate_current_entry(-(signo as i32), true) {
        SyscallAction::SwitchToRing3Context(next_ctx) => UserExceptionAction::SwitchTo(next_ctx),
        SyscallAction::ExitRing3Session(rc) => UserExceptionAction::ExitSession(rc),
        _ => UserExceptionAction::ExitSession(-(signo as i64)),
    }
}

/// Yields the CPU until `deadline_ns` or until an unblocked signal becomes deliverable on `proc`.
/// Returns `true` if interrupted early by a pending deliverable signal (`EINTR`).
pub(crate) fn sleep_until_deadline_or_signal(deadline_ns: u64, proc: &BsdProcess) -> bool {
    while monotonic_ns() < deadline_ns {
        pump_hw_network_io();
        if proc.signals.lock().has_deliverable_signal() {
            return true;
        }
        rxnu_hal::arch::wait_for_interrupt_once();
    }
    false
}

pub(super) fn resolve_ulock_key(proc: &BsdProcess, op_flags: u64, uaddr: u64) -> u64 {
    let op = (op_flags & 0xFF) as u32;
    if op == 3 || op == 5 {
        let vm = proc.task.vm.lock();
        vm.translate_vaddr(uaddr).unwrap_or(uaddr)
    } else {
        ((proc.pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF)
    }
}

fn build_syscall_restart_context(
    frame: &SyscallFrame,
    cr3_phys: u64,
    gs_base: u64,
) -> SavedRing3Context {
    let mut saved = frame.to_saved_ring3_context(frame.raw_rax, cr3_phys, gs_base);
    saved.rcx = frame.arg3_r10;
    saved.rip = frame.user_rip.saturating_sub(2);
    saved.rflags |= 0x200;
    saved
}

pub(super) fn suspend_or_short_spin_restart(
    frame: &SyscallFrame,
    proc: &BsdProcess,
    slice_ns: u64,
) -> SyscallAction {
    let gs_now = current_syscall_user_gs_base();
    let restart_ctx = build_syscall_restart_context(frame, proc.cr3_phys(), gs_now);
    let wake_at = monotonic_ns().saturating_add(slice_ns);
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.current_idx;
            if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.current_idx = next_idx;
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
            sched.tasks[cur].ctx = restart_ctx;
        }
    }
    let _ = sleep_until_deadline_or_signal(wake_at, proc);
    SyscallAction::SwitchToRing3Context(restart_ctx)
}

