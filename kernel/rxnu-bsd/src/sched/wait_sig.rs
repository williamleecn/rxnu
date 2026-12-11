//! Recoverable User-Mode CPU Exception -> Signal Handler / Process Termination Bridge,
//! Signal Frame Construction, `ulock`, Mach Semaphore, and `psynch` Wait/Wake Engine.

use super::*;
use crate::psynch_consts::{KWQ_CV_WOKE_THREAD, PTHRW_INC};
use crate::signal::{
    cpu_exception_to_darwin_signal, sig_bit, SigActionEntry, SignalDisposition, UContextWire,
};
use crate::syscall::{
    SYS_PSYNCH_CVBROAD, SYS_PSYNCH_CVSIGNAL, SYS_PSYNCH_CVWAIT, SYS_PSYNCH_MUTEXDROP,
    SYS_PSYNCH_MUTEXWAIT,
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
    let cur = sched.active_idx();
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

    let mut reg_strs = alloc::format!(" rax=0x{:x} rdi=0x{:x}", interrupted_ctx.rax, interrupted_ctx.rdi);
    {
        let mut vm = proc.task.vm.lock();
        if interrupted_ctx.rip >= 0x1000 {
            if let Ok(ib) = vm.read_user_bytes(interrupted_ctx.rip, 8) {
                reg_strs.push_str(&alloc::format!(
                    " op={:02x}{:02x}{:02x}{:02x}_{:02x}{:02x}{:02x}{:02x}",
                    ib[0], ib[1], ib[2], ib[3], ib[4], ib[5], ib[6], ib[7]
                ));
            }
        }
        if interrupted_ctx.rsp >= 0x1000 {
            if let Ok(sb) = vm.read_user_bytes(interrupted_ctx.rsp, 16) {
                let r0 = u64::from_le_bytes(sb[0..8].try_into().unwrap_or([0; 8]));
                let r1 = u64::from_le_bytes(sb[8..16].try_into().unwrap_or([0; 8]));
                reg_strs.push_str(&alloc::format!(" ret0=0x{:x} ret1=0x{:x}", r0, r1));
            }
        }
        for (rn, rv) in [
            ("rax", interrupted_ctx.rax),
            ("rcx", interrupted_ctx.rcx),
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
                    if s.len() >= 3 && s.bytes().all(|b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')) {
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
        let _ = proc.vfs.poll_console_serial_rx();
        if proc.signals.lock().has_deliverable_signal() {
            return true;
        }
        rxnu_hal::arch::wait_for_interrupt_once();
    }
    false
}

/// Delivers an unblocked pending signal (`InvokeHandler` around an `EINTR` saved frame, or
/// `TerminateDefault`) when an interruptible blocking syscall (`select`/`poll`/`nanosleep`/`sigsuspend`) wakes early!
pub(super) fn deliver_pending_signal_or_eintr(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> SyscallAction {
    let disp_opt = proc.signals.lock().take_next_disposition();
    match disp_opt {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let mut saved_ctx =
                frame.to_saved_ring3_context(Errno::Eintr.code() as u64, proc.cr3_phys(), gs_now);
            saved_ctx.rflags |= 1u64;
            if let Some(mut sig_ctx) =
                build_ring3_signal_handler_context(proc, sig, &action, saved_ctx)
            {
                sig_ctx.rflags |= 0x200;
                return SyscallAction::SwitchToRing3Context(sig_ctx);
            }
            SyscallAction::ReturnBsdError(Errno::Eintr.code())
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_mut() {
                return sched.terminate_current_entry(-(sig as i32), true);
            }
            SyscallAction::ExitRing3Session(-(sig as i64))
        }
        None => SyscallAction::ReturnBsdError(Errno::Eintr.code()),
    }
}

pub(super) fn handle_nanosleep_or_semwait_syscall(
    decoded: XnuSyscall,
    frame: &SyscallFrame,
) -> SyscallAction {
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnToUser(0);
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };
    let is_nanosleep = matches!(decoded, XnuSyscall::UnixBsd(SYS_NANOSLEEP));
    if is_nanosleep && proc.task.is_single_user_null_bootstrap() {
        let router = {
            let g = GLOBAL_PREEMPT_SCHED.lock();
            Arc::clone(&g.as_ref().unwrap().router)
        };
        let mut local_stats = SyscallStats::default();
        return router.dispatch(&proc, frame, &mut local_stats);
    }
    let is_timed_semwait = !is_nanosleep && (frame.arg2_rdx as i32) != 0;
    let wait_ns = if is_nanosleep {
        let Ok(raw) = proc.task.vm.lock().read_user_bytes(frame.arg0_rdi, 16) else {
            return SyscallAction::ReturnBsdError(Errno::Efault.code());
        };
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
        let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64;
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    } else if is_timed_semwait {
        let sec = (frame.arg4_r8 as i64).max(0) as u64;
        let nsec = (frame.arg5_r9 as i32).max(0) as u64;
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    } else {
        10_000_000
    };
    if proc.signals.lock().has_deliverable_signal() {
        return deliver_pending_signal_or_eintr(&proc, frame);
    }
    let deadline = monotonic_ns().saturating_add(wait_ns);
    let gs_now = current_syscall_user_gs_base();
    let mut saved = if is_timed_semwait {
        let mut c = frame.to_saved_ring3_context(
            Errno::Etimedout.code() as u64,
            proc.cr3_phys(),
            gs_now,
        );
        c.rflags |= 1u64;
        c
    } else {
        frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now)
    };
    saved.rflags |= 0x200;
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            if ap_preempt::is_ap_preempt_session_active() {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].sleep_is_post_syscall = true;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            } else if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].sleep_is_post_syscall = true;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                sched.set_active_idx(next_idx);
                sched.tasks[next_idx].state = SchedProcState::Running;
                sched.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
            }
        }
    }
    if sleep_until_deadline_or_signal(deadline, &proc) {
        return deliver_pending_signal_or_eintr(&proc, frame);
    }
    if is_timed_semwait {
        SyscallAction::ReturnBsdError(Errno::Etimedout.code())
    } else {
        SyscallAction::ReturnToUser(0)
    }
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
            let cur = sched.active_idx();
            if ap_preempt::is_ap_preempt_session_active() {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].sleep_is_post_syscall = false;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].sleep_is_post_syscall = false;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.set_active_idx(next_idx);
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

/// Attempts to block `cur` into `blocked_state` with `saved_ctx` and switch/park CPU; returns `None`
/// if in a single-threaded non-AP session with zero runnable/sleeping peers (restoring `Running`).
fn try_block_task_or_restore(
    sched: &mut SchedulerInner,
    cur: usize,
    saved_ctx: SavedRing3Context,
    blocked_state: SchedProcState,
    has_deadline: bool,
) -> Option<SyscallAction> {
    if ap_preempt::is_ap_preempt_session_active()
        && (has_deadline || sched.has_other_active_or_timed_peers(cur))
    {
        sched.tasks[cur].ctx = saved_ctx;
        sched.tasks[cur].state = blocked_state;
        return Some(sched.switch_to_next_ready_or_park_cpu(cur));
    }
    let prev_ctx = sched.tasks[cur].ctx;
    sched.tasks[cur].ctx = saved_ctx;
    sched.tasks[cur].state = blocked_state;
    if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
        sched.set_active_idx(next_idx);
        sched.tasks[next_idx].state = SchedProcState::Running;
        sched.context_switches += 1;
        return Some(SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx));
    }
    sched.tasks[cur].ctx = prev_ctx;
    sched.tasks[cur].state = SchedProcState::Running;
    None
}

fn count_ulock_waiters(sched: &SchedulerInner, key: u64) -> usize {
    sched
        .tasks
        .iter()
        .filter(|t| matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key))
        .count()
}

pub(super) fn handle_ulock_wait(frame: &SyscallFrame, is_wait2: bool) -> SyscallAction {
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };
    let op_flags = frame.arg0_rdi;
    let op = (op_flags & 0xFF) as u32;
    let no_errno = (op_flags & 0x0100_0000) != 0;
    let uaddr = frame.arg1_rsi;
    let key = resolve_ulock_key(&proc, op_flags, uaddr);

    let check_ulock = || -> Result<bool, Errno> {
        let mut vm = proc.task.vm.lock();
        if op == 4 || op == 5 {
            let b = vm.read_user_bytes(uaddr, 8).map_err(|_| Errno::Efault)?;
            Ok(u64::from_le_bytes(b.try_into().unwrap()) == frame.arg2_rdx)
        } else {
            let b = vm.read_user_bytes(uaddr, 4).map_err(|_| Errno::Efault)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == (frame.arg2_rdx as u32))
        }
    };
    let matched = match check_ulock() {
        Ok(m) => m,
        Err(e) => {
            return if no_errno {
                SyscallAction::ReturnToUser(-(e.code() as i64))
            } else {
                SyscallAction::ReturnBsdError(e.code())
            };
        }
    };

    if !matched {
        let rem = GLOBAL_PREEMPT_SCHED
            .lock()
            .as_ref()
            .map_or(0, |s| count_ulock_waiters(s, key));
        return SyscallAction::ReturnToUser(rem as i64);
    }

    let deadline_ns = if is_wait2 {
        if frame.arg3_r10 > 0 {
            Some(monotonic_ns().saturating_add(frame.arg3_r10))
        } else {
            None
        }
    } else {
        let us = frame.arg3_r10 as u32 as u64;
        if us > 0 {
            Some(monotonic_ns().saturating_add(us.saturating_mul(1_000)))
        } else {
            None
        }
    };
    let gs_now = current_syscall_user_gs_base();
    let cr3 = proc.cr3_phys();
    let saved = frame.to_saved_ring3_context(0, cr3, gs_now);

    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return SyscallAction::ReturnToUser(0);
    };
    let still_matched = check_ulock().unwrap_or(false);
    if !still_matched {
        return SyscallAction::ReturnToUser(count_ulock_waiters(sched, key) as i64);
    }
    let cur = sched.active_idx();
    let st = SchedProcState::BlockedUlock { key, deadline_ns, no_errno };
    if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some()) {
        return act;
    }
    let rem = count_ulock_waiters(sched, key);
    SyscallAction::ReturnToUser(rem as i64)
}

pub(super) fn handle_ulock_wake(frame: &SyscallFrame) -> SyscallAction {
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };
    let op_flags = frame.arg0_rdi;
    let uaddr = frame.arg1_rsi;
    let wake_all = (op_flags & 0x100) != 0;
    let wake_thread_flag = (op_flags & 0x200) != 0;
    let no_errno = (op_flags & 0x0100_0000) != 0;
    let target_tid = if wake_thread_flag {
        let pname = rxnu_mach::PortName(frame.arg2_rdx as u32);
        let resolved = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(pname)
            .ok()
            .and_then(|p| match p.kobject() {
                rxnu_mach::KernelObject::Thread { tid, .. } => Some(*tid),
                _ => None,
            });
        match resolved {
            Some(tid) => Some(tid),
            None => {
                return if no_errno {
                    SyscallAction::ReturnToUser(-(Errno::Esrch.code() as i64))
                } else {
                    SyscallAction::ReturnBsdError(Errno::Esrch.code())
                };
            }
        }
    } else {
        None
    };

    let key = resolve_ulock_key(&proc, op_flags, uaddr);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return SyscallAction::ReturnToUser(0);
    };
    let total_waiters = count_ulock_waiters(sched, key);
    if total_waiters == 0 {
        return if no_errno {
            SyscallAction::ReturnToUser(-(Errno::Enoent.code() as i64))
        } else {
            SyscallAction::ReturnBsdError(Errno::Enoent.code())
        };
    }

    let mut woken = 0usize;
    if let Some(want_tid) = target_tid {
        let rem_after = total_waiters.saturating_sub(1) as u64;
        for t in &mut sched.tasks {
            if t.tid == want_tid
                && matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key)
            {
                t.ctx.rax = rem_after;
                t.ctx.rflags &= !1u64;
                t.state = SchedProcState::Ready;
                woken += 1;
                break;
            }
        }
        if woken == 0 {
            return if no_errno {
                SyscallAction::ReturnToUser(-(Errno::Enoent.code() as i64))
            } else {
                SyscallAction::ReturnBsdError(Errno::Enoent.code())
            };
        }
        sched.notify_idle_aps_if_ready();
        return SyscallAction::ReturnToUser(0);
    }

    let rem_after_one = total_waiters.saturating_sub(1) as u64;
    for t in &mut sched.tasks {
        if matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key) {
            t.ctx.rax = if wake_all { 0 } else { rem_after_one };
            t.ctx.rflags &= !1u64;
            t.state = SchedProcState::Ready;
            if !wake_all {
                break;
            }
        }
    }
    sched.notify_idle_aps_if_ready();
    SyscallAction::ReturnToUser(0)
}

fn lookup_proc_semaphore(proc: &BsdProcess, raw_port: u32) -> Result<Option<Arc<rxnu_mach::MachSemaphore>>, i64> {
    let pname = rxnu_mach::PortName(raw_port);
    let port = proc
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(pname)
        .map_err(|kr| kr.code() as i64)?;
    match port.kobject() {
        rxnu_mach::KernelObject::Semaphore(sem) => Ok(Some(Arc::clone(sem))),
        rxnu_mach::KernelObject::Host => Ok(None),
        _ => Err(rxnu_mach::KernReturn::InvalidArgument.code() as i64),
    }
}

fn signal_one_or_all_semaphore_locked(
    sched: &mut SchedulerInner,
    sem: &rxnu_mach::MachSemaphore,
    wake_all: bool,
) -> i64 {
    if !sem.is_active() {
        return rxnu_mach::KernReturn::Terminated.code() as i64;
    }
    let want = sem.kuid();
    let mut woken = 0usize;
    for t in &mut sched.tasks {
        if matches!(t.state, SchedProcState::BlockedSemaphore { sem_kuid, .. } if sem_kuid == want) {
            t.ctx.rax = 0;
            t.ctx.rflags &= !1u64;
            t.state = SchedProcState::Ready;
            woken += 1;
            if !wake_all {
                break;
            }
        }
    }
    if woken == 0 && !wake_all {
        if let Err(kr) = sem.increment() {
            return kr.code() as i64;
        }
    }
    let _ = sched.pump_all_workqueues();
    sched.notify_idle_aps_if_ready();
    0
}

pub(super) fn signal_bsdthread_terminate_sem(proc: &BsdProcess, sem_port: u32) {
    if sem_port == 0 {
        return;
    }
    if let Ok(Some(sem)) = lookup_proc_semaphore(proc, sem_port) {
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            let _ = signal_one_or_all_semaphore_locked(sched, &sem, false);
        } else {
            let _ = sem.increment();
        }
    }
}

fn drop_and_wake_psynch_mutex_locked(
    sched: &mut SchedulerInner,
    proc: &BsdProcess,
    uaddr: u64,
    mgen: u32,
    ugen: u32,
) -> u32 {
    let bits = proc.psynch.note_mutex_drop_seq(uaddr, mgen, ugen);
    let mut woke_any = false;
    while let Some(want_tid) = proc.psynch.pop_next_waiter(uaddr) {
        if let Some(t) = sched.tasks.iter_mut().find(|t| {
            t.proc.pid == proc.pid
                && t.tid == want_tid
                && matches!(
                    t.state,
                    SchedProcState::BlockedPsynch {
                        is_cv: false,
                        uaddr: u,
                        ..
                    } if u == uaddr
                )
        }) {
            t.ctx.rax = bits as u64;
            t.ctx.rflags &= !1u64;
            t.state = SchedProcState::Ready;
            woke_any = true;
            break;
        }
    }
    if !woke_any {
        if let Some(t) = sched.tasks.iter_mut().find(|t| {
            t.proc.pid == proc.pid
                && matches!(
                    t.state,
                    SchedProcState::BlockedPsynch {
                        is_cv: false,
                        uaddr: u,
                        ..
                    } if u == uaddr
                )
        }) {
            t.ctx.rax = bits as u64;
            t.ctx.rflags &= !1u64;
            t.state = SchedProcState::Ready;
            woke_any = true;
        }
    }
    if woke_any {
        sched.notify_idle_aps_if_ready();
    } else {
        proc.psynch.record_prepost(uaddr);
    }
    bits
}

pub(super) fn handle_psynch_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
    let (proc, tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnToUser(0);
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
    };

    match num {
        SYS_PSYNCH_MUTEXWAIT => {
            let uaddr = frame.arg0_rdi;
            let mgen = frame.arg1_rsi as u32;
            let ugen = frame.arg2_rdx as u32;
            let gs_now = current_syscall_user_gs_base();
            let cr3 = proc.cr3_phys();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let (should_block, bits) = proc.psynch.enqueue_mutex_waiter(uaddr, mgen, ugen, tid);
            if !should_block {
                return SyscallAction::ReturnToUser(bits as i64);
            }
            let Some(sched) = g.as_mut() else {
                proc.psynch.remove_waiter(uaddr, tid);
                return SyscallAction::ReturnToUser(bits as i64);
            };
            let saved = frame.to_saved_ring3_context(bits as u64, cr3, gs_now);
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedPsynch { is_cv: false, uaddr, deadline_ns: None };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, false) {
                return act;
            }
            proc.psynch.remove_waiter(uaddr, tid);
            SyscallAction::ReturnToUser(bits as i64)
        }
        SYS_PSYNCH_MUTEXDROP => {
            let uaddr = frame.arg0_rdi;
            let mgen = frame.arg1_rsi as u32;
            let ugen = frame.arg2_rdx as u32;
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let (bits, _) = proc.psynch.mutex_drop(uaddr, mgen, ugen);
                return SyscallAction::ReturnToUser(bits as i64);
            };
            let bits = drop_and_wake_psynch_mutex_locked(sched, &proc, uaddr, mgen, ugen);
            SyscallAction::ReturnToUser(bits as i64)
        }
        SYS_PSYNCH_CVSIGNAL | SYS_PSYNCH_CVBROAD => {
            let cv_uaddr = frame.arg0_rdi;
            let broadcast = num == SYS_PSYNCH_CVBROAD;
            proc.psynch.note_cv_signal();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let (ret, _) = proc.psynch.cv_wake(cv_uaddr, broadcast);
                return SyscallAction::ReturnToUser(ret as i64);
            };
            let mut woken = 0u32;
            if broadcast {
                let _ = proc.psynch.drain_all_waiters(cv_uaddr);
                for t in &mut sched.tasks {
                    if t.proc.pid == proc.pid
                        && matches!(
                            t.state,
                            SchedProcState::BlockedPsynch {
                                is_cv: true,
                                uaddr: u,
                                ..
                            } if u == cv_uaddr
                        )
                    {
                        t.ctx.rax = 0;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        woken += 1;
                    }
                }
            } else {
                while let Some(want_tid) = proc.psynch.pop_next_waiter(cv_uaddr) {
                    if let Some(t) = sched.tasks.iter_mut().find(|t| {
                        t.proc.pid == proc.pid
                            && t.tid == want_tid
                            && matches!(
                                t.state,
                                SchedProcState::BlockedPsynch {
                                    is_cv: true,
                                    uaddr: u,
                                    ..
                                } if u == cv_uaddr
                            )
                    }) {
                        t.ctx.rax = 0;
                        t.ctx.rflags &= !1u64;
                        t.state = SchedProcState::Ready;
                        woken = 1;
                        break;
                    }
                }
            }
            if woken == 0 {
                proc.psynch.record_prepost(cv_uaddr);
                SyscallAction::ReturnToUser(0)
            } else {
                sched.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser((woken * KWQ_CV_WOKE_THREAD) as i64)
            }
        }
        SYS_PSYNCH_CVWAIT => {
            let cv_uaddr = frame.arg0_rdi;
            let npmtx = frame.arg3_r10;
            let mugen = frame.arg4_r8;
            if npmtx != 0 {
                let mgen = (mugen & 0xFFFF_FFFF) as u32;
                let ugen = (mugen >> 32) as u32;
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    let _ = drop_and_wake_psynch_mutex_locked(sched, &proc, npmtx, mgen, ugen);
                } else {
                    let _ = proc.psynch.mutex_drop(npmtx, mgen, ugen);
                }
            }
            let (sec, nsec_masked) = if frame.user_rsp >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .read_user_bytes(frame.user_rsp + 8, 12)
                    .ok()
                    .map(|b| {
                        let s = i64::from_le_bytes(b[0..8].try_into().unwrap());
                        let ns = u32::from_le_bytes([b[8], b[9], b[10], b[11]]) & 0x3FFF_FFFF;
                        (s, ns)
                    })
                    .unwrap_or((0, 0))
            } else {
                (0, 0)
            };
            let deadline_ns = if sec > 0 || nsec_masked != 0 {
                let wait_ns = (sec.max(0) as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec_masked as u64);
                Some(monotonic_ns().saturating_add(wait_ns))
            } else {
                None
            };
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if proc.psynch.cv_wait(cv_uaddr, tid) {
                return SyscallAction::ReturnToUser(PTHRW_INC as i64);
            }
            let Some(sched) = g.as_mut() else {
                proc.psynch.remove_waiter(cv_uaddr, tid);
                return SyscallAction::ReturnToUser(PTHRW_INC as i64);
            };
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedPsynch { is_cv: true, uaddr: cv_uaddr, deadline_ns };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some()) {
                return act;
            }
            proc.psynch.remove_waiter(cv_uaddr, tid);
            if let Some(dl) = deadline_ns {
                drop(g);
                let _ = sleep_until_deadline_or_signal(dl, &proc);
                SyscallAction::ReturnBsdError(Errno::Etimedout.code())
            } else {
                SyscallAction::ReturnToUser(PTHRW_INC as i64)
            }
        }
        _ => SyscallAction::ReturnToUser(0),
    }
}

pub(super) fn handle_mach_semaphore_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
    use rxnu_hal::arch::{
        MACH_TRAP_SEMAPHORE_SIGNAL, MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
        MACH_TRAP_SEMAPHORE_SIGNAL_THREAD, MACH_TRAP_SEMAPHORE_TIMEDWAIT,
        MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL, MACH_TRAP_SEMAPHORE_WAIT,
        MACH_TRAP_SEMAPHORE_WAIT_SIGNAL,
    };
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnToUser(0);
        };
        sched.stats.mach_traps += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };

    match num {
        MACH_TRAP_SEMAPHORE_SIGNAL | MACH_TRAP_SEMAPHORE_SIGNAL_ALL | MACH_TRAP_SEMAPHORE_SIGNAL_THREAD => {
            let sem = match lookup_proc_semaphore(&proc, frame.arg0_rdi as u32) {
                Ok(Some(s)) => s,
                Ok(None) => return SyscallAction::ReturnToUser(0),
                Err(code) => return SyscallAction::ReturnToUser(code),
            };
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let _ = sem.increment();
                return SyscallAction::ReturnToUser(0);
            };
            let rc = signal_one_or_all_semaphore_locked(
                sched,
                &sem,
                num == MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
            );
            SyscallAction::ReturnToUser(rc)
        }
        MACH_TRAP_SEMAPHORE_WAIT
        | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
        | MACH_TRAP_SEMAPHORE_TIMEDWAIT
        | MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL => {
            if num == MACH_TRAP_SEMAPHORE_WAIT_SIGNAL || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL {
                if let Ok(Some(sig_sem)) = lookup_proc_semaphore(&proc, frame.arg1_rsi as u32) {
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let _ = signal_one_or_all_semaphore_locked(sched, &sig_sem, false);
                    } else {
                        let _ = sig_sem.increment();
                    }
                }
            }
            let sem = match lookup_proc_semaphore(&proc, frame.arg0_rdi as u32) {
                Ok(Some(s)) => s,
                Ok(None) => return SyscallAction::ReturnToUser(0),
                Err(code) => return SyscallAction::ReturnToUser(code),
            };
            match sem.try_acquire() {
                Ok(true) => return SyscallAction::ReturnToUser(0),
                Err(kr) => return SyscallAction::ReturnToUser(kr.code() as i64),
                Ok(false) => {}
            }
            let deadline_ns = if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT
                || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL
            {
                let (sec_raw, nsec_raw) = if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL {
                    (frame.arg2_rdx, frame.arg3_r10)
                } else {
                    (frame.arg1_rsi, frame.arg2_rdx)
                };
                let sec = sec_raw as u32 as u64;
                let nsec = nsec_raw as i32;
                if !(0..1_000_000_000).contains(&nsec) {
                    return SyscallAction::ReturnToUser(
                        rxnu_mach::KernReturn::InvalidValue.code() as i64,
                    );
                }
                let wait_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec as u64);
                if wait_ns == 0 {
                    return SyscallAction::ReturnToUser(
                        rxnu_mach::KernReturn::OperationTimedOut.code() as i64,
                    );
                }
                Some(monotonic_ns().saturating_add(wait_ns))
            } else {
                None
            };

            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(0);
            };
            let _ = sched.pump_all_workqueues();
            if let Ok(true) = sem.try_acquire() {
                return SyscallAction::ReturnToUser(0);
            }
            let cur = sched.active_idx();
            let prev_ctx = sched.tasks[cur].ctx;
            let st = SchedProcState::BlockedSemaphore { sem_kuid: sem.kuid(), deadline_ns };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some()) {
                return act;
            }
            sched.tasks[cur].state = st;
            while let Some(dl) = sched.earliest_workq_timer_deadline_ns() {
                while monotonic_ns() < dl {
                    crate::vfs::pump_hw_network_io();
                    sched.wake_expired_sleepers(monotonic_ns());
                    if sched.pump_all_workqueues() > 0 || sched.next_ready_after(cur).is_some() {
                        break;
                    }
                    core::hint::spin_loop();
                }
                sched.wake_expired_sleepers(monotonic_ns());
                let _ = sched.pump_all_workqueues();
                if let Some(next_idx) = sched.next_ready_after(cur) {
                    sched.set_active_idx(next_idx);
                    sched.tasks[next_idx].state = SchedProcState::Running;
                    sched.context_switches += 1;
                    return SyscallAction::SwitchToRing3Context(sched.tasks[next_idx].ctx);
                }
            }
            sched.tasks[cur].ctx = prev_ctx;
            sched.tasks[cur].state = SchedProcState::Running;
            if deadline_ns.is_some() {
                SyscallAction::ReturnToUser(rxnu_mach::KernReturn::OperationTimedOut.code() as i64)
            } else {
                SyscallAction::ReturnToUser(0)
            }
        }
        _ => SyscallAction::ReturnToUser(0),
    }
}
