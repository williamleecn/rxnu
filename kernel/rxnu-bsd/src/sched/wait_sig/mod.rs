#![forbid(unsafe_code)]

//! Recoverable User-Mode CPU Exception -> Signal Handler / Process Termination Bridge,
//! Signal Frame Construction, `sigsuspend` Mask Tracking, Mach Semaphore, and Sleep-Restart Engine.

mod sem_trap;
mod sleep_sem;

pub(crate) use sem_trap::*;
pub(crate) use sleep_sem::*;

use super::*;
use crate::signal::{
    cpu_exception_to_darwin_signal, sig_bit, SigActionEntry, SignalDisposition, UContextWire,
    UNBLOCKABLE_SIG_MASK,
};
use rxnu_hal::arch::UserExceptionAction;

static SIGSUSPEND_TEMP_MASKS: IrqSpinLock<BTreeMap<(u32, u64), u32>> =
    IrqSpinLock::new(BTreeMap::new());

#[inline]
pub(crate) fn set_sigsuspend_temp_mask(pid: u32, tid: u64, eff_temp: u32) {
    SIGSUSPEND_TEMP_MASKS.lock().insert((pid, tid), eff_temp & !UNBLOCKABLE_SIG_MASK);
}

#[inline]
pub(crate) fn clear_sigsuspend_temp_mask(pid: u32, tid: u64) {
    SIGSUSPEND_TEMP_MASKS.lock().remove(&(pid, tid));
}

#[inline]
pub fn sigsuspend_temp_mask_for_thread(pid: u32, tid: u64) -> Option<u32> {
    SIGSUSPEND_TEMP_MASKS.lock().get(&(pid, tid)).copied()
}

#[inline]
pub(crate) const fn is_sig_wait_restart_num(raw_num: u64) -> bool {
    matches!(raw_num, 0x0200_006F | 0x0200_019A | 0x0200_014A | 0x0200_01A6)
}

#[inline]
pub(crate) const fn is_mach_rcv_restart_num(raw_num: u64) -> bool {
    matches!(raw_num, 0x0100_001F | 0x0100_0020)
}

#[inline]
pub(crate) fn mach_rcv_port_ready(proc: &BsdProcess, port_raw: u32) -> bool {
    let rp = rxnu_mach::PortName(port_raw);
    let ipc = proc.task.ipc.lock();
    !ipc.is_active_receive_or_pset(rp) || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
}

/// Converts a `rip - 2` in-flight syscall-restart context to an post-`syscall` `EINTR` (or
/// `MACH_RCV_INTERRUPTED`) return context before building an asynchronous signal frame on top of it.
pub fn prepare_interrupted_restart_ctx_for_signal(task: &mut ScheduledProcess, sa_flags: i32) {
    if task.io_wait_deadline_ns.is_none() || task.sleep_is_post_syscall {
        return;
    }
    let sa_restart = (sa_flags & crate::macos_cli_go_py_consts::SA_RESTART) != 0;
    match decode_xnu_syscall(task.ctx.rax) {
        XnuSyscall::UnixBsd(
            num @ (SYS_SELECT
            | SYS_SELECT_NOCANCEL
            | SYS_PSELECT
            | SYS_PSELECT_NOCANCEL
            | SYS_POLL
            | SYS_POLL_NOCANCEL
            | crate::syscall::SYS_KEVENT
            | crate::syscall::SYS_KEVENT64
            | crate::syscall::SYS_SIGSUSPEND
            | crate::syscall::SYS_SIGSUSPEND_NOCANCEL),
        ) => {
            if matches!(
                num,
                crate::syscall::SYS_SIGSUSPEND | crate::syscall::SYS_SIGSUSPEND_NOCANCEL
            ) {
                clear_sigsuspend_temp_mask(task.proc.pid, task.tid);
            }
            task.ctx.rip = task.ctx.rip.wrapping_add(2);
            task.ctx.rax = Errno::Eintr.code() as u64;
            task.ctx.rflags |= 1u64;
            task.io_wait_deadline_ns = None;
        }
        XnuSyscall::UnixBsd(
            SYS_READ
            | SYS_READ_NOCANCEL
            | SYS_READV
            | SYS_READV_NOCANCEL
            | crate::syscall::SYS_PREAD
            | crate::syscall::SYS_PREAD_NOCANCEL
            | crate::syscall::SYS_PREADV
            | crate::syscall::SYS_PREADV_NOCANCEL
            | crate::syscall::SYS_WRITE
            | crate::syscall::SYS_WRITE_NOCANCEL
            | crate::syscall::SYS_WRITEV
            | crate::syscall::SYS_WRITEV_NOCANCEL
            | crate::syscall::SYS_PWRITE
            | crate::syscall::SYS_PWRITE_NOCANCEL
            | crate::syscall::SYS_PWRITEV
            | crate::syscall::SYS_PWRITEV_NOCANCEL
            | crate::syscall::SYS_GUARDED_WRITE_NP
            | crate::syscall::SYS_GUARDED_PWRITE_NP
            | crate::syscall::SYS_GUARDED_WRITEV_NP
            | SYS_RECVFROM
            | SYS_RECVFROM_NOCANCEL
            | SYS_RECVMSG
            | SYS_RECVMSG_NOCANCEL
            | crate::syscall::SYS_RECVMSG_X
            | crate::syscall::SYS_SENDTO
            | crate::syscall::SYS_SENDTO_NOCANCEL
            | crate::syscall::SYS_SENDMSG
            | crate::syscall::SYS_SENDMSG_NOCANCEL
            | crate::syscall::SYS_SENDMSG_X
            | crate::syscall::SYS_SENDFILE
            | SYS_ACCEPT
            | SYS_ACCEPT_NOCANCEL,
        ) if !sa_restart => {
            task.ctx.rip = task.ctx.rip.wrapping_add(2);
            task.ctx.rax = Errno::Eintr.code() as u64;
            task.ctx.rflags |= 1u64;
            task.io_wait_deadline_ns = None;
        }
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MACH_MSG
            | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE
            | rxnu_hal::arch::MACH_TRAP_MACH_MSG2,
        ) => {
            if (task.ctx.rsi & 0x0400) != 0 {
                task.ctx.rip = task.ctx.rip.wrapping_add(2);
                task.ctx.rax = 0x1000_4005;
                task.ctx.rflags &= !1u64;
                task.io_wait_deadline_ns = None;
            }
        }
        _ => {}
    }
}

pub(crate) fn task_has_sigsuspend_wake(
    proc: &BsdProcess,
    tid: u64,
    raw_num: u64,
    ctx_rdi: u64,
) -> bool {
    let eff_opt = sigsuspend_temp_mask_for_thread(proc.pid, tid).or_else(|| {
        matches!(raw_num, 0x0200_006F | 0x0200_019A)
            .then_some((ctx_rdi as u32) & !UNBLOCKABLE_SIG_MASK)
    });
    let sigs = proc.signals.lock();
    if sigs.has_deliverable_for_thread(proc.pid, tid) {
        return true;
    }
    if let Some(eff) = eff_opt {
        if (sigs.pending_mask & !eff) != 0
            || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                .has_thread_pending_signal(proc.pid, tid, eff)
        {
            return true;
        }
    }
    matches!(raw_num, 0x0200_014A | 0x0200_01A6) && sigs.has_any_pending_raw()
}

#[allow(dead_code)]
#[inline]
pub(crate) fn current_sched_tid_for_proc(proc: &BsdProcess) -> u64 {
    GLOBAL_PREEMPT_SCHED
        .lock()
        .as_ref()
        .and_then(|s| s.tasks.get(s.active_idx()).filter(|t| t.proc.pid == proc.pid).map(|t| t.tid))
        .unwrap_or_else(|| proc.main_tid())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ring3_signal_handler_context_for_thread(
    proc: &BsdProcess,
    tid: u64,
    signo: u32,
    act: &SigActionEntry,
    trapno: u16,
    err_code: u32,
    fault_addr: u64,
    si_code: i32,
    saved_ctx: SavedRing3Context,
) -> Option<SavedRing3Context> {
    let is_main = tid == proc.main_tid();
    let is_native = proc.task.is_single_user_null_bootstrap();
    let darwin_abi_flags = crate::macos_cli_go_py_consts::SA_ONSTACK
        | crate::macos_cli_go_py_consts::SA_SIGINFO
        | crate::macos_cli_go_py_consts::SA_USERTRAMP
        | crate::macos_cli_go_py_consts::SA_64REGSET;
    if is_native || act.tramp_rip != 0 || (act.sa_flags & darwin_abi_flags) != 0 {
        let prev_mask = proc.signals.lock().blocked_mask_for_thread(tid);
        let built = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .build_signal_delivery_frame(
                proc.pid, tid, signo, act.sa_flags, act.sa_mask, prev_mask,
                act.handler_rip, act.tramp_rip, trapno, err_code, fault_addr, si_code, &saved_ctx,
            )
            .ok()?;
        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(built.mcontext_va, &built.mcontext_bytes).ok()?;
            vm.write_user_bytes(built.ucontext_va, &built.ucontext_bytes).ok()?;
            vm.write_user_bytes(built.siginfo_va, &built.siginfo_bytes).ok()?;
            let _ = vm.write_user_bytes(built.return_slot_va, &0u64.to_le_bytes());
        }
        proc.signals
            .lock()
            .set_blocked_mask_for_thread(tid, is_main, built.next_blocked_mask);
        return Some(built.entry_ctx);
    }
    let cr3 = proc.cr3_phys();
    let gs_now = saved_ctx.user_gs_base;
    let prev_mask = {
        let mut sigs = proc.signals.lock();
        let pm = sigs.blocked_mask_for_thread(tid);
        let next_mask = if (act.sa_flags & crate::macos_cli_go_py_consts::SA_NODEFER) != 0 {
            pm | act.sa_mask
        } else {
            pm | act.sa_mask | sig_bit(signo)
        };
        sigs.set_blocked_mask_for_thread(tid, is_main, next_mask);
        pm
    };
    let uctx_bytes = UContextWire { ctx: saved_ctx, prev_blocked_mask: prev_mask }.encode();
    let uctx_va = (saved_ctx.rsp.saturating_sub((UContextWire::SIZE as u64) + 256)) & !0xFu64;
    let siginfo_va = (uctx_va.saturating_sub(112)) & !0xFu64;
    let sig_rsp = (siginfo_va.saturating_sub(16)) & !0xFu64;
    let mut siginfo = [0u8; 104];
    siginfo[0..4].copy_from_slice(&(signo as i32).to_le_bytes());
    {
        let mut vm = proc.task.vm.lock();
        if vm.write_user_bytes(uctx_va, &uctx_bytes).is_err() {
            proc.signals.lock().set_blocked_mask_for_thread(tid, is_main, prev_mask);
            return None;
        }
        let _ = vm.write_user_bytes(siginfo_va, &siginfo);
    }
    let mut sig_ctx =
        SavedRing3Context::new_entry(act.handler_rip, sig_rsp - 8, signo as u64, cr3);
    sig_ctx.rsi = uctx_va;
    sig_ctx.rdx = siginfo_va;
    sig_ctx.user_gs_base = gs_now;
    Some(sig_ctx)
}

pub(super) fn preempt_user_exception_bridge(
    vector: u8,
    error_code: u64,
    fault_addr: u64,
    interrupted_ctx: &SavedRing3Context,
) -> UserExceptionAction {
    let signo = cpu_exception_to_darwin_signal(vector);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else { return UserExceptionAction::Unhandled };
    let cur = sched.active_idx();
    if cur >= sched.tasks.len() {
        return UserExceptionAction::Unhandled;
    }
    if matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
        return match sched.switch_to_next_ready_or_park_cpu(cur) {
            SyscallAction::SwitchToRing3Context(next_ctx) => UserExceptionAction::SwitchTo(next_ctx),
            SyscallAction::ExitRing3Session(rc) => UserExceptionAction::ExitSession(rc),
            _ => UserExceptionAction::ExitSession(0),
        };
    }
    let cur_tid = sched.tasks[cur].tid;
    let proc = Arc::clone(&sched.tasks[cur].proc);
    let _ = proc.signals.lock().post_signal(signo);
    let disp = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
    if vector == 6 || vector == 3 {
        let mut bt = alloc::string::String::new();
        {
            let mut vm = proc.task.vm.lock();
            let mut fp = interrupted_ctx.rbp;
            for depth in 0..10 {
                if fp < 0x1000 || (fp & 0x7) != 0 {
                    break;
                }
                let Ok(fb) = vm.read_user_bytes(fp, 16) else { break };
                let next_fp = u64::from_le_bytes(fb[0..8].try_into().unwrap_or([0; 8]));
                let ret_ip = u64::from_le_bytes(fb[8..16].try_into().unwrap_or([0; 8]));
                bt.push_str(&alloc::format!(" f{}=0x{:x}", depth, ret_ip));
                if next_fp <= fp || next_fp.saturating_sub(fp) > 0x10_0000 {
                    break;
                }
                fp = next_fp;
            }
        }
        rxnu_hal::kprintln!(
            "[rxnu-bsd] #UD trace pid={} tid={} rip=0x{:x} rsp=0x{:x} rbp=0x{:x} rdi=0x{:x}{}",
            proc.pid, cur_tid, interrupted_ctx.rip, interrupted_ctx.rsp, interrupted_ctx.rbp, interrupted_ctx.rdi, bt
        );
    }
    if let Some(SignalDisposition::InvokeHandler { sig, action }) = disp {
        if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
            &proc, cur_tid, sig, &action, vector as u16, error_code as u32, fault_addr, 1, *interrupted_ctx,
        ) {
            sig_ctx.rflags |= 0x200;
            sched.tasks[cur].ctx = sig_ctx;
            return UserExceptionAction::SwitchTo(sig_ctx);
        }
    }
    let mut reg_strs =
        alloc::format!(" rax=0x{:x} rdi=0x{:x}", interrupted_ctx.rax, interrupted_ctx.rdi);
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
            ("rax", interrupted_ctx.rax), ("rcx", interrupted_ctx.rcx), ("rdi", interrupted_ctx.rdi),
            ("rsi", interrupted_ctx.rsi), ("rdx", interrupted_ctx.rdx), ("rbx", interrupted_ctx.rbx),
            ("r12", interrupted_ctx.r12), ("r13", interrupted_ctx.r13), ("r14", interrupted_ctx.r14),
            ("r15", interrupted_ctx.r15),
        ] {
            if rv >= 0x1000 {
                if let Ok(s) = vm.read_user_cstring(rv, 160) {
                    if s.len() >= 3
                        && s.bytes().all(|b| {
                            (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')
                        })
                    {
                        reg_strs.push_str(&alloc::format!(" {}='{}'", rn, s));
                    }
                }
            }
        }
    }
    rxnu_hal::kprintln!(
        "[rxnu-bsd] User exception vec={} (err=0x{:x}, addr=0x{:x}, rip=0x{:x}) in pid={} ('{}') -> fatal signal {}{}",
        vector, error_code, fault_addr, interrupted_ctx.rip, proc.pid, proc.comm.lock().as_str(), signo, reg_strs
    );
    match sched.terminate_current_entry(-(signo as i32), true) {
        SyscallAction::SwitchToRing3Context(next_ctx) => UserExceptionAction::SwitchTo(next_ctx),
        SyscallAction::ExitRing3Session(rc) => UserExceptionAction::ExitSession(rc),
        _ => UserExceptionAction::ExitSession(-(signo as i64)),
    }
}

pub(crate) fn sleep_until_deadline_or_signal(deadline_ns: u64, proc: &BsdProcess) -> bool {
    let cur_tid = current_sched_tid_for_proc(proc);
    while monotonic_ns() < deadline_ns {
        pump_hw_network_io();
        if proc.vfs.poll_console_serial_rx() > 0 {
            exit_reap::note_cross_proc_signal_posted();
        }
        if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid)
            || sigsuspend_temp_mask_for_thread(proc.pid, cur_tid).is_some_and(|eff| {
                let sigs = proc.signals.lock();
                (sigs.pending_mask & !eff) != 0
                    || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                        .has_thread_pending_signal(proc.pid, cur_tid, eff)
            })
        {
            return true;
        }
        rxnu_hal::arch::wait_for_interrupt_once();
    }
    false
}

pub(crate) fn deliver_sync_self_signal_on_ok0(
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    frame: &SyscallFrame,
) -> Option<SyscallAction> {
    if !proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
        return None;
    }
    match proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid) {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let mut saved_ctx = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            saved_ctx.rflags &= !1u64;
            let mut sig_ctx = build_ring3_signal_handler_context_for_thread(
                proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
            )?;
            sig_ctx.rflags |= 0x200;
            Some(SyscallAction::SwitchToRing3Context(sig_ctx))
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            if sig == crate::signal::SIGABRT {
                rxnu_hal::kprintln!(
                    "[rxnu-bsd] SIGABRT self-terminate pid={} ('{}') tid=0x{:x} rip=0x{:x}",
                    proc.pid, proc.comm.lock().as_str(), cur_tid, frame.to_saved_ring3_context(0, 0, 0).rip
                );
            }
            Some(SyscallAction::ExitRing3Session(-(sig as i64)))
        }
        None => None,
    }
}

pub(crate) fn deliver_ulock_signal_or_eintr(
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    frame: &SyscallFrame,
    no_errno: bool,
) -> SyscallAction {
    let fallback_act = if no_errno {
        SyscallAction::ReturnToUser(-(Errno::Eintr.code() as i64))
    } else {
        SyscallAction::ReturnBsdError(Errno::Eintr.code())
    };
    let disp_opt = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
    match disp_opt {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let eintr_rax = if no_errno {
                (-(Errno::Eintr.code() as i64)) as u64
            } else {
                Errno::Eintr.code() as u64
            };
            let mut saved_ctx = frame.to_saved_ring3_context(eintr_rax, proc.cr3_phys(), gs_now);
            if no_errno {
                saved_ctx.rflags &= !1u64;
            } else {
                saved_ctx.rflags |= 1u64;
            }
            if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
            ) {
                sig_ctx.rflags |= 0x200;
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    let cur = sched.active_idx();
                    if cur < sched.tasks.len() && sched.tasks[cur].tid == cur_tid {
                        sched.tasks[cur].ctx = sig_ctx;
                    }
                }
                return SyscallAction::SwitchToRing3Context(sig_ctx);
            }
            fallback_act
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                return sched.terminate_current_entry(-(sig as i32), true);
            }
            SyscallAction::ExitRing3Session(-(sig as i64))
        }
        None => fallback_act,
    }
}

pub(crate) fn deliver_pending_signal_or_eintr(
    proc: &Arc<BsdProcess>,
    frame: &SyscallFrame,
) -> SyscallAction {
    let cur_tid = current_sched_tid_for_proc(proc);
    deliver_ulock_signal_or_eintr(proc, cur_tid, frame, false)
}

pub(super) fn handle_preempt_sigsuspend_syscall(frame: &SyscallFrame) -> SyscallAction {
    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Eintr.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        let (tid, p) = (sched.tasks[cur].tid, Arc::clone(&sched.tasks[cur].proc));
        let _ = sched.pump_process_workqueues(&p);
        (p, tid)
    };
    let is_main = cur_tid == proc.main_tid();
    let (eff_temp, disp_opt) = {
        let mut sigs = proc.signals.lock();
        let prev = sigs.blocked_mask_for_thread(cur_tid);
        let (eff_temp, _) = proc.vfs.phase23.adjtime_sigsuspend.evaluate_sigsuspend_raw(
            proc.pid,
            prev,
            frame.arg0_rdi as u32,
            sigs.pending_mask,
        );
        sigs.set_blocked_mask_for_thread(cur_tid, is_main, eff_temp);
        let disp = if sigs.has_deliverable_for_thread(proc.pid, cur_tid) {
            sigs.take_next_disposition_for_thread(proc.pid, cur_tid)
        } else {
            None
        };
        sigs.set_blocked_mask_for_thread(cur_tid, is_main, prev);
        (eff_temp, disp)
    };
    if let Some(disp) = disp_opt {
        clear_sigsuspend_temp_mask(proc.pid, cur_tid);
        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
            let cur = sched.active_idx();
            sched.tasks[cur].io_wait_deadline_ns = None;
        }
        return match disp {
            SignalDisposition::InvokeHandler { sig, action } => {
                let mut saved_ctx = frame.to_saved_ring3_context(
                    Errno::Eintr.code() as u64,
                    proc.cr3_phys(),
                    current_syscall_user_gs_base(),
                );
                saved_ctx.rflags |= 1u64;
                if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                    &proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
                ) {
                    sig_ctx.rflags |= 0x200;
                    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                        let cur = sched.active_idx();
                        if cur < sched.tasks.len() && sched.tasks[cur].tid == cur_tid {
                            sched.tasks[cur].ctx = sig_ctx;
                        }
                    }
                    SyscallAction::SwitchToRing3Context(sig_ctx)
                } else {
                    SyscallAction::ReturnBsdError(Errno::Eintr.code())
                }
            }
            SignalDisposition::TerminateDefault { sig } => {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    return sched.terminate_current_entry(-(sig as i32), true);
                }
                SyscallAction::ExitRing3Session(-(sig as i64))
            }
        };
    }
    set_sigsuspend_temp_mask(proc.pid, cur_tid, eff_temp);
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        let cur = sched.active_idx();
        if sched.tasks[cur].io_wait_deadline_ns.is_none() {
            sched.tasks[cur].io_wait_deadline_ns =
                Some(monotonic_ns().saturating_add(3_600_000_000_000));
        }
    }
    suspend_or_short_spin_restart(frame, &proc, 1_000_000_000)
}
