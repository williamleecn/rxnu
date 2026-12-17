#![forbid(unsafe_code)]

//! Recoverable User-Mode CPU Exception -> Signal Handler / Process Termination Bridge,
//! Signal Frame Construction, `sigsuspend` Mask Tracking, Mach Semaphore, and Sleep-Restart Engine.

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
pub(crate) fn task_has_sigsuspend_wake(proc: &BsdProcess, tid: u64, raw_num: u64, ctx_rdi: u64) -> bool {
    let eff_opt = sigsuspend_temp_mask_for_thread(proc.pid, tid).or_else(|| {
        matches!(raw_num, 0x0200_006F | 0x0200_019A).then_some((ctx_rdi as u32) & !UNBLOCKABLE_SIG_MASK)
    });
    let sigs = proc.signals.lock();
    if sigs.has_deliverable_for_thread(proc.pid, tid) {
        return true;
    }
    if let Some(eff) = eff_opt {
        if (sigs.pending_mask & !eff) != 0
            || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.has_thread_pending_signal(proc.pid, tid, eff)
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
pub(crate) fn build_ring3_signal_handler_context(
    proc: &BsdProcess,
    signo: u32,
    act: &SigActionEntry,
    saved_ctx: SavedRing3Context,
) -> Option<SavedRing3Context> {
    let cur_tid = current_sched_tid_for_proc(proc);
    build_ring3_signal_handler_context_for_thread(proc, cur_tid, signo, act, 0, 0, 0, 0, saved_ctx)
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
    let is_native = proc.task.is_single_user_null_bootstrap();
    let darwin_abi_flags = crate::macos_cli_go_py_consts::SA_ONSTACK
        | crate::macos_cli_go_py_consts::SA_SIGINFO
        | crate::macos_cli_go_py_consts::SA_USERTRAMP
        | crate::macos_cli_go_py_consts::SA_64REGSET;
    if is_native || act.tramp_rip != 0 || (act.sa_flags & darwin_abi_flags) != 0 {
        let prev_mask = proc.signals.lock().blocked_mask;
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
        proc.signals.lock().set_blocked_mask(built.next_blocked_mask);
        return Some(built.entry_ctx);
    }
    let cr3 = proc.cr3_phys();
    let gs_now = saved_ctx.user_gs_base;
    let prev_mask = {
        let mut sigs = proc.signals.lock();
        let pm = sigs.blocked_mask;
        sigs.set_blocked_mask(pm | act.sa_mask | sig_bit(signo));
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
            proc.signals.lock().set_blocked_mask(prev_mask);
            return None;
        }
        let _ = vm.write_user_bytes(siginfo_va, &siginfo);
    }
    let mut sig_ctx = SavedRing3Context::new_entry(act.handler_rip, sig_rsp - 8, signo as u64, cr3);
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
            ("rax", interrupted_ctx.rax), ("rcx", interrupted_ctx.rcx), ("rdi", interrupted_ctx.rdi),
            ("rsi", interrupted_ctx.rsi), ("rdx", interrupted_ctx.rdx), ("rbx", interrupted_ctx.rbx),
            ("r12", interrupted_ctx.r12), ("r13", interrupted_ctx.r13), ("r14", interrupted_ctx.r14),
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
                    || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.has_thread_pending_signal(proc.pid, cur_tid, eff)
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
pub(crate) fn deliver_pending_signal_or_eintr(proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> SyscallAction {
    let cur_tid = current_sched_tid_for_proc(proc);
    let disp_opt = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
    match disp_opt {
        Some(SignalDisposition::InvokeHandler { sig, action }) => {
            let gs_now = current_syscall_user_gs_base();
            let mut saved_ctx = frame.to_saved_ring3_context(Errno::Eintr.code() as u64, proc.cr3_phys(), gs_now);
            saved_ctx.rflags |= 1u64;
            if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
            ) {
                sig_ctx.rflags |= 0x200;
                return SyscallAction::SwitchToRing3Context(sig_ctx);
            }
            SyscallAction::ReturnBsdError(Errno::Eintr.code())
        }
        Some(SignalDisposition::TerminateDefault { sig }) => {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                return sched.terminate_current_entry(-(sig as i32), true);
            }
            SyscallAction::ExitRing3Session(-(sig as i64))
        }
        None => SyscallAction::ReturnBsdError(Errno::Eintr.code()),
    }
}
pub(super) fn handle_nanosleep_or_semwait_syscall(decoded: XnuSyscall, frame: &SyscallFrame) -> SyscallAction {
    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else { return SyscallAction::ReturnToUser(0) };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
    };
    let is_nanosleep = matches!(decoded, XnuSyscall::UnixBsd(SYS_NANOSLEEP));
    if is_nanosleep && proc.task.is_single_user_null_bootstrap() {
        let router = Arc::clone(&GLOBAL_PREEMPT_SCHED.lock().as_ref().unwrap().router);
        let disp_cpu = current_cpu_slot();
        router.push_active_thread_on_cpu(disp_cpu, Arc::clone(&proc), cur_tid);
        let mut local_stats = SyscallStats::default();
        let act = router.dispatch(&proc, frame, &mut local_stats);
        let _ = router.pop_active_thread_on_cpu(disp_cpu);
        return act;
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
    if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
        return deliver_pending_signal_or_eintr(&proc, frame);
    }
    let deadline = monotonic_ns().saturating_add(wait_ns);
    let gs_now = current_syscall_user_gs_base();
    let mut saved = if is_timed_semwait {
        let mut c = frame.to_saved_ring3_context(Errno::Etimedout.code() as u64, proc.cr3_phys(), gs_now);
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
                sched.note_sleep_deadline(deadline);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            } else if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = saved;
                sched.tasks[cur].sleep_is_post_syscall = true;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(deadline);
                sched.note_sleep_deadline(deadline);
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
fn build_syscall_restart_context(frame: &SyscallFrame, cr3_phys: u64, gs_base: u64) -> SavedRing3Context {
    let mut saved = frame.to_saved_ring3_context(frame.raw_rax, cr3_phys, gs_base);
    saved.rcx = frame.arg3_r10;
    saved.rip = frame.user_rip.saturating_sub(2);
    saved.rflags |= 0x200;
    saved
}
pub(crate) fn suspend_or_short_spin_restart(frame: &SyscallFrame, proc: &BsdProcess, slice_ns: u64) -> SyscallAction {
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
                sched.note_sleep_deadline(wake_at);
                return sched.switch_to_next_ready_or_park_cpu(cur);
            }
            if let Some(next_idx) = sched.next_ready_or_wake_sleeper_after(cur) {
                sched.tasks[cur].ctx = restart_ctx;
                sched.tasks[cur].sleep_is_post_syscall = false;
                sched.tasks[cur].state = SchedProcState::SleepingUntilNs(wake_at);
                sched.note_sleep_deadline(wake_at);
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
pub(crate) fn try_park_post_syscall_retry(
    decoded: XnuSyscall,
    frame: &SyscallFrame,
    proc: &Arc<BsdProcess>,
    cur_tid: u64,
    existing_dl: Option<u64>,
    local: &SyscallStats,
    act: &mut SyscallAction,
) -> Option<SyscallAction> {
    if matches!(
        decoded,
        XnuSyscall::MachTrap(rxnu_hal::arch::MACH_TRAP_MACH_MSG | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE)
    ) && (frame.arg1_rsi & 0x2) != 0
    {
        if existing_dl.is_some() && matches!(*act, SyscallAction::ReturnToUser(0x1000_4002)) {
            *act = SyscallAction::ReturnToUser(0x1000_4009);
        }
        if matches!(*act, SyscallAction::ReturnToUser(0x1000_4003)) {
            let rcv_port = rxnu_mach::PortName(frame.arg4_r8 as u32);
            let active_rcv = proc.task.ipc.lock().is_active_receive_or_pset(rcv_port);
            let fatal_sig = if active_rcv { proc.signals.lock().take_pending_default_terminate() } else { None };
            if !active_rcv {
                *act = SyscallAction::ReturnToUser(0x1000_4009);
            } else if let Some(sig) = fatal_sig {
                if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                    let cur = sched.active_idx();
                    sched.tasks[cur].io_wait_deadline_ns = None;
                    return Some(sched.terminate_current_entry(-(sig as i32), true));
                }
                return Some(SyscallAction::ExitRing3Session(-(sig as i64)));
            } else if is_multi_task_preempt_active() || proc.psynch.is_workq_opened() || ap_preempt::is_ap_preempt_session_active() {
                let has_timeout = (frame.arg1_rsi & 0x0100) != 0;
                let timeout_ms = frame.arg5_r9;
                if !has_timeout || timeout_ms > 0 {
                    let now = monotonic_ns();
                    let eff_dl = if has_timeout {
                        existing_dl.unwrap_or_else(|| now.saturating_add(timeout_ms.saturating_mul(1_000_000)))
                    } else {
                        now.saturating_add(3_600_000_000_000)
                    };
                    if now < eff_dl {
                        if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                            sched.stats.mach_traps += local.mach_traps;
                            let cur = sched.active_idx();
                            sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
                        }
                        let mut rcv_only = *frame;
                        if (rcv_only.arg1_rsi & 0x1) != 0 {
                            rcv_only.arg1_rsi &= !1u64;
                            rcv_only.arg2_rdx = 0;
                        }
                        let max_idle = proc.task.ipc.lock().next_mk_timer_deadline_ns().map_or(
                            qos_clutch_consts::MACH_RCV_DEFAULT_IDLE_SLICE_NS,
                            |dl| dl.saturating_sub(now).clamp(
                                qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MIN_NS,
                                qos_clutch_consts::MK_TIMER_SLEEP_SLICE_MAX_NS,
                            ),
                        );
                        return Some(suspend_or_short_spin_restart(&rcv_only, proc, (eff_dl - now).min(max_idle)));
                    }
                }
            }
        }
    }
    if matches!(decoded, XnuSyscall::UnixBsd(crate::syscall::SYS_SIGWAIT | crate::syscall::SYS_SIGWAIT_NOCANCEL))
        && matches!(*act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
    {
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return Some(suspend_or_short_spin_restart(frame, proc, (eff_dl - now).min(1_000_000_000)));
        }
    }
    if matches!(
        decoded,
        XnuSyscall::UnixBsd(
            SYS_READ | SYS_READ_NOCANCEL | SYS_READV | SYS_READV_NOCANCEL | SYS_RECVFROM
            | SYS_RECVFROM_NOCANCEL | SYS_RECVMSG | SYS_RECVMSG_NOCANCEL | SYS_ACCEPT
            | SYS_ACCEPT_NOCANCEL | crate::syscall::SYS_WRITE | crate::syscall::SYS_WRITE_NOCANCEL
            | crate::syscall::SYS_WRITEV | crate::syscall::SYS_WRITEV_NOCANCEL
            | crate::syscall::SYS_SENDTO | crate::syscall::SYS_SENDTO_NOCANCEL
            | crate::syscall::SYS_SENDMSG | crate::syscall::SYS_SENDMSG_NOCANCEL
        )
    ) && matches!(*act, SyscallAction::ReturnBsdError(code) if code == Errno::Eagain.code())
        && proc.fds.lock().is_blocking_stream_fd(frame.arg0_rdi as i32)
    {
        if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = None;
            }
            return Some(deliver_pending_signal_or_eintr(proc, frame));
        }
        let now = monotonic_ns();
        let eff_dl = existing_dl.unwrap_or_else(|| now.saturating_add(3_600_000_000_000));
        if now < eff_dl {
            if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
                sched.stats.bsd_syscalls += local.bsd_syscalls;
                let cur = sched.active_idx();
                sched.tasks[cur].io_wait_deadline_ns = Some(eff_dl);
            }
            return Some(suspend_or_short_spin_restart(frame, proc, (eff_dl - now).min(100_000_000)));
        }
    }
    None
}
pub(crate) fn try_block_task_or_restore(
    sched: &mut SchedulerInner,
    cur: usize,
    saved_ctx: SavedRing3Context,
    blocked_state: SchedProcState,
    has_deadline: bool,
) -> Option<SyscallAction> {
    if ap_preempt::is_ap_preempt_session_active() && (has_deadline || sched.has_other_active_or_timed_peers(cur)) {
        sched.tasks[cur].ctx = saved_ctx;
        sched.tasks[cur].state = blocked_state;
        sched.note_blocked_state(blocked_state);
        return Some(sched.switch_to_next_ready_or_park_cpu(cur));
    }
    let prev_ctx = sched.tasks[cur].ctx;
    sched.tasks[cur].ctx = saved_ctx;
    sched.tasks[cur].state = blocked_state;
    sched.note_blocked_state(blocked_state);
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
fn lookup_proc_semaphore(proc: &BsdProcess, raw_port: u32) -> Result<Option<Arc<rxnu_mach::MachSemaphore>>, i64> {
    let pname = rxnu_mach::PortName(raw_port);
    let port = proc.task.ipc.lock().lookup_receive_or_send(pname).map_err(|kr| kr.code() as i64)?;
    match port.kobject() {
        rxnu_mach::KernelObject::Semaphore(sem) => Ok(Some(Arc::clone(sem))),
        rxnu_mach::KernelObject::Host => Ok(None),
        _ => Err(rxnu_mach::KernReturn::InvalidArgument.code() as i64),
    }
}
fn signal_one_or_all_semaphore_locked(sched: &mut SchedulerInner, sem: &rxnu_mach::MachSemaphore, wake_all: bool) -> i64 {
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
pub(super) fn handle_mach_semaphore_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
    use rxnu_hal::arch::{
        MACH_TRAP_SEMAPHORE_SIGNAL, MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
        MACH_TRAP_SEMAPHORE_SIGNAL_THREAD, MACH_TRAP_SEMAPHORE_TIMEDWAIT,
        MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL, MACH_TRAP_SEMAPHORE_WAIT,
        MACH_TRAP_SEMAPHORE_WAIT_SIGNAL,
    };
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else { return SyscallAction::ReturnToUser(0) };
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
            SyscallAction::ReturnToUser(signal_one_or_all_semaphore_locked(sched, &sem, num == MACH_TRAP_SEMAPHORE_SIGNAL_ALL))
        }
        MACH_TRAP_SEMAPHORE_WAIT | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
        | MACH_TRAP_SEMAPHORE_TIMEDWAIT | MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL => {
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
            let deadline_ns = if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL {
                let (sec_raw, nsec_raw) = if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL {
                    (frame.arg2_rdx, frame.arg3_r10)
                } else {
                    (frame.arg1_rsi, frame.arg2_rdx)
                };
                let (sec, nsec) = (sec_raw as u32 as u64, nsec_raw as i32);
                if !(0..1_000_000_000).contains(&nsec) {
                    return SyscallAction::ReturnToUser(rxnu_mach::KernReturn::InvalidValue.code() as i64);
                }
                let wait_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec as u64);
                if wait_ns == 0 {
                    return SyscallAction::ReturnToUser(rxnu_mach::KernReturn::OperationTimedOut.code() as i64);
                }
                Some(monotonic_ns().saturating_add(wait_ns))
            } else {
                None
            };
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), current_syscall_user_gs_base());
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else { return SyscallAction::ReturnToUser(0) };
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
            sched.note_blocked_state(st);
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
pub(super) fn handle_preempt_sigsuspend_syscall(frame: &SyscallFrame) -> SyscallAction {
    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else { return SyscallAction::ReturnBsdError(Errno::Eintr.code()) };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        let (tid, p) = (sched.tasks[cur].tid, Arc::clone(&sched.tasks[cur].proc));
        let _ = sched.pump_process_workqueues(&p);
        (p, tid)
    };
    let (eff_temp, disp_opt) = {
        let mut sigs = proc.signals.lock();
        let prev = sigs.blocked_mask;
        let (eff_temp, _) = proc.vfs.phase23.adjtime_sigsuspend.evaluate_sigsuspend_raw(
            proc.pid, prev, frame.arg0_rdi as u32, sigs.pending_mask,
        );
        sigs.set_blocked_mask(eff_temp);
        let disp = if sigs.has_deliverable_for_thread(proc.pid, cur_tid) {
            sigs.take_next_disposition_for_thread(proc.pid, cur_tid)
        } else {
            None
        };
        sigs.set_blocked_mask(prev);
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
                    Errno::Eintr.code() as u64, proc.cr3_phys(), current_syscall_user_gs_base(),
                );
                saved_ctx.rflags |= 1u64;
                if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                    &proc, cur_tid, sig, &action, 0, 0, 0, 0, saved_ctx,
                ) {
                    sig_ctx.rflags |= 0x200;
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
            sched.tasks[cur].io_wait_deadline_ns = Some(monotonic_ns().saturating_add(3_600_000_000_000));
        }
    }
    suspend_or_short_spin_restart(frame, &proc, 1_000_000_000)
}
