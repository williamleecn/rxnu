#![forbid(unsafe_code)]

//! `#515 __ulock_wait`, `#544 __ulock_wait2`, `#516 __ulock_wake`, `#96/#100` Priority & `#478 bsdthread_ctl`.

#[path = "ulock_syscalls_p63.rs"]
mod ulock_syscalls_p63;
pub use self::ulock_syscalls_p63::*;

use super::*;
use alloc::sync::Arc;
use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::sched::wait_sig::{deliver_ulock_signal_or_eintr, try_block_task_or_restore};
use crate::sched::{SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED};

#[inline]
fn is_valid_ulock_opcode(op: u32) -> bool {
    matches!(op, UL_COMPARE_AND_WAIT | UL_UNFAIR_LOCK | UL_COMPARE_AND_WAIT_SHARED | UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED)
}
#[inline]
fn is_shared_ulock_opcode(op: u32) -> bool {
    matches!(op, UL_COMPARE_AND_WAIT_SHARED | UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT64_SHARED)
}
#[inline]
fn is_64bit_ulock_opcode(op: u32) -> bool {
    matches!(op, UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED)
}

#[inline]
fn ulock_err_action(errno: Errno, no_errno: bool) -> SyscallAction {
    if no_errno {
        SyscallAction::ReturnToUser(-(errno.code() as i64))
    } else {
        SyscallAction::ReturnBsdError(errno.code())
    }
}

pub fn resolve_ulock_key(proc: &BsdProcess, op_flags: u64, uaddr: u64) -> u64 {
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    if is_shared_ulock_opcode(op) {
        if let Some(phys) = proc.task.vm.lock().ensure_shared_backing_key(uaddr) {
            return (1u64 << 63) | phys;
        }
    }
    ((proc.pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF)
}

fn resolve_unfair_lock_owner_tid(
    proc: &BsdProcess,
    caller_tid: u64,
    sched_opt: Option<&SchedulerInner>,
    op: u32,
    raw_val: u64,
) -> Option<u64> {
    if op != UL_UNFAIR_LOCK && op != UL_UNFAIR_LOCK64_SHARED {
        return None;
    }
    let owner_word = raw_val as u32;
    let owner_pid_hint = (raw_val >> 32) as u32;
    if (owner_word & !0x3) == 0 {
        return None;
    }
    let port_name = PortName(owner_word | 0x3);
    if owner_pid_hint == 0 || owner_pid_hint == proc.pid {
        if let Ok(p) = proc.task.ipc.read().lookup_receive_or_send(port_name) {
            if let KernelObject::Thread { tid, .. } = p.kobject() {
                if *tid != caller_tid {
                    return Some(*tid);
                }
            }
        }
    }
    // Cross-process `UL_UNFAIR_LOCK64_SHARED`: probe each unique peer PID's IPC space once.
    if op == UL_UNFAIR_LOCK64_SHARED {
        if let Some(sched) = sched_opt {
            let mut checked = [0u32; 16];
            let mut checked_len = 0usize;
            for t in &sched.tasks {
                let p_pid = t.proc.pid;
                if t.tid == caller_tid || matches!(t.state, SchedProcState::Exited(_))
                    || (owner_pid_hint != 0 && p_pid != owner_pid_hint)
                    || checked[..checked_len].contains(&p_pid)
                {
                    continue;
                }
                if checked_len < checked.len() { checked[checked_len] = p_pid; checked_len += 1; }
                if let Ok(p) = t.proc.task.ipc.read().lookup_receive_or_send(port_name) {
                    if let KernelObject::Thread { tid, .. } = p.kobject() {
                        if *tid != caller_tid { return Some(*tid); }
                    }
                }
            }
        }
    }
    None
}

fn is_tid_running_on_any_cpu(sched: &SchedulerInner, otid: u64) -> bool {
    if crate::sched::ap_preempt::is_ap_preempt_session_active() {
        let online = rxnu_hal::smp_tlb::online_cpu_mask();
        for slot in 0..rxnu_hal::smp_tlb::MAX_SMP_CPUS {
            if (online & (1u64 << slot)) == 0 {
                continue;
            }
            let idx = crate::sched::ap_preempt::cpu_active_task_idx(slot);
            if let Some(t) = sched.tasks.get(idx) {
                if t.tid == otid && !matches!(t.state, SchedProcState::Exited(_)) {
                    return true;
                }
            }
        }
        return false;
    }
    sched
        .find_task_idx_by_tid(otid)
        .is_some_and(|i| sched.tasks[i].state == SchedProcState::Running)
}

fn check_ulock_memory_matches(
    proc: &BsdProcess,
    op: u32,
    uaddr: u64,
    expected: u64,
) -> Result<bool, Errno> {
    let align_mask = if is_64bit_ulock_opcode(op) { 7u64 } else { 3u64 };
    if uaddr == 0 || (uaddr & align_mask) != 0 {
        return Err(Errno::Einval);
    }
    let mut vm = proc.task.vm.lock();
    if is_64bit_ulock_opcode(op) {
        let mut b = [0u8; 8];
        vm.read_user_into(uaddr, &mut b).map_err(|_| Errno::Efault)?;
        Ok(u64::from_le_bytes(b) == expected)
    } else {
        let mut b = [0u8; 4];
        vm.read_user_into(uaddr, &mut b).map_err(|_| Errno::Efault)?;
        Ok(u32::from_le_bytes(b) == (expected as u32))
    }
}

static ULOCK_WAIT_IN_FLIGHT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

struct UlockWaitInFlightGuard;
impl UlockWaitInFlightGuard {
    #[inline] fn enter() -> Self { ULOCK_WAIT_IN_FLIGHT.fetch_add(1, Ordering::SeqCst); Self }
}
impl Drop for UlockWaitInFlightGuard {
    #[inline] fn drop(&mut self) { ULOCK_WAIT_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst); }
}

const UL_FLAGS_MASK: u64 = 0xFFFF_FF00;
const ULF_WAIT_MASK: u64 = ULF_NO_ERRNO
    | ULF_DEADLINE
    | ULF_WAIT_WORKQ_DATA_CONTENTION
    | ULF_WAIT_CANCEL_POINT
    | ULF_WAIT_ADAPTIVE_SPIN
    | 0x0478_0000;
const ULF_WAKE_MASK: u64 =
    ULF_NO_ERRNO | ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_WAKE_ALLOW_NON_OWNER | 0x0000_0800;

pub(crate) fn handle_ulock_wait(frame: &SyscallFrame, is_wait2: bool) -> SyscallAction {
    ULOCK_WAIT_CALLS.fetch_add(1, Ordering::Relaxed);
    let op_flags = frame.arg0_rdi;
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    let flags = op_flags & UL_FLAGS_MASK;
    let no_errno = (flags & ULF_NO_ERRNO) != 0;
    if !is_valid_ulock_opcode(op) || (flags & ULF_WAIT_MASK) != flags {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    // Fast path: resolve the caller's `BsdProcess` from the per-CPU cache without locking
    // `GLOBAL_PREEMPT_SCHED` so uncontended / already-released `ulock_wait` calls never contend
    // on the global scheduler spinlock, and blocking calls lock it once instead of twice.
    let (proc, pre_tid_opt) = if let Some(p) =
        crate::sched::ap_preempt::lookup_current_cpu_active_proc()
    {
        (p, None)
    } else {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return ulock_err_action(Errno::Esrch, no_errno);
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), Some(sched.tasks[cur].tid))
    };

    let uaddr = frame.arg1_rsi;
    let expected = frame.arg2_rdx;
    let matched = match check_ulock_memory_matches(&proc, op, uaddr, expected) {
        Ok(m) => m,
        Err(e) => return ulock_err_action(e, no_errno),
    };
    let key = resolve_ulock_key(&proc, op_flags, uaddr);

    if !matched {
        if pre_tid_opt.is_none() {
            crate::sched::record_fast_path_syscalls(1);
        }
        return SyscallAction::ReturnToUser(turnstile_waiter_count(key) as i64);
    }

    // Lock-free XNU adaptive spin (`xnu/bsd/kern/sys_ulock.c` `ulock_wait_continue`): when a
    // sibling thread of the same process (`CR3`) is actively executing on another hardware core
    // (e.g. `WindowServer` `CA::OGL::SW` `dispatch_apply` workers completing in 2–15 us), spin
    // briefly (~20 us) BEFORE locking `GLOBAL_PREEMPT_SCHED` and context-switching!
    let eligible_spin_op = matches!(op, UL_UNFAIR_LOCK | UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT | UL_COMPARE_AND_WAIT64);
    if eligible_spin_op && crate::sched::ap_preempt::is_ap_preempt_session_active() {
        let cr3 = proc.cr3_phys();
        let cur_cpu = rxnu_hal::arch::current_cpu_slot();
        let peer_mask = rxnu_hal::smp_tlb::cpus_matching_cr3_mask(cr3) & !(1u64 << cur_cpu);
        if peer_mask != 0 {
            ULOCK_ADAPTIVE_SPINS.fetch_add(1, Ordering::Relaxed);
            let spin_budget_ns = if (op_flags & ULF_WAIT_ADAPTIVE_SPIN) != 0 { 35_000u64 } else { 20_000u64 };
            let spin_deadline = monotonic_ns().saturating_add(spin_budget_ns);
            for _ in 0..8 {
                for _ in 0..192 {
                    core::hint::spin_loop();
                }
                if let Ok(false) = check_ulock_memory_matches(&proc, op, uaddr, expected) {
                    ULOCK_ADAPTIVE_HITS.fetch_add(1, Ordering::Relaxed);
                    if pre_tid_opt.is_none() {
                        crate::sched::record_fast_path_syscalls(1);
                    }
                    return SyscallAction::ReturnToUser(turnstile_waiter_count(key) as i64);
                }
                if monotonic_ns() >= spin_deadline
                    || (rxnu_hal::smp_tlb::cpus_matching_cr3_mask(cr3) & !(1u64 << cur_cpu)) == 0
                {
                    break;
                }
            }
        }
    } else if (op_flags & ULF_WAIT_ADAPTIVE_SPIN) != 0
        && (op == UL_UNFAIR_LOCK || op == UL_UNFAIR_LOCK64_SHARED)
    {
        let owner_on_core = {
            let g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_ref() {
                let caller_tid = pre_tid_opt.unwrap_or_else(|| sched.tasks[sched.active_idx()].tid);
                resolve_unfair_lock_owner_tid(&proc, caller_tid, Some(sched), op, expected)
                    .is_some_and(|otid| otid != caller_tid && is_tid_running_on_any_cpu(sched, otid))
            } else {
                false
            }
        };
        if owner_on_core {
            ULOCK_ADAPTIVE_SPINS.fetch_add(1, Ordering::Relaxed);
            for _ in 0..ULOCK_ADAPTIVE_SPIN_LIMIT {
                core::hint::spin_loop();
                if let Ok(false) = check_ulock_memory_matches(&proc, op, uaddr, expected) {
                    ULOCK_ADAPTIVE_HITS.fetch_add(1, Ordering::Relaxed);
                    return SyscallAction::ReturnToUser(turnstile_waiter_count(key) as i64);
                }
            }
        }
    }

    let interruptible = op != UL_UNFAIR_LOCK && op != UL_UNFAIR_LOCK64_SHARED;
    if interruptible && crate::signal::has_any_pending_signal_globally() {
        if let Some(cur_tid) = pre_tid_opt {
            if proc.signals.lock().has_deliverable_for_thread(proc.pid, cur_tid) {
                return deliver_ulock_signal_or_eintr(&proc, cur_tid, frame, no_errno);
            }
        }
    }

    let deadline_ns = if is_wait2 {
        let t_arg = frame.arg3_r10;
        if t_arg == 0 {
            None
        } else if (op_flags & ULF_DEADLINE) != 0 {
            Some(t_arg)
        } else {
            Some(monotonic_ns().saturating_add(t_arg))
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
    let _in_flight_guard = UlockWaitInFlightGuard::enter();

    // Read user memory BEFORE acquiring `GLOBAL_PREEMPT_SCHED` to prevent `SCHED -> VM` lock inversion.
    let matches_now = check_ulock_memory_matches(&proc, op, uaddr, expected).unwrap_or(false);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return SyscallAction::ReturnToUser(0);
    };
    let cur = sched.active_idx();
    let cr3 = sched.tasks[cur].proc.cr3_phys();
    let saved = frame.to_saved_ring3_context(0, cr3, gs_now);
    if pre_tid_opt.is_none() {
        sched.stats.bsd_syscalls += 1;
        sched.tasks[cur].syscalls_made += 1;
    }
    let waiter_tid = sched.tasks[cur].tid;
    if !matches_now {
        return SyscallAction::ReturnToUser(turnstile_waiter_count(key) as i64);
    }
    if interruptible
        && crate::signal::has_any_pending_signal_globally()
        && proc.signals.lock().has_deliverable_for_thread(proc.pid, waiter_tid)
    {
        drop(g);
        return deliver_ulock_signal_or_eintr(&proc, waiter_tid, frame, no_errno);
    }

    let owner_tid = resolve_unfair_lock_owner_tid(&proc, waiter_tid, Some(sched), op, expected);
    register_turnstile_waiter_with_hint(key, waiter_tid, owner_tid, cur);
    drop(_in_flight_guard);

    let st = SchedProcState::BlockedUlock { key, deadline_ns, no_errno, interruptible };
    if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some()) {
        return act;
    }
    detach_turnstile_thread(waiter_tid, false);
    SyscallAction::ReturnToUser(turnstile_waiter_count(key) as i64)
}

pub(crate) fn handle_ulock_wake(frame: &SyscallFrame) -> SyscallAction {
    ULOCK_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);
    let op_flags = frame.arg0_rdi;
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    let flags = op_flags & UL_FLAGS_MASK;
    let no_errno = (flags & ULF_NO_ERRNO) != 0;
    let set_owner = op == UL_UNFAIR_LOCK || op == UL_UNFAIR_LOCK64_SHARED;
    if !is_valid_ulock_opcode(op) || (flags & ULF_WAKE_MASK) != flags {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    let uaddr = frame.arg1_rsi;
    let wake_all = (flags & ULF_WAKE_ALL) != 0;
    let wake_thread_flag = (flags & ULF_WAKE_THREAD) != 0;
    let allow_non_owner = (flags & ULF_WAKE_ALLOW_NON_OWNER) != 0;
    if uaddr == 0
        || (wake_thread_flag && (wake_all || set_owner))
        || (allow_non_owner && !set_owner)
    {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    let needs_proc_prelookup = is_shared_ulock_opcode(op) || wake_thread_flag;
    // Dekker SeqCst lock-free fast path for process-local `ulock_wake`: only bypass
    // `GLOBAL_PREEMPT_SCHED.lock()` when BOTH `ULOCK_WAIT_IN_FLIGHT == 0` AND
    // `ACTIVE_TURNSTILE_COUNT == 0` (or `turnstile_waiter_count(fast_key) == 0` while no
    // `ulock_wait` is mid-registration), making lost wakeups impossible.
    if !needs_proc_prelookup {
        core::sync::atomic::fence(Ordering::SeqCst);
        if ULOCK_WAIT_IN_FLIGHT.load(Ordering::SeqCst) == 0 {
            if ACTIVE_TURNSTILE_COUNT.load(Ordering::SeqCst) == 0 {
                return ulock_err_action(Errno::Enoent, no_errno);
            }
            let fast_pid = crate::sched::ap_preempt::current_cpu_active_pid();
            if fast_pid != 0 {
                let fast_key = ((fast_pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF);
                if turnstile_waiter_count(fast_key) == 0
                    && ULOCK_WAIT_IN_FLIGHT.load(Ordering::SeqCst) == 0
                {
                    return ulock_err_action(Errno::Enoent, no_errno);
                }
            }
        }
    }
    let (pre_key_opt, target_tid) = if needs_proc_prelookup {
        let proc = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return ulock_err_action(Errno::Esrch, no_errno);
            };
            sched.stats.bsd_syscalls += 1;
            let cur = sched.active_idx();
            sched.tasks[cur].syscalls_made += 1;
            Arc::clone(&sched.tasks[cur].proc)
        };
        let target_tid = if wake_thread_flag {
            let pname = PortName(frame.arg2_rdx as u32);
            let resolved = proc.task.ipc.read().lookup_receive_or_send(pname).ok().and_then(|p| match p.kobject() {
                KernelObject::Thread { tid, .. } => Some(*tid),
                _ => None,
            });
            match resolved {
                Some(tid) => Some(tid),
                None => return ulock_err_action(Errno::Esrch, no_errno),
            }
        } else {
            None
        };
        (Some(resolve_ulock_key(&proc, op_flags, uaddr)), target_tid)
    } else {
        (None, None)
    };

    let woken_for_ap_notify = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return if needs_proc_prelookup {
                SyscallAction::ReturnToUser(0)
            } else {
                ulock_err_action(Errno::Esrch, no_errno)
            };
        };
        let key = if let Some(k) = pre_key_opt {
            k
        } else {
            sched.stats.bsd_syscalls += 1;
            let cur = sched.active_idx();
            sched.tasks[cur].syscalls_made += 1;
            let pid = sched.tasks[cur].proc.pid;
            ((pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF)
        };

        let total_waiters = turnstile_waiter_count(key);
        if total_waiters == 0 {
            return ulock_err_action(Errno::Enoent, no_errno);
        }

        let ordered_waiters = pop_turnstile_waiters_with_hints(key, wake_all, target_tid);
        let cur_cpu = rxnu_hal::arch::current_cpu_slot();
        let can_handoff = crate::sched::ap_preempt::is_ap_preempt_session_active()
            && !crate::signal::has_any_pending_signal_globally();
        let mut woken = 0usize;
        let mut fallback_ready = 0usize;
        let rem_after_one = total_waiters.saturating_sub(1) as u64;

        for (want_tid, hint_idx) in ordered_waiters {
            let target_pos = sched
                .tasks
                .get(hint_idx)
                .filter(|t| {
                    t.tid == want_tid
                        && matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key)
                })
                .map(|_| hint_idx)
                .or_else(|| {
                    sched.find_task_idx_by_tid(want_tid).filter(|&i| {
                        matches!(sched.tasks[i].state, SchedProcState::BlockedUlock { key: k, .. } if k == key)
                    })
                });
            if let Some(pos) = target_pos {
                let t = &mut sched.tasks[pos];
                t.ctx.rax = if wake_all { 0 } else { rem_after_one };
                t.ctx.rflags &= !1u64;
                let mut handed = false;
                if can_handoff && !t.proc.task.is_task_or_thread_suspended(t.tid) {
                    if let Some((target_cpu, needs_ipi)) = crate::sched::ap_preempt::try_claim_idle_ap_and_handoff(cur_cpu, pos, t.tid, t.ctx, Arc::clone(&t.proc)) {
                        t.state = SchedProcState::Running;
                        sched.smp_balancer.clear_ready_idx(pos);
                        if needs_ipi {
                            crate::sched::ap_preempt::queue_deferred_ap_wake_mask_on_current_cpu(
                                1u64 << target_cpu,
                            );
                        }
                        handed = true;
                    }
                }
                if !handed {
                    t.state = SchedProcState::Ready;
                    sched.smp_balancer.note_ready_idx(pos);
                    fallback_ready += 1;
                }
                woken += 1;
                if !wake_all {
                    break;
                }
            }
        }

        if woken == 0 {
            return ulock_err_action(Errno::Enoent, no_errno);
        }
        fallback_ready
    };

    // Wake idle CPUs AFTER releasing `GLOBAL_PREEMPT_SCHED.lock()` so no core spins on the
    // scheduler lock across a LAPIC ICR IPI VMEXIT!
    crate::sched::ap_preempt::flush_deferred_ap_wake_on_current_cpu();
    if woken_for_ap_notify > 0 {
        crate::sched::ap_preempt::wake_idle_aps_for_ready_count(woken_for_ap_notify);
    }
    SyscallAction::ReturnToUser(0)
}
