#![forbid(unsafe_code)]

//! Stage M65 (`v12.0.0` GA) — Contended `psynch_rw_*` Writer-Preference RWLock Trap Handlers &
//! Turnstile Priority-Inheritance Handoff Helpers (`#297..#300`, `#306..#309`).

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};

use super::{is_tid_blocked_on_psynch, resolve_psynch_key, wake_blocked_psynch_tid};
use crate::proc::BsdProcess;
use crate::psynch::{
    global_psynch_detach_thread, global_psynch_rw_downgrade, global_psynch_rw_rdlock_seq,
    global_psynch_rw_unlock_seq, global_psynch_rw_upgrade, global_psynch_rw_wrlock_seq,
    global_psynch_rw_yieldwrlock, RwLockDecision, RwUnlockDecision,
};
use crate::psynch_consts::{PTHRW_COUNT_MASK, PTH_RWL_KBIT};
use crate::sched::ulock_turnstile::{
    detach_turnstile_thread, pop_turnstile_waiters_priority_ordered, register_turnstile_waiter,
    thread_effective_priority,
};
use crate::sched::wait_sig::try_block_task_or_restore;
use crate::sched::{SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED};
use crate::syscall::{
    SYS_PSYNCH_RW_DOWNGRADE, SYS_PSYNCH_RW_LONGRDLOCK, SYS_PSYNCH_RW_RDLOCK, SYS_PSYNCH_RW_UNLOCK,
    SYS_PSYNCH_RW_UNLOCK2, SYS_PSYNCH_RW_UPGRADE, SYS_PSYNCH_RW_WRLOCK, SYS_PSYNCH_RW_YIELDWRLOCK,
};

fn apply_rw_unlock_decision_locked(
    sched: &mut SchedulerInner,
    key: u64,
    dec: RwUnlockDecision,
) -> u32 {
    if let Some(new_writer) = dec.new_exclusive_owner {
        if !dec.woken_threads.is_empty() {
            let _ = pop_turnstile_waiters_priority_ordered(key, false, Some(new_writer));
        }
    } else if !dec.woken_threads.is_empty() {
        let _ = pop_turnstile_waiters_priority_ordered(key, true, None);
    }

    let mut woke_any = false;
    for (w_tid, wake_bits) in dec.woken_threads {
        if wake_blocked_psynch_tid(sched, w_tid, false, key, wake_bits as u64) {
            woke_any = true;
        }
    }
    if woke_any {
        sched.notify_idle_aps_if_ready();
    }
    dec.ret_bits
}

fn block_or_grant_rw_decision_locked(
    sched: &mut SchedulerInner,
    proc: &BsdProcess,
    frame: &SyscallFrame,
    gs_now: u64,
    cur_tid: u64,
    key: u64,
    dec: RwLockDecision,
) -> SyscallAction {
    match dec {
        RwLockDecision::GrantedImmediate(bits) => SyscallAction::ReturnToUser(bits as i64),
        RwLockDecision::Block {
            fallback_bits,
            turnstile_owner,
        } => {
            register_turnstile_waiter(key, cur_tid, turnstile_owner);
            let saved = frame.to_saved_ring3_context(fallback_bits as u64, proc.cr3_phys(), gs_now);
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedPsynch {
                is_cv: false,
                uaddr: key,
                deadline_ns: None,
            };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, false) {
                return act;
            }
            global_psynch_detach_thread(cur_tid, Some(key), false);
            detach_turnstile_thread(cur_tid, false);
            SyscallAction::ReturnToUser(fallback_bits as i64)
        }
    }
}

pub(super) fn handle_psynch_rw_trap(
    num: u32,
    proc: &BsdProcess,
    tid: u64,
    frame: &SyscallFrame,
) -> SyscallAction {
    match num {
        SYS_PSYNCH_RW_RDLOCK | SYS_PSYNCH_RW_LONGRDLOCK => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let ugenval = frame.arg2_rdx as u32;
            let rw_wc = frame.arg3_r10 as u32;
            let flags = frame.arg4_r8 as u32;
            proc.psynch.note_global_rw_acquire();
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let gs_now = current_syscall_user_gs_base();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(
                    proc.psynch.rw_lock(rw_uaddr, lgenval, false, tid) as i64,
                );
            };
            let dec = global_psynch_rw_rdlock_seq(
                key,
                lgenval,
                ugenval,
                rw_wc,
                tid,
                is_pshared,
                |wtid| is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key),
            );
            block_or_grant_rw_decision_locked(sched, proc, frame, gs_now, tid, key, dec)
        }
        SYS_PSYNCH_RW_WRLOCK => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let ugenval = frame.arg2_rdx as u32;
            let rw_wc = frame.arg3_r10 as u32;
            let flags = frame.arg4_r8 as u32;
            proc.psynch.note_global_rw_acquire();
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let gs_now = current_syscall_user_gs_base();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(
                    proc.psynch.rw_lock(rw_uaddr, lgenval, true, tid) as i64,
                );
            };
            let dec = global_psynch_rw_wrlock_seq(
                key,
                lgenval,
                ugenval,
                rw_wc,
                tid,
                is_pshared,
                |wtid| is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key),
            );
            block_or_grant_rw_decision_locked(sched, proc, frame, gs_now, tid, key, dec)
        }
        SYS_PSYNCH_RW_UNLOCK | SYS_PSYNCH_RW_UNLOCK2 => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let ugenval = frame.arg2_rdx as u32;
            let rw_wc = frame.arg3_r10 as u32;
            let flags = frame.arg4_r8 as u32;
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(
                    proc.psynch.rw_unlock(rw_uaddr, lgenval) as i64,
                );
            };
            let dec = global_psynch_rw_unlock_seq(
                key,
                lgenval,
                ugenval,
                rw_wc,
                tid,
                is_pshared,
                |wtid| is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key),
                thread_effective_priority,
            );
            let bits = apply_rw_unlock_decision_locked(sched, key, dec);
            SyscallAction::ReturnToUser(bits as i64)
        }
        SYS_PSYNCH_RW_DOWNGRADE => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let flags = frame.arg4_r8 as u32;
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(0);
            };
            let dec = global_psynch_rw_downgrade(key, lgenval, tid, is_pshared, |wtid| {
                is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key)
            });
            let bits = apply_rw_unlock_decision_locked(sched, key, dec);
            SyscallAction::ReturnToUser(bits as i64)
        }
        SYS_PSYNCH_RW_UPGRADE => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let flags = frame.arg4_r8 as u32;
            proc.psynch.note_global_rw_acquire();
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let gs_now = current_syscall_user_gs_base();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(
                    proc.psynch.rw_lock(rw_uaddr, lgenval, true, tid) as i64,
                );
            };
            let dec = global_psynch_rw_upgrade(key, lgenval, tid, is_pshared, |wtid| {
                is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key)
            });
            block_or_grant_rw_decision_locked(sched, proc, frame, gs_now, tid, key, dec)
        }
        SYS_PSYNCH_RW_YIELDWRLOCK => {
            let rw_uaddr = frame.arg0_rdi;
            let lgenval = frame.arg1_rsi as u32;
            let flags = frame.arg4_r8 as u32;
            let (key, is_pshared) = resolve_psynch_key(proc, rw_uaddr, flags);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(
                    ((lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT) as i64,
                );
            };
            let dec = global_psynch_rw_yieldwrlock(
                key,
                lgenval,
                tid,
                is_pshared,
                |wtid| is_tid_blocked_on_psynch(&sched.tasks, &sched.tid_to_idx, wtid, false, key),
                thread_effective_priority,
            );
            let bits = apply_rw_unlock_decision_locked(sched, key, dec);
            SyscallAction::ReturnToUser(bits as i64)
        }
        _ => SyscallAction::ReturnToUser(0),
    }
}
