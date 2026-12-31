#![forbid(unsafe_code)]

//! Stage M65 (`v12.0.0` GA) — Multi-Core Contended `psynch` Scheduler, Writer-Preference RWLock,
//! & Turnstile QoS Priority-Inheritance Handoff Engine (`#297..#309` & `#312`).
//!
//! Extracted from `wait_sig.rs` to keep all scheduler modules modular and well under Rule 2 (`<= 1,000` lines).

#[path = "psynch_sched_ext.rs"]
mod psynch_sched_ext;

use alloc::sync::Arc;
use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::psynch::{
    global_psynch_cv_clear_prepost_seq, global_psynch_cv_wait_seq, global_psynch_cv_wake_seq,
    global_psynch_detach_thread, global_psynch_mutex_drop, global_psynch_mutex_wait,
    MutexWaitDecision,
};
use crate::psynch_consts::*;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::sched::ulock_turnstile::{
    detach_turnstile_thread, pop_turnstile_waiters_priority_ordered, register_turnstile_waiter,
    thread_effective_priority,
};
use crate::sched::wait_sig::{
    deliver_ulock_signal_or_eintr, sleep_until_deadline_or_signal, try_block_task_or_restore,
};
use crate::sched::{SchedProcState, ScheduledProcess, SchedulerInner, GLOBAL_PREEMPT_SCHED};
use crate::syscall::{
    SYS_PSYNCH_CVBROAD, SYS_PSYNCH_CVCLRPREPOST, SYS_PSYNCH_CVSIGNAL, SYS_PSYNCH_CVWAIT,
    SYS_PSYNCH_MUTEXDROP, SYS_PSYNCH_MUTEXWAIT,
};

/// Resolves `(ksyn_key, is_pshared)` for a user synchronization address:
/// - When `(flags & PTHREAD_PSHARED_FLAGS_MASK) == PTHRW_KERN_PROCESS_SHARED` (`0x10`), faults in
///   and translates the underlying physical frame byte address (`PSYNCH_KEY_SHARED_TAG | phys`),
///   allowing processes across isolated `CR3` address spaces (`SysV SHM` / `MAP_SHARED`) to share
///   waitqueues, writer-preference RWLock state, and Turnstile priority inheritance!
/// - Otherwise returns process-private `PSYNCH_KEY_PRIVATE_TAG | (pid << 48) | uaddr`.
pub fn resolve_psynch_key(proc: &BsdProcess, uaddr: u64, flags: u32) -> (u64, bool) {
    let want_shared = (flags & PTHREAD_PSHARED_FLAGS_MASK) == PTHRW_KERN_PROCESS_SHARED;
    if want_shared && uaddr >= 0x1000 {
        let mut vm = proc.task.vm.lock();
        let _ = vm.read_user_bytes(uaddr, 1);
        if let Some(phys) = vm.shared_backing_key(uaddr) {
            return (PSYNCH_KEY_SHARED_TAG | (phys & PSYNCH_KEY_PHYS_MASK), true);
        }
    }
    let priv_key = PSYNCH_KEY_PRIVATE_TAG
        | (((proc.pid as u64) & 0x3FFF) << 48)
        | (uaddr & 0x0000_FFFF_FFFF_FFFF);
    (priv_key, false)
}

#[inline]
fn is_tid_blocked_on_psynch(
    tasks: &[ScheduledProcess],
    tid: u64,
    want_cv: bool,
    want_key: u64,
) -> bool {
    tasks.iter().any(|t| {
        t.tid == tid
            && matches!(
                t.state,
                SchedProcState::BlockedPsynch {
                    is_cv,
                    uaddr,
                    ..
                } if is_cv == want_cv && uaddr == want_key
            )
    })
}

#[inline]
fn wake_blocked_psynch_tid(
    sched: &mut SchedulerInner,
    want_tid: u64,
    want_cv: bool,
    want_key: u64,
    ret_rax: u64,
) -> bool {
    if let Some((idx, t)) = sched.tasks.iter_mut().enumerate().find(|(_, t)| {
        t.tid == want_tid
            && matches!(
                t.state,
                SchedProcState::BlockedPsynch {
                    is_cv,
                    uaddr,
                    ..
                } if is_cv == want_cv && uaddr == want_key
            )
    }) {
        t.ctx.rax = ret_rax;
        t.ctx.rflags &= !1u64;
        t.state = SchedProcState::Ready;
        sched.smp_balancer.note_ready_idx(idx);
        note_thread_interactive_wakeup(want_tid);
        true
    } else {
        false
    }
}

fn read_user_stack_u32(proc: &BsdProcess, user_rsp: u64, offset: u64) -> u32 {
    if user_rsp < 0x1000 {
        return 0;
    }
    proc.task
        .vm
        .lock()
        .read_user_bytes(user_rsp.saturating_add(offset), 4)
        .ok()
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

fn drop_and_wake_psynch_mutex_key_locked(
    sched: &mut SchedulerInner,
    proc: &BsdProcess,
    caller_tid: u64,
    key: u64,
    is_pshared: bool,
    mgen: u32,
    ugen: u32,
    notify_aps: bool,
) -> (u32, bool) {
    proc.psynch.note_global_mtx_drop();
    let dec = global_psynch_mutex_drop(
        key,
        mgen,
        ugen,
        caller_tid,
        is_pshared,
        |wtid| is_tid_blocked_on_psynch(&sched.tasks, wtid, false, key),
        thread_effective_priority,
    );
    let mut woke_any = false;
    if let Some((w_tid, wake_bits)) = dec.woken {
        let _ = pop_turnstile_waiters_priority_ordered(key, false, Some(w_tid));
        if wake_blocked_psynch_tid(sched, w_tid, false, key, wake_bits as u64) {
            woke_any = true;
            if notify_aps {
                sched.notify_idle_aps_if_ready();
            }
        }
    } else {
        let _ = pop_turnstile_waiters_priority_ordered(key, true, None);
    }
    (dec.ret_bits, woke_any)
}

fn drop_and_wake_psynch_mutex_locked(
    sched: &mut SchedulerInner,
    proc: &BsdProcess,
    caller_tid: u64,
    uaddr: u64,
    mgen: u32,
    ugen: u32,
    flags: u32,
) -> u32 {
    let (key, is_pshared) = resolve_psynch_key(proc, uaddr, flags);
    drop_and_wake_psynch_mutex_key_locked(
        sched, proc, caller_tid, key, is_pshared, mgen, ugen, true,
    )
    .0
}

pub(crate) fn handle_psynch_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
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
            let owner_hint_tid = frame.arg3_r10;
            let flags = frame.arg4_r8 as u32;
            proc.psynch.note_global_mtx_wait();
            let (key, is_pshared) = resolve_psynch_key(&proc, uaddr, flags);
            let gs_now = current_syscall_user_gs_base();
            let cr3 = proc.cr3_phys();

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let bits = proc.psynch.mutex_wait(uaddr, mgen, ugen, tid);
                return SyscallAction::ReturnToUser(bits as i64);
            };
            match global_psynch_mutex_wait(key, mgen, ugen, tid, owner_hint_tid, is_pshared) {
                MutexWaitDecision::GrantedImmediate(bits) => {
                    SyscallAction::ReturnToUser(bits as i64)
                }
                MutexWaitDecision::Block {
                    fallback_bits,
                    turnstile_owner,
                } => {
                    // Resolve live owner tid in `sched.tasks` before registering Turnstile PI edge.
                    let verified_owner = turnstile_owner.filter(|&otid| {
                        sched
                            .tasks
                            .iter()
                            .any(|t| t.tid == otid && !matches!(t.state, SchedProcState::Exited(_)))
                    });
                    register_turnstile_waiter(key, tid, verified_owner);
                    let saved = frame.to_saved_ring3_context(fallback_bits as u64, cr3, gs_now);
                    let cur = sched.active_idx();
                    let st = SchedProcState::BlockedPsynch {
                        is_cv: false,
                        uaddr: key,
                        deadline_ns: None,
                    };
                    if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, false) {
                        return act;
                    }
                    global_psynch_detach_thread(tid, Some(key), false);
                    detach_turnstile_thread(tid, false);
                    SyscallAction::ReturnToUser(fallback_bits as i64)
                }
            }
        }
        SYS_PSYNCH_MUTEXDROP => {
            let uaddr = frame.arg0_rdi;
            let mgen = frame.arg1_rsi as u32;
            let ugen = frame.arg2_rdx as u32;
            let flags = frame.arg4_r8 as u32;
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let (bits, _) = proc.psynch.mutex_drop(uaddr, mgen, ugen);
                return SyscallAction::ReturnToUser(bits as i64);
            };
            let bits =
                drop_and_wake_psynch_mutex_locked(sched, &proc, tid, uaddr, mgen, ugen, flags);
            SyscallAction::ReturnToUser(bits as i64)
        }
        SYS_PSYNCH_CVSIGNAL | SYS_PSYNCH_CVBROAD => {
            let cv_uaddr = frame.arg0_rdi;
            let broadcast = num == SYS_PSYNCH_CVBROAD;
            let flags = if broadcast {
                frame.arg3_r10 as u32
            } else if frame.user_rsp >= 0x1000 {
                // `#304 psynch_cvsignal` 8th arg (`flags`) is at `[rsp + 16]`; NEVER fall back to
                // `arg5_r9` (`mugen`!), whose bits can match `PTHRW_KERN_PROCESS_SHARED` (`0x10`).
                read_user_stack_u32(&proc, frame.user_rsp, 16)
            } else {
                frame.arg5_r9 as u32
            };
            let target_tid = if !broadcast && (frame.arg3_r10 as u32) != 0 {
                let pname = PortName((frame.arg3_r10 as u32) | 0x3);
                proc.task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(pname)
                    .ok()
                    .and_then(|p| match p.kobject() {
                        KernelObject::Thread { tid: t, .. } => Some(*t),
                        _ => None,
                    })
            } else {
                None
            };
            proc.psynch.note_cv_signal();
            let (cv_key, is_pshared) = resolve_psynch_key(&proc, cv_uaddr, flags);

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                let (ret, _) = proc.psynch.cv_wake(cv_uaddr, broadcast);
                return SyscallAction::ReturnToUser(ret as i64);
            };
            let (ret_val, woken_tids) = global_psynch_cv_wake_seq(
                cv_key,
                broadcast,
                target_tid,
                frame.arg1_rsi,
                frame.arg2_rdx,
                is_pshared,
                |wtid| is_tid_blocked_on_psynch(&sched.tasks, wtid, true, cv_key),
                thread_effective_priority,
            );
            let mut woke_cnt = 0u32;
            for w_tid in woken_tids {
                if wake_blocked_psynch_tid(sched, w_tid, true, cv_key, 0) {
                    woke_cnt += 1;
                }
            }
            if woke_cnt > 0 {
                sched.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser((woke_cnt * KWQ_CV_WOKE_THREAD) as i64)
            } else {
                SyscallAction::ReturnToUser(ret_val as i64)
            }
        }
        SYS_PSYNCH_CVWAIT => {
            let cv_uaddr = frame.arg0_rdi;
            let waiter_l_seq = (frame.arg1_rsi as u32) & PTHRW_COUNT_MASK;
            let npmtx = frame.arg3_r10;
            let mugen = frame.arg4_r8;
            let flags = frame.arg5_r9 as u32;
            proc.psynch.note_global_cv_wait();

            // Read timeout and resolve both keys BEFORE acquiring `GLOBAL_PREEMPT_SCHED.lock()`
            // so `npmtx` drop and CV waiter enqueue happen atomically in one scheduler critical
            // section (no SMP lost-wakeup window for concurrent `psynch_cvbroad`/`cvsignal`).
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
            let (cv_key, is_pshared) = resolve_psynch_key(&proc, cv_uaddr, flags);
            let mtx_resolved = if npmtx != 0 {
                Some(resolve_psynch_key(&proc, npmtx, flags))
            } else {
                None
            };
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);

            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let mut woke_mtx_waiter = false;
            if let Some((mtx_key, mtx_pshared)) = mtx_resolved {
                let mgen = (mugen & 0xFFFF_FFFF) as u32;
                let ugen = (mugen >> 32) as u32;
                if let Some(sched) = g.as_mut() {
                    let (_, woke) = drop_and_wake_psynch_mutex_key_locked(
                        sched,
                        &proc,
                        tid,
                        mtx_key,
                        mtx_pshared,
                        mgen,
                        ugen,
                        false,
                    );
                    woke_mtx_waiter = woke;
                } else {
                    let _ = proc.psynch.mutex_drop(npmtx, mgen, ugen);
                }
            }
            if proc.signals.lock().has_thread_targeted_deliverable(proc.pid, tid) {
                if woke_mtx_waiter {
                    if let Some(sched) = g.as_ref() {
                        sched.notify_idle_aps_if_ready();
                    }
                }
                drop(g);
                return deliver_ulock_signal_or_eintr(&proc, tid, frame, false);
            }
            if global_psynch_cv_wait_seq(cv_key, tid, waiter_l_seq, is_pshared) {
                if woke_mtx_waiter {
                    if let Some(sched) = g.as_ref() {
                        sched.notify_idle_aps_if_ready();
                    }
                }
                return SyscallAction::ReturnToUser(PTHRW_INC as i64);
            }
            let Some(sched) = g.as_mut() else {
                global_psynch_detach_thread(tid, Some(cv_key), false);
                return SyscallAction::ReturnToUser(PTHRW_INC as i64);
            };
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedPsynch {
                is_cv: true,
                uaddr: cv_key,
                deadline_ns,
            };
            if let Some(act) =
                try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some())
            {
                return act;
            }
            if woke_mtx_waiter {
                sched.notify_idle_aps_if_ready();
            }
            global_psynch_detach_thread(tid, Some(cv_key), false);
            if let Some(dl) = deadline_ns {
                drop(g);
                if sleep_until_deadline_or_signal(dl, &proc) {
                    return deliver_ulock_signal_or_eintr(&proc, tid, frame, false);
                }
                SyscallAction::ReturnBsdError(Errno::Etimedout.code())
            } else {
                SyscallAction::ReturnToUser(PTHRW_INC as i64)
            }
        }
        SYS_PSYNCH_CVCLRPREPOST => {
            let cv_uaddr = frame.arg0_rdi;
            let prepocnt = frame.arg4_r8 as u32;
            let preposeq = frame.arg5_r9 as u32;
            let flags = read_user_stack_u32(&proc, frame.user_rsp, 8);
            let (cv_key, is_pshared) = resolve_psynch_key(&proc, cv_uaddr, flags);
            let _ = proc.psynch.cv_clear_prepost(cv_uaddr);
            SyscallAction::ReturnToUser(global_psynch_cv_clear_prepost_seq(
                cv_key, prepocnt, preposeq, is_pshared,
            ) as i64)
        }
        _ => psynch_sched_ext::handle_psynch_rw_trap(num, &proc, tid, frame),
    }
}
