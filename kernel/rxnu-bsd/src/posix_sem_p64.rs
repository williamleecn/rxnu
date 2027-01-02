#![forbid(unsafe_code)]

//! Multi-core preemptive scheduler trap handler for `#271 sem_wait`, `#420 sem_wait_nocancel`, and `#273 sem_post`.

use alloc::sync::Arc;

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};

use crate::errno::Errno;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::sched::ulock_turnstile::thread_effective_priority;
use crate::sched::wait_sig::try_block_task_or_restore;
use crate::sched::{SchedProcState, GLOBAL_PREEMPT_SCHED};
use crate::syscall::{SYS_SEM_POST, SYS_SEM_WAIT, SYS_SEM_WAIT_NOCANCEL};

/// Multi-core preemptive scheduler trap handler for `#271 sem_wait`, `#420 sem_wait_nocancel`, and `#273 sem_post`.
pub fn handle_posix_sem_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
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

    let handle = frame.arg0_rdi as i32;
    let sem = match proc.vfs.posix_sem.lookup_handle(proc.pid, handle) {
        Ok(s) => s,
        Err(e) => return SyscallAction::ReturnBsdError(e.code()),
    };

    match num {
        SYS_SEM_WAIT | SYS_SEM_WAIT_NOCANCEL => {
            proc.vfs.posix_sem.note_sem_wait();
            if num == SYS_SEM_WAIT && proc.has_any_pending_signal_lockfree() && proc.signals.lock().has_deliverable_signal() {
                return SyscallAction::ReturnBsdError(Errno::Eintr.code());
            }
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if sem.try_acquire() {
                return SyscallAction::ReturnToUser(0);
            }
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(0);
            };
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedSemaphore {
                sem_kuid: sem.kuid(),
                deadline_ns: None,
            };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, false) {
                return act;
            }
            SyscallAction::ReturnToUser(0)
        }
        SYS_SEM_POST => {
            let want_kuid = sem.kuid();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return match sem.try_increment() {
                    Ok(_) => {
                        proc.vfs.posix_sem.note_sem_post(false);
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                };
            };

            // Pick highest effective-priority waiter blocked on `want_kuid` (FIFO tie-break)!
            let mut best_idx: Option<(usize, u8)> = None;
            for (idx, t) in sched.tasks.iter().enumerate() {
                if matches!(t.state, SchedProcState::BlockedSemaphore { sem_kuid, .. } if sem_kuid == want_kuid)
                {
                    let prio = thread_effective_priority(t.tid);
                    if best_idx.map_or(true, |(_, bp)| prio > bp) {
                        best_idx = Some((idx, prio));
                    }
                }
            }

            if let Some((w_idx, _)) = best_idx {
                let w_tid = sched.tasks[w_idx].tid;
                sched.tasks[w_idx].ctx.rax = 0;
                sched.tasks[w_idx].ctx.rflags &= !1u64;
                sched.tasks[w_idx].state = SchedProcState::Ready;
                note_thread_interactive_wakeup(w_tid);
                proc.vfs.posix_sem.note_sem_post(true);
                sched.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser(0)
            } else {
                match sem.try_increment() {
                    Ok(_) => {
                        proc.vfs.posix_sem.note_sem_post(false);
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
        }
        _ => SyscallAction::ReturnBsdError(Errno::Einval.code()),
    }
}
