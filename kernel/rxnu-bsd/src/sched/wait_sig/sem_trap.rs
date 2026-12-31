#![forbid(unsafe_code)]

//! Preemptive Mach Semaphore Wait/Timedwait/Signal Trap Engine (`#33`..`#39`).

use super::try_block_task_or_restore;
use crate::sched::*;

fn lookup_proc_semaphore(
    proc: &BsdProcess,
    raw_port: u32,
) -> Result<Option<Arc<rxnu_mach::MachSemaphore>>, i64> {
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
    for (idx, t) in sched.tasks.iter_mut().enumerate() {
        if matches!(t.state, SchedProcState::BlockedSemaphore { sem_kuid, .. } if sem_kuid == want) {
            t.ctx.rax = 0;
            t.ctx.rflags &= !1u64;
            t.state = SchedProcState::Ready;
            sched.smp_balancer.note_ready_idx(idx);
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

pub(crate) fn signal_bsdthread_terminate_sem(proc: &BsdProcess, sem_port: u32) {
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

pub(crate) fn handle_mach_semaphore_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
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
        MACH_TRAP_SEMAPHORE_SIGNAL
        | MACH_TRAP_SEMAPHORE_SIGNAL_ALL
        | MACH_TRAP_SEMAPHORE_SIGNAL_THREAD => {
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
            SyscallAction::ReturnToUser(signal_one_or_all_semaphore_locked(
                sched,
                &sem,
                num == MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
            ))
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
                let (sec, nsec) = (sec_raw as u32 as u64, nsec_raw as i32);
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
            let saved =
                frame.to_saved_ring3_context(0, proc.cr3_phys(), current_syscall_user_gs_base());
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else { return SyscallAction::ReturnToUser(0) };
            let _ = sched.pump_all_workqueues();
            if let Ok(true) = sem.try_acquire() {
                return SyscallAction::ReturnToUser(0);
            }
            let cur = sched.active_idx();
            let prev_ctx = sched.tasks[cur].ctx;
            let st = SchedProcState::BlockedSemaphore { sem_kuid: sem.kuid(), deadline_ns };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some())
            {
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
