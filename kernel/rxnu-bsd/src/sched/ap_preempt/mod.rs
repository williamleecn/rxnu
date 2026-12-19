#![forbid(unsafe_code)]

//! Stage M47 (`v8.2.0`) & Wave 15 (`Phase LI`, `M254`, `v50.0.0`) — True 4-Core Hardware AP
//! Ring 3 Concurrent Preemptive User Execution (`CPU#0..CPU#3` symmetric Ring-0 supervisor/worker
//! dispatch via `Vector 0x44` + per-CPU LAPIC timer).

mod diag;
pub use diag::*;

use super::{
    wait_sig::{
        build_ring3_signal_handler_context_for_thread, prepare_interrupted_restart_ctx_for_signal,
    },
    SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED,
};
use crate::errno::Errno;
use crate::signal::SignalDisposition;
use crate::vfs::pump_hw_network_io;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use rxnu_hal::apic::{start_lapic_periodic_timer, stop_lapic_timer};
use rxnu_hal::arch::{
    current_cpu_slot, run_forked_ring3_context, wait_for_interrupt_once, SavedRing3Context,
};
use rxnu_hal::smp_tlb::{
    cpu_active_cr3, online_cpu_mask, register_ap_ring3_worker, wake_aps_on_mask, MAX_SMP_CPUS,
};
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

const IDLE_TASK_IDX: usize = usize::MAX;

static AP_PREEMPT_SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static AP_PREEMPT_LAPIC_COUNT: AtomicU32 = AtomicU32::new(50_000);
static LAST_MAIN_EXIT_CODE: AtomicI64 = AtomicI64::new(0);
static PER_CPU_ACTIVE_TASK_IDX: [AtomicUsize; MAX_SMP_CPUS] = [
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
];

#[inline]
pub fn is_ap_preempt_session_active() -> bool {
    AP_PREEMPT_SESSION_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn cpu_active_task_idx(cpu_slot: usize) -> usize {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[cpu_slot].load(Ordering::Acquire)
    } else {
        IDLE_TASK_IDX
    }
}

#[inline]
pub fn set_cpu_active_task_idx(cpu_slot: usize, task_idx: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[cpu_slot].store(task_idx, Ordering::Release);
    }
}

#[inline]
pub fn record_last_main_exit_code(code: i64) {
    LAST_MAIN_EXIT_CODE.store(code, Ordering::Release);
}

pub fn active_ap_runner_count() -> usize {
    let mut cnt = 0usize;
    for slot in 1..MAX_SMP_CPUS {
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) != IDLE_TASK_IDX {
            cnt += 1;
        }
    }
    cnt
}

pub fn is_idx_or_cr3_active_on_any_cpu(idx: usize, cr3_phys: u64) -> bool {
    let online = online_cpu_mask();
    for slot in 0..MAX_SMP_CPUS {
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == idx {
            return true;
        }
        if cr3_phys != 0 && cpu_active_cr3(slot) == cr3_phys {
            return true;
        }
    }
    false
}

pub fn adjust_active_indices_after_remove(removed_idx: usize) {
    for slot in 0..MAX_SMP_CPUS {
        let cur = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if cur != IDLE_TASK_IDX && cur > removed_idx {
            PER_CPU_ACTIVE_TASK_IDX[slot].store(cur - 1, Ordering::Release);
        }
    }
}

pub(crate) fn snapshot_active_state_for_compaction() -> ([usize; MAX_SMP_CPUS], [u64; MAX_SMP_CPUS]) {
    let online = online_cpu_mask();
    let mut idxs = [IDLE_TASK_IDX; MAX_SMP_CPUS];
    let mut cr3s = [0u64; MAX_SMP_CPUS];
    for slot in 0..MAX_SMP_CPUS {
        idxs[slot] = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if (online & (1u64 << slot)) != 0 {
            cr3s[slot] = cpu_active_cr3(slot);
        }
    }
    (idxs, cr3s)
}

pub(crate) fn remap_active_indices_after_compaction(
    old_idxs: &[usize; MAX_SMP_CPUS],
    new_idxs: &[usize; MAX_SMP_CPUS],
) {
    for slot in 0..MAX_SMP_CPUS {
        let old = old_idxs[slot];
        let new = new_idxs[slot];
        if old != IDLE_TASK_IDX && old != new {
            let _ = PER_CPU_ACTIVE_TASK_IDX[slot].compare_exchange(
                old,
                new,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }
}

pub fn any_other_cpu_running_pid(caller_cpu: usize, pid: u32) -> bool {
    let g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_ref() else {
        return false;
    };
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller_cpu {
            continue;
        }
        let idx = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if let Some(t) = sched.tasks.get(idx) {
            if t.proc.pid == pid {
                return true;
            }
        }
    }
    false
}

/// Marks all sibling threads of `pid` (`i != cur`) as `Exited(0)` and waits briefly outside
/// `GLOBAL_PREEMPT_SCHED` for any remote core executing a sibling thread to vacate `pid`'s `CR3`.
pub fn drain_sibling_threads_before_exec(pid: u32) {
    drain_sibling_threads_with_code(pid, 0);
}

pub fn drain_sibling_threads_with_code(pid: u32, exit_code: i32) {
    let caller_cpu = current_cpu_slot();
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            sched.cleanup_workq_for_pid(pid);
            sched.smp_balancer.note_pending_exec(pid);
            let mut marked_any = false;
            for (i, t) in sched.tasks.iter_mut().enumerate() {
                if i != cur && t.proc.pid == pid {
                    t.io_wait_deadline_ns = None;
                    t.state = SchedProcState::Exited(exit_code);
                    marked_any = true;
                }
            }
            if marked_any {
                sched.note_has_exited_tasks();
            }
        }
    }
    if !is_ap_preempt_session_active() {
        return;
    }
    for _ in 0..2_000_000 {
        if !any_other_cpu_running_pid(caller_cpu, pid) {
            break;
        }
        core::hint::spin_loop();
    }
}

/// Wakes up to `ready_count` genuinely idle online Application Processors (`CPU 1..N-1`) via `Vector 0x44`.
pub fn wake_idle_aps_for_ready_count(ready_count: usize) {
    if ready_count == 0 || !is_ap_preempt_session_active() {
        return;
    }
    let caller = current_cpu_slot();
    let online = online_cpu_mask();
    let mut target_mask = 0u64;
    let mut picked = 0usize;
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller {
            continue;
        }
        if picked >= ready_count {
            break;
        }
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX {
            target_mask |= 1u64 << slot;
            picked += 1;
        }
    }
    if target_mask != 0 {
        let _ = wake_aps_on_mask(target_mask);
    }
}

mod supervisor_p65;
pub(crate) use self::supervisor_p65::bsp_preempt_supervisor_loop;
