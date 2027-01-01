#![forbid(unsafe_code)]

//! Stage M47 (`v8.2.0`) & Wave 15 (`Phase LI`, `M254`, `v50.0.0`) — True 4-Core Hardware AP
//! Ring 3 Concurrent Preemptive User Execution (`CPU#0..CPU#3` symmetric Ring-0 supervisor/worker
//! dispatch via `Vector 0x44` + per-CPU LAPIC timer).

mod diag;
pub use diag::*;
mod ap_preempt_wq;
pub(crate) use ap_preempt_wq::*;
mod ap_preempt_ext;
pub use ap_preempt_ext::*;
mod supervisor_p65;
pub(crate) use self::supervisor_p65::bsp_preempt_supervisor_loop;

use super::{
    cpu_syscall_exit_gen_clean, invalidate_cpu_syscall_exit_gen, record_cpu_syscall_exit_gen,
    task_exit_gen,
    wait_sig::{
        build_ring3_signal_handler_context_for_thread, prepare_interrupted_restart_ctx_for_signal,
    },
    SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED,
};
use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::signal::SignalDisposition;
use crate::syscall::XnuSyscallRouter;
use crate::vfs::pump_hw_network_io;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::apic::{
    clear_stale_lapic_isr, current_lapic_timer_cnt, deliver_pending_irqs,
    start_lapic_periodic_timer, stop_lapic_timer,
};
use rxnu_hal::arch::{
    current_cpu_slot, finish_warm_ring3_burst, run_forked_ring3_context_keep_timer,
    wait_for_interrupt_once, SavedRing3Context,
};
use rxnu_hal::smp_tlb::{
    clear_cpu_ipi_sent, clear_cpu_ring3_work_armed, cpu_active_cr3, is_cpu_halted,
    is_cpu_idle_polling, is_cpu_ring3_work_armed, online_cpu_mask, register_ap_ring3_worker,
    service_local_tlb_shootdown_if_pending, set_cpu_halted, set_cpu_idle_polling,
    wake_aps_on_mask, MAX_SMP_CPUS,
};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

pub(super) const IDLE_TASK_IDX: usize = usize::MAX;

pub(super) static AP_PREEMPT_SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(super) static AP_PREEMPT_LAPIC_COUNT: AtomicU32 = AtomicU32::new(50_000);
pub(super) static LAST_MAIN_EXIT_CODE: AtomicI64 = AtomicI64::new(0);
pub(super) static PER_CPU_ACTIVE_TASK_IDX: [AtomicUsize; MAX_SMP_CPUS] = [
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
];
pub(super) static PER_CPU_ACTIVE_PID: [AtomicU32; MAX_SMP_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
pub(super) static PER_CPU_ACTIVE_PID_CR3: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
pub(super) static PER_CPU_ACTIVE_TID: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
pub(super) static PER_CPU_ACTIVE_HAS_IO_DL: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
/// 64-byte cache-line-aligned per-CPU active process slot backed by `IrqRwLock`
/// with atomic `active_tid` and `active_pid` mirrors updated strictly under `.write()`.
#[repr(C, align(64))]
pub(super) struct AlignedProcSlot {
    pub(super) inner: IrqRwLock<Option<(u64, Arc<BsdProcess>)>>,
    pub(super) active_tid: AtomicU64,
    pub(super) active_pid: AtomicU32,
}

impl AlignedProcSlot {
    pub(super) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(None),
            active_tid: AtomicU64::new(0),
            active_pid: AtomicU32::new(0),
        }
    }
}

pub(super) static PER_CPU_ACTIVE_PROC: [AlignedProcSlot; MAX_SMP_CPUS] = [
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
    AlignedProcSlot::new(),
];

/// 64-byte cache-line-aligned per-CPU bound syscall router slot backed by `IrqRwLock`
/// with an `is_set` mirror updated strictly under `.write()` for 0-lock empty checks.
#[repr(C, align(64))]
pub(super) struct AlignedRouterSlot {
    pub(super) inner: IrqRwLock<Option<Arc<XnuSyscallRouter>>>,
    pub(super) is_set: AtomicBool,
}

impl AlignedRouterSlot {
    pub(super) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(None),
            is_set: AtomicBool::new(false),
        }
    }
}

pub(super) static PER_CPU_SYSCALL_ROUTER: [AlignedRouterSlot; MAX_SMP_CPUS] = [
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
    AlignedRouterSlot::new(),
];

pub(super) static PER_CPU_DEFERRED_AP_WAKE: [AtomicUsize; MAX_SMP_CPUS] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];
pub(super) static PER_CPU_DEFERRED_AP_WAKE_MASK: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// 64-byte cache-line-aligned per-CPU deferred `Arc<BsdProcess>` drop slot backed by
/// `IrqRwLock` with a `has_pending` mirror updated strictly under `.write()` so empty
/// drains execute in 0 lock acquisitions and 0 cross-CPU cache-line ping-pong.
#[repr(C, align(64))]
pub(super) struct AlignedDeferredDropSlot {
    pub(super) inner: IrqRwLock<Option<Arc<BsdProcess>>>,
    pub(super) has_pending: AtomicBool,
}

impl AlignedDeferredDropSlot {
    pub(super) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(None),
            has_pending: AtomicBool::new(false),
        }
    }
}

pub(super) static DEFERRED_PROC_DROP_MASK: AtomicU64 = AtomicU64::new(0);
pub(super) static PER_CPU_DEFERRED_PROC_DROP: [AlignedDeferredDropSlot; MAX_SMP_CPUS] = [
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
    AlignedDeferredDropSlot::new(),
];

/// Cache-line-isolated Per-CPU direct dispatch slot (`xnu/osfmk/kern/processor.c`
/// `processor->next_thread`), eliminating 7-way `GLOBAL_PREEMPT_SCHED` stampedes on wakeup.
#[repr(C, align(64))]
pub(super) struct AlignedHandoffSlot {
    pub(super) inner: IrqRwLock<Option<(usize, u64, SavedRing3Context, Arc<BsdProcess>)>>,
    pub(super) has_handoff: AtomicBool,
}

impl AlignedHandoffSlot {
    pub(super) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(None),
            has_handoff: AtomicBool::new(false),
        }
    }
}

pub(super) static PER_CPU_DIRECT_HANDOFF: [AlignedHandoffSlot; MAX_SMP_CPUS] = [
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
    AlignedHandoffSlot::new(),
];
pub(super) static DIRECT_HANDOFF_MASK: AtomicU64 = AtomicU64::new(0);

#[repr(C, align(64))]
pub(super) struct AlignedCpuFlag(pub(super) AtomicBool);

pub(super) static TASK_COMPACT_GEN: AtomicU64 = AtomicU64::new(1);
pub(super) static COMPACT_PAUSED: AtomicBool = AtomicBool::new(false);
pub(super) static PER_CPU_FAST_WQ_IN_FLIGHT: [AlignedCpuFlag; MAX_SMP_CPUS] = [
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
    AlignedCpuFlag(AtomicBool::new(false)),
];

#[inline]
pub(crate) fn task_compact_gen() -> u64 {
    TASK_COMPACT_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn bump_task_compact_gen() -> u64 {
    TASK_COMPACT_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

pub(crate) struct FastWqReadGuard {
    cpu: usize,
}

impl Drop for FastWqReadGuard {
    #[inline]
    fn drop(&mut self) {
        if self.cpu < MAX_SMP_CPUS {
            PER_CPU_FAST_WQ_IN_FLIGHT[self.cpu]
                .0
                .store(false, Ordering::Release);
        }
    }
}

/// Asymmetric zero-shared-write entry guard for per-process `workq_fast` paths; blocks cleanly
/// during rare `SchedulerInner::tasks` compaction sweeps.
#[inline]
pub(crate) fn enter_fast_wq() -> Option<FastWqReadGuard> {
    let cpu = current_cpu_slot();
    if cpu >= MAX_SMP_CPUS || COMPACT_PAUSED.load(Ordering::Relaxed) {
        return None;
    }
    PER_CPU_FAST_WQ_IN_FLIGHT[cpu].0.store(true, Ordering::SeqCst);
    if COMPACT_PAUSED.load(Ordering::SeqCst) {
        PER_CPU_FAST_WQ_IN_FLIGHT[cpu]
            .0
            .store(false, Ordering::Release);
        return None;
    }
    Some(FastWqReadGuard { cpu })
}

pub(crate) struct CompactionQuiesceGuard;

impl Drop for CompactionQuiesceGuard {
    #[inline]
    fn drop(&mut self) {
        COMPACT_PAUSED.store(false, Ordering::Release);
    }
}

/// Pauses new per-process `workq_fast` entries and drains in-flight fast paths (~50 ns) before
/// `collect_inactive_exited_tasks_into` snapshots active indices or swaps `SchedulerInner::tasks`.
pub(crate) fn begin_compaction_quiesce() -> CompactionQuiesceGuard {
    COMPACT_PAUSED.store(true, Ordering::SeqCst);
    let me = current_cpu_slot();
    for slot in 0..MAX_SMP_CPUS {
        if slot == me {
            continue;
        }
        while PER_CPU_FAST_WQ_IN_FLIGHT[slot].0.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    CompactionQuiesceGuard
}
