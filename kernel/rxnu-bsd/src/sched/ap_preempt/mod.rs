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
use crate::syscall::XnuSyscallRouter;
use crate::vfs::pump_hw_network_io;
use crate::proc::BsdProcess;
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
use rxnu_hal::sync::IrqSpinLock;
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
static PER_CPU_ACTIVE_PID: [AtomicU32; MAX_SMP_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static PER_CPU_ACTIVE_PID_CR3: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_ACTIVE_TID: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_ACTIVE_HAS_IO_DL: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
#[repr(C, align(64))]
struct AlignedProcSlot(IrqSpinLock<Option<(u64, Arc<BsdProcess>)>>);

static PER_CPU_ACTIVE_PROC: [AlignedProcSlot; MAX_SMP_CPUS] = [
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
    AlignedProcSlot(IrqSpinLock::new(None)),
];

#[repr(C, align(64))]
struct AlignedRouterSlot(IrqSpinLock<Option<Arc<XnuSyscallRouter>>>);

static PER_CPU_SYSCALL_ROUTER: [AlignedRouterSlot; MAX_SMP_CPUS] = [
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
    AlignedRouterSlot(IrqSpinLock::new(None)),
];

static PER_CPU_DEFERRED_AP_WAKE: [AtomicUsize; MAX_SMP_CPUS] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];
static PER_CPU_DEFERRED_AP_WAKE_MASK: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static DEFERRED_PROC_DROP_MASK: AtomicU64 = AtomicU64::new(0);
static PER_CPU_DEFERRED_PROC_DROP: [IrqSpinLock<Option<Arc<BsdProcess>>>; MAX_SMP_CPUS] = [
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
    IrqSpinLock::new(None),
];

/// Cache-line-isolated Per-CPU direct dispatch slot (`xnu/osfmk/kern/processor.c`
/// `processor->next_thread`), eliminating 7-way `GLOBAL_PREEMPT_SCHED` stampedes on wakeup.
#[repr(C, align(64))]
struct AlignedHandoffSlot(IrqSpinLock<Option<(usize, u64, SavedRing3Context, Arc<BsdProcess>)>>);

static PER_CPU_DIRECT_HANDOFF: [AlignedHandoffSlot; MAX_SMP_CPUS] = [
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
    AlignedHandoffSlot(IrqSpinLock::new(None)),
];
static DIRECT_HANDOFF_MASK: AtomicU64 = AtomicU64::new(0);

#[repr(C, align(64))]
struct AlignedCpuFlag(AtomicBool);

static TASK_COMPACT_GEN: AtomicU64 = AtomicU64::new(1);
static COMPACT_PAUSED: AtomicBool = AtomicBool::new(false);
static PER_CPU_FAST_WQ_IN_FLIGHT: [AlignedCpuFlag; MAX_SMP_CPUS] = [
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

/// Claims an idle remote CPU atomically (`IDLE_TASK_IDX -> task_idx`) and deposits
/// `(task_idx, ctx, proc)` directly into its private `PER_CPU_DIRECT_HANDOFF[slot]` mailbox
/// (XNU `processor->next_thread`), preferring warm C0-polling CPUs before halted CPUs.
///
/// Returns `Some((target_cpu, needs_ipi))`. When `needs_ipi == false`, `target_cpu` was proven
/// via `SeqCst` to still be inside `ADAPTIVE_IDLE_POLL` AFTER our CAS published `task_idx`, so
/// it is guaranteed to consume `PER_CPU_DIRECT_HANDOFF[target_cpu]` directly (~50 ns) without
/// setting `PER_CPU_RING3_WORK_ARMED` (avoiding stale wake flags that would force an extra
/// `GLOBAL_PREEMPT_SCHED.lock()` round-trip after the worker returns).
pub(crate) fn try_claim_idle_ap_and_handoff(
    caller_cpu: usize,
    task_idx: usize,
    tid: u64,
    ctx: SavedRing3Context,
    proc: Arc<BsdProcess>,
) -> Option<(usize, bool)> {
    if !is_ap_preempt_session_active() {
        return None;
    }
    let exit_gen = super::task_exit_gen();
    if proc.is_exiting() {
        return None;
    }
    let online = online_cpu_mask();
    // Pass 0: warm C0-polling idle CPUs; Pass 1: cold halted idle CPUs.
    // All handoff eligibility & slot-occupancy checks happen under `PER_CPU_DIRECT_HANDOFF[slot]`
    // so an existing unconsumed handoff can NEVER be overwritten and an AP exiting its idle loop
    // can NEVER stomp `PER_CPU_ACTIVE_TASK_IDX[slot]` back to `IDLE_TASK_IDX` after our CAS.
    let mut ctx_slot = Some((ctx, proc));
    for pass in 0..2 {
        for slot in 0..MAX_SMP_CPUS {
            if slot == caller_cpu || (online & (1u64 << slot)) == 0 {
                continue;
            }
            if has_direct_handoff(slot)
                || PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) != IDLE_TASK_IDX
            {
                continue;
            }
            let eligible = if pass == 0 {
                is_cpu_idle_polling(slot)
            } else {
                is_cpu_halted(slot)
            };
            if !eligible {
                continue;
            }
            let mut mb = PER_CPU_DIRECT_HANDOFF[slot].0.lock();
            if mb.is_some() {
                continue;
            }
            let still_eligible = if pass == 0 {
                is_cpu_idle_polling(slot)
            } else {
                is_cpu_halted(slot)
            };
            if !still_eligible {
                continue;
            }
            if PER_CPU_ACTIVE_TASK_IDX[slot]
                .compare_exchange(IDLE_TASK_IDX, task_idx, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                let (c, p) = ctx_slot.take().unwrap();
                super::record_cpu_syscall_exit_gen(slot, exit_gen);
                *mb = Some((task_idx, tid, c, p));
                DIRECT_HANDOFF_MASK.fetch_or(1u64 << slot, Ordering::SeqCst);
                let needs_ipi = !is_cpu_idle_polling(slot);
                drop(mb);
                return Some((slot, needs_ipi));
            }
        }
    }
    // Pass 2: if a remote CPU just returned from `WQOPS_THREAD_RETURN` (`IDLE_TASK_IDX` already
    // published, ~200 ns from setting `is_cpu_idle_polling`), wait briefly (~1 us) and claim it
    // directly rather than falling back to `GLOBAL_PREEMPT_SCHED.lock()`.
    let mut transitioning_mask = 0u64;
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller_cpu || (online & (1u64 << slot)) == 0 {
            continue;
        }
        if !has_direct_handoff(slot)
            && PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX
        {
            transitioning_mask |= 1u64 << slot;
        }
    }
    if transitioning_mask != 0 {
        for _ in 0..128 {
            core::hint::spin_loop();
            let mut m = transitioning_mask;
            while m != 0 {
                let slot = m.trailing_zeros() as usize;
                m &= m - 1;
                if has_direct_handoff(slot)
                    || !(is_cpu_idle_polling(slot) || is_cpu_halted(slot))
                    || PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) != IDLE_TASK_IDX
                {
                    continue;
                }
                let mut mb = PER_CPU_DIRECT_HANDOFF[slot].0.lock();
                if mb.is_some() || !(is_cpu_idle_polling(slot) || is_cpu_halted(slot)) {
                    continue;
                }
                if PER_CPU_ACTIVE_TASK_IDX[slot]
                    .compare_exchange(
                        IDLE_TASK_IDX,
                        task_idx,
                        Ordering::SeqCst,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    let (c, p) = ctx_slot.take().unwrap();
                    super::record_cpu_syscall_exit_gen(slot, exit_gen);
                    *mb = Some((task_idx, tid, c, p));
                    DIRECT_HANDOFF_MASK.fetch_or(1u64 << slot, Ordering::SeqCst);
                    let needs_ipi = !is_cpu_idle_polling(slot);
                    drop(mb);
                    return Some((slot, needs_ipi));
                }
            }
        }
    }
    None
}

/// Clears `PER_CPU_ACTIVE_TASK_IDX[cpu_slot]` to `IDLE_TASK_IDX` ONLY while holding the per-CPU
/// mailbox lock and confirming no direct handoff is pending on `cpu_slot`.
#[inline]
pub(crate) fn clear_cpu_active_task_idx_if_no_handoff(cpu_slot: usize) {
    if cpu_slot >= MAX_SMP_CPUS {
        return;
    }
    let mb = PER_CPU_DIRECT_HANDOFF[cpu_slot].0.lock();
    if mb.is_none() {
        set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
    }
}

/// Atomically checks under `PER_CPU_DIRECT_HANDOFF[cpu_slot]` (after `set_cpu_idle_polling(false)`)
/// whether `cpu_slot` has zero pending work and may safely leave its worker loop to enter `hlt`.
#[inline]
pub(crate) fn can_exit_ap_worker_loop(cpu_slot: usize) -> bool {
    if cpu_slot >= MAX_SMP_CPUS {
        return true;
    }
    let mb = PER_CPU_DIRECT_HANDOFF[cpu_slot].0.lock();
    mb.is_none()
        && !is_cpu_ring3_work_armed(cpu_slot)
        && cpu_active_task_idx(cpu_slot) == IDLE_TASK_IDX
}

/// Atomically arms `PER_CPU_HALTED[0] = true` under BSP's mailbox lock, returning `false`
/// (and clearing `PER_CPU_HALTED[0]`) if any wake or direct handoff is already pending.
#[inline]
pub(crate) fn try_arm_bsp_halt() -> bool {
    let mb = PER_CPU_DIRECT_HANDOFF[0].0.lock();
    set_cpu_halted(0, true);
    if mb.is_some() || is_cpu_ring3_work_armed(0) || cpu_active_task_idx(0) != IDLE_TASK_IDX {
        set_cpu_halted(0, false);
        return false;
    }
    true
}

#[inline]
pub(crate) fn has_direct_handoff(cpu_slot: usize) -> bool {
    cpu_slot < MAX_SMP_CPUS && (DIRECT_HANDOFF_MASK.load(Ordering::SeqCst) & (1u64 << cpu_slot)) != 0
}

#[inline]
pub(crate) fn any_direct_handoff_pending() -> bool {
    DIRECT_HANDOFF_MASK.load(Ordering::Acquire) != 0
}

#[inline]
pub(crate) fn try_take_direct_handoff(
    cpu_slot: usize,
) -> Option<(usize, u64, SavedRing3Context, Arc<BsdProcess>)> {
    if !has_direct_handoff(cpu_slot) {
        return None;
    }
    let mut g = PER_CPU_DIRECT_HANDOFF[cpu_slot].0.lock();
    let item = g.take();
    DIRECT_HANDOFF_MASK.fetch_and(!(1u64 << cpu_slot), Ordering::Release);
    item
}

pub(crate) fn clear_all_direct_handoffs() {
    DIRECT_HANDOFF_MASK.store(0, Ordering::Release);
    for slot in 0..MAX_SMP_CPUS {
        let prev = PER_CPU_DIRECT_HANDOFF[slot].0.lock().take();
        drop(prev);
    }
}

#[inline]
pub(crate) fn queue_deferred_ap_wake_mask_on_current_cpu(mask: u64) {
    if mask == 0 {
        return;
    }
    let cpu = current_cpu_slot();
    if cpu < MAX_SMP_CPUS {
        PER_CPU_DEFERRED_AP_WAKE_MASK[cpu].fetch_or(mask, Ordering::Relaxed);
    }
}

/// Records a deferred idle-AP wakeup count for the current CPU while holding
/// `GLOBAL_PREEMPT_SCHED.lock()` so LAPIC ICR IPI VMEXITs never run under the global lock.
#[inline]
pub(crate) fn queue_deferred_ap_wake_on_current_cpu(count: usize) {
    if count == 0 {
        return;
    }
    let cpu = current_cpu_slot();
    if cpu < MAX_SMP_CPUS {
        PER_CPU_DEFERRED_AP_WAKE[cpu].fetch_max(count, Ordering::Relaxed);
    }
}

/// Flushes any deferred idle-AP wakeups recorded by the current CPU AFTER releasing
/// `GLOBAL_PREEMPT_SCHED.lock()`.
#[inline]
pub(crate) fn flush_deferred_ap_wake_on_current_cpu() {
    let cpu = current_cpu_slot();
    if cpu < MAX_SMP_CPUS {
        if (DEFERRED_PROC_DROP_MASK.load(Ordering::Acquire) & (1u64 << cpu)) != 0 {
            DEFERRED_PROC_DROP_MASK.fetch_and(!(1u64 << cpu), Ordering::AcqRel);
            let old = PER_CPU_DEFERRED_PROC_DROP[cpu].lock().take();
            drop(old);
        }
        let mask = PER_CPU_DEFERRED_AP_WAKE_MASK[cpu].swap(0, Ordering::AcqRel);
        if mask != 0 {
            let _ = wake_aps_on_mask(mask);
        }
        let n = PER_CPU_DEFERRED_AP_WAKE[cpu].swap(0, Ordering::AcqRel);
        if n > 0 {
            wake_idle_aps_for_ready_count(n);
        }
    }
}

pub(crate) fn set_all_cpu_syscall_routers(router: &Arc<XnuSyscallRouter>) {
    for slot in 0..MAX_SMP_CPUS {
        *PER_CPU_SYSCALL_ROUTER[slot].0.lock() = Some(Arc::clone(router));
    }
}

pub(crate) fn clear_all_cpu_syscall_routers() {
    for slot in 0..MAX_SMP_CPUS {
        let prev = PER_CPU_SYSCALL_ROUTER[slot].0.lock().take();
        drop(prev);
    }
}

#[inline]
pub(crate) fn set_cpu_active_has_io_dl(cpu_slot: usize, has_io_dl: bool) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_HAS_IO_DL[cpu_slot].store(has_io_dl, Ordering::Release);
    }
}

/// Refreshes the per-CPU active `(cr3_phys, pid, tid, has_io_dl, Arc<BsdProcess>)` cache while
/// holding `GLOBAL_PREEMPT_SCHED.lock()` (on inline `SwitchToRing3Context` / `PreemptDecision::SwitchTo`
/// switches), deferring any final `Arc<BsdProcess>` drop until after lock release.
#[inline]
pub(crate) fn set_cpu_active_exec_deferred(
    cpu_slot: usize,
    cr3_phys: u64,
    tid: u64,
    has_io_dl: bool,
    proc: &Arc<BsdProcess>,
) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    PER_CPU_ACTIVE_TID[cpu_slot].store(tid, Ordering::Release);
    PER_CPU_ACTIVE_HAS_IO_DL[cpu_slot].store(has_io_dl, Ordering::Release);
    set_cpu_active_proc_deferred(cpu_slot, cr3_phys, proc);
}

#[inline]
pub(crate) fn set_cpu_active_exec(
    cpu_slot: usize,
    cr3_phys: u64,
    tid: u64,
    has_io_dl: bool,
    proc: &Arc<BsdProcess>,
) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    PER_CPU_ACTIVE_TID[cpu_slot].store(tid, Ordering::Release);
    PER_CPU_ACTIVE_HAS_IO_DL[cpu_slot].store(has_io_dl, Ordering::Release);
    set_cpu_active_proc(cpu_slot, cr3_phys, proc);
}

/// XNU `current_thread()` / `current_proc()` lock-free per-CPU syscall entry fast path:
/// fetches `(router, proc, tid, exit_gen)` from this CPU's private cache-line-isolated slots
/// with ZERO `GLOBAL_PREEMPT_SCHED.lock()` acquisition on normal (non-restarting, non-exiting)
/// syscalls!
#[inline]
pub(crate) fn lookup_current_cpu_syscall_fast(
) -> Option<(Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64, u64)> {
    if !is_ap_preempt_session_active() {
        return None;
    }
    let cpu = current_cpu_slot();
    if cpu >= MAX_SMP_CPUS || PER_CPU_ACTIVE_HAS_IO_DL[cpu].load(Ordering::Acquire) {
        return None;
    }
    let exit_gen = super::task_exit_gen();
    if !super::cpu_syscall_exit_gen_clean(cpu) {
        return None;
    }
    let tid = PER_CPU_ACTIVE_TID[cpu].load(Ordering::Acquire);
    if tid == 0 {
        return None;
    }
    let cur_cr3 = rxnu_hal::mm::active_cr3();
    if cur_cr3 == 0 || PER_CPU_ACTIVE_PID_CR3[cpu].load(Ordering::Acquire) != cur_cr3 {
        return None;
    }
    let proc = {
        let g = PER_CPU_ACTIVE_PROC[cpu].0.lock();
        match g.as_ref() {
            Some((cached_cr3, p)) if *cached_cr3 == cur_cr3 && !p.is_exiting() => Arc::clone(p),
            _ => return None,
        }
    };
    let router = {
        let g = PER_CPU_SYSCALL_ROUTER[cpu].0.lock();
        Arc::clone(g.as_ref()?)
    };
    Some((router, proc, tid, exit_gen))
}

/// Refreshes the per-CPU active `(cr3_phys, pid, Arc<BsdProcess>)` cache while holding
/// `GLOBAL_PREEMPT_SCHED.lock()` (on inline `SwitchToRing3Context` / `PreemptDecision::SwitchTo`
/// cross-process switches), deferring any final `Arc<BsdProcess>` drop until after lock release.
#[inline]
pub(crate) fn set_cpu_active_proc_deferred(
    cpu_slot: usize,
    cr3_phys: u64,
    proc: &Arc<BsdProcess>,
) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    if PER_CPU_ACTIVE_PID_CR3[cpu_slot].load(Ordering::Relaxed) == cr3_phys
        && PER_CPU_ACTIVE_PID[cpu_slot].load(Ordering::Relaxed) == proc.pid
    {
        return;
    }
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(proc.pid, Ordering::Release);
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
    let prev = {
        let mut g = PER_CPU_ACTIVE_PROC[cpu_slot].0.lock();
        if let Some((cur_cr3, ref cur_proc)) = *g {
            if cur_cr3 == cr3_phys && Arc::ptr_eq(cur_proc, proc) {
                return;
            }
        }
        g.replace((cr3_phys, Arc::clone(proc)))
    };
    if let Some((_, old_proc)) = prev {
        if Arc::strong_count(&old_proc) > 1 {
            drop(old_proc);
        } else {
            let displaced = PER_CPU_DEFERRED_PROC_DROP[cpu_slot].lock().replace(old_proc);
            DEFERRED_PROC_DROP_MASK.fetch_or(1u64 << cpu_slot, Ordering::Release);
            drop(displaced);
        }
    }
}

/// Caches `(cr3_phys, proc)` on `cpu_slot` so `#PF` resolves without acquiring
/// `GLOBAL_PREEMPT_SCHED`. MUST be called outside `GLOBAL_PREEMPT_SCHED.lock()`.
#[inline]
pub(crate) fn set_cpu_active_proc(cpu_slot: usize, cr3_phys: u64, proc: &Arc<BsdProcess>) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(proc.pid, Ordering::Release);
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
    let prev = {
        let mut g = PER_CPU_ACTIVE_PROC[cpu_slot].0.lock();
        if let Some((cur_cr3, ref cur_proc)) = *g {
            if cur_cr3 == cr3_phys && Arc::ptr_eq(cur_proc, proc) {
                return;
            }
        }
        g.replace((cr3_phys, Arc::clone(proc)))
    };
    drop(prev);
}

/// Clears the per-CPU `#PF` active process cache slot. MUST be called outside
/// `GLOBAL_PREEMPT_SCHED.lock()`.
#[inline]
pub(crate) fn clear_cpu_active_proc(cpu_slot: usize) {
    if cpu_slot >= MAX_SMP_CPUS {
        return;
    }
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_TID[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_HAS_IO_DL[cpu_slot].store(false, Ordering::Release);
    let prev = PER_CPU_ACTIVE_PROC[cpu_slot].0.lock().take();
    drop(prev);
}

/// Returns the PID currently executing on the local CPU (`0` when idle, uncached, or after an
/// inline `CR3` switch that has not yet refreshed the per-CPU cache), verified against hardware `CR3`.
#[inline]
pub(crate) fn current_cpu_active_pid() -> u32 {
    let cur_cr3 = rxnu_hal::mm::active_cr3();
    if cur_cr3 == 0 {
        return 0;
    }
    let slot = current_cpu_slot();
    if slot < MAX_SMP_CPUS && PER_CPU_ACTIVE_PID_CR3[slot].load(Ordering::Acquire) == cur_cr3 {
        PER_CPU_ACTIVE_PID[slot].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Returns a cloned handle to the `BsdProcess` currently executing on the local CPU without
/// acquiring `GLOBAL_PREEMPT_SCHED.lock()`, strictly verifying `cached_cr3 == active_cr3()`.
#[inline]
pub(crate) fn lookup_current_cpu_active_proc() -> Option<Arc<BsdProcess>> {
    let cur_cr3 = rxnu_hal::mm::active_cr3();
    if cur_cr3 == 0 {
        return None;
    }
    lookup_cpu_active_proc_for_cr3(current_cpu_slot(), cur_cr3)
}

pub(crate) fn clear_all_cpu_active_procs() {
    for slot in 0..MAX_SMP_CPUS {
        clear_cpu_active_proc(slot);
    }
}

/// Lock-free (per-CPU local slot only) active-process lookup for `#PF` (`cr3_phys`).
#[inline]
pub(crate) fn lookup_cpu_active_proc_for_cr3(
    cpu_slot: usize,
    cr3_phys: u64,
) -> Option<Arc<BsdProcess>> {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return None;
    }
    let g = PER_CPU_ACTIVE_PROC[cpu_slot].0.lock();
    match g.as_ref() {
        Some((cached_cr3, proc)) if *cached_cr3 == cr3_phys => Some(Arc::clone(proc)),
        _ => None,
    }
}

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
        super::invalidate_cpu_syscall_exit_gen(cpu_slot);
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

/// Returns true if any online CPU other than `caller_cpu` is actively running a Ring 3 task
/// (including `fast_wq` direct handoffs whose `self.tasks[idx].state` may still be `ParkedWorkq`)
/// or has a pending per-CPU direct handoff.
#[inline]
pub fn has_other_active_cpu_or_handoff(caller_cpu: usize) -> bool {
    let online = online_cpu_mask();
    let handoff = DIRECT_HANDOFF_MASK.load(Ordering::Acquire);
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller_cpu || (online & (1u64 << slot)) == 0 {
            continue;
        }
        if (handoff & (1u64 << slot)) != 0
            || PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) != IDLE_TASK_IDX
        {
            return true;
        }
    }
    false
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

/// Returns how many other online CPUs (`slot != caller`) are currently idle (lock-free).
#[inline]
pub fn idle_other_cpu_count() -> usize {
    if !is_ap_preempt_session_active() {
        return 0;
    }
    let caller = current_cpu_slot();
    let online = online_cpu_mask();
    let mut idle = 0usize;
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller || (online & (1u64 << slot)) == 0 {
            continue;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX {
            idle += 1;
        }
    }
    idle
}

/// Wakes up to `ready_count` genuinely idle online CPUs via `Vector 0x44` (or lock-free atomic
/// arming for C0-polling CPUs), preferring warm polling CPUs before cold halted CPUs.
pub fn wake_idle_aps_for_ready_count(ready_count: usize) {
    if ready_count == 0 || !is_ap_preempt_session_active() {
        return;
    }
    let caller = current_cpu_slot();
    let online = online_cpu_mask();
    let mut target_mask = 0u64;
    let mut picked = 0usize;
    // Pass 1: wake awake (non-halted) idle CPUs first (~50 ns atomic store, zero IPI VMEXIT!).
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller || (online & (1u64 << slot)) == 0 {
            continue;
        }
        if picked >= ready_count {
            break;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX
            && !is_cpu_halted(slot)
        {
            target_mask |= 1u64 << slot;
            picked += 1;
        }
    }
    // Pass 2: if more CPUs are needed, wake cold halted CPUs via LAPIC IPI.
    if picked < ready_count {
        for slot in 0..MAX_SMP_CPUS {
            if slot == caller || (online & (1u64 << slot)) == 0 {
                continue;
            }
            if (target_mask & (1u64 << slot)) != 0 {
                continue;
            }
            if picked >= ready_count {
                break;
            }
            if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX {
                target_mask |= 1u64 << slot;
                picked += 1;
            }
        }
    }
    if target_mask != 0 {
        let _ = wake_aps_on_mask(target_mask);
    }
}

mod supervisor_p65;
pub(crate) use self::supervisor_p65::bsp_preempt_supervisor_loop;
