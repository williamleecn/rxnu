#![forbid(unsafe_code)]

//! Per-CPU direct handoff mailbox (`processor->next_thread`) & deferred AP wakeup helpers.

use super::*;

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
            let mb_slot = &PER_CPU_DIRECT_HANDOFF[slot];
            let mut mb = mb_slot.inner.write();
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
                mb_slot.has_handoff.store(true, Ordering::Release);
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
                let mb_slot = &PER_CPU_DIRECT_HANDOFF[slot];
                let mut mb = mb_slot.inner.write();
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
                    mb_slot.has_handoff.store(true, Ordering::Release);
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
    let mb = PER_CPU_DIRECT_HANDOFF[cpu_slot].inner.read();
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
    if has_direct_handoff(cpu_slot)
        || is_cpu_ring3_work_armed(cpu_slot)
        || cpu_active_task_idx(cpu_slot) != IDLE_TASK_IDX
    {
        return false;
    }
    let mb = PER_CPU_DIRECT_HANDOFF[cpu_slot].inner.read();
    mb.is_none()
        && !is_cpu_ring3_work_armed(cpu_slot)
        && cpu_active_task_idx(cpu_slot) == IDLE_TASK_IDX
}

/// Atomically arms `PER_CPU_HALTED[0] = true` under BSP's mailbox lock, returning `false`
/// (and clearing `PER_CPU_HALTED[0]`) if any wake or direct handoff is already pending.
#[inline]
pub(crate) fn try_arm_bsp_halt() -> bool {
    let mb = PER_CPU_DIRECT_HANDOFF[0].inner.read();
    set_cpu_halted(0, true);
    if mb.is_some() || is_cpu_ring3_work_armed(0) || cpu_active_task_idx(0) != IDLE_TASK_IDX {
        set_cpu_halted(0, false);
        return false;
    }
    true
}

#[inline]
pub(crate) fn has_direct_handoff(cpu_slot: usize) -> bool {
    cpu_slot < MAX_SMP_CPUS && PER_CPU_DIRECT_HANDOFF[cpu_slot].has_handoff.load(Ordering::Acquire)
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
    let mb_slot = &PER_CPU_DIRECT_HANDOFF[cpu_slot];
    let mut g = mb_slot.inner.write();
    let item = g.take();
    mb_slot.has_handoff.store(false, Ordering::Release);
    DIRECT_HANDOFF_MASK.fetch_and(!(1u64 << cpu_slot), Ordering::Release);
    item
}

pub(crate) fn clear_all_direct_handoffs() {
    DIRECT_HANDOFF_MASK.store(0, Ordering::Release);
    for slot in 0..MAX_SMP_CPUS {
        let mb_slot = &PER_CPU_DIRECT_HANDOFF[slot];
        let prev = {
            let mut g = mb_slot.inner.write();
            let taken = g.take();
            mb_slot.has_handoff.store(false, Ordering::Release);
            taken
        };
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
        let drop_slot = &PER_CPU_DEFERRED_PROC_DROP[cpu];
        if drop_slot.has_pending.load(Ordering::Acquire) {
            let old = {
                let mut g = drop_slot.inner.write();
                let taken = g.take();
                drop_slot.has_pending.store(false, Ordering::Release);
                DEFERRED_PROC_DROP_MASK.fetch_and(!(1u64 << cpu), Ordering::AcqRel);
                taken
            };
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
