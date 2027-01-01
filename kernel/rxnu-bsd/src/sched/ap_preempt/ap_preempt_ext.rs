#![forbid(unsafe_code)]

//! Per-CPU active exec/process/router caches, index remapping, sibling drain, and idle AP wakeups.

use super::*;

pub(crate) fn set_all_cpu_syscall_routers(router: &Arc<XnuSyscallRouter>) {
    for slot in 0..MAX_SMP_CPUS {
        let entry = &PER_CPU_SYSCALL_ROUTER[slot];
        let mut g = entry.inner.write();
        *g = Some(Arc::clone(router));
        entry.is_set.store(true, Ordering::Release);
    }
}

pub(crate) fn clear_all_cpu_syscall_routers() {
    for slot in 0..MAX_SMP_CPUS {
        let entry = &PER_CPU_SYSCALL_ROUTER[slot];
        let prev = {
            let mut g = entry.inner.write();
            let taken = g.take();
            entry.is_set.store(false, Ordering::Release);
            taken
        };
        drop(prev);
    }
}

/// Returns the `(align_of)` tuple of `(AlignedProcSlot, AlignedRouterSlot,
/// AlignedDeferredDropSlot, AlignedHandoffSlot)`.
#[inline]
pub fn ap_preempt_slot_alignments() -> (usize, usize, usize, usize) {
    (
        core::mem::align_of::<AlignedProcSlot>(),
        core::mem::align_of::<AlignedRouterSlot>(),
        core::mem::align_of::<AlignedDeferredDropSlot>(),
        core::mem::align_of::<AlignedHandoffSlot>(),
    )
}

/// Returns the `(size_of)` tuple of `(AlignedProcSlot, AlignedRouterSlot,
/// AlignedDeferredDropSlot, AlignedHandoffSlot)`.
#[inline]
pub fn ap_preempt_slot_sizes() -> (usize, usize, usize, usize) {
    (
        core::mem::size_of::<AlignedProcSlot>(),
        core::mem::size_of::<AlignedRouterSlot>(),
        core::mem::size_of::<AlignedDeferredDropSlot>(),
        core::mem::size_of::<AlignedHandoffSlot>(),
    )
}

/// Returns the active PID cached on `cpu` in 0 lock acquisitions (`0` if idle or out of range).
#[inline]
pub fn ap_preempt_cpu_active_pid_lockfree(cpu: usize) -> u32 {
    if cpu < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_PROC[cpu].active_pid.load(Ordering::Acquire)
    } else {
        0
    }
}

/// Returns `true` if `PER_CPU_DEFERRED_PROC_DROP[cpu]` holds a pending deferred drop
/// (0 lock acquisitions).
#[inline]
pub fn ap_preempt_has_deferred_drop_lockfree(cpu: usize) -> bool {
    cpu < MAX_SMP_CPUS && PER_CPU_DEFERRED_PROC_DROP[cpu].has_pending.load(Ordering::Acquire)
}

/// Returns `true` if `PER_CPU_DIRECT_HANDOFF[cpu]` holds a pending direct handoff
/// (0 lock acquisitions).
#[inline]
pub fn ap_preempt_has_handoff_lockfree(cpu: usize) -> bool {
    cpu < MAX_SMP_CPUS && PER_CPU_DIRECT_HANDOFF[cpu].has_handoff.load(Ordering::Acquire)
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
    set_cpu_active_proc_deferred_inner(cpu_slot, cr3_phys, Some(tid), proc);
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
    set_cpu_active_proc_inner(cpu_slot, cr3_phys, Some(tid), proc);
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
    let proc_slot = &PER_CPU_ACTIVE_PROC[cpu];
    let tid = proc_slot.active_tid.load(Ordering::Acquire);
    if tid == 0 || proc_slot.active_pid.load(Ordering::Acquire) == 0 {
        return None;
    }
    let cur_cr3 = rxnu_hal::mm::active_cr3();
    if cur_cr3 == 0 || PER_CPU_ACTIVE_PID_CR3[cpu].load(Ordering::Acquire) != cur_cr3 {
        return None;
    }
    let router_slot = &PER_CPU_SYSCALL_ROUTER[cpu];
    if !router_slot.is_set.load(Ordering::Acquire) {
        return None;
    }
    let proc = {
        let g = proc_slot.inner.read();
        match g.as_ref() {
            Some((cached_cr3, p)) if *cached_cr3 == cur_cr3 && !p.is_exiting() => Arc::clone(p),
            _ => return None,
        }
    };
    let router = {
        let g = router_slot.inner.read();
        Arc::clone(g.as_ref()?)
    };
    Some((router, proc, tid, exit_gen))
}

#[inline]
fn set_cpu_active_proc_deferred_inner(
    cpu_slot: usize,
    cr3_phys: u64,
    tid: Option<u64>,
    proc: &Arc<BsdProcess>,
) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    let slot = &PER_CPU_ACTIVE_PROC[cpu_slot];
    if PER_CPU_ACTIVE_PID_CR3[cpu_slot].load(Ordering::Relaxed) == cr3_phys
        && slot.active_pid.load(Ordering::Relaxed) == proc.pid
        && tid.is_none_or(|t| slot.active_tid.load(Ordering::Relaxed) == t)
    {
        return;
    }
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(proc.pid, Ordering::Release);
    let prev = {
        let mut g = slot.inner.write();
        if let Some(t) = tid {
            slot.active_tid.store(t, Ordering::Release);
        }
        slot.active_pid.store(proc.pid, Ordering::Release);
        if let Some((cur_cr3, ref cur_proc)) = *g {
            if cur_cr3 == cr3_phys && Arc::ptr_eq(cur_proc, proc) {
                PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
                return;
            }
        }
        let replaced = g.replace((cr3_phys, Arc::clone(proc)));
        PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
        replaced
    };
    if let Some((_, old_proc)) = prev {
        if Arc::strong_count(&old_proc) > 1 {
            drop(old_proc);
        } else {
            let drop_slot = &PER_CPU_DEFERRED_PROC_DROP[cpu_slot];
            let displaced = {
                let mut g = drop_slot.inner.write();
                let d = g.replace(old_proc);
                drop_slot.has_pending.store(true, Ordering::Release);
                DEFERRED_PROC_DROP_MASK.fetch_or(1u64 << cpu_slot, Ordering::Release);
                d
            };
            drop(displaced);
        }
    }
}

#[inline]
fn set_cpu_active_proc_inner(
    cpu_slot: usize,
    cr3_phys: u64,
    tid: Option<u64>,
    proc: &Arc<BsdProcess>,
) {
    if cpu_slot >= MAX_SMP_CPUS || cr3_phys == 0 {
        return;
    }
    let slot = &PER_CPU_ACTIVE_PROC[cpu_slot];
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(proc.pid, Ordering::Release);
    let prev = {
        let mut g = slot.inner.write();
        if let Some(t) = tid {
            slot.active_tid.store(t, Ordering::Release);
        }
        slot.active_pid.store(proc.pid, Ordering::Release);
        if let Some((cur_cr3, ref cur_proc)) = *g {
            if cur_cr3 == cr3_phys && Arc::ptr_eq(cur_proc, proc) {
                PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
                return;
            }
        }
        let replaced = g.replace((cr3_phys, Arc::clone(proc)));
        PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(cr3_phys, Ordering::Release);
        replaced
    };
    drop(prev);
}

/// Caches `(cr3_phys, proc)` on `cpu_slot` so `#PF` resolves without acquiring
/// `GLOBAL_PREEMPT_SCHED`. MUST be called outside `GLOBAL_PREEMPT_SCHED.lock()`.
#[inline]
pub(crate) fn set_cpu_active_proc(cpu_slot: usize, cr3_phys: u64, proc: &Arc<BsdProcess>) {
    set_cpu_active_proc_inner(cpu_slot, cr3_phys, None, proc);
}

/// Clears the per-CPU `#PF` active process cache slot. MUST be called outside
/// `GLOBAL_PREEMPT_SCHED.lock()`.
#[inline]
pub(crate) fn clear_cpu_active_proc(cpu_slot: usize) {
    if cpu_slot >= MAX_SMP_CPUS {
        return;
    }
    let slot = &PER_CPU_ACTIVE_PROC[cpu_slot];
    PER_CPU_ACTIVE_PID_CR3[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_PID[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_TID[cpu_slot].store(0, Ordering::Release);
    PER_CPU_ACTIVE_HAS_IO_DL[cpu_slot].store(false, Ordering::Release);
    let prev = {
        let mut g = slot.inner.write();
        let taken = g.take();
        slot.active_tid.store(0, Ordering::Release);
        slot.active_pid.store(0, Ordering::Release);
        taken
    };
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
        PER_CPU_ACTIVE_PROC[slot].active_pid.load(Ordering::Acquire)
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
    let slot = &PER_CPU_ACTIVE_PROC[cpu_slot];
    if slot.active_pid.load(Ordering::Acquire) == 0 {
        return None;
    }
    let g = slot.inner.read();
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
