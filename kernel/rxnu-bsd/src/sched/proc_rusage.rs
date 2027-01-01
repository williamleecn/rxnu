#![forbid(unsafe_code)]

//! Per-PID accumulated CPU time (`user_ns`, `sys_ns`) and context switch (`nvcsw`, `nivcsw`)
//! accounting table shared between `sched/` and `syscall/rlimit_rusage_p66.rs` without touching
//! `proc/mod.rs`.
//!
//! Fast path uses a cache-line-padded 256-slot direct-mapped lock-free atomic table so steady-state
//! syscalls and context switches never acquire a global spinlock. Hash collisions fall back to a
//! 16-shard `IrqSpinLock<BTreeMap<u32, ProcCpuAccounting>>`.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;

const FAST_SLOTS: usize = 256;
const OVERFLOW_SHARDS: usize = 16;

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcCpuAccounting {
    pub user_ns: u64,
    pub sys_ns: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
}

#[repr(C, align(64))]
struct ProcCpuSlot {
    owner_pid: AtomicU32,
    user_ns: AtomicU64,
    sys_ns: AtomicU64,
    nvcsw: AtomicU64,
    nivcsw: AtomicU64,
}

impl ProcCpuSlot {
    const fn new() -> Self {
        Self {
            owner_pid: AtomicU32::new(0),
            user_ns: AtomicU64::new(0),
            sys_ns: AtomicU64::new(0),
            nvcsw: AtomicU64::new(0),
            nivcsw: AtomicU64::new(0),
        }
    }

    #[inline]
    fn try_claim(&self, pid: u32) -> bool {
        let cur = self.owner_pid.load(Ordering::Acquire);
        if cur == pid {
            return true;
        }
        if cur != 0 {
            return false;
        }
        match self
            .owner_pid
            .compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => true,
            Err(existing) => existing == pid,
        }
    }
}

const EMPTY_SLOT: ProcCpuSlot = ProcCpuSlot::new();
static FAST_TABLE: [ProcCpuSlot; FAST_SLOTS] = [EMPTY_SLOT; FAST_SLOTS];

const EMPTY_SHARD: IrqSpinLock<BTreeMap<u32, ProcCpuAccounting>> =
    IrqSpinLock::new(BTreeMap::new());
static OVERFLOW_SHARDS_TABLE: [IrqSpinLock<BTreeMap<u32, ProcCpuAccounting>>; OVERFLOW_SHARDS] =
    [EMPTY_SHARD; OVERFLOW_SHARDS];

#[inline]
const fn slot_index(pid: u32) -> usize {
    (pid.wrapping_mul(2_654_435_761) >> 24) as usize & (FAST_SLOTS - 1)
}

#[inline]
const fn shard_index(pid: u32) -> usize {
    (pid as usize) & (OVERFLOW_SHARDS - 1)
}

/// Accumulates Ring-3 user execution time (`delta_ns`) for `pid`.
#[inline]
pub fn record_proc_user_slice(pid: u32, delta_ns: u64) {
    if pid == 0 || delta_ns == 0 {
        return;
    }
    let slot = &FAST_TABLE[slot_index(pid)];
    if slot.try_claim(pid) {
        slot.user_ns.fetch_add(delta_ns, Ordering::Relaxed);
        return;
    }
    let mut g = OVERFLOW_SHARDS_TABLE[shard_index(pid)].lock();
    let e = g.entry(pid).or_default();
    e.user_ns = e.user_ns.saturating_add(delta_ns);
}

/// Accumulates kernel syscall execution time (`delta_ns`) for `pid`.
#[inline]
pub fn record_proc_sys_slice(pid: u32, delta_ns: u64) {
    if pid == 0 || delta_ns == 0 {
        return;
    }
    let slot = &FAST_TABLE[slot_index(pid)];
    if slot.try_claim(pid) {
        slot.sys_ns.fetch_add(delta_ns, Ordering::Relaxed);
        return;
    }
    let mut g = OVERFLOW_SHARDS_TABLE[shard_index(pid)].lock();
    let e = g.entry(pid).or_default();
    e.sys_ns = e.sys_ns.saturating_add(delta_ns);
}

/// Records a voluntary (`involuntary == false`) or involuntary (`involuntary == true`)
/// context switch for `pid`.
#[inline]
pub fn record_proc_ctx_switch(pid: u32, involuntary: bool) {
    if pid == 0 {
        return;
    }
    let slot = &FAST_TABLE[slot_index(pid)];
    if slot.try_claim(pid) {
        if involuntary {
            slot.nivcsw.fetch_add(1, Ordering::Relaxed);
        } else {
            slot.nvcsw.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    let mut g = OVERFLOW_SHARDS_TABLE[shard_index(pid)].lock();
    let e = g.entry(pid).or_default();
    if involuntary {
        e.nivcsw = e.nivcsw.saturating_add(1);
    } else {
        e.nvcsw = e.nvcsw.saturating_add(1);
    }
}

/// Returns `(user_ns, sys_ns, nvcsw, nivcsw)` for `pid` when real scheduler accounting exists.
#[inline]
pub fn get_proc_cpu_accounting(pid: u32) -> Option<(u64, u64, u64, u64)> {
    if pid == 0 {
        return None;
    }
    let slot = &FAST_TABLE[slot_index(pid)];
    if slot.owner_pid.load(Ordering::Acquire) == pid {
        let user_ns = slot.user_ns.load(Ordering::Relaxed);
        let sys_ns = slot.sys_ns.load(Ordering::Relaxed);
        let nvcsw = slot.nvcsw.load(Ordering::Relaxed);
        let nivcsw = slot.nivcsw.load(Ordering::Relaxed);
        if user_ns == 0 && sys_ns == 0 && nvcsw == 0 && nivcsw == 0 {
            return None;
        }
        return Some((user_ns, sys_ns, nvcsw, nivcsw));
    }
    let g = OVERFLOW_SHARDS_TABLE[shard_index(pid)].lock();
    let e = g.get(&pid)?;
    if e.user_ns == 0 && e.sys_ns == 0 && e.nvcsw == 0 && e.nivcsw == 0 {
        return None;
    }
    Some((e.user_ns, e.sys_ns, e.nvcsw, e.nivcsw))
}

/// Clears CPU accounting state for `pid` upon process reap so its fast slot can be reused.
#[allow(dead_code)]
pub fn clear_proc_cpu_accounting(pid: u32) {
    if pid == 0 {
        return;
    }
    let slot = &FAST_TABLE[slot_index(pid)];
    if slot.owner_pid.load(Ordering::Acquire) == pid {
        slot.user_ns.store(0, Ordering::Relaxed);
        slot.sys_ns.store(0, Ordering::Relaxed);
        slot.nvcsw.store(0, Ordering::Relaxed);
        slot.nivcsw.store(0, Ordering::Relaxed);
        let _ = slot
            .owner_pid
            .compare_exchange(pid, 0, Ordering::Release, Ordering::Relaxed);
    }
    OVERFLOW_SHARDS_TABLE[shard_index(pid)].lock().remove(&pid);
}
