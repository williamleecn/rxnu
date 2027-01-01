#![forbid(unsafe_code)]

//! Per-PID accumulated CPU time (`user_ns`, `sys_ns`) and context switch (`nvcsw`, `nivcsw`)
//! accounting table shared between `sched/` and `syscall/rlimit_rusage_p66.rs` without touching
//! `proc/mod.rs`.
//!
//! Fast path uses a cache-line-padded 256-slot direct-mapped lock-free atomic table so steady-state
//! syscalls and context switches never acquire a global spinlock. Hash collisions fall back to a
//! 16-shard 64B-aligned `IrqRwLock<BTreeMap<u32, Arc<OverflowProcCpuAccounting>>>` with atomic
//! per-PID counters and zero-lock empty overflow fast-paths (`OVERFLOW_RUSAGE_COUNT` + per-shard
//! `count`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

const FAST_SLOTS: usize = 256;
const OVERFLOW_SHARDS: usize = 16;

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcCpuAccounting {
    pub user_ns: u64,
    pub sys_ns: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
}

struct OverflowProcCpuAccounting {
    user_ns: AtomicU64,
    sys_ns: AtomicU64,
    nvcsw: AtomicU64,
    nivcsw: AtomicU64,
}

impl OverflowProcCpuAccounting {
    #[inline]
    const fn new() -> Self {
        Self {
            user_ns: AtomicU64::new(0),
            sys_ns: AtomicU64::new(0),
            nvcsw: AtomicU64::new(0),
            nivcsw: AtomicU64::new(0),
        }
    }

    #[inline]
    fn load(&self) -> (u64, u64, u64, u64) {
        (
            self.user_ns.load(Ordering::Relaxed),
            self.sys_ns.load(Ordering::Relaxed),
            self.nvcsw.load(Ordering::Relaxed),
            self.nivcsw.load(Ordering::Relaxed),
        )
    }

    #[inline]
    fn add_saturating(counter: &AtomicU64, delta: u64) {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(delta);
            match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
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

#[repr(C, align(64))]
struct AlignedOverflowRusageShard {
    map: IrqRwLock<BTreeMap<u32, Arc<OverflowProcCpuAccounting>>>,
    count: AtomicUsize,
}

impl AlignedOverflowRusageShard {
    const fn new() -> Self {
        Self {
            map: IrqRwLock::new(BTreeMap::new()),
            count: AtomicUsize::new(0),
        }
    }
}

const EMPTY_SLOT: ProcCpuSlot = ProcCpuSlot::new();
static FAST_TABLE: [ProcCpuSlot; FAST_SLOTS] = [EMPTY_SLOT; FAST_SLOTS];

static OVERFLOW_RUSAGE_COUNT: AtomicUsize = AtomicUsize::new(0);
static OVERFLOW_SHARDS_TABLE: [AlignedOverflowRusageShard; OVERFLOW_SHARDS] =
    [const { AlignedOverflowRusageShard::new() }; OVERFLOW_SHARDS];

#[inline]
const fn slot_index(pid: u32) -> usize {
    (pid.wrapping_mul(2_654_435_761) >> 24) as usize & (FAST_SLOTS - 1)
}

#[inline]
const fn shard_index(pid: u32) -> usize {
    (pid as usize) & (OVERFLOW_SHARDS - 1)
}

#[inline]
fn with_overflow_entry(pid: u32, f: impl FnOnce(&OverflowProcCpuAccounting)) {
    let shard = &OVERFLOW_SHARDS_TABLE[shard_index(pid)];
    if shard.count.load(Ordering::Acquire) != 0 {
        let g = shard.map.read();
        if let Some(entry) = g.get(&pid) {
            f(entry);
            return;
        }
    }
    let mut g = shard.map.write();
    let entry = g.entry(pid).or_insert_with(|| {
        shard.count.fetch_add(1, Ordering::Release);
        OVERFLOW_RUSAGE_COUNT.fetch_add(1, Ordering::Release);
        Arc::new(OverflowProcCpuAccounting::new())
    });
    f(entry);
}

/// Returns the total number of live PID entries stored across all overflow rusage shards.
#[inline]
pub fn overflow_rusage_count() -> usize {
    OVERFLOW_RUSAGE_COUNT.load(Ordering::Acquire)
}

/// Returns the compile-time alignment (bytes) of each overflow rusage shard.
#[inline]
pub const fn overflow_rusage_shard_align() -> usize {
    core::mem::align_of::<AlignedOverflowRusageShard>()
}

/// Returns the compile-time size (bytes) of each overflow rusage shard.
#[inline]
pub const fn overflow_rusage_shard_size() -> usize {
    core::mem::size_of::<AlignedOverflowRusageShard>()
}

/// Returns the runtime address of overflow rusage shard `idx % OVERFLOW_SHARDS` (for alignment checks).
#[inline]
pub fn overflow_rusage_shard_addr(idx: usize) -> usize {
    (&OVERFLOW_SHARDS_TABLE[idx & (OVERFLOW_SHARDS - 1)] as *const AlignedOverflowRusageShard)
        as usize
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
    with_overflow_entry(pid, |e| {
        OverflowProcCpuAccounting::add_saturating(&e.user_ns, delta_ns);
    });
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
    with_overflow_entry(pid, |e| {
        OverflowProcCpuAccounting::add_saturating(&e.sys_ns, delta_ns);
    });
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
    with_overflow_entry(pid, |e| {
        if involuntary {
            OverflowProcCpuAccounting::add_saturating(&e.nivcsw, 1);
        } else {
            OverflowProcCpuAccounting::add_saturating(&e.nvcsw, 1);
        }
    });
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
    if OVERFLOW_RUSAGE_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let shard = &OVERFLOW_SHARDS_TABLE[shard_index(pid)];
    if shard.count.load(Ordering::Acquire) == 0 {
        return None;
    }
    let g = shard.map.read();
    let e = g.get(&pid)?;
    let (user_ns, sys_ns, nvcsw, nivcsw) = e.load();
    if user_ns == 0 && sys_ns == 0 && nvcsw == 0 && nivcsw == 0 {
        return None;
    }
    Some((user_ns, sys_ns, nvcsw, nivcsw))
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
    if OVERFLOW_RUSAGE_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let shard = &OVERFLOW_SHARDS_TABLE[shard_index(pid)];
    if shard.count.load(Ordering::Acquire) == 0 {
        return;
    }
    if shard.map.write().remove(&pid).is_some() {
        shard.count.fetch_sub(1, Ordering::Release);
        OVERFLOW_RUSAGE_COUNT.fetch_sub(1, Ordering::Release);
    }
}
