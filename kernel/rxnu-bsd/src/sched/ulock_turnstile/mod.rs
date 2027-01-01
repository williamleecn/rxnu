#![forbid(unsafe_code)]

//! Stage M63 (`v11.3.0`) / Wave 5 Track 2 — 64-Shard Cache-Aligned Darwin Turnstile
//! Transitive Priority-Inheritance Engine & Full `ulock` Subsystem (`#515 __ulock_wait`,
//! `#544 __ulock_wait2`, `#516 __ulock_wake`, `xnu/bsd/kern/sys_ulock.c` &
//! `xnu/osfmk/kern/turnstile.c`).
//!
//! Capabilities:
//! - Complete XNU `UL_COMPARE_AND_WAIT` (`1`), `UL_UNFAIR_LOCK` (`2`), `UL_COMPARE_AND_WAIT_SHARED` (`3`),
//!   `UL_UNFAIR_LOCK64_SHARED` (`4`), `UL_COMPARE_AND_WAIT64` (`5`), and `UL_COMPARE_AND_WAIT64_SHARED` (`6`).
//! - 64 independent 64B-cache-aligned (`#[repr(align(64))]`) turnstile shards hashed by
//!   SplitMix64 on `(pid, canonical_uaddr)` keys, eliminating global lock contention and false sharing.
//! - Physical-frame Turnstile keying (`(1 << 63) | phys_addr`) for shared opcodes (`3`, `4`, `6`) across
//!   isolated `CR3` processes, and `(pid << 48) | uaddr` for process-local opcodes (`1`, `2`, `5`).
//! - Cycle-safe (`<= TURNSTILE_MAX_HOP` hops) cross-shard transitive Turnstile priority inheritance
//!   (`H -> M -> L`) acquiring at most one shard lock at a time, with automatic demotion on wake,
//!   timeout, or thread/process exit.

mod ulock_syscalls;
mod wait_wake_cleanup;

pub use self::wait_wake_cleanup::*;

pub use self::ulock_syscalls::{
    handle_sys_bsdthread_ctl, handle_sys_getpriority, handle_sys_setpriority, resolve_ulock_key,
    ulock_turnstile_telemetry_summary,
};
pub(crate) use self::ulock_syscalls::{handle_ulock_wait, handle_ulock_wake};

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::sched::ulock_consts::*;

/// Number of independent cache-line-aligned turnstile and thread-priority shards.
pub const ULOCK_SHARDS: usize = 64;

/// SplitMix64 hash mapping a canonical turnstile `key` to a shard in `0..ULOCK_SHARDS`.
#[inline]
pub fn ulock_shard_index(key: u64) -> usize {
    let mut x = key.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x = x ^ (x >> 31);
    (x as usize) & (ULOCK_SHARDS - 1)
}

/// SplitMix64 hash mapping `(pid, canonical_uaddr)` to a shard in `0..ULOCK_SHARDS`.
#[inline]
pub fn ulock_shard_index_for_pid_uaddr(pid: u32, canonical_uaddr: u64) -> usize {
    let key = ((pid as u64) << 48) | (canonical_uaddr & 0x0000_FFFF_FFFF_FFFF);
    ulock_shard_index(key)
}

#[inline]
fn tid_shard_index(tid: u64) -> usize {
    ulock_shard_index(tid)
}

#[derive(Debug, Clone, Copy)]
pub struct ThreadPriRecord {
    pub base_prio: u8,
    pub qos_tier: u8,
    pub qos_override_prio: u8,
    pub turnstile_boost_prio: u8,
    pub nice: i8,
    pub blocked_on_key: Option<u64>,
}

impl Default for ThreadPriRecord {
    fn default() -> Self {
        Self {
            base_prio: BASEPRI_DEFAULT,
            qos_tier: THREAD_QOS_LEGACY,
            qos_override_prio: 0,
            turnstile_boost_prio: 0,
            nice: 0,
            blocked_on_key: None,
        }
    }
}

impl ThreadPriRecord {
    #[inline]
    pub fn effective_prio(&self) -> u8 {
        self.base_prio
            .max(self.qos_override_prio)
            .max(self.turnstile_boost_prio)
    }
}

#[derive(Debug, Clone, Default)]
struct TurnstileEntry {
    owner_tid: Option<u64>,
    /// `(waiter_tid, task_idx_hint)` pairs in FIFO arrival order.
    waiters: Vec<(u64, usize)>,
}

struct TurnstileShardState {
    turnstiles: BTreeMap<u64, TurnstileEntry>,
    turnstiles_created: u64,
    prio_wakes: u64,
}

impl TurnstileShardState {
    const fn new() -> Self {
        Self {
            turnstiles: BTreeMap::new(),
            turnstiles_created: 0,
            prio_wakes: 0,
        }
    }
}

#[repr(align(64))]
struct TurnstileShard {
    engine: IrqRwLock<TurnstileShardState>,
}

impl TurnstileShard {
    const fn new() -> Self {
        Self {
            engine: IrqRwLock::new(TurnstileShardState::new()),
        }
    }
}

struct ThreadPriShardState {
    threads: BTreeMap<u64, ThreadPriRecord>,
    owned_keys: BTreeMap<u64, Vec<u64>>,
}

impl ThreadPriShardState {
    const fn new() -> Self {
        Self {
            threads: BTreeMap::new(),
            owned_keys: BTreeMap::new(),
        }
    }
}

#[repr(align(64))]
struct ThreadPriShard {
    engine: IrqRwLock<ThreadPriShardState>,
}

impl ThreadPriShard {
    const fn new() -> Self {
        Self {
            engine: IrqRwLock::new(ThreadPriShardState::new()),
        }
    }
}

static TURNSTILE_SHARDS: [TurnstileShard; ULOCK_SHARDS] =
    [const { TurnstileShard::new() }; ULOCK_SHARDS];
static THREAD_PRI_SHARDS: [ThreadPriShard; ULOCK_SHARDS] =
    [const { ThreadPriShard::new() }; ULOCK_SHARDS];

static ACTIVE_TURNSTILE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TURNSTILE_PRIO_GEN: AtomicU64 = AtomicU64::new(1);
static ULOCK_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_SPINS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_HITS: AtomicU64 = AtomicU64::new(0);
static PI_PROMOTIONS: AtomicU64 = AtomicU64::new(0);
static PI_TRANSITIVE_HOPS: AtomicU64 = AtomicU64::new(0);
static PI_DEMOTIONS: AtomicU64 = AtomicU64::new(0);
static MAX_BOOSTED_PRIO: AtomicU8 = AtomicU8::new(0);

#[inline]
fn add_owned_key(owner_tid: u64, key: u64) {
    let mut ts = THREAD_PRI_SHARDS[tid_shard_index(owner_tid)].engine.write();
    let keys = ts.owned_keys.entry(owner_tid).or_default();
    if !keys.contains(&key) {
        keys.push(key);
    }
}

#[inline]
fn remove_owned_key(owner_tid: u64, key: u64) {
    let mut ts = THREAD_PRI_SHARDS[tid_shard_index(owner_tid)].engine.write();
    let remove_entry = if let Some(keys) = ts.owned_keys.get_mut(&owner_tid) {
        keys.retain(|&k| k != key);
        keys.is_empty()
    } else {
        false
    };
    if remove_entry {
        ts.owned_keys.remove(&owner_tid);
    }
}

#[inline]
fn push_unique_tid(list: &mut Vec<u64>, tid: u64) {
    if !list.contains(&tid) {
        list.push(tid);
    }
}

/// Cycle-safe cross-shard transitive Turnstile priority-inheritance propagation
/// (`<= TURNSTILE_MAX_HOP`). Never holds more than one shard lock at a time.
fn recompute_owner_boost_chain(initial_seeds: Vec<u64>) {
    if initial_seeds.is_empty() {
        return;
    }
    let mut frontier: Vec<(u64, usize)> = Vec::with_capacity(initial_seeds.len());
    for tid in initial_seeds {
        if !frontier.iter().any(|&(t, _)| t == tid) {
            frontier.push((tid, 0));
        }
    }
    let mut head = 0usize;
    let mut boost_changed = false;

    while head < frontier.len() {
        let (owner_tid, hop) = frontier[head];
        head += 1;
        if hop >= TURNSTILE_MAX_HOP {
            continue;
        }

        let owned_keys: Vec<u64> = {
            let ts = THREAD_PRI_SHARDS[tid_shard_index(owner_tid)].engine.read();
            ts.owned_keys.get(&owner_tid).cloned().unwrap_or_default()
        };

        let mut max_waiter = 0u8;
        for key in owned_keys {
            let waiters: Vec<u64> = {
                let shard = TURNSTILE_SHARDS[ulock_shard_index(key)].engine.read();
                shard
                    .turnstiles
                    .get(&key)
                    .filter(|t| t.owner_tid == Some(owner_tid))
                    .map(|t| t.waiters.iter().map(|&(wtid, _)| wtid).collect())
                    .unwrap_or_default()
            };
            for wtid in waiters {
                let p = thread_effective_priority(wtid);
                if p > max_waiter {
                    max_waiter = p;
                }
            }
        }

        let (did_change, next_key) = {
            let mut ts = THREAD_PRI_SHARDS[tid_shard_index(owner_tid)].engine.write();
            let rec = ts.threads.entry(owner_tid).or_default();
            let floor = rec.base_prio.max(rec.qos_override_prio);
            let new_boost = if max_waiter > floor { max_waiter } else { 0 };
            let old_boost = rec.turnstile_boost_prio;
            let changed = new_boost != old_boost;
            if changed {
                rec.turnstile_boost_prio = new_boost;
                if new_boost > old_boost {
                    MAX_BOOSTED_PRIO.fetch_max(new_boost, Ordering::Relaxed);
                    if hop == 0 {
                        PI_PROMOTIONS.fetch_add(1, Ordering::Relaxed);
                    } else {
                        PI_TRANSITIVE_HOPS.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    PI_DEMOTIONS.fetch_add(1, Ordering::Relaxed);
                }
                boost_changed = true;
            }
            (changed, rec.blocked_on_key)
        };

        if did_change && hop + 1 < TURNSTILE_MAX_HOP {
            if let Some(parent_key) = next_key {
                let parent_owner = {
                    let shard = TURNSTILE_SHARDS[ulock_shard_index(parent_key)].engine.read();
                    shard.turnstiles.get(&parent_key).and_then(|t| t.owner_tid)
                };
                if let Some(p_own) = parent_owner {
                    if p_own != owner_tid && !frontier.iter().any(|&(t, _)| t == p_own) {
                        frontier.push((p_own, hop + 1));
                    }
                }
            }
        }
    }

    if boost_changed {
        TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
    }
}

fn propagate_priority_change_for_tid(tid: u64, blocked_on_key: Option<u64>, has_owned: bool) {
    let mut seeds = Vec::new();
    if has_owned {
        seeds.push(tid);
    }
    if let Some(key) = blocked_on_key {
        let owner_opt = {
            let shard = TURNSTILE_SHARDS[ulock_shard_index(key)].engine.read();
            shard.turnstiles.get(&key).and_then(|t| t.owner_tid)
        };
        if let Some(own) = owner_opt {
            if own != tid {
                push_unique_tid(&mut seeds, own);
            }
        }
    }
    recompute_owner_boost_chain(seeds);
}

#[inline]
pub(crate) fn turnstile_prio_gen() -> u64 {
    TURNSTILE_PRIO_GEN.load(Ordering::Acquire)
}

#[inline]
pub fn qos_tier_to_base_priority(qos: u8, rel_prio: i32) -> u8 {
    let top = match qos {
        THREAD_QOS_MAINTENANCE => MAXPRI_THROTTLE,
        THREAD_QOS_BACKGROUND => BASEPRI_BACKGROUND,
        THREAD_QOS_UTILITY => BASEPRI_UTILITY,
        THREAD_QOS_USER_INITIATED => BASEPRI_USER_INITIATED,
        THREAD_QOS_USER_INTERACTIVE => BASEPRI_USER_INTERACTIVE,
        _ => BASEPRI_DEFAULT,
    };
    let delta = rel_prio.clamp(-15, 16);
    (top as i32 + delta).clamp(1, MAXPRI_USER as i32) as u8
}

#[inline]
pub fn thread_effective_priority(tid: u64) -> u8 {
    THREAD_PRI_SHARDS[tid_shard_index(tid)]
        .engine
        .read()
        .threads
        .get(&tid)
        .map_or(BASEPRI_DEFAULT, ThreadPriRecord::effective_prio)
}

pub fn thread_priority_snapshot(tid: u64) -> ThreadPriRecord {
    THREAD_PRI_SHARDS[tid_shard_index(tid)]
        .engine
        .read()
        .threads
        .get(&tid)
        .copied()
        .unwrap_or_default()
}

pub fn set_thread_qos_and_base_priority(tid: u64, qos_tier: u8, base_prio: u8, nice: i8) {
    let _ = set_thread_qos_and_base_priority_if_changed(tid, qos_tier, base_prio, nice);
}

pub(crate) fn set_thread_qos_and_base_priority_if_changed(
    tid: u64,
    qos_tier: u8,
    base_prio: u8,
    nice: i8,
) -> bool {
    let clamped = base_prio.clamp(1, MAXPRI_USER);
    let idx = tid_shard_index(tid);
    {
        let ts = THREAD_PRI_SHARDS[idx].engine.read();
        if let Some(rec) = ts.threads.get(&tid) {
            if rec.qos_tier == qos_tier && rec.base_prio == clamped && rec.nice == nice {
                return false;
            }
        }
    }
    let (blocked_on_key, has_owned) = {
        let mut ts = THREAD_PRI_SHARDS[idx].engine.write();
        let rec = ts.threads.entry(tid).or_default();
        if rec.qos_tier == qos_tier && rec.base_prio == clamped && rec.nice == nice {
            return false;
        }
        rec.qos_tier = qos_tier;
        rec.base_prio = clamped;
        rec.nice = nice;
        let blocked = rec.blocked_on_key;
        let owned = ts.owned_keys.contains_key(&tid);
        (blocked, owned)
    };
    TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
    propagate_priority_change_for_tid(tid, blocked_on_key, has_owned);
    true
}

pub fn set_thread_qos_override_priority(tid: u64, override_prio: u8) {
    let _ = set_thread_qos_override_priority_if_changed(tid, override_prio);
}

pub(crate) fn set_thread_qos_override_priority_if_changed(tid: u64, override_prio: u8) -> bool {
    let clamped = override_prio.min(MAXPRI_USER);
    let idx = tid_shard_index(tid);
    {
        let ts = THREAD_PRI_SHARDS[idx].engine.read();
        match ts.threads.get(&tid) {
            Some(rec) if rec.qos_override_prio == clamped => return false,
            None if clamped == 0 => return false,
            _ => {}
        }
    }
    let (blocked_on_key, has_owned) = {
        let mut ts = THREAD_PRI_SHARDS[idx].engine.write();
        let rec = ts.threads.entry(tid).or_default();
        if rec.qos_override_prio == clamped {
            return false;
        }
        rec.qos_override_prio = clamped;
        let blocked = rec.blocked_on_key;
        let owned = ts.owned_keys.contains_key(&tid);
        (blocked, owned)
    };
    TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
    propagate_priority_change_for_tid(tid, blocked_on_key, has_owned);
    true
}
