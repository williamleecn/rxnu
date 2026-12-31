#![forbid(unsafe_code)]

//! Stage M63 (`v11.3.0`) — Darwin Turnstile Transitive Priority-Inheritance Engine & Full `ulock`
//! Subsystem (`#515 __ulock_wait`, `#544 __ulock_wait2`, `#516 __ulock_wake`,
//! `xnu/bsd/kern/sys_ulock.c` & `xnu/osfmk/kern/turnstile.c`).
//!
//! Capabilities:
//! - Complete XNU `UL_COMPARE_AND_WAIT` (`1`), `UL_UNFAIR_LOCK` (`2`), `UL_COMPARE_AND_WAIT_SHARED` (`3`),
//!   `UL_UNFAIR_LOCK64_SHARED` (`4`), `UL_COMPARE_AND_WAIT64` (`5`), and `UL_COMPARE_AND_WAIT64_SHARED` (`6`).
//! - Physical-frame Turnstile keying (`(1 << 63) | phys_addr`) for shared opcodes (`3`, `4`, `6`) across
//!   isolated `CR3` processes, and `(pid << 48) | uaddr` for process-local opcodes (`1`, `2`, `5`).
//! - Cycle-safe (`<= TURNSTILE_MAX_HOP` hops) transitive Turnstile priority inheritance (`H -> M -> L`)
//!   with automatic priority demotion on `__ulock_wake`, timeout, or thread exit.
//! - `ULF_WAIT_ADAPTIVE_SPIN` bounded on-core owner adaptive spin before blocking.
//! - Priority-ordered single-thread wakeup (highest effective priority first, FIFO tie-break),
//!   `ULF_WAKE_ALL`, `ULF_WAKE_THREAD`, `ULF_DEADLINE`, and `ULF_NO_ERRNO`.


mod ulock_syscalls;

pub use self::ulock_syscalls::{
    handle_sys_bsdthread_ctl, handle_sys_getpriority, handle_sys_setpriority, resolve_ulock_key,
    ulock_turnstile_telemetry_summary,
};
pub(crate) use self::ulock_syscalls::{handle_ulock_wait, handle_ulock_wake};

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::sched::ulock_consts::*;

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

#[derive(Default)]
struct TurnstileEngine {
    threads: BTreeMap<u64, ThreadPriRecord>,
    turnstiles: BTreeMap<u64, TurnstileEntry>,
    /// Tracks only the small subset of TIDs currently carrying `turnstile_boost_prio > 0`,
    /// avoiding `O(total_threads)` `BTreeMap` scans on every `ulock` / `psynch` contention event.
    boosted_tids: Vec<u64>,
    turnstiles_created: u64,
    pi_promotions: u64,
    pi_transitive_hops: u64,
    pi_demotions: u64,
    prio_wakes: u64,
    max_boosted_prio: u8,
}

#[inline]
fn effective_of_threads(threads: &BTreeMap<u64, ThreadPriRecord>, tid: u64) -> u8 {
    threads
        .get(&tid)
        .map_or(BASEPRI_DEFAULT, ThreadPriRecord::effective_prio)
}

impl TurnstileEngine {
    #[inline]
    fn effective_of(&self, tid: u64) -> u8 {
        effective_of_threads(&self.threads, tid)
    }

    /// Cycle-safe fixed-point relaxation (`<= TURNSTILE_MAX_HOP`) recomputing transitive Turnstile boosts
    /// in `O(|turnstiles| + |boosted_tids|)` time with zero heap allocations when no turnstile has an
    /// owner or no thread carries a boost.
    fn recompute_inheritance(&mut self) {
        let has_owned = self
            .turnstiles
            .values()
            .any(|ts| ts.owner_tid.is_some() && !ts.waiters.is_empty());
        if !has_owned && self.boosted_tids.is_empty() {
            return;
        }

        let mut prev_boosts: Vec<(u64, u8)> = Vec::with_capacity(self.boosted_tids.len());
        for tid in self.boosted_tids.drain(..) {
            if let Some(rec) = self.threads.get_mut(&tid) {
                if rec.turnstile_boost_prio > 0 {
                    prev_boosts.push((tid, rec.turnstile_boost_prio));
                    rec.turnstile_boost_prio = 0;
                }
            }
        }

        let mut boost_changed = !prev_boosts.is_empty();
        if has_owned {
            let turnstiles = &self.turnstiles;
            let threads = &mut self.threads;
            let boosted_tids = &mut self.boosted_tids;
            for hop in 0..TURNSTILE_MAX_HOP {
                let mut changed = false;
                for ts in turnstiles.values() {
                    let Some(owner_tid) = ts.owner_tid else {
                        continue;
                    };
                    if ts.waiters.is_empty() {
                        continue;
                    }
                    let mut max_waiter = 0u8;
                    for &(wtid, _) in &ts.waiters {
                        let p = effective_of_threads(threads, wtid);
                        if p > max_waiter {
                            max_waiter = p;
                        }
                    }
                    let owner_cur_eff = effective_of_threads(threads, owner_tid);
                    if max_waiter > owner_cur_eff {
                        let rec = threads.entry(owner_tid).or_default();
                        if rec.turnstile_boost_prio == 0 {
                            boosted_tids.push(owner_tid);
                        }
                        rec.turnstile_boost_prio = rec.turnstile_boost_prio.max(max_waiter);
                        if max_waiter > self.max_boosted_prio {
                            self.max_boosted_prio = max_waiter;
                        }
                        if hop == 0 {
                            self.pi_promotions += 1;
                        } else {
                            self.pi_transitive_hops += 1;
                        }
                        boost_changed = true;
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
        }

        for (tid, old_boost) in prev_boosts {
            let new_boost = self
                .threads
                .get(&tid)
                .map_or(0, |r| r.turnstile_boost_prio);
            if new_boost < old_boost {
                self.pi_demotions += 1;
            }
        }
        if boost_changed {
            TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
        }
    }
}

static GLOBAL_TURNSTILE_ENGINE: IrqRwLock<TurnstileEngine> = IrqRwLock::new(TurnstileEngine {
    threads: BTreeMap::new(),
    turnstiles: BTreeMap::new(),
    boosted_tids: Vec::new(),
    turnstiles_created: 0,
    pi_promotions: 0,
    pi_transitive_hops: 0,
    pi_demotions: 0,
    prio_wakes: 0,
    max_boosted_prio: 0,
});

static ACTIVE_TURNSTILE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TURNSTILE_PRIO_GEN: AtomicU64 = AtomicU64::new(1);
static ULOCK_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_SPINS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_HITS: AtomicU64 = AtomicU64::new(0);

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
    GLOBAL_TURNSTILE_ENGINE.read().effective_of(tid)
}

pub fn thread_priority_snapshot(tid: u64) -> ThreadPriRecord {
    GLOBAL_TURNSTILE_ENGINE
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
    {
        let eng = GLOBAL_TURNSTILE_ENGINE.read();
        if let Some(rec) = eng.threads.get(&tid) {
            if rec.qos_tier == qos_tier && rec.base_prio == clamped && rec.nice == nice {
                return false;
            }
        }
    }
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let rec = eng.threads.entry(tid).or_default();
    if rec.qos_tier == qos_tier && rec.base_prio == clamped && rec.nice == nice {
        return false;
    }
    rec.qos_tier = qos_tier;
    rec.base_prio = clamped;
    rec.nice = nice;
    TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
    eng.recompute_inheritance();
    true
}

pub fn set_thread_qos_override_priority(tid: u64, override_prio: u8) {
    let _ = set_thread_qos_override_priority_if_changed(tid, override_prio);
}

pub(crate) fn set_thread_qos_override_priority_if_changed(tid: u64, override_prio: u8) -> bool {
    let clamped = override_prio.min(MAXPRI_USER);
    {
        let eng = GLOBAL_TURNSTILE_ENGINE.read();
        match eng.threads.get(&tid) {
            Some(rec) if rec.qos_override_prio == clamped => return false,
            None if clamped == 0 => return false,
            _ => {}
        }
    }
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let rec = eng.threads.entry(tid).or_default();
    if rec.qos_override_prio == clamped {
        return false;
    }
    rec.qos_override_prio = clamped;
    TURNSTILE_PRIO_GEN.fetch_add(1, Ordering::Release);
    eng.recompute_inheritance();
    true
}

pub fn register_turnstile_waiter(key: u64, waiter_tid: u64, owner_tid: Option<u64>) {
    register_turnstile_waiter_with_hint(key, waiter_tid, owner_tid, usize::MAX);
}

pub fn register_turnstile_waiter_with_hint(
    key: u64,
    waiter_tid: u64,
    owner_tid: Option<u64>,
    task_idx_hint: usize,
) {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    if !eng.turnstiles.contains_key(&key) {
        eng.turnstiles_created += 1;
    }
    let ts = eng.turnstiles.entry(key).or_default();
    if let Some(own) = owner_tid {
        if own != waiter_tid {
            ts.owner_tid = Some(own);
        }
    }
    if let Some(slot) = ts.waiters.iter_mut().find(|(w, _)| *w == waiter_tid) {
        slot.1 = task_idx_hint;
    } else {
        ts.waiters.push((waiter_tid, task_idx_hint));
    }
    eng.threads.entry(waiter_tid).or_default().blocked_on_key = Some(key);
    ACTIVE_TURNSTILE_COUNT.store(eng.turnstiles.len(), Ordering::Release);
    eng.recompute_inheritance();
}

#[inline]
pub fn has_turnstile_for_key(key: u64) -> bool {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    GLOBAL_TURNSTILE_ENGINE.read().turnstiles.contains_key(&key)
}

#[inline]
pub fn turnstile_waiter_count(key: u64) -> usize {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    GLOBAL_TURNSTILE_ENGINE
        .read()
        .turnstiles
        .get(&key)
        .map_or(0, |ts| ts.waiters.len())
}

/// Pops one (`!wake_all`) or all (`wake_all`) waiters from `key` in descending `effective_priority()` order
/// (FIFO tie-break), updates or clears Turnstile ownership, and recomputes transitive PI demotions.
pub fn pop_turnstile_waiters_priority_ordered(
    key: u64,
    wake_all: bool,
    target_tid: Option<u64>,
) -> Vec<u64> {
    pop_turnstile_waiters_with_hints(key, wake_all, target_tid)
        .into_iter()
        .map(|(tid, _)| tid)
        .collect()
}

pub fn pop_turnstile_waiters_with_hints(
    key: u64,
    wake_all: bool,
    target_tid: Option<u64>,
) -> Vec<(u64, usize)> {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    if !eng.turnstiles.contains_key(&key) {
        return Vec::new();
    }
    let mut selected: Vec<(u64, usize)> = Vec::new();

    if let Some(want_tid) = target_tid {
        if let Some(ts) = eng.turnstiles.get_mut(&key) {
            if let Some(pos) = ts.waiters.iter().position(|&(w, _)| w == want_tid) {
                let entry = ts.waiters.remove(pos);
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(want_tid)
                };
                selected.push(entry);
            }
        }
    } else if wake_all {
        if let Some(ts) = eng.turnstiles.get_mut(&key) {
            selected = ts.waiters.drain(..).collect();
            ts.owner_tid = None;
        }
        // Sort woken list highest-priority first so highest-priority threads enter runqueue first.
        selected.sort_by(|&(a, _), &(b, _)| eng.effective_of(b).cmp(&eng.effective_of(a)));
    } else {
        // Find highest effective-priority waiter (earliest index wins ties => strict FIFO within band!).
        let best_opt = eng.turnstiles.get(&key).and_then(|ts| {
            let mut best: Option<(usize, u64, usize, u8)> = None;
            for (idx, &(wtid, hint)) in ts.waiters.iter().enumerate() {
                let prio = eng.effective_of(wtid);
                if best.map_or(true, |(_, _, _, bprio)| prio > bprio) {
                    best = Some((idx, wtid, hint, prio));
                }
            }
            best
        });
        if let Some((pos, wtid, hint, _)) = best_opt {
            if let Some(ts) = eng.turnstiles.get_mut(&key) {
                ts.waiters.remove(pos);
                // Handoff Turnstile ownership to the highest-priority woken waiter if peers still wait!
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(wtid)
                };
            }
            selected.push((wtid, hint));
            eng.prio_wakes += 1;
        }
    }

    for &(wtid, _) in &selected {
        if let Some(r) = eng.threads.get_mut(&wtid) {
            if r.blocked_on_key == Some(key) {
                r.blocked_on_key = None;
            }
        }
    }
    if eng
        .turnstiles
        .get(&key)
        .is_some_and(|ts| ts.waiters.is_empty())
    {
        eng.turnstiles.remove(&key);
    }
    ACTIVE_TURNSTILE_COUNT.store(eng.turnstiles.len(), Ordering::Release);
    eng.recompute_inheritance();
    selected
}

/// Cleans up a thread from any Turnstile wait queue or ownership on timeout or thread exit.
pub fn detach_turnstile_thread(tid: u64, timed_out: bool) {
    if timed_out {
        ULOCK_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    if let Some(rec) = eng.threads.get_mut(&tid) {
        rec.blocked_on_key = None;
    }
    if !eng.turnstiles.is_empty() {
        eng.turnstiles.retain(|_, ts| {
            ts.waiters.retain(|&(w, _)| w != tid);
            if ts.owner_tid == Some(tid) {
                ts.owner_tid = None;
            }
            !ts.waiters.is_empty()
        });
        ACTIVE_TURNSTILE_COUNT.store(eng.turnstiles.len(), Ordering::Release);
    }
    eng.recompute_inheritance();
}

/// Reclaims Turnstile priority metadata for a reaped exited thread so `eng.threads` stays bounded.
pub fn remove_exited_turnstile_thread(tid: u64) {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let had_entry = eng.threads.remove(&tid).is_some();
    let had_boost = eng.boosted_tids.iter().any(|&t| t == tid);
    if had_boost {
        eng.boosted_tids.retain(|&t| t != tid);
    }
    let mut touched_ts = false;
    if !eng.turnstiles.is_empty() {
        eng.turnstiles.retain(|_, ts| {
            let before = ts.waiters.len();
            ts.waiters.retain(|&(w, _)| w != tid);
            if ts.waiters.len() != before {
                touched_ts = true;
            }
            if ts.owner_tid == Some(tid) {
                ts.owner_tid = None;
                touched_ts = true;
            }
            !ts.waiters.is_empty()
        });
        ACTIVE_TURNSTILE_COUNT.store(eng.turnstiles.len(), Ordering::Release);
    }
    if touched_ts || (had_entry && !eng.turnstiles.is_empty()) {
        eng.recompute_inheritance();
    }
}
