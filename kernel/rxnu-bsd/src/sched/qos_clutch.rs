#![forbid(unsafe_code)]

//! Stage M64 (`v11.4.0`), Wave 13 (`M244`), Wave 15 (`Phase LI`, `M254`, `v50.0.0`) & Wave 6
//! Track 3 — 16-Shard 64B-Aligned Darwin 25 Clutch / QoS 6-Band Multi-Core Preemptive CPU
//! Scheduler (`xnu/osfmk/kern/sched_clutch.c` & `xnu/osfmk/kern/thread_policy.c`).
//!
//! Unifies:
//! - 16 independent 64B-cache-aligned (`#[repr(align(64))]`) `IrqRwLock` shards hashed by
//!   SplitMix64 on thread ID / PID, strictly holding at most one shard lock at a time.
//! - Lock-free `AtomicU64` / `AtomicUsize` global telemetry counters (dispatches, per-band
//!   dispatches, affinity hits, quantum continuations/decays, wakeup boosts, aging promotions,
//!   interactivity updates, EDF/realtime selections, and active tracked threads).
//! - 6 Darwin QoS Clutch Buckets (`MAINTENANCE`, `BACKGROUND`, `UTILITY`, `LEGACY/DEFAULT`,
//!   `USER_INITIATED`, `USER_INTERACTIVE`) + Stage M63 Turnstile Priority-Inheritance boosts.
//! - Dual-vCPU `WindowServer` (`+22` up to `56`), Foreground Aqua Utility (`+18` up to `52`),
//!   Interactive Console (`/dev/console`) & PTY (`Terminal.app` `ttys`) foreground Clutch QoS boosts.
//! - Background / Occluded Aging Cap (`CLUTCH_BG_AGING_CAP = 12` when `prio_bias <= -8`) while
//!   preserving full `+28` anti-starvation aging for unbiased/foreground peers.
//! - Last-CPU & `THREAD_AFFINITY_POLICY` L2 Cache-Affinity placement (`affinity_hits`).
//! - Per-Tier Quantum Continuation (`1..8` ticks) & CPU-Hog Priority Decay (`quantum_decays`).
//! - Interactive Sleep / I/O / Lock Wakeup Boost (`+4` transient priority, `wakeup_boosts`).
//! - Authoritative Mach `MIG 3616`/`3617`/`3618`/`3624` (`thread_policy_set` / `thread_policy_get`)
//!   and `sysctl kern.sched_qos_summary` (`[1, 145]`).

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::sched::qos_clutch_consts::*;
use crate::sched::ulock_consts::*;
use crate::sched::ulock_turnstile::{
    thread_priority_snapshot, ThreadPriRecord,
};

/// Number of independent 64B-cache-aligned Clutch scheduler shards (`2^4`).
pub const CLUTCH_SHARDS: usize = 16;

/// SplitMix64 finalizer mapping a thread-group / thread ID / PID key into a well-mixed `u64`.
#[inline]
pub const fn clutch_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Maps a thread ID / thread-group ID / PID key to a shard index in `0..CLUTCH_SHARDS`.
#[inline]
pub const fn clutch_shard_index(key: u64) -> usize {
    (clutch_splitmix64(key) as usize) & (CLUTCH_SHARDS - 1)
}

/// Returns the compile-time alignment in bytes of a single Clutch shard (64 bytes).
#[inline]
pub const fn clutch_shard_align_bytes() -> usize {
    core::mem::align_of::<ClutchShard>()
}

/// Returns the compile-time size in bytes of a single Clutch shard (multiple of 64 bytes).
#[inline]
pub const fn clutch_shard_size_bytes() -> usize {
    core::mem::size_of::<ClutchShard>()
}

#[derive(Debug, Clone, Copy)]
pub struct ClutchThreadMeta {
    pub affinity_tag: u32,
    pub tier_importance: i8,
    pub precedence_offset: i8,
    pub realtime_constraint: bool,
    pub last_cpu: Option<u8>,
    pub quantum_remaining: u8,
    pub cpu_decay: u8,
    pub wakeup_boost: u8,
    pub wait_skips: u16,
    pub aging_boost: u8,
    pub dispatches: u64,
}

impl Default for ClutchThreadMeta {
    fn default() -> Self {
        Self {
            affinity_tag: 0,
            tier_importance: 0,
            precedence_offset: 0,
            realtime_constraint: false,
            last_cpu: None,
            quantum_remaining: CLUTCH_BAND_QUANTUM_TICKS[CLUTCH_BAND_LEGACY],
            cpu_decay: 0,
            wakeup_boost: 0,
            wait_skips: 0,
            aging_boost: 0,
            dispatches: 0,
        }
    }
}

struct ClutchShardState {
    threads: BTreeMap<u64, ClutchThreadMeta>,
}

impl ClutchShardState {
    const fn new() -> Self {
        Self {
            threads: BTreeMap::new(),
        }
    }
}

#[repr(align(64))]
struct ClutchShard {
    engine: IrqRwLock<ClutchShardState>,
}

impl ClutchShard {
    const fn new() -> Self {
        Self {
            engine: IrqRwLock::new(ClutchShardState::new()),
        }
    }
}

static CLUTCH_SHARD_TABLE: [ClutchShard; CLUTCH_SHARDS] =
    [const { ClutchShard::new() }; CLUTCH_SHARDS];

pub(crate) static CLUTCH_ANY_AFFINITY_TAG: AtomicBool = AtomicBool::new(false);
pub(crate) static CLUTCH_POLICY_GEN: AtomicU64 = AtomicU64::new(1);
pub(crate) static CLUTCH_TOTAL_DISPATCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_BAND_DISPATCHES: [AtomicU64; CLUTCH_BAND_COUNT] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
pub(crate) static CLUTCH_AFFINITY_HITS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_QUANTUM_CONTS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_QUANTUM_DECAYS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_WAKEUP_BOOSTS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_AGING_PROMOS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_INTERACTIVITY_UPDATES: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_EDF_SELECTIONS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CLUTCH_ACTIVE_THREADS: AtomicUsize = AtomicUsize::new(0);


#[inline]
pub(crate) fn clutch_policy_gen() -> u64 {
    CLUTCH_POLICY_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn record_inline_clutch_dispatch(band: usize, affinity_hit: bool) {
    CLUTCH_TOTAL_DISPATCHES.fetch_add(1, Ordering::Relaxed);
    if band < CLUTCH_BAND_COUNT {
        CLUTCH_BAND_DISPATCHES[band].fetch_add(1, Ordering::Relaxed);
    }
    if affinity_hit {
        CLUTCH_AFFINITY_HITS.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) fn record_inline_aging_promotion() {
    CLUTCH_AGING_PROMOS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn compute_dynamic_priority_from_cached(
    qos_tier: u8,
    eff_prio: u8,
    realtime_constraint: bool,
    precedence_offset: i8,
    cpu_decay: u8,
    wakeup_boost: u8,
    aging_boost: u8,
    prio_bias: i8,
) -> (u8, usize) {
    let raw_base = if realtime_constraint {
        MAXPRI_USER as i32
    } else if prio_bias > 0 {
        let cap = if prio_bias >= CLUTCH_WINDOWSERVER_COMPOSITOR_BOOST {
            CLUTCH_GUI_SERVER_MAX_BASE_PRIO
        } else {
            CLUTCH_CONSOLE_MAX_BASE_PRIO
        };
        let boosted = (eff_prio as i32) + (prio_bias as i32);
        boosted.min(cap).max(eff_prio as i32)
    } else {
        ((eff_prio as i32) + (prio_bias as i32)).clamp(1, MAXPRI_USER as i32)
    };
    let base_eff = raw_base.clamp(1, MAXPRI_USER as i32) as u8;
    let band = qos_tier_to_clutch_band(qos_tier, base_eff);
    let eff_aging = if prio_bias <= CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY {
        (aging_boost as i32).min(CLUTCH_BG_AGING_CAP)
    } else {
        aging_boost as i32
    };
    let raw = (base_eff as i32)
        + (precedence_offset as i32)
        - (cpu_decay as i32)
        + (wakeup_boost as i32)
        + eff_aging;
    (raw.clamp(1, MAXPRI_USER as i32) as u8, band)
}

#[inline]
pub fn qos_tier_to_clutch_band(qos_tier: u8, effective_prio: u8) -> usize {
    if effective_prio >= BASEPRI_USER_INTERACTIVE || qos_tier == THREAD_QOS_USER_INTERACTIVE {
        CLUTCH_BAND_UI
    } else if effective_prio >= BASEPRI_USER_INITIATED || qos_tier == THREAD_QOS_USER_INITIATED {
        CLUTCH_BAND_UINIT
    } else {
        match qos_tier {
            THREAD_QOS_MAINTENANCE => CLUTCH_BAND_MAINT,
            THREAD_QOS_BACKGROUND => CLUTCH_BAND_BG,
            THREAD_QOS_UTILITY => CLUTCH_BAND_UTIL,
            _ => {
                if effective_prio <= MAXPRI_THROTTLE {
                    CLUTCH_BAND_MAINT
                } else if effective_prio <= BASEPRI_BACKGROUND {
                    CLUTCH_BAND_BG
                } else if effective_prio <= BASEPRI_UTILITY {
                    CLUTCH_BAND_UTIL
                } else {
                    CLUTCH_BAND_LEGACY
                }
            }
        }
    }
}

#[inline]
fn compute_dynamic_priority_from_snap(
    snap: &ThreadPriRecord,
    meta: &ClutchThreadMeta,
    prio_bias: i8,
) -> (u8, usize) {
    let raw_base = if meta.realtime_constraint {
        MAXPRI_USER as i32
    } else if prio_bias > 0 {
        let cap = if prio_bias >= CLUTCH_WINDOWSERVER_COMPOSITOR_BOOST {
            CLUTCH_GUI_SERVER_MAX_BASE_PRIO
        } else {
            CLUTCH_CONSOLE_MAX_BASE_PRIO
        };
        let boosted = (snap.effective_prio() as i32) + (prio_bias as i32);
        boosted.min(cap).max(snap.effective_prio() as i32)
    } else {
        ((snap.effective_prio() as i32) + (prio_bias as i32)).clamp(1, MAXPRI_USER as i32)
    };
    let base_eff = raw_base.clamp(1, MAXPRI_USER as i32) as u8;
    let band = qos_tier_to_clutch_band(snap.qos_tier, base_eff);
    let eff_aging = if prio_bias <= CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY {
        (meta.aging_boost as i32).min(CLUTCH_BG_AGING_CAP)
    } else {
        meta.aging_boost as i32
    };
    let raw = (base_eff as i32)
        + (meta.precedence_offset as i32)
        - (meta.cpu_decay as i32)
        + (meta.wakeup_boost as i32)
        + eff_aging;
    (raw.clamp(1, MAXPRI_USER as i32) as u8, band)
}

#[inline]
fn shard_for(tid: u64) -> &'static ClutchShard {
    &CLUTCH_SHARD_TABLE[clutch_shard_index(tid)]
}

#[inline]
fn get_or_insert_meta<'a>(
    threads: &'a mut BTreeMap<u64, ClutchThreadMeta>,
    tid: u64,
) -> (&'a mut ClutchThreadMeta, bool) {
    use alloc::collections::btree_map::Entry;
    match threads.entry(tid) {
        Entry::Occupied(e) => (e.into_mut(), false),
        Entry::Vacant(e) => (e.insert(ClutchThreadMeta::default()), true),
    }
}

/// Returns `(dynamic_priority, clutch_band, has_cpu_affinity)` for `(tid)` on `target_cpu` with an
/// optional process-role `prio_bias` (e.g. `WindowServer`, foreground Aqua utility, console/PTY, or occluded demotion).
pub fn evaluate_thread_clutch_score_with_bias(
    tid: u64,
    target_cpu: usize,
    online_cpus: usize,
    prio_bias: i8,
) -> (u8, usize, bool) {
    let meta = {
        let eng = shard_for(tid).engine.read();
        eng.threads.get(&tid).copied().unwrap_or_default()
    };
    let snap = thread_priority_snapshot(tid);
    let (dyn_prio, band) = compute_dynamic_priority_from_snap(&snap, &meta, prio_bias);
    let cpus = online_cpus.max(1);
    let tag_match = meta.affinity_tag != 0 && ((meta.affinity_tag as usize) % cpus) == target_cpu;
    let last_match = meta.last_cpu == Some(target_cpu as u8);
    (dyn_prio, band, tag_match || last_match)
}

/// Returns `(dynamic_priority, clutch_band, has_cpu_affinity)` for `(tid)` on `target_cpu`.
#[inline]
pub fn evaluate_thread_clutch_score(
    tid: u64,
    target_cpu: usize,
    online_cpus: usize,
) -> (u8, usize, bool) {
    evaluate_thread_clutch_score_with_bias(tid, target_cpu, online_cpus, 0)
}

/// Preferred home CPU for `tid`, honoring `THREAD_AFFINITY_POLICY` tag or `last_cpu` cache warmth.
pub fn preferred_cpu_for_thread(tid: u64, fallback_cpu: usize, online_cpus: usize) -> usize {
    let cpus = online_cpus.max(1);
    if !CLUTCH_ANY_AFFINITY_TAG.load(Ordering::Acquire) {
        return fallback_cpu % cpus;
    }
    let eng = shard_for(tid).engine.read();
    if let Some(meta) = eng.threads.get(&tid) {
        if meta.affinity_tag != 0 {
            return (meta.affinity_tag as usize) % cpus;
        }
    }
    fallback_cpu % cpus
}

/// Records dispatch of `selected_tid` on `cpu`, consuming transient wakeup/aging boosts, reloading
/// quantum if needed, and aging all `skipped_ready_tids` one shard at a time to guarantee zero
/// lower-band starvation without ever holding multiple shard locks simultaneously.
pub fn commit_clutch_dispatch_with_bias(
    selected_tid: u64,
    cpu: usize,
    online_cpus: usize,
    prio_bias: i8,
    skipped_ready_tids: &[u64],
) {
    let cpus = online_cpus.max(1);
    let snap = thread_priority_snapshot(selected_tid);

    let (band, affiliate_hit, is_rt, inserted) = {
        let mut eng = shard_for(selected_tid).engine.write();
        let (m, is_new) = get_or_insert_meta(&mut eng.threads, selected_tid);
        let hit = m.last_cpu == Some(cpu as u8)
            || (m.affinity_tag != 0 && ((m.affinity_tag as usize) % cpus) == cpu);
        let (_, band) = compute_dynamic_priority_from_snap(&snap, m, prio_bias);
        if m.quantum_remaining == 0 {
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
        }
        m.last_cpu = Some(cpu as u8);
        m.wakeup_boost = 0;
        m.wait_skips = 0;
        m.aging_boost = 0;
        m.dispatches += 1;
        (band, hit, m.realtime_constraint, is_new)
    };

    if inserted {
        CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
    }
    CLUTCH_BAND_DISPATCHES[band].fetch_add(1, Ordering::Relaxed);
    CLUTCH_TOTAL_DISPATCHES.fetch_add(1, Ordering::Relaxed);
    if affiliate_hit {
        CLUTCH_AFFINITY_HITS.fetch_add(1, Ordering::Relaxed);
    }
    if is_rt {
        CLUTCH_EDF_SELECTIONS.fetch_add(1, Ordering::Relaxed);
    }

    for &skip_tid in skipped_ready_tids {
        if skip_tid == selected_tid {
            continue;
        }
        let (promoted, skip_inserted) = {
            let mut eng = shard_for(skip_tid).engine.write();
            let (sm, is_new) = get_or_insert_meta(&mut eng.threads, skip_tid);
            let mut promo = false;
            sm.wait_skips = sm.wait_skips.saturating_add(1);
            if sm.wait_skips >= CLUTCH_AGING_SKIP_THRESHOLD {
                sm.wait_skips = 0;
                if sm.aging_boost < CLUTCH_AGING_MAX_BOOST {
                    sm.aging_boost =
                        (sm.aging_boost + CLUTCH_AGING_STEP).min(CLUTCH_AGING_MAX_BOOST);
                    promo = true;
                }
            }
            (promo, is_new)
        };
        if skip_inserted {
            CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
        }
        if promoted {
            CLUTCH_AGING_PROMOS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[inline]
pub fn commit_clutch_dispatch(
    selected_tid: u64,
    cpu: usize,
    online_cpus: usize,
    skipped_ready_tids: &[u64],
) {
    commit_clutch_dispatch_with_bias(selected_tid, cpu, online_cpus, 0, skipped_ready_tids);
}

/// Bias-aware variant of `on_running_thread_quantum_tick`.
pub fn on_running_thread_quantum_tick_with_bias(
    cur_tid: u64,
    cur_prio_bias: i8,
    max_ready_peer_prio: Option<u8>,
) -> bool {
    let snap = thread_priority_snapshot(cur_tid);
    let (continued, decayed, inserted) = {
        let mut eng = shard_for(cur_tid).engine.write();
        let (m, is_new) = get_or_insert_meta(&mut eng.threads, cur_tid);
        let (cur_dyn, band) = compute_dynamic_priority_from_snap(&snap, m, cur_prio_bias);
        let mut cont = false;
        let mut dec = false;
        if m.quantum_remaining > 1 {
            m.quantum_remaining -= 1;
            if let Some(peer_prio) = max_ready_peer_prio {
                if cur_dyn > peer_prio {
                    cont = true;
                }
            } else {
                cont = true;
            }
        } else {
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
            let cap = CLUTCH_BAND_MAX_DECAY[band];
            if m.cpu_decay < cap {
                m.cpu_decay = (m.cpu_decay + CLUTCH_QUANTUM_DECAY_STEP).min(cap);
                dec = true;
            }
        }
        (cont, dec, is_new)
    };

    if inserted {
        CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
    }
    if continued {
        CLUTCH_QUANTUM_CONTS.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    if decayed {
        CLUTCH_QUANTUM_DECAYS.fetch_add(1, Ordering::Relaxed);
        CLUTCH_INTERACTIVITY_UPDATES.fetch_add(1, Ordering::Relaxed);
    }
    false
}

/// Invoked on LAPIC preemption timer tick for a running thread `cur_tid`:
/// - Returns `true` (`ContinueCurrent`) if `cur_tid` still has remaining Clutch quantum ticks AND
///   strictly outranks `max_ready_peer_prio` (avoiding wasteful context switches into lower QoS bands).
/// - Otherwise consumes/reloads quantum, applies CPU-bound priority decay if quantum hit `0`, and returns `false`.
#[inline]
pub fn on_running_thread_quantum_tick(cur_tid: u64, max_ready_peer_prio: Option<u8>) -> bool {
    on_running_thread_quantum_tick_with_bias(cur_tid, 0, max_ready_peer_prio)
}

/// Grants an interactive wakeup boost (`+4`) and clears CPU-hog decay when `tid` wakes from sleep/I/O/lock wait.
pub fn note_thread_interactive_wakeup(tid: u64) {
    let (boosted, inserted) = {
        let mut eng = shard_for(tid).engine.write();
        let (m, is_new) = get_or_insert_meta(&mut eng.threads, tid);
        m.cpu_decay = 0;
        let did_boost = if m.wakeup_boost < CLUTCH_WAKEUP_INTERACTIVE_BOOST {
            m.wakeup_boost = CLUTCH_WAKEUP_INTERACTIVE_BOOST;
            true
        } else {
            false
        };
        (did_boost, is_new)
    };
    if inserted {
        CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
    }
    if boosted {
        CLUTCH_WAKEUP_BOOSTS.fetch_add(1, Ordering::Relaxed);
        CLUTCH_INTERACTIVITY_UPDATES.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn detach_clutch_thread(tid: u64) {
    let removed = shard_for(tid).engine.write().threads.remove(&tid).is_some();
    if removed {
        CLUTCH_ACTIVE_THREADS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn clutch_thread_snapshot(tid: u64) -> ClutchThreadMeta {
    shard_for(tid)
        .engine
        .read()
        .threads
        .get(&tid)
        .copied()
        .unwrap_or_default()
}

/// Returns per-shard tracked thread counts, reading one shard at a time without blocking other shards.
pub fn clutch_active_thread_count_per_shard() -> [usize; CLUTCH_SHARDS] {
    let mut counts = [0usize; CLUTCH_SHARDS];
    for (idx, shard) in CLUTCH_SHARD_TABLE.iter().enumerate() {
        counts[idx] = shard.engine.read().threads.len();
    }
    counts
}


#[path = "qos_clutch_p64.rs"]
mod qos_clutch_p64;
pub use qos_clutch_p64::{ensure_mig_thread_policy_hooks_installed, sched_qos_telemetry_summary};
