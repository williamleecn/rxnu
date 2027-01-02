//! Stage M65 (`v12.0.0` GA) — Multi-Core Contended `KsynGlobalEngine` (`psynch_rw_*`, `psynch_mutex*`,
//! `psynch_cv*` Writer-Preference Anti-Starvation, Turnstile PI & `PTHREAD_PROCESS_SHARED` Keying).

#![forbid(unsafe_code)]

mod rwlock;
mod rwlock_seq;
pub use rwlock::*;
pub use rwlock_seq::*;

use crate::psynch_consts::*;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

#[derive(Default)]
struct KsynMutexEntry {
    owner_tid: Option<u64>,
    useq: u32,
    preposts: u32,
    waiters: Vec<(u64, u32)>,
}

#[derive(Default)]
struct KsynCvEntry {
    preposts: u32,
    broad_seq: Option<u32>,
    broad_rem: u32,
    waiters: Vec<(u64, u32)>,
}

#[derive(Default)]
struct KsynRwEntry {
    active_readers: Vec<u64>,
    active_writer: Option<u64>,
    waiting_readers: Vec<(u64, u32)>,
    waiting_writers: Vec<(u64, u32)>,
    holder_s_seq: u32,
    has_holder_seq: bool,
    last_unlock_seq: u32,
    has_unlock_seq: bool,
    prepost_unlock_seq: Option<u32>,
    prepost_pending_waiters: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutexWaitDecision {
    GrantedImmediate(u32),
    Block {
        fallback_bits: u32,
        turnstile_owner: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutexDropDecision {
    pub ret_bits: u32,
    pub woken: Option<(u64, u32)>,
    pub remaining_waiters: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwLockDecision {
    GrantedImmediate(u32),
    Block {
        fallback_bits: u32,
        turnstile_owner: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RwUnlockDecision {
    pub ret_bits: u32,
    pub woken_threads: Vec<(u64, u32)>,
    pub new_exclusive_owner: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GlobalPsynchStats {
    pub mtx_waits: u64,
    pub mtx_drops: u64,
    pub mtx_pi_boosts: u64,
    pub cv_waits: u64,
    pub cv_signals: u64,
    pub rw_rd_fast: u64,
    pub rw_rd_blocked: u64,
    pub rw_wr_fast: u64,
    pub rw_wr_blocked: u64,
    pub rw_writer_pref_blocks: u64,
    pub rw_downgrades: u64,
    pub rw_upgrades: u64,
    pub rw_yields: u64,
    pub rw_unlocks: u64,
    pub prio_wakes: u64,
    pub pshared_ops: u64,
}

struct KsynGlobalEngine {
    mutexes: BTreeMap<u64, KsynMutexEntry>,
    condvars: BTreeMap<u64, KsynCvEntry>,
    rwlocks: BTreeMap<u64, KsynRwEntry>,
    stats: GlobalPsynchStats,
}

const KSYN_SHARD_COUNT: usize = 64;

impl KsynGlobalEngine {
    const fn new() -> Self {
        Self {
            mutexes: BTreeMap::new(), condvars: BTreeMap::new(), rwlocks: BTreeMap::new(),
            stats: GlobalPsynchStats {
                mtx_waits: 0, mtx_drops: 0, mtx_pi_boosts: 0, cv_waits: 0, cv_signals: 0,
                rw_rd_fast: 0, rw_rd_blocked: 0, rw_wr_fast: 0, rw_wr_blocked: 0,
                rw_writer_pref_blocks: 0, rw_downgrades: 0, rw_upgrades: 0, rw_yields: 0,
                rw_unlocks: 0, prio_wakes: 0, pshared_ops: 0,
            },
        }
    }
}

#[repr(C, align(64))]
struct KsynShard(IrqRwLock<KsynGlobalEngine>);

const EMPTY_SHARD: KsynShard = KsynShard(IrqRwLock::new(KsynGlobalEngine::new()));
static GLOBAL_KSYN_SHARDS: [KsynShard; KSYN_SHARD_COUNT] = [EMPTY_SHARD; KSYN_SHARD_COUNT];

#[inline]
pub(super) const fn psynch_shard_index(key: u64) -> usize {
    ((key >> 3) ^ (key >> 12)) as usize & (KSYN_SHARD_COUNT - 1)
}

#[inline]
fn psynch_shard(key: u64) -> &'static IrqRwLock<KsynGlobalEngine> {
    &GLOBAL_KSYN_SHARDS[psynch_shard_index(key)].0
}

#[inline]
pub fn global_ksyn_waiter_count_for_key(key: u64) -> usize {
    let eng = psynch_shard(key).read();
    let mtx = eng.mutexes.get(&key).map_or(0, |m| m.waiters.len());
    let cv = eng.condvars.get(&key).map_or(0, |c| c.waiters.len());
    let rw = eng
        .rwlocks
        .get(&key)
        .map_or(0, |r| r.waiting_readers.len() + r.waiting_writers.len());
    mtx + cv + rw
}

#[inline]
fn pop_highest_prio_pair(
    waiters: &mut Vec<(u64, u32)>,
    prio_of: impl Fn(u64) -> u8,
) -> Option<(u64, u32)> {
    let mut best: Option<(usize, u8)> = None;
    for (idx, &(wtid, _)) in waiters.iter().enumerate() {
        let p = prio_of(wtid);
        if best.map_or(true, |(_, bp)| p > bp) {
            best = Some((idx, p));
        }
    }
    best.map(|(pos, _)| waiters.remove(pos))
}

pub fn global_psynch_mutex_wait(
    key: u64,
    mgen: u32,
    _ugen: u32,
    caller_tid: u64,
    owner_hint_tid: u64,
    is_pshared: bool,
) -> MutexWaitDecision {
    let mut eng = psynch_shard(key).write();
    eng.stats.mtx_waits += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let st = eng.mutexes.entry(key).or_default();
    if st.preposts > 0 {
        st.preposts -= 1;
        st.owner_tid = Some(caller_tid);
        let low = if st.waiters.is_empty() {
            PTH_RWL_KBIT
        } else {
            PTH_RWL_KBIT | PTH_RWL_EBIT
        };
        return MutexWaitDecision::GrantedImmediate((mgen & PTHRW_COUNT_MASK) | low);
    }

    let hint = if owner_hint_tid != 0
        && owner_hint_tid != PTHREAD_MTX_TID_SWITCHING
        && owner_hint_tid != caller_tid
    {
        Some(owner_hint_tid)
    } else {
        st.owner_tid.filter(|&o| o != caller_tid)
    };
    let mut recorded_pi = false;
    if let Some(own) = hint {
        st.owner_tid = Some(own);
        recorded_pi = true;
    }
    if !st.waiters.iter().any(|&(w, _)| w == caller_tid) {
        st.waiters.push((caller_tid, mgen));
    }
    if recorded_pi {
        eng.stats.mtx_pi_boosts += 1;
    }
    MutexWaitDecision::Block {
        fallback_bits: (mgen & PTHRW_COUNT_MASK) | PTH_RWL_KBIT,
        turnstile_owner: hint,
    }
}

pub fn global_psynch_mutex_drop(
    key: u64,
    mgen: u32,
    ugen: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
    prio_of: impl Fn(u64) -> u8,
) -> MutexDropDecision {
    let mut eng = psynch_shard(key).write();
    eng.stats.mtx_drops += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let next_u = if ugen != 0 {
        ugen & PTHRW_COUNT_MASK
    } else {
        (mgen & PTHRW_COUNT_MASK).wrapping_add(PTHRW_INC)
    };
    let (woken_opt, rem_len) = {
        let st = eng.mutexes.entry(key).or_default();
        st.useq = next_u;
        st.waiters.retain(|&(wtid, _)| is_live_waiter(wtid));
        if let Some((w_tid, w_mgen)) = pop_highest_prio_pair(&mut st.waiters, prio_of) {
            st.owner_tid = Some(w_tid);
            let rem = st.waiters.len();
            let wake_bits = (w_mgen & PTHRW_COUNT_MASK)
                | PTH_RWL_KBIT
                | if rem > 0 { PTH_RWL_EBIT } else { 0 };
            (Some((w_tid, wake_bits)), rem)
        } else {
            if st.owner_tid == Some(caller_tid) || st.waiters.is_empty() {
                st.owner_tid = None;
            }
            st.preposts = st.preposts.saturating_add(1).min(64);
            (None, 0)
        }
    };
    if woken_opt.is_some() {
        eng.stats.prio_wakes += 1;
    }
    let ret_bits = next_u | PTH_RWL_KBIT | if rem_len > 0 { PTH_RWL_EBIT } else { 0 };
    MutexDropDecision {
        ret_bits,
        woken: woken_opt,
        remaining_waiters: rem_len,
    }
}

pub fn global_psynch_cv_wait(key: u64, caller_tid: u64, is_pshared: bool) -> bool {
    global_psynch_cv_wait_seq(key, caller_tid, 0, is_pshared)
}

pub fn global_psynch_cv_wait_seq(
    key: u64,
    caller_tid: u64,
    waiter_l_seq: u32,
    is_pshared: bool,
) -> bool {
    let mut eng = psynch_shard(key).write();
    eng.stats.cv_waits += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let l_cnt = waiter_l_seq & PTHRW_COUNT_MASK;
    let cv = eng.condvars.entry(key).or_default();
    if l_cnt != 0 && cv.broad_rem > 0 {
        if let Some(b_seq) = cv.broad_seq {
            if (b_seq.wrapping_sub(l_cnt) as i32) >= 0 {
                cv.broad_rem -= 1;
                if cv.broad_rem == 0 {
                    cv.broad_seq = None;
                }
                return true;
            }
        }
    }
    if cv.preposts > 0 {
        cv.preposts -= 1;
        return true;
    }
    if let Some(slot) = cv.waiters.iter_mut().find(|(w, _)| *w == caller_tid) {
        slot.1 = l_cnt;
    } else {
        cv.waiters.push((caller_tid, l_cnt));
    }
    false
}

pub fn global_psynch_cv_wake(
    key: u64,
    broadcast: bool,
    target_tid: Option<u64>,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
    prio_of: impl Fn(u64) -> u8,
) -> (u32, Vec<u64>) {
    global_psynch_cv_wake_seq(
        key,
        broadcast,
        target_tid,
        0,
        0,
        is_pshared,
        is_live_waiter,
        prio_of,
    )
}

pub fn global_psynch_cv_wake_seq(
    key: u64,
    broadcast: bool,
    target_tid: Option<u64>,
    cvlsgen: u64,
    cvudgen: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
    prio_of: impl Fn(u64) -> u8,
) -> (u32, Vec<u64>) {
    let mut eng = psynch_shard(key).write();
    eng.stats.cv_signals += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let mut did_prio_wake = false;
    let res = {
        let cv = eng.condvars.entry(key).or_default();
        cv.waiters.retain(|&(wtid, _)| is_live_waiter(wtid));
        if broadcast {
            let b_l_seq = (cvlsgen as u32) & PTHRW_COUNT_MASK;
            let b_diff = ((cvudgen as u32) & PTHRW_COUNT_MASK) >> PTHRW_COUNT_SHIFT;
            let mut woken: Vec<u64> = Vec::new();
            let mut remaining: Vec<(u64, u32)> = Vec::new();
            for (wtid, w_seq) in cv.waiters.drain(..) {
                let covered = b_l_seq == 0
                    || w_seq == 0
                    || (b_l_seq.wrapping_sub(w_seq) as i32) >= 0;
                if covered {
                    woken.push(wtid);
                } else {
                    remaining.push((wtid, w_seq));
                }
            }
            cv.waiters = remaining;
            woken.sort_by(|&a, &b| prio_of(b).cmp(&prio_of(a)));
            let n = woken.len() as u32;
            if b_l_seq != 0 && b_diff > n {
                let rem = (b_diff - n).min(64);
                let advance = cv
                    .broad_seq
                    .map_or(true, |prev| (b_l_seq.wrapping_sub(prev) as i32) > 0);
                if advance {
                    cv.broad_seq = Some(b_l_seq);
                }
                cv.broad_rem = cv.broad_rem.saturating_add(rem).min(64);
            } else if b_l_seq == 0 && n == 0 {
                cv.preposts = cv.preposts.saturating_add(1).min(64);
            }
            (n * KWQ_CV_WOKE_THREAD, woken)
        } else if cv.waiters.is_empty() {
            cv.preposts = cv.preposts.saturating_add(1).min(64);
            (0, Vec::new())
        } else if let Some((want, _)) = target_tid.and_then(|t| {
            cv.waiters
                .iter()
                .position(|&(w, _)| w == t)
                .map(|pos| cv.waiters.remove(pos))
        }) {
            (KWQ_CV_WOKE_THREAD, vec![want])
        } else {
            let mut best: Option<(usize, u8)> = None;
            for (idx, &(wtid, _)) in cv.waiters.iter().enumerate() {
                let p = prio_of(wtid);
                if best.map_or(true, |(_, bp)| p > bp) {
                    best = Some((idx, p));
                }
            }
            let (w_tid, _) = cv.waiters.remove(best.unwrap().0);
            did_prio_wake = true;
            (KWQ_CV_WOKE_THREAD, vec![w_tid])
        }
    };
    if did_prio_wake {
        eng.stats.prio_wakes += 1;
    }
    res
}

pub fn global_psynch_cv_clear_prepost(key: u64, is_pshared: bool) -> u32 {
    global_psynch_cv_clear_prepost_seq(key, 0, 0, is_pshared)
}

pub fn global_psynch_cv_clear_prepost_seq(
    key: u64,
    prepocnt: u32,
    preposeq: u32,
    is_pshared: bool,
) -> u32 {
    let mut eng = psynch_shard(key).write();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    if let Some(cv) = eng.condvars.get_mut(&key) {
        let cnt = (prepocnt & PTHRW_COUNT_MASK) >> PTHRW_COUNT_SHIFT;
        if cnt > 0 {
            cv.preposts = cv.preposts.saturating_sub(cnt);
        } else {
            cv.preposts = 0;
        }
        let p_seq = preposeq & PTHRW_COUNT_MASK;
        if p_seq == 0 {
            cv.broad_seq = None;
            cv.broad_rem = 0;
        } else if let Some(b_seq) = cv.broad_seq {
            if (p_seq.wrapping_sub(b_seq) as i32) >= 0 {
                cv.broad_seq = None;
                cv.broad_rem = 0;
            }
        }
        // NEVER clear `cv.waiters`: `psynch_cvclrprepost` only retires stale preposts and must
        // preserve all currently parked waiters so future signals cannot be lost.
    }
    0
}

#[inline]
fn detach_mutex(m: &mut KsynMutexEntry, tid: u64, release_held: bool) {
    m.waiters.retain(|&(w, _)| w != tid);
    if release_held && m.owner_tid == Some(tid) { m.owner_tid = None; }
}

#[inline]
fn detach_rw(rw: &mut KsynRwEntry, tid: u64, release_held: bool) {
    rw.waiting_readers.retain(|&(w, _)| w != tid);
    rw.waiting_writers.retain(|&(w, _)| w != tid);
    if release_held {
        rw.active_readers.retain(|&r| r != tid);
        if rw.active_writer == Some(tid) { rw.active_writer = None; }
    }
}

/// Removes `tid` from global `ksyn` waitqueues (and releases active ownership if `release_held` is true).
pub fn global_psynch_detach_thread(tid: u64, specific_key: Option<u64>, release_held: bool) {
    if let Some(k) = specific_key {
        let mut eng = psynch_shard(k).write();
        if let Some(m) = eng.mutexes.get_mut(&k) { detach_mutex(m, tid, release_held); }
        if let Some(cv) = eng.condvars.get_mut(&k) { cv.waiters.retain(|&(w, _)| w != tid); }
        if let Some(rw) = eng.rwlocks.get_mut(&k) { detach_rw(rw, tid, release_held); }
        return;
    }
    for shard in &GLOBAL_KSYN_SHARDS {
        let mut eng = shard.0.write();
        for m in eng.mutexes.values_mut() { detach_mutex(m, tid, release_held); }
        for cv in eng.condvars.values_mut() { cv.waiters.retain(|&(w, _)| w != tid); }
        for rw in eng.rwlocks.values_mut() { detach_rw(rw, tid, release_held); }
    }
}

pub fn global_psynch_stats_snapshot() -> GlobalPsynchStats {
    let mut acc = GlobalPsynchStats::default();
    for shard in &GLOBAL_KSYN_SHARDS {
        let s = shard.0.read().stats;
        acc.mtx_waits += s.mtx_waits; acc.mtx_drops += s.mtx_drops;
        acc.mtx_pi_boosts += s.mtx_pi_boosts; acc.cv_waits += s.cv_waits;
        acc.cv_signals += s.cv_signals; acc.rw_rd_fast += s.rw_rd_fast;
        acc.rw_rd_blocked += s.rw_rd_blocked; acc.rw_wr_fast += s.rw_wr_fast;
        acc.rw_wr_blocked += s.rw_wr_blocked; acc.rw_writer_pref_blocks += s.rw_writer_pref_blocks;
        acc.rw_downgrades += s.rw_downgrades; acc.rw_upgrades += s.rw_upgrades;
        acc.rw_yields += s.rw_yields; acc.rw_unlocks += s.rw_unlocks;
        acc.prio_wakes += s.prio_wakes; acc.pshared_ops += s.pshared_ops;
    }
    acc
}

pub fn reset_global_psynch_for_tests() {
    for shard in &GLOBAL_KSYN_SHARDS {
        let mut eng = shard.0.write();
        eng.mutexes.clear(); eng.condvars.clear(); eng.rwlocks.clear();
        eng.stats = GlobalPsynchStats::default();
    }
}

/// Formats `sysctl kern.psynch_summary` (`[1, 146]`).
pub fn psynch_telemetry_summary() -> String {
    let s = global_psynch_stats_snapshot();
    format!(
        "mtx_waits={} mtx_drops={} mtx_pi_boosts={} cv_waits={} cv_signals={} rw_rd_fast={} rw_rd_blocked={} rw_wr_fast={} rw_wr_blocked={} rw_writer_pref_blocks={} rw_downgrades={} rw_upgrades={} rw_yields={} rw_unlocks={} prio_wakes={} pshared_ops={}",
        s.mtx_waits, s.mtx_drops, s.mtx_pi_boosts, s.cv_waits, s.cv_signals,
        s.rw_rd_fast, s.rw_rd_blocked, s.rw_wr_fast, s.rw_wr_blocked, s.rw_writer_pref_blocks,
        s.rw_downgrades, s.rw_upgrades, s.rw_yields, s.rw_unlocks, s.prio_wakes, s.pshared_ops,
    )
}
