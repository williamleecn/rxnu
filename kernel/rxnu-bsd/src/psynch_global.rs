//! Stage M65 (`v12.0.0` GA) — Multi-Core Contended `KsynGlobalEngine` (`psynch_rw_*`, `psynch_mutex*`,
//! `psynch_cv*` Writer-Preference Anti-Starvation, Turnstile PI & `PTHREAD_PROCESS_SHARED` Keying).

use crate::psynch_consts::*;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

// ============================================================================
// Stage M65 (`v12.0.0` GA) — Multi-Core Contended `KsynGlobalEngine`
// ============================================================================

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
    waiters: Vec<u64>,
}

#[derive(Default)]
struct KsynRwEntry {
    active_readers: Vec<u64>,
    active_writer: Option<u64>,
    waiting_readers: Vec<(u64, u32)>,
    waiting_writers: Vec<(u64, u32)>,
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

static GLOBAL_KSYN_ENGINE: IrqSpinLock<KsynGlobalEngine> = IrqSpinLock::new(KsynGlobalEngine {
    mutexes: BTreeMap::new(),
    condvars: BTreeMap::new(),
    rwlocks: BTreeMap::new(),
    stats: GlobalPsynchStats {
        mtx_waits: 0,
        mtx_drops: 0,
        mtx_pi_boosts: 0,
        cv_waits: 0,
        cv_signals: 0,
        rw_rd_fast: 0,
        rw_rd_blocked: 0,
        rw_wr_fast: 0,
        rw_wr_blocked: 0,
        rw_writer_pref_blocks: 0,
        rw_downgrades: 0,
        rw_upgrades: 0,
        rw_yields: 0,
        rw_unlocks: 0,
        prio_wakes: 0,
        pshared_ops: 0,
    },
});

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
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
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
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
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
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.cv_waits += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let cv = eng.condvars.entry(key).or_default();
    if cv.preposts > 0 {
        cv.preposts -= 1;
        return true;
    }
    if !cv.waiters.contains(&caller_tid) {
        cv.waiters.push(caller_tid);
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
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.cv_signals += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let mut did_prio_wake = false;
    let res = {
        let cv = eng.condvars.entry(key).or_default();
        cv.waiters.retain(|&wtid| is_live_waiter(wtid));
        if cv.waiters.is_empty() {
            cv.preposts = cv.preposts.saturating_add(1).min(64);
            (0, Vec::new())
        } else if broadcast {
            let mut all: Vec<u64> = cv.waiters.drain(..).collect();
            all.sort_by(|&a, &b| prio_of(b).cmp(&prio_of(a)));
            let n = all.len() as u32;
            (n * KWQ_CV_WOKE_THREAD, all)
        } else if let Some(want) = target_tid.and_then(|t| {
            cv.waiters
                .iter()
                .position(|&w| w == t)
                .map(|pos| cv.waiters.remove(pos))
        }) {
            (KWQ_CV_WOKE_THREAD, vec![want])
        } else {
            let mut best: Option<(usize, u8)> = None;
            for (idx, &wtid) in cv.waiters.iter().enumerate() {
                let p = prio_of(wtid);
                if best.map_or(true, |(_, bp)| p > bp) {
                    best = Some((idx, p));
                }
            }
            let w_tid = cv.waiters.remove(best.unwrap().0);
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
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    if let Some(cv) = eng.condvars.get_mut(&key) {
        cv.preposts = 0;
        cv.waiters.clear();
    }
    0
}

pub fn global_psynch_rw_rdlock(
    key: u64,
    lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwLockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let mut fast_grant = false;
    let mut writer_pref_block = false;
    let decision = {
        let rw = eng.rwlocks.entry(key).or_default();
        rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
        rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

        let already_reading = rw.active_readers.contains(&caller_tid);
        if rw.active_writer.is_none() && (rw.waiting_writers.is_empty() || already_reading) {
            if !already_reading {
                rw.active_readers.push(caller_tid);
            }
            fast_grant = true;
            let wbit = if rw.waiting_writers.is_empty() {
                0
            } else {
                PTH_RWL_WBIT
            };
            RwLockDecision::GrantedImmediate((lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | wbit)
        } else {
            if rw.active_writer.is_none() && !rw.waiting_writers.is_empty() {
                writer_pref_block = true;
            }
            if !rw.waiting_readers.iter().any(|&(t, _)| t == caller_tid) {
                rw.waiting_readers.push((caller_tid, lgenval));
            }
            let wbit = if rw.waiting_writers.is_empty() {
                0
            } else {
                PTH_RWL_WBIT
            };
            RwLockDecision::Block {
                fallback_bits: (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | wbit,
                turnstile_owner: rw.active_writer.filter(|&o| o != caller_tid),
            }
        }
    };
    if fast_grant {
        eng.stats.rw_rd_fast += 1;
    } else {
        eng.stats.rw_rd_blocked += 1;
        if writer_pref_block {
            eng.stats.rw_writer_pref_blocks += 1;
        }
    }
    decision
}

pub fn global_psynch_rw_wrlock(
    key: u64,
    lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwLockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let mut fast_grant = false;
    let decision = {
        let rw = eng.rwlocks.entry(key).or_default();
        rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
        rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

        if (rw.active_writer.is_none() && rw.active_readers.is_empty())
            || rw.active_writer == Some(caller_tid)
        {
            rw.active_writer = Some(caller_tid);
            fast_grant = true;
            let wbit = if rw.waiting_writers.is_empty() {
                0
            } else {
                PTH_RWL_WBIT
            };
            RwLockDecision::GrantedImmediate(
                (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT | wbit,
            )
        } else {
            if !rw.waiting_writers.iter().any(|&(t, _)| t == caller_tid) {
                rw.waiting_writers.push((caller_tid, lgenval));
            }
            let ts_owner = rw
                .active_writer
                .or_else(|| rw.active_readers.first().copied())
                .filter(|&o| o != caller_tid);
            RwLockDecision::Block {
                fallback_bits: (lgenval & PTHRW_COUNT_MASK)
                    | PTH_RWL_KBIT
                    | PTH_RWL_EBIT
                    | PTH_RWL_WBIT,
                turnstile_owner: ts_owner,
            }
        }
    };
    if fast_grant {
        eng.stats.rw_wr_fast += 1;
    } else {
        eng.stats.rw_wr_blocked += 1;
    }
    decision
}

fn handoff_unlocked_rw_entry(
    rw: &mut KsynRwEntry,
    lgenval: u32,
    prio_of: impl Fn(u64) -> u8,
) -> (RwUnlockDecision, bool) {
    if rw.active_writer.is_none() && rw.active_readers.is_empty() {
        if !rw.waiting_writers.is_empty() {
            let (w_tid, w_lgen) = pop_highest_prio_pair(&mut rw.waiting_writers, prio_of).unwrap();
            rw.active_writer = Some(w_tid);
            let wbit = if rw.waiting_writers.is_empty() {
                0
            } else {
                PTH_RWL_WBIT
            };
            let wake_bits = (w_lgen & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT | wbit;
            let ret_bits = (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT | wbit;
            return (
                RwUnlockDecision {
                    ret_bits,
                    woken_threads: vec![(w_tid, wake_bits)],
                    new_exclusive_owner: Some(w_tid),
                },
                true,
            );
        }
        if !rw.waiting_readers.is_empty() {
            let drained: Vec<(u64, u32)> = rw.waiting_readers.drain(..).collect();
            let mbit = if drained.len() > 1 { PTH_RWL_MBIT } else { 0 };
            let mut woken = Vec::with_capacity(drained.len());
            for (r_tid, r_lgen) in drained {
                if !rw.active_readers.contains(&r_tid) {
                    rw.active_readers.push(r_tid);
                }
                woken.push((r_tid, (r_lgen & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | mbit));
            }
            return (
                RwUnlockDecision {
                    ret_bits: (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | mbit,
                    woken_threads: woken,
                    new_exclusive_owner: None,
                },
                false,
            );
        }
    }
    let wbit = if rw.waiting_writers.is_empty() {
        0
    } else {
        PTH_RWL_WBIT
    };
    let ebit = if rw.active_writer.is_some() {
        PTH_RWL_EBIT
    } else {
        0
    };
    (
        RwUnlockDecision {
            ret_bits: (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | ebit | wbit,
            woken_threads: Vec::new(),
            new_exclusive_owner: rw.active_writer,
        },
        false,
    )
}

pub fn global_psynch_rw_unlock(
    key: u64,
    lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
    prio_of: impl Fn(u64) -> u8,
) -> RwUnlockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.rw_unlocks += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let (dec, woke_writer) = {
        let rw = eng.rwlocks.entry(key).or_default();
        rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
        rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

        if rw.active_writer == Some(caller_tid) {
            rw.active_writer = None;
        } else if let Some(pos) = rw.active_readers.iter().position(|&r| r == caller_tid) {
            rw.active_readers.remove(pos);
        } else if rw.active_writer.is_some() && rw.active_readers.is_empty() {
            rw.active_writer = None;
        } else {
            let _ = rw.active_readers.pop();
        }
        handoff_unlocked_rw_entry(rw, lgenval, prio_of)
    };
    if woke_writer {
        eng.stats.prio_wakes += 1;
    }
    dec
}

/// `#299 psynch_rw_downgrade`: atomically converts exclusive writer to shared reader and wakes
/// queued readers iff no writers are pending (preserving strict writer preference!).
pub fn global_psynch_rw_downgrade(
    key: u64,
    _lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwUnlockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.rw_downgrades += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let rw = eng.rwlocks.entry(key).or_default();
    rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
    rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

    if rw.active_writer == Some(caller_tid) || rw.active_writer.is_some() {
        rw.active_writer = None;
        if !rw.active_readers.contains(&caller_tid) {
            rw.active_readers.push(caller_tid);
        }
    }
    let mut woken = Vec::new();
    if rw.waiting_writers.is_empty() && !rw.waiting_readers.is_empty() {
        let drained: Vec<(u64, u32)> = rw.waiting_readers.drain(..).collect();
        for (r_tid, r_lgen) in drained {
            if !rw.active_readers.contains(&r_tid) {
                rw.active_readers.push(r_tid);
            }
            woken.push((
                r_tid,
                (r_lgen & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_MBIT,
            ));
        }
    }
    RwUnlockDecision {
        ret_bits: 0,
        woken_threads: woken,
        new_exclusive_owner: None,
    }
}

/// `#300 psynch_rw_upgrade`: upgrades a shared reader to an exclusive writer immediately if it is
/// the sole reader, or enqueues at the head of `waiting_writers` until peer readers finish.
pub fn global_psynch_rw_upgrade(
    key: u64,
    lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwLockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.rw_upgrades += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let rw = eng.rwlocks.entry(key).or_default();
    rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
    rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

    if let Some(pos) = rw.active_readers.iter().position(|&r| r == caller_tid) {
        rw.active_readers.remove(pos);
    }
    if (rw.active_writer.is_none() && rw.active_readers.is_empty())
        || rw.active_writer == Some(caller_tid)
    {
        rw.active_writer = Some(caller_tid);
        let wbit = if rw.waiting_writers.is_empty() {
            0
        } else {
            PTH_RWL_WBIT
        };
        RwLockDecision::GrantedImmediate(
            (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT | wbit,
        )
    } else {
        if !rw.waiting_writers.iter().any(|&(t, _)| t == caller_tid) {
            rw.waiting_writers.insert(0, (caller_tid, lgenval));
        }
        let ts_owner = rw
            .active_writer
            .or_else(|| rw.active_readers.first().copied())
            .filter(|&o| o != caller_tid);
        RwLockDecision::Block {
            fallback_bits: (lgenval & PTHRW_COUNT_MASK)
                | PTH_RWL_KBIT
                | PTH_RWL_EBIT
                | PTH_RWL_WBIT,
            turnstile_owner: ts_owner,
        }
    }
}

/// `#298 psynch_rw_yieldwrlock`: yields active exclusive write lock iff writers or readers are waiting.
pub fn global_psynch_rw_yieldwrlock(
    key: u64,
    lgenval: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
    prio_of: impl Fn(u64) -> u8,
) -> RwUnlockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.stats.rw_yields += 1;
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let (dec, woke_writer) = {
        let rw = eng.rwlocks.entry(key).or_default();
        rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
        rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));
        if rw.active_writer == Some(caller_tid)
            && (!rw.waiting_writers.is_empty() || !rw.waiting_readers.is_empty())
        {
            rw.active_writer = None;
            handoff_unlocked_rw_entry(rw, lgenval, prio_of)
        } else {
            (
                RwUnlockDecision {
                    ret_bits: (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT,
                    woken_threads: Vec::new(),
                    new_exclusive_owner: rw.active_writer,
                },
                false,
            )
        }
    };
    if woke_writer {
        eng.stats.prio_wakes += 1;
    }
    dec
}

/// Removes `tid` from global `ksyn` waitqueues (and releases active ownership if `release_held` is true).
pub fn global_psynch_detach_thread(tid: u64, specific_key: Option<u64>, release_held: bool) {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if let Some(k) = specific_key {
        if let Some(m) = eng.mutexes.get_mut(&k) {
            m.waiters.retain(|&(w, _)| w != tid);
            if release_held && m.owner_tid == Some(tid) {
                m.owner_tid = None;
            }
        }
        if let Some(cv) = eng.condvars.get_mut(&k) {
            cv.waiters.retain(|&w| w != tid);
        }
        if let Some(rw) = eng.rwlocks.get_mut(&k) {
            rw.waiting_readers.retain(|&(w, _)| w != tid);
            rw.waiting_writers.retain(|&(w, _)| w != tid);
            if release_held {
                rw.active_readers.retain(|&r| r != tid);
                if rw.active_writer == Some(tid) {
                    rw.active_writer = None;
                }
            }
        }
    } else {
        for m in eng.mutexes.values_mut() {
            m.waiters.retain(|&(w, _)| w != tid);
            if release_held && m.owner_tid == Some(tid) {
                m.owner_tid = None;
            }
        }
        for cv in eng.condvars.values_mut() {
            cv.waiters.retain(|&w| w != tid);
        }
        for rw in eng.rwlocks.values_mut() {
            rw.waiting_readers.retain(|&(w, _)| w != tid);
            rw.waiting_writers.retain(|&(w, _)| w != tid);
            if release_held {
                rw.active_readers.retain(|&r| r != tid);
                if rw.active_writer == Some(tid) {
                    rw.active_writer = None;
                }
            }
        }
    }
}

pub fn global_psynch_stats_snapshot() -> GlobalPsynchStats {
    GLOBAL_KSYN_ENGINE.lock().stats
}

pub fn reset_global_psynch_for_tests() {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    eng.mutexes.clear();
    eng.condvars.clear();
    eng.rwlocks.clear();
    eng.stats = GlobalPsynchStats::default();
}

/// Formats `sysctl kern.psynch_summary` (`[1, 146]`).
pub fn psynch_telemetry_summary() -> String {
    let s = global_psynch_stats_snapshot();
    format!(
        "mtx_waits={} mtx_drops={} mtx_pi_boosts={} cv_waits={} cv_signals={} rw_rd_fast={} rw_rd_blocked={} rw_wr_fast={} rw_wr_blocked={} rw_writer_pref_blocks={} rw_downgrades={} rw_upgrades={} rw_yields={} rw_unlocks={} prio_wakes={} pshared_ops={}",
        s.mtx_waits,
        s.mtx_drops,
        s.mtx_pi_boosts,
        s.cv_waits,
        s.cv_signals,
        s.rw_rd_fast,
        s.rw_rd_blocked,
        s.rw_wr_fast,
        s.rw_wr_blocked,
        s.rw_writer_pref_blocks,
        s.rw_downgrades,
        s.rw_upgrades,
        s.rw_yields,
        s.rw_unlocks,
        s.prio_wakes,
        s.pshared_ops,
    )
}
