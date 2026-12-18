//! Contended `psynch_rw_*` Reader-Writer Lock Operations with Writer-Preference Anti-Starvation.

use super::{
    pop_highest_prio_pair, KsynRwEntry, RwLockDecision, RwUnlockDecision, GLOBAL_KSYN_ENGINE,
};
use crate::psynch_consts::*;
use alloc::vec;
use alloc::vec::Vec;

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
