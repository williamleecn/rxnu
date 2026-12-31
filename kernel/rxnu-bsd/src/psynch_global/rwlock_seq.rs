//! Darwin `libsystem_pthread` Sequence-Aware Contended `psynch_rw_*` State Machine.
//!
//! Matches macOS `libpthread` (`_pthread_rwlock_lock_wait` / `_pthread_rwlock_unlock_slow`)
//! bit-for-bit:
//! - Return value upper 24 bits (`ret & PTHRW_COUNT_MASK`) is the **increment** (`0x100` per
//!   granted thread) added to userspace `S` (`rw_wc`), never the cumulative `lgenval`.
//! - Tracks `holder_s_seq` so stale kernel `active_writer` / `active_readers` from a prior
//!   userspace fast-path unlock are evicted as soon as userspace `U` reaches `holder_s_seq`.
//! - Tracks `last_unlock_seq` / `prepost_unlock_seq` to handle both userspace fast-path
//!   holders (whose acquire bypassed the kernel) and early-unlock prepost races.

use super::{
    pop_highest_prio_pair, KsynRwEntry, RwLockDecision, RwUnlockDecision, GLOBAL_KSYN_ENGINE,
};
use crate::psynch_consts::*;
use alloc::vec;
use alloc::vec::Vec;

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn seq_count_diff(hi: u32, lo: u32) -> u32 {
    let diff = hi.wrapping_sub(lo) as i32;
    if diff <= 0 {
        0
    } else {
        (diff as u32) >> PTHRW_COUNT_SHIFT
    }
}

fn prepare_rw_entry(
    rw: &mut KsynRwEntry,
    u_cnt: u32,
    s_cnt: u32,
    is_live_waiter: impl Fn(u64) -> bool,
) {
    rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
    rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));
    if rw.has_holder_seq && seq_ge(u_cnt, rw.holder_s_seq) {
        rw.active_writer = None;
        rw.active_readers.clear();
        rw.has_holder_seq = false;
    }
    if let Some(pp_seq) = rw.prepost_unlock_seq {
        if seq_gt(u_cnt, pp_seq) || seq_gt(s_cnt, pp_seq) {
            rw.prepost_unlock_seq = None;
            rw.prepost_pending_waiters = 0;
        }
    }
}

#[inline]
fn enqueue_waiter(queue: &mut Vec<(u64, u32)>, tid: u64, lgenval: u32) {
    if !queue.iter().any(|&(t, _)| t == tid) {
        queue.push((tid, lgenval));
    }
}

/// Returns `true` if userspace snapshot `(u_cnt, s_cnt)` proves one or more holders are still
/// active in userspace and have NOT yet called `__psynch_rw_unlock` for `s_cnt`.
#[inline]
fn has_active_userspace_holder(rw: &KsynRwEntry, u_cnt: u32, s_cnt: u32) -> bool {
    if !seq_gt(s_cnt, u_cnt) {
        return false;
    }
    if rw.has_unlock_seq && seq_ge(rw.last_unlock_seq, s_cnt) {
        return false;
    }
    true
}

pub fn global_psynch_rw_rdlock_seq(
    key: u64,
    lgenval: u32,
    ugenval: u32,
    rw_wc: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwLockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let l_cnt = lgenval & PTHRW_COUNT_MASK;
    let u_cnt = ugenval & PTHRW_COUNT_MASK;
    let s_cnt = rw_wc & PTHRW_COUNT_MASK;
    let mut fast_grant = false;
    let mut writer_pref_block = false;

    let decision = {
        let rw = eng.rwlocks.entry(key).or_default();
        prepare_rw_entry(rw, u_cnt, s_cnt, is_live_waiter);

        let user_held = has_active_userspace_holder(rw, u_cnt, s_cnt);
        let user_writer_held = user_held && (lgenval & PTH_RWL_EBIT) != 0;
        let user_writer_waiting = (lgenval & PTH_RWL_WBIT) != 0 && user_held;
        let already_reading = rw.active_readers.contains(&caller_tid);

        if let Some(pp_seq) = rw.prepost_unlock_seq {
            if rw.active_writer.is_none() && (rw.waiting_writers.is_empty() || already_reading) {
                rw.prepost_unlock_seq = None;
                let more_prepost =
                    rw.prepost_pending_waiters > 1 || seq_count_diff(l_cnt, pp_seq) > 1;
                rw.prepost_pending_waiters = rw.prepost_pending_waiters.saturating_sub(1);
                if !already_reading {
                    rw.active_readers.push(caller_tid);
                }
                rw.holder_s_seq = pp_seq.wrapping_add(PTHRW_INC);
                rw.has_holder_seq = true;
                fast_grant = true;
                let kbit = if more_prepost
                    || !rw.waiting_writers.is_empty()
                    || !rw.waiting_readers.is_empty()
                {
                    PTH_RWL_KBIT
                } else {
                    0
                };
                let wbit = if rw.waiting_writers.is_empty() { 0 } else { PTH_RWL_WBIT };
                RwLockDecision::GrantedImmediate(PTHRW_INC | kbit | wbit)
            } else {
                enqueue_waiter(&mut rw.waiting_readers, caller_tid, lgenval);
                if rw.active_writer.is_none() && !rw.waiting_writers.is_empty() {
                    writer_pref_block = true;
                }
                RwLockDecision::Block {
                    fallback_bits: PTHRW_INC | PTH_RWL_MBIT,
                    turnstile_owner: rw.active_writer.filter(|&o| o != caller_tid),
                }
            }
        } else if rw.active_writer.is_none()
            && !user_writer_held
            && (already_reading || (rw.waiting_writers.is_empty() && !user_writer_waiting))
        {
            if !already_reading {
                rw.active_readers.push(caller_tid);
            }
            let base_s = if rw.has_holder_seq && seq_gt(rw.holder_s_seq, s_cnt) {
                rw.holder_s_seq
            } else {
                s_cnt
            };
            rw.holder_s_seq = base_s.wrapping_add(PTHRW_INC);
            rw.has_holder_seq = true;
            fast_grant = true;
            let kbit = if !rw.waiting_writers.is_empty()
                || !rw.waiting_readers.is_empty()
                || rw.prepost_pending_waiters > 1
                || seq_gt(l_cnt, rw.holder_s_seq)
            {
                PTH_RWL_KBIT
            } else {
                0
            };
            rw.prepost_pending_waiters = rw.prepost_pending_waiters.saturating_sub(1);
            RwLockDecision::GrantedImmediate(PTHRW_INC | PTH_RWL_MBIT | kbit)
        } else {
            if rw.active_writer.is_none() && !user_writer_held && !rw.waiting_writers.is_empty() {
                writer_pref_block = true;
            }
            enqueue_waiter(&mut rw.waiting_readers, caller_tid, lgenval);
            RwLockDecision::Block {
                fallback_bits: PTHRW_INC | PTH_RWL_MBIT,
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

pub fn global_psynch_rw_wrlock_seq(
    key: u64,
    lgenval: u32,
    ugenval: u32,
    rw_wc: u32,
    caller_tid: u64,
    is_pshared: bool,
    is_live_waiter: impl Fn(u64) -> bool,
) -> RwLockDecision {
    let mut eng = GLOBAL_KSYN_ENGINE.lock();
    if is_pshared {
        eng.stats.pshared_ops += 1;
    }
    let l_cnt = lgenval & PTHRW_COUNT_MASK;
    let u_cnt = ugenval & PTHRW_COUNT_MASK;
    let s_cnt = rw_wc & PTHRW_COUNT_MASK;
    let mut fast_grant = false;

    let decision = {
        let rw = eng.rwlocks.entry(key).or_default();
        prepare_rw_entry(rw, u_cnt, s_cnt, is_live_waiter);
        let user_held = has_active_userspace_holder(rw, u_cnt, s_cnt);

        if let Some(pp_seq) = rw.prepost_unlock_seq {
            if rw.active_writer.is_none() && rw.active_readers.is_empty() {
                rw.prepost_unlock_seq = None;
                let more_prepost =
                    rw.prepost_pending_waiters > 1 || seq_count_diff(l_cnt, pp_seq) > 1;
                rw.prepost_pending_waiters = rw.prepost_pending_waiters.saturating_sub(1);
                rw.active_writer = Some(caller_tid);
                rw.holder_s_seq = pp_seq.wrapping_add(PTHRW_INC);
                rw.has_holder_seq = true;
                fast_grant = true;
                let more_w = !rw.waiting_writers.is_empty();
                let kbit = if more_prepost || more_w || !rw.waiting_readers.is_empty() {
                    PTH_RWL_KBIT
                } else {
                    0
                };
                let wbit = if more_w { PTH_RWL_WBIT } else { 0 };
                RwLockDecision::GrantedImmediate(PTHRW_INC | PTH_RWL_EBIT | kbit | wbit)
            } else {
                enqueue_waiter(&mut rw.waiting_writers, caller_tid, lgenval);
                let ts_owner = rw
                    .active_writer
                    .or_else(|| rw.active_readers.first().copied())
                    .filter(|&o| o != caller_tid);
                RwLockDecision::Block {
                    fallback_bits: PTHRW_INC | PTH_RWL_EBIT | PTH_RWL_MBIT,
                    turnstile_owner: ts_owner,
                }
            }
        } else if (!user_held && rw.active_writer.is_none() && rw.active_readers.is_empty())
            || rw.active_writer == Some(caller_tid)
        {
            rw.active_writer = Some(caller_tid);
            let base_s = if rw.has_unlock_seq && seq_gt(rw.last_unlock_seq, s_cnt) {
                rw.last_unlock_seq
            } else {
                s_cnt
            };
            rw.holder_s_seq = base_s.wrapping_add(PTHRW_INC);
            rw.has_holder_seq = true;
            fast_grant = true;
            let more_w = !rw.waiting_writers.is_empty();
            let kbit = if more_w || !rw.waiting_readers.is_empty() || seq_gt(l_cnt, rw.holder_s_seq)
            {
                PTH_RWL_KBIT
            } else {
                0
            };
            let wbit = if more_w { PTH_RWL_WBIT } else { 0 };
            RwLockDecision::GrantedImmediate(PTHRW_INC | PTH_RWL_EBIT | PTH_RWL_MBIT | kbit | wbit)
        } else {
            enqueue_waiter(&mut rw.waiting_writers, caller_tid, lgenval);
            let ts_owner = rw
                .active_writer
                .or_else(|| rw.active_readers.first().copied())
                .filter(|&o| o != caller_tid);
            RwLockDecision::Block {
                fallback_bits: PTHRW_INC | PTH_RWL_EBIT | PTH_RWL_MBIT,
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

#[inline]
fn empty_unlock() -> RwUnlockDecision {
    RwUnlockDecision { ret_bits: 0, woken_threads: Vec::new(), new_exclusive_owner: None }
}

pub fn global_psynch_rw_unlock_seq(
    key: u64,
    lgenval: u32,
    ugenval: u32,
    _rw_wc: u32,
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
    let l_cnt = lgenval & PTHRW_COUNT_MASK;
    let u_cnt = ugenval & PTHRW_COUNT_MASK;
    let pending_in_user = seq_count_diff(l_cnt, u_cnt);

    let (dec, woke_writer) = {
        let rw = eng.rwlocks.entry(key).or_default();
        rw.waiting_readers.retain(|&(t, _)| is_live_waiter(t));
        rw.waiting_writers.retain(|&(t, _)| is_live_waiter(t));

        // Premature-unlock guard: an earlier reader unlocking before an in-flight `MBIT`
        // grant lands (`holder_s_seq > u_cnt` while `l_cnt >= holder_s_seq`) must not wake writers.
        if rw.has_holder_seq && seq_gt(rw.holder_s_seq, u_cnt) && seq_ge(l_cnt, rw.holder_s_seq) {
            rw.active_readers.retain(|&t| t != caller_tid);
            if !rw.has_unlock_seq || seq_gt(u_cnt, rw.last_unlock_seq) {
                rw.last_unlock_seq = u_cnt;
                rw.has_unlock_seq = true;
            }
            (empty_unlock(), false)
        } else {
            rw.active_writer = None;
            rw.active_readers.clear();
            rw.last_unlock_seq = u_cnt;
            rw.has_unlock_seq = true;
            rw.prepost_unlock_seq = None;
            rw.prepost_pending_waiters = 0;

            if !rw.waiting_writers.is_empty() {
                let (w_tid, _) = pop_highest_prio_pair(&mut rw.waiting_writers, prio_of).unwrap();
                rw.active_writer = Some(w_tid);
                rw.holder_s_seq = u_cnt.wrapping_add(PTHRW_INC);
                rw.has_holder_seq = true;
                let more_w = !rw.waiting_writers.is_empty();
                let more_any = more_w || !rw.waiting_readers.is_empty() || pending_in_user > 1;
                let wake_bits = PTHRW_INC
                    | PTH_RWL_EBIT
                    | if more_any { PTH_RWL_KBIT } else { 0 }
                    | if more_w { PTH_RWL_WBIT } else { 0 };
                (
                    RwUnlockDecision {
                        ret_bits: 0,
                        woken_threads: vec![(w_tid, wake_bits)],
                        new_exclusive_owner: Some(w_tid),
                    },
                    true,
                )
            } else if !rw.waiting_readers.is_empty() {
                let drained: Vec<(u64, u32)> = rw.waiting_readers.drain(..).collect();
                let n = drained.len();
                let batch_inc = (n as u32).wrapping_mul(PTHRW_INC);
                let more_in_user = pending_in_user > (n as u32);
                let kbit = if more_in_user { PTH_RWL_KBIT } else { 0 };
                rw.holder_s_seq = u_cnt.wrapping_add(batch_inc);
                rw.has_holder_seq = true;
                if more_in_user {
                    rw.prepost_pending_waiters = pending_in_user - (n as u32);
                }
                // Leader gets `N * 0x100` (`MBIT=0`, atomically clears `S & 0x02`); followers get
                // `0 | MBIT | KBIT` so none can clear `S & 0x02` or trigger premature `new_U == S`.
                let mut woken = Vec::with_capacity(n);
                for (idx, (r_tid, _)) in drained.into_iter().enumerate() {
                    if !rw.active_readers.contains(&r_tid) {
                        rw.active_readers.push(r_tid);
                    }
                    let bits = if idx == 0 { batch_inc | kbit } else { PTH_RWL_MBIT | PTH_RWL_KBIT };
                    woken.push((r_tid, bits));
                }
                (RwUnlockDecision { ret_bits: 0, woken_threads: woken, new_exclusive_owner: None }, false)
            } else {
                rw.prepost_unlock_seq = Some(u_cnt);
                rw.prepost_pending_waiters = pending_in_user.max(1);
                rw.has_holder_seq = false;
                (empty_unlock(), false)
            }
        }
    };

    if woke_writer {
        eng.stats.prio_wakes += 1;
    }
    dec
}
