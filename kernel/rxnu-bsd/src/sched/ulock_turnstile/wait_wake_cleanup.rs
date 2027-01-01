#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::*;
use crate::sched::ulock_consts::BASEPRI_DEFAULT;

pub fn register_turnstile_waiter(key: u64, waiter_tid: u64, owner_tid: Option<u64>) {
    register_turnstile_waiter_with_hint(key, waiter_tid, owner_tid, usize::MAX);
}

pub fn register_turnstile_waiter_with_hint(
    key: u64,
    waiter_tid: u64,
    owner_tid: Option<u64>,
    task_idx_hint: usize,
) {
    {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(waiter_tid)].engine.write();
        ts.threads.entry(waiter_tid).or_default().blocked_on_key = Some(key);
    }

    let (prev_owner, cur_owner) = {
        let mut shard = TURNSTILE_SHARDS[ulock_shard_index(key)].engine.write();
        let is_new = !shard.turnstiles.contains_key(&key);
        if is_new {
            shard.turnstiles_created += 1;
            ACTIVE_TURNSTILE_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        let ts = shard.turnstiles.entry(key).or_default();
        let old_owner = ts.owner_tid;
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
        (old_owner, ts.owner_tid)
    };

    let mut seeds = Vec::new();
    if prev_owner != cur_owner {
        if let Some(old_own) = prev_owner {
            remove_owned_key(old_own, key);
            push_unique_tid(&mut seeds, old_own);
        }
        if let Some(new_own) = cur_owner {
            add_owned_key(new_own, key);
        }
    }
    if let Some(own) = cur_owner {
        push_unique_tid(&mut seeds, own);
    }
    recompute_owner_boost_chain(seeds);
}

#[inline]
pub fn has_turnstile_for_key(key: u64) -> bool {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    TURNSTILE_SHARDS[ulock_shard_index(key)]
        .engine
        .read()
        .turnstiles
        .contains_key(&key)
}

#[inline]
pub fn turnstile_waiter_count(key: u64) -> usize {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    TURNSTILE_SHARDS[ulock_shard_index(key)]
        .engine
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
    let shard_idx = ulock_shard_index(key);

    // Snapshot waiter effective priorities outside the turnstile shard lock to keep
    // at most one shard lock held at any time.
    let waiter_prios: Vec<(u64, u8)> = if target_tid.is_none() {
        let tids: Vec<u64> = {
            let shard = TURNSTILE_SHARDS[shard_idx].engine.read();
            match shard.turnstiles.get(&key) {
                Some(ts) => ts.waiters.iter().map(|&(w, _)| w).collect(),
                None => return Vec::new(),
            }
        };
        tids.into_iter()
            .map(|wtid| (wtid, thread_effective_priority(wtid)))
            .collect()
    } else {
        Vec::new()
    };

    let prio_of = |tid: u64| -> u8 {
        waiter_prios
            .iter()
            .find(|&&(w, _)| w == tid)
            .map_or(BASEPRI_DEFAULT, |&(_, p)| p)
    };

    let (mut selected, prev_owner, cur_owner) = {
        let mut shard = TURNSTILE_SHARDS[shard_idx].engine.write();
        let Some(ts) = shard.turnstiles.get_mut(&key) else {
            return Vec::new();
        };
        let old_owner = ts.owner_tid;
        let mut picked: Vec<(u64, usize)> = Vec::new();
        let mut did_prio_wake = false;

        if let Some(want_tid) = target_tid {
            if let Some(pos) = ts.waiters.iter().position(|&(w, _)| w == want_tid) {
                let entry = ts.waiters.remove(pos);
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(want_tid)
                };
                picked.push(entry);
            }
        } else if wake_all {
            picked = ts.waiters.drain(..).collect();
            ts.owner_tid = None;
        } else {
            let mut best: Option<(usize, u64, usize, u8)> = None;
            for (idx, &(wtid, hint)) in ts.waiters.iter().enumerate() {
                let prio = prio_of(wtid);
                if best.map_or(true, |(_, _, _, bprio)| prio > bprio) {
                    best = Some((idx, wtid, hint, prio));
                }
            }
            if let Some((pos, wtid, hint, _)) = best {
                ts.waiters.remove(pos);
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(wtid)
                };
                picked.push((wtid, hint));
                did_prio_wake = true;
            }
        }

        let new_owner = ts.owner_tid;
        let is_empty = ts.waiters.is_empty();
        if is_empty && shard.turnstiles.remove(&key).is_some() {
            ACTIVE_TURNSTILE_COUNT.fetch_sub(1, Ordering::SeqCst);
        }
        if did_prio_wake {
            shard.prio_wakes += 1;
        }
        (picked, old_owner, new_owner)
    };

    if wake_all && selected.len() > 1 {
        selected.sort_by(|&(a, _), &(b, _)| prio_of(b).cmp(&prio_of(a)));
    }

    for &(wtid, _) in &selected {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(wtid)].engine.write();
        if let Some(r) = ts.threads.get_mut(&wtid) {
            if r.blocked_on_key == Some(key) {
                r.blocked_on_key = None;
            }
        }
    }

    let mut seeds = Vec::new();
    if prev_owner != cur_owner {
        if let Some(old_own) = prev_owner {
            remove_owned_key(old_own, key);
            push_unique_tid(&mut seeds, old_own);
        }
        if let Some(new_own) = cur_owner {
            add_owned_key(new_own, key);
        }
    }
    if let Some(own) = cur_owner {
        push_unique_tid(&mut seeds, own);
    }
    recompute_owner_boost_chain(seeds);
    selected
}

/// Cleans up a thread from any Turnstile wait queue or ownership on timeout or thread exit.
/// Iterates the 64 shards one at a time (never holding two shard locks simultaneously).
pub fn detach_turnstile_thread(tid: u64, timed_out: bool) {
    if timed_out {
        ULOCK_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    let blocked_key = {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(tid)].engine.write();
        let key = ts.threads.get_mut(&tid).and_then(|rec| rec.blocked_on_key.take());
        key
    };
    let owned_keys: Vec<u64> = {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(tid)].engine.write();
        ts.owned_keys.remove(&tid).unwrap_or_default()
    };

    let mut seeds = Vec::new();
    let mut touched_keys = owned_keys;
    if let Some(bk) = blocked_key {
        if !touched_keys.contains(&bk) {
            touched_keys.push(bk);
        }
    }

    if !touched_keys.is_empty() {
        for key in touched_keys {
            let mut shard = TURNSTILE_SHARDS[ulock_shard_index(key)].engine.write();
            let mut drop_key = false;
            if let Some(ts) = shard.turnstiles.get_mut(&key) {
                let before = ts.waiters.len();
                ts.waiters.retain(|&(w, _)| w != tid);
                let waiter_removed = ts.waiters.len() != before;
                if ts.owner_tid == Some(tid) {
                    ts.owner_tid = None;
                } else if waiter_removed {
                    if let Some(own) = ts.owner_tid {
                        push_unique_tid(&mut seeds, own);
                    }
                }
                drop_key = ts.waiters.is_empty();
            }
            if drop_key && shard.turnstiles.remove(&key).is_some() {
                ACTIVE_TURNSTILE_COUNT.fetch_sub(1, Ordering::SeqCst);
            }
        }
    } else if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) > 0 {
        for shard_entry in &TURNSTILE_SHARDS {
            let mut shard = shard_entry.engine.write();
            if shard.turnstiles.is_empty() {
                continue;
            }
            let mut to_remove = Vec::new();
            for (&key, ts) in shard.turnstiles.iter_mut() {
                let before = ts.waiters.len();
                ts.waiters.retain(|&(w, _)| w != tid);
                let waiter_removed = ts.waiters.len() != before;
                if ts.owner_tid == Some(tid) {
                    ts.owner_tid = None;
                } else if waiter_removed {
                    if let Some(own) = ts.owner_tid {
                        push_unique_tid(&mut seeds, own);
                    }
                }
                if ts.waiters.is_empty() {
                    to_remove.push(key);
                }
            }
            for key in to_remove {
                if shard.turnstiles.remove(&key).is_some() {
                    ACTIVE_TURNSTILE_COUNT.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
    }

    push_unique_tid(&mut seeds, tid);
    recompute_owner_boost_chain(seeds);
}

/// Reclaims Turnstile priority metadata for a reaped exited thread so per-shard maps stay bounded.
/// Iterates the 64 shards one at a time (never holding two shard locks simultaneously).
pub fn remove_exited_turnstile_thread(tid: u64) {
    let owned_keys: Vec<u64> = {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(tid)].engine.write();
        ts.threads.remove(&tid);
        ts.owned_keys.remove(&tid).unwrap_or_default()
    };

    let mut seeds = Vec::new();
    let mut touched_ts = !owned_keys.is_empty();

    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) > 0 {
        for shard_entry in &TURNSTILE_SHARDS {
            let mut shard = shard_entry.engine.write();
            if shard.turnstiles.is_empty() {
                continue;
            }
            let mut to_remove = Vec::new();
            for (&key, ts) in shard.turnstiles.iter_mut() {
                let before = ts.waiters.len();
                ts.waiters.retain(|&(w, _)| w != tid);
                if ts.waiters.len() != before {
                    touched_ts = true;
                    if let Some(own) = ts.owner_tid {
                        if own != tid {
                            push_unique_tid(&mut seeds, own);
                        }
                    }
                }
                if ts.owner_tid == Some(tid) {
                    ts.owner_tid = None;
                    touched_ts = true;
                }
                if ts.waiters.is_empty() {
                    to_remove.push(key);
                }
            }
            for key in to_remove {
                if shard.turnstiles.remove(&key).is_some() {
                    ACTIVE_TURNSTILE_COUNT.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
    }

    if touched_ts && !seeds.is_empty() {
        recompute_owner_boost_chain(seeds);
    }
}

/// Removes all process-local turnstile wait queues for `pid` on process exit.
/// Iterates the 64 shards one at a time (never holding two shard locks simultaneously).
pub fn cleanup_turnstiles_for_pid(pid: u32) -> usize {
    if ACTIVE_TURNSTILE_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let pid_tag = pid as u64;
    let mut removed_keys = 0usize;
    let mut detached_waiters: Vec<(u64, u64)> = Vec::new();
    let mut removed_owners: Vec<(u64, u64)> = Vec::new();

    for shard_entry in &TURNSTILE_SHARDS {
        let mut shard = shard_entry.engine.write();
        if shard.turnstiles.is_empty() {
            continue;
        }
        let matching: Vec<u64> = shard
            .turnstiles
            .keys()
            .copied()
            .filter(|&k| (k & (1u64 << 63)) == 0 && (k >> 48) == pid_tag)
            .collect();
        for key in matching {
            if let Some(ts) = shard.turnstiles.remove(&key) {
                ACTIVE_TURNSTILE_COUNT.fetch_sub(1, Ordering::SeqCst);
                removed_keys += 1;
                if let Some(own) = ts.owner_tid {
                    removed_owners.push((own, key));
                }
                for (wtid, _) in ts.waiters {
                    detached_waiters.push((wtid, key));
                }
            }
        }
    }

    for (wtid, key) in detached_waiters {
        let mut ts = THREAD_PRI_SHARDS[tid_shard_index(wtid)].engine.write();
        if let Some(rec) = ts.threads.get_mut(&wtid) {
            if rec.blocked_on_key == Some(key) {
                rec.blocked_on_key = None;
            }
        }
    }
    let mut seeds = Vec::new();
    for (own, key) in removed_owners {
        remove_owned_key(own, key);
        push_unique_tid(&mut seeds, own);
    }
    if !seeds.is_empty() {
        recompute_owner_boost_chain(seeds);
    }
    removed_keys
}

/// Aggregates telemetry counters across all 64 shards one shard at a time.
pub(crate) fn aggregate_turnstile_shard_telemetry() -> (usize, u64, u64) {
    let mut active = 0usize;
    let mut created = 0u64;
    let mut prio_wakes = 0u64;
    for shard_entry in &TURNSTILE_SHARDS {
        let shard = shard_entry.engine.read();
        active += shard.turnstiles.len();
        created += shard.turnstiles_created;
        prio_wakes += shard.prio_wakes;
    }
    (active, created, prio_wakes)
}
