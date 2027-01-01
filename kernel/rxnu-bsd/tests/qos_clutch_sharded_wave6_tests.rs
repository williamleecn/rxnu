//! Wave 6 Track 3 — Integration Tests for 16-Shard 64B-Aligned Darwin 25 QoS Clutch Scheduler:
//! - 64B cache-line alignment and size padding of Clutch shards
//! - SplitMix64 distribution uniformity across all 16 shards
//! - 8-thread concurrent QoS Clutch registration, bucket transitions, urgency scoring, and aging
//! - Telemetry accuracy and sysctl `kern.sched_qos_summary` format compatibility

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::sched::qos_clutch::*;
use rxnu_bsd::sched::qos_clutch_consts::*;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::set_thread_qos_and_base_priority;

fn parse_kv(summary: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for tok in summary.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if let Ok(n) = v.parse::<u64>() {
                map.insert(k.to_string(), n);
            }
        }
    }
    map
}

#[test]
fn test_w6_clutch_shard_alignment_and_splitmix64_distribution() {
    assert_eq!(CLUTCH_SHARDS, 16);
    assert_eq!(
        clutch_shard_align_bytes(),
        64,
        "each Clutch shard must be 64B cache-line aligned"
    );
    assert_eq!(
        clutch_shard_size_bytes() % 64,
        0,
        "each Clutch shard size must be a multiple of 64B to avoid false sharing"
    );

    // Deterministic SplitMix64 hash distribution across sequential thread/PID keys.
    let mut hits = [0usize; CLUTCH_SHARDS];
    let total_keys = 16_000u64;
    for tid in 1..=total_keys {
        let idx = clutch_shard_index(tid);
        assert!(idx < CLUTCH_SHARDS);
        hits[idx] += 1;
        // Pure deterministic mapping.
        assert_eq!(idx, clutch_shard_index(tid));
    }

    // All 16 shards must receive traffic within reasonable statistical bounds around 1000.
    for (shard_idx, &count) in hits.iter().enumerate() {
        assert!(
            (800..=1200).contains(&count),
            "shard {shard_idx} got {count} keys out of {total_keys} (expected ~1000)"
        );
    }
}

#[test]
fn test_w6_clutch_8thread_concurrent_qos_transitions_and_telemetry() {
    ensure_mig_thread_policy_hooks_installed();

    let num_workers = 8usize;
    let threads_per_worker = 24usize;
    let base_tid = 6_000_000u64;
    let barrier = Arc::new(Barrier::new(num_workers));

    let before = parse_kv(&sched_qos_telemetry_summary());
    let before_disp = before["dispatches"];
    let before_wake = before["wakeup_boosts"];
    let before_decay = before["quantum_decays"];
    let before_promo = before["aging_promos"];

    let handles: Vec<_> = (0..num_workers)
        .map(|worker_id| {
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                let mut local_tids = Vec::with_capacity(threads_per_worker);
                for i in 0..threads_per_worker {
                    let tid = base_tid + (worker_id as u64) * 100 + (i as u64);
                    local_tids.push(tid);

                    // Register QoS bucket across all 6 Darwin bands.
                    match i % 6 {
                        0 => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_MAINTENANCE,
                            MAXPRI_THROTTLE,
                            20,
                        ),
                        1 => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_BACKGROUND,
                            BASEPRI_BACKGROUND,
                            10,
                        ),
                        2 => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_UTILITY,
                            BASEPRI_UTILITY,
                            5,
                        ),
                        3 => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_LEGACY,
                            BASEPRI_DEFAULT,
                            0,
                        ),
                        4 => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_USER_INITIATED,
                            BASEPRI_USER_INITIATED,
                            0,
                        ),
                        _ => set_thread_qos_and_base_priority(
                            tid,
                            THREAD_QOS_USER_INTERACTIVE,
                            BASEPRI_USER_INTERACTIVE,
                            0,
                        ),
                    }

                    // Initial interactive wakeup boost.
                    note_thread_interactive_wakeup(tid);
                    let snap_w = clutch_thread_snapshot(tid);
                    assert_eq!(snap_w.wakeup_boost, CLUTCH_WAKEUP_INTERACTIVE_BOOST);

                    // Evaluate urgency score & band mapping.
                    let (prio, band, _) =
                        evaluate_thread_clutch_score_with_bias(tid, worker_id % 4, 4, 0);
                    assert!(prio >= 1 && prio <= MAXPRI_USER);
                    assert_eq!(band, i % 6);

                    // Dispatch with a cross-worker peer skipped list to exercise independent shards.
                    let peer = base_tid + (((worker_id + 1) % num_workers) as u64) * 100 + (i as u64);
                    for _ in 0..CLUTCH_AGING_SKIP_THRESHOLD {
                        commit_clutch_dispatch(tid, worker_id % 4, 4, &[peer]);
                    }

                    // Drain quantum until decay triggers on non-maintenance bands.
                    if band > CLUTCH_BAND_MAINT {
                        let mut saw_decay = false;
                        for _ in 0..16 {
                            if !on_running_thread_quantum_tick(tid, Some(1)) {
                                saw_decay = true;
                                break;
                            }
                        }
                        assert!(saw_decay, "expected quantum decay on band {band} tid {tid}");
                    }
                }

                // Verify all local threads remain tracked and queryable.
                for &tid in &local_tids {
                    let s = clutch_thread_snapshot(tid);
                    assert!(s.dispatches >= CLUTCH_AGING_SKIP_THRESHOLD as u64);
                }

                // Detach all threads created by this worker.
                for &tid in &local_tids {
                    detach_clutch_thread(tid);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let after_summary = sched_qos_telemetry_summary();
    let after = parse_kv(&after_summary);

    // Preserve backward-compatible sysctl format keys plus new sharded metrics.
    for key in [
        "dispatches",
        "ui_disp",
        "uinit_disp",
        "leg_disp",
        "util_disp",
        "bg_disp",
        "maint_disp",
        "affinity_hits",
        "quantum_conts",
        "quantum_decays",
        "wakeup_boosts",
        "aging_promos",
        "mig_policy_ops",
        "active_threads",
        "interactivity_updates",
        "edf_selections",
        "shards",
    ] {
        assert!(
            after.contains_key(key),
            "missing key `{key}` in summary: {after_summary}"
        );
    }

    assert_eq!(after["shards"], CLUTCH_SHARDS as u64);
    let expected_dispatches =
        (num_workers * threads_per_worker * (CLUTCH_AGING_SKIP_THRESHOLD as usize)) as u64;
    assert!(
        after["dispatches"] >= before_disp + expected_dispatches,
        "dispatches delta too small: before={before_disp} after={}",
        after["dispatches"]
    );
    assert!(
        after["wakeup_boosts"] >= before_wake + (num_workers * threads_per_worker) as u64,
        "wakeup_boosts did not advance as expected"
    );
    assert!(
        after["quantum_decays"] > before_decay,
        "quantum_decays did not advance"
    );
    assert!(
        after["aging_promos"] > before_promo,
        "aging_promos did not advance"
    );

    // Per-shard aggregation must equal reported active_threads.
    let per_shard_sum: usize = clutch_active_thread_count_per_shard().into_iter().sum();
    assert_eq!(after["active_threads"] as usize, per_shard_sum);
}

#[test]
fn test_w6_clutch_detach_updates_shard_counts_and_background_aging_cap() {
    let tid_fg = 6_900_001u64;
    let tid_bg = 6_900_002u64;
    let tid_runner = 6_900_003u64;

    set_thread_qos_and_base_priority(tid_fg, THREAD_QOS_MAINTENANCE, MAXPRI_THROTTLE, 20);
    set_thread_qos_and_base_priority(tid_bg, THREAD_QOS_MAINTENANCE, MAXPRI_THROTTLE, 20);
    set_thread_qos_and_base_priority(tid_runner, THREAD_QOS_USER_INITIATED, BASEPRI_USER_INITIATED, 0);

    for _ in 0..48 {
        commit_clutch_dispatch(tid_runner, 0, 4, &[tid_fg, tid_bg]);
    }

    let (fg_prio, _, _) = evaluate_thread_clutch_score_with_bias(tid_fg, 0, 4, 0);
    let (bg_prio, _, _) =
        evaluate_thread_clutch_score_with_bias(tid_bg, 0, 4, CLUTCH_OCCLUDED_SPRINGBOARD_PENALTY);

    assert_eq!(fg_prio, MAXPRI_THROTTLE + CLUTCH_AGING_MAX_BOOST);
    assert!(
        bg_prio <= MAXPRI_THROTTLE + (CLUTCH_BG_AGING_CAP as u8),
        "occluded/background thread aging must be capped by CLUTCH_BG_AGING_CAP (got {bg_prio})"
    );

    detach_clutch_thread(tid_fg);
    detach_clutch_thread(tid_bg);
    detach_clutch_thread(tid_runner);

    let per_shard_sum: usize = clutch_active_thread_count_per_shard().into_iter().sum();
    let summary = parse_kv(&sched_qos_telemetry_summary());
    assert_eq!(summary["active_threads"] as usize, per_shard_sum);
}
