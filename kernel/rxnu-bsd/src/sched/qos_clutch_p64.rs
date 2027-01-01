#![forbid(unsafe_code)]

//! Authoritative Mach `MIG 3616`/`3617`/`3618`/`3624` (`thread_policy_set` / `thread_policy_get`)
//! Bridge Hooks & Sharded `sysctl kern.sched_qos_summary` (`[1, 145]`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use rxnu_mach::KernReturn;
use rxnu_mig_iokit::{mig_thread_policy_ops_count, register_thread_policy_hooks};

use crate::sched::qos_clutch_consts::*;
use crate::sched::ulock_consts::*;
use crate::sched::ulock_turnstile::{
    qos_tier_to_base_priority, set_thread_qos_and_base_priority, set_thread_qos_override_priority,
    thread_priority_snapshot,
};

use super::{
    clutch_active_thread_count_per_shard, clutch_thread_snapshot, get_or_insert_meta,
    qos_tier_to_clutch_band, shard_for, CLUTCH_ACTIVE_THREADS, CLUTCH_AFFINITY_HITS,
    CLUTCH_AGING_PROMOS, CLUTCH_ANY_AFFINITY_TAG, CLUTCH_BAND_DISPATCHES, CLUTCH_EDF_SELECTIONS,
    CLUTCH_INTERACTIVITY_UPDATES, CLUTCH_POLICY_GEN, CLUTCH_QUANTUM_CONTS, CLUTCH_QUANTUM_DECAYS,
    CLUTCH_SHARDS, CLUTCH_TOTAL_DISPATCHES, CLUTCH_WAKEUP_BOOSTS,
};

static MIG_POLICY_HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);

fn hook_mig_thread_policy_set(tid: u64, flavor: u32, info: &[i32]) -> Result<(), KernReturn> {
    match flavor {
        THREAD_QOS_POLICY => {
            if info.len() < 2 {
                return Err(KernReturn::InvalidArgument);
            }
            let tier = info[0];
            let importance = info[1];
            if !(0..=6).contains(&tier)
                || !(THREAD_QOS_MIN_TIER_IMPORTANCE..=0).contains(&importance)
            {
                return Err(KernReturn::InvalidArgument);
            }
            let qos = tier as u8;
            let base = qos_tier_to_base_priority(qos, importance);
            set_thread_qos_and_base_priority(tid, qos, base, 0);
            let band = qos_tier_to_clutch_band(qos, base);
            let inserted = {
                let mut eng = shard_for(tid).engine.write();
                let (m, is_new) = get_or_insert_meta(&mut eng.threads, tid);
                m.tier_importance = importance as i8;
                m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
                is_new
            };
            if inserted {
                CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
            }
            CLUTCH_INTERACTIVITY_UPDATES.fetch_add(1, Ordering::Relaxed);
            CLUTCH_POLICY_GEN.fetch_add(1, Ordering::Release);
            Ok(())
        }
        THREAD_AFFINITY_POLICY => {
            let Some(&tag) = info.first() else {
                return Err(KernReturn::InvalidArgument);
            };
            let clean_tag = tag.max(0) as u32;
            if clean_tag != 0 {
                CLUTCH_ANY_AFFINITY_TAG.store(true, Ordering::Release);
            }
            let inserted = {
                let mut eng = shard_for(tid).engine.write();
                let (m, is_new) = get_or_insert_meta(&mut eng.threads, tid);
                m.affinity_tag = clean_tag;
                is_new
            };
            if inserted {
                CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
            }
            CLUTCH_POLICY_GEN.fetch_add(1, Ordering::Release);
            Ok(())
        }
        THREAD_BACKGROUND_POLICY => {
            let Some(&prio) = info.first() else {
                return Err(KernReturn::InvalidArgument);
            };
            if prio == THREAD_BACKGROUND_POLICY_DARWIN_BG {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
            } else {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
            }
            CLUTCH_INTERACTIVITY_UPDATES.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        THREAD_PRECEDENCE_POLICY => {
            let Some(&imp) = info.first() else {
                return Err(KernReturn::InvalidArgument);
            };
            let inserted = {
                let mut eng = shard_for(tid).engine.write();
                let (m, is_new) = get_or_insert_meta(&mut eng.threads, tid);
                m.precedence_offset = imp.clamp(-16, 16) as i8;
                is_new
            };
            if inserted {
                CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
            }
            CLUTCH_POLICY_GEN.fetch_add(1, Ordering::Release);
            Ok(())
        }
        THREAD_TIME_CONSTRAINT_POLICY => {
            if info.len() < 4 {
                return Err(KernReturn::InvalidArgument);
            }
            set_thread_qos_override_priority(tid, MAXPRI_USER);
            let inserted = {
                let mut eng = shard_for(tid).engine.write();
                let (m, is_new) = get_or_insert_meta(&mut eng.threads, tid);
                m.realtime_constraint = true;
                m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[CLUTCH_BAND_UI];
                is_new
            };
            if inserted {
                CLUTCH_ACTIVE_THREADS.fetch_add(1, Ordering::Relaxed);
            }
            CLUTCH_EDF_SELECTIONS.fetch_add(1, Ordering::Relaxed);
            CLUTCH_POLICY_GEN.fetch_add(1, Ordering::Release);
            Ok(())
        }
        THREAD_EXTENDED_POLICY | THREAD_LATENCY_QOS_POLICY | THREAD_THROUGHPUT_QOS_POLICY => Ok(()),
        _ => Err(KernReturn::InvalidArgument),
    }
}

fn hook_mig_thread_policy_get(
    tid: u64,
    flavor: u32,
    req_cnt: usize,
    get_default: bool,
) -> Result<Vec<i32>, KernReturn> {
    let snap = thread_priority_snapshot(tid);
    let meta = clutch_thread_snapshot(tid);
    match flavor {
        THREAD_QOS_POLICY => {
            if req_cnt < 2 {
                return Err(KernReturn::InvalidArgument);
            }
            if get_default {
                Ok(vec![THREAD_QOS_UNSPECIFIED as i32, 0])
            } else {
                Ok(vec![snap.qos_tier as i32, meta.tier_importance as i32])
            }
        }
        THREAD_AFFINITY_POLICY => Ok(vec![if get_default {
            0
        } else {
            meta.affinity_tag as i32
        }]),
        THREAD_BACKGROUND_POLICY => Ok(vec![
            if !get_default && snap.qos_tier == THREAD_QOS_BACKGROUND {
                THREAD_BACKGROUND_POLICY_DARWIN_BG
            } else {
                0
            },
        ]),
        THREAD_PRECEDENCE_POLICY => Ok(vec![if get_default {
            0
        } else {
            meta.precedence_offset as i32
        }]),
        THREAD_TIME_CONSTRAINT_POLICY => {
            if req_cnt < 4 {
                return Err(KernReturn::InvalidArgument);
            }
            Ok(vec![0, 1_000, 2_000, 1])
        }
        _ => Ok(vec![0i32; req_cnt]),
    }
}

fn hook_thread_voucher_qos(tid: u64, prio_opt: Option<u8>) {
    set_thread_qos_override_priority(tid, prio_opt.unwrap_or(0));
}

pub fn ensure_mig_thread_policy_hooks_installed() {
    if !MIG_POLICY_HOOKS_INSTALLED.swap(true, Ordering::AcqRel) {
        register_thread_policy_hooks(
            Some(hook_mig_thread_policy_set),
            Some(hook_mig_thread_policy_get),
        );
        rxnu_mach::voucher::register_thread_voucher_qos_hook(Some(hook_thread_voucher_qos));
    }
}

/// Formats `sysctl kern.sched_qos_summary` (`[1, 145]`).
/// Aggregates active threads across the 16 shards one shard at a time without blocking unrelated cores.
pub fn sched_qos_telemetry_summary() -> String {
    ensure_mig_thread_policy_hooks_installed();
    let active_threads: usize = clutch_active_thread_count_per_shard().into_iter().sum();
    format!(
        "dispatches={} ui_disp={} uinit_disp={} leg_disp={} util_disp={} bg_disp={} maint_disp={} affinity_hits={} quantum_conts={} quantum_decays={} wakeup_boosts={} aging_promos={} mig_policy_ops={} active_threads={} interactivity_updates={} edf_selections={} shards={}",
        CLUTCH_TOTAL_DISPATCHES.load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_UI].load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_UINIT].load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_LEGACY].load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_UTIL].load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_BG].load(Ordering::Relaxed),
        CLUTCH_BAND_DISPATCHES[CLUTCH_BAND_MAINT].load(Ordering::Relaxed),
        CLUTCH_AFFINITY_HITS.load(Ordering::Relaxed),
        CLUTCH_QUANTUM_CONTS.load(Ordering::Relaxed),
        CLUTCH_QUANTUM_DECAYS.load(Ordering::Relaxed),
        CLUTCH_WAKEUP_BOOSTS.load(Ordering::Relaxed),
        CLUTCH_AGING_PROMOS.load(Ordering::Relaxed),
        mig_thread_policy_ops_count(),
        active_threads,
        CLUTCH_INTERACTIVITY_UPDATES.load(Ordering::Relaxed),
        CLUTCH_EDF_SELECTIONS.load(Ordering::Relaxed),
        CLUTCH_SHARDS,
    )
}
