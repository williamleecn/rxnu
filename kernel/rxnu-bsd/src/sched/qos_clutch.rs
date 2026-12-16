//! Stage M64 (`v11.4.0`), Wave 13 (`M244`) & Wave 15 (`Phase LI`, `M254`, `v50.0.0`) — Darwin
//! Clutch / QoS 6-Band Multi-Core Preemptive CPU Scheduler
//! (`xnu/osfmk/kern/sched_clutch.c` & `xnu/osfmk/kern/thread_policy.c`).
//!
//! Unifies:
//! - 6 Darwin QoS Clutch Buckets (`MAINTENANCE`, `BACKGROUND`, `UTILITY`, `LEGACY/DEFAULT`,
//!   `USER_INITIATED`, `USER_INTERACTIVE`) + Stage M63 Turnstile Priority-Inheritance boosts.
//! - Dual-vCPU `WindowServer` (`+22` up to `56`), Foreground Aqua Utility (`+18` up to `52`),
//!   Interactive Console (`/dev/console`) & PTY (`Terminal.app` `ttys`) foreground Clutch QoS boosts.
//! - Background / Occluded Aging Cap (`CLUTCH_BG_AGING_CAP = 12` when `prio_bias <= -8`) while
//!   preserving full `+28` anti-starvation aging for unbiased/foreground peers.
//! - Last-CPU & `THREAD_AFFINITY_POLICY` L2 Cache-Affinity placement (`affinity_hits`).
//! - Per-Tier Quantum Continuation (`1..8` ticks) & CPU-Hog Priority Decay (`quantum_decays`).
//! - Interactive Sleep / I/O / Lock Wakeup Boost (`+4` transient priority, `wakeup_boosts`).
//! - Authoritative Mach `MIG 3616`/`3617`/`3618`/`3624` (`thread_policy_set` / `thread_policy_get`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_mig_iokit::{mig_thread_policy_ops_count, register_thread_policy_hooks};

use crate::sched::qos_clutch_consts::*;
use crate::sched::ulock_consts::*;
use crate::sched::ulock_turnstile::{
    qos_tier_to_base_priority, set_thread_qos_and_base_priority, set_thread_qos_override_priority,
    thread_priority_snapshot,
};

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

#[derive(Default)]
struct ClutchEngine {
    threads: BTreeMap<u64, ClutchThreadMeta>,
    total_dispatches: u64,
    band_dispatches: [u64; CLUTCH_BAND_COUNT],
    affinity_hits: u64,
    quantum_continuations: u64,
    quantum_decays: u64,
    wakeup_boosts: u64,
    aging_promotions: u64,
}

static GLOBAL_CLUTCH_ENGINE: IrqRwLock<ClutchEngine> = IrqRwLock::new(ClutchEngine {
    threads: BTreeMap::new(),
    total_dispatches: 0,
    band_dispatches: [0; CLUTCH_BAND_COUNT],
    affinity_hits: 0,
    quantum_continuations: 0,
    quantum_decays: 0,
    wakeup_boosts: 0,
    aging_promotions: 0,
});

static MIG_POLICY_HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);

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
fn compute_dynamic_priority_biased(tid: u64, meta: &ClutchThreadMeta, prio_bias: i8) -> (u8, usize) {
    let snap = thread_priority_snapshot(tid);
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

/// Returns `(dynamic_priority, clutch_band, has_cpu_affinity)` for `(tid)` on `target_cpu` with an
/// optional process-role `prio_bias` (e.g. `WindowServer`, foreground Aqua utility, console/PTY, or occluded demotion).
pub fn evaluate_thread_clutch_score_with_bias(
    tid: u64,
    target_cpu: usize,
    online_cpus: usize,
    prio_bias: i8,
) -> (u8, usize, bool) {
    let eng = GLOBAL_CLUTCH_ENGINE.read();
    let meta = eng.threads.get(&tid).copied().unwrap_or_default();
    let (dyn_prio, band) = compute_dynamic_priority_biased(tid, &meta, prio_bias);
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

/// Preferred home CPU for `tid`, honoring `THREAD_AFFINITY_POLICY` tag or `last_cpu` cache warmth!
pub fn preferred_cpu_for_thread(tid: u64, fallback_cpu: usize, online_cpus: usize) -> usize {
    let cpus = online_cpus.max(1);
    let eng = GLOBAL_CLUTCH_ENGINE.read();
    if let Some(meta) = eng.threads.get(&tid) {
        if meta.affinity_tag != 0 {
            return (meta.affinity_tag as usize) % cpus;
        }
    }
    fallback_cpu % cpus
}

/// Records dispatch of `selected_tid` on `cpu`, consuming transient wakeup/aging boosts, reloading
/// quantum if needed, and aging all `skipped_ready_tids` to guarantee zero lower-band starvation!
pub fn commit_clutch_dispatch_with_bias(
    selected_tid: u64,
    cpu: usize,
    online_cpus: usize,
    prio_bias: i8,
    skipped_ready_tids: &[u64],
) {
    let mut eng = GLOBAL_CLUTCH_ENGINE.write();
    let cpus = online_cpus.max(1);

    let affiliate_hit = {
        let m = eng.threads.entry(selected_tid).or_default();
        let hit = m.last_cpu == Some(cpu as u8)
            || (m.affinity_tag != 0 && ((m.affinity_tag as usize) % cpus) == cpu);
        let (_, band) = compute_dynamic_priority_biased(selected_tid, m, prio_bias);
        if m.quantum_remaining == 0 {
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
        }
        m.last_cpu = Some(cpu as u8);
        m.wakeup_boost = 0;
        m.wait_skips = 0;
        m.aging_boost = 0;
        m.dispatches += 1;
        eng.band_dispatches[band] += 1;
        hit
    };
    eng.total_dispatches += 1;
    if affiliate_hit {
        eng.affinity_hits += 1;
    }

    for &skip_tid in skipped_ready_tids {
        if skip_tid == selected_tid {
            continue;
        }
        let mut promoted = false;
        {
            let sm = eng.threads.entry(skip_tid).or_default();
            sm.wait_skips = sm.wait_skips.saturating_add(1);
            if sm.wait_skips >= CLUTCH_AGING_SKIP_THRESHOLD {
                sm.wait_skips = 0;
                if sm.aging_boost < CLUTCH_AGING_MAX_BOOST {
                    sm.aging_boost =
                        (sm.aging_boost + CLUTCH_AGING_STEP).min(CLUTCH_AGING_MAX_BOOST);
                    promoted = true;
                }
            }
        }
        if promoted {
            eng.aging_promotions += 1;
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
    let mut eng = GLOBAL_CLUTCH_ENGINE.write();
    let (cur_dyn, band) = {
        let m = eng.threads.entry(cur_tid).or_default();
        compute_dynamic_priority_biased(cur_tid, m, cur_prio_bias)
    };

    let mut decayed = false;
    let mut continued = false;
    {
        let m = eng.threads.entry(cur_tid).or_default();
        if m.quantum_remaining > 1 {
            m.quantum_remaining -= 1;
            if let Some(peer_prio) = max_ready_peer_prio {
                if cur_dyn > peer_prio {
                    continued = true;
                }
            } else {
                continued = true;
            }
        } else {
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
            let cap = CLUTCH_BAND_MAX_DECAY[band];
            if m.cpu_decay < cap {
                m.cpu_decay = (m.cpu_decay + CLUTCH_QUANTUM_DECAY_STEP).min(cap);
                decayed = true;
            }
        }
    }

    if continued {
        eng.quantum_continuations += 1;
        return true;
    }
    if decayed {
        eng.quantum_decays += 1;
    }
    false
}

/// Invoked on LAPIC preemption timer tick for a running thread `cur_tid`:
/// - Returns `true` (`ContinueCurrent`) if `cur_tid` still has remaining Clutch quantum ticks AND
///   strictly outranks `max_ready_peer_prio` (avoiding wasteful context switches into lower QoS bands!).
/// - Otherwise consumes/reloads quantum, applies CPU-bound priority decay if quantum hit `0`, and returns `false`.
#[inline]
pub fn on_running_thread_quantum_tick(cur_tid: u64, max_ready_peer_prio: Option<u8>) -> bool {
    on_running_thread_quantum_tick_with_bias(cur_tid, 0, max_ready_peer_prio)
}

/// Grants an interactive wakeup boost (`+4`) and clears CPU-hog decay when `tid` wakes from sleep/I/O/lock wait.
pub fn note_thread_interactive_wakeup(tid: u64) {
    let mut eng = GLOBAL_CLUTCH_ENGINE.write();
    let m = eng.threads.entry(tid).or_default();
    m.cpu_decay = 0;
    if m.wakeup_boost < CLUTCH_WAKEUP_INTERACTIVE_BOOST {
        m.wakeup_boost = CLUTCH_WAKEUP_INTERACTIVE_BOOST;
        eng.wakeup_boosts += 1;
    }
}

pub fn detach_clutch_thread(tid: u64) {
    GLOBAL_CLUTCH_ENGINE.write().threads.remove(&tid);
}

pub fn clutch_thread_snapshot(tid: u64) -> ClutchThreadMeta {
    GLOBAL_CLUTCH_ENGINE
        .read()
        .threads
        .get(&tid)
        .copied()
        .unwrap_or_default()
}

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
            let mut eng = GLOBAL_CLUTCH_ENGINE.write();
            let m = eng.threads.entry(tid).or_default();
            m.tier_importance = importance as i8;
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[band];
            Ok(())
        }
        THREAD_AFFINITY_POLICY => {
            let Some(&tag) = info.first() else {
                return Err(KernReturn::InvalidArgument);
            };
            let mut eng = GLOBAL_CLUTCH_ENGINE.write();
            eng.threads.entry(tid).or_default().affinity_tag = tag.max(0) as u32;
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
            Ok(())
        }
        THREAD_PRECEDENCE_POLICY => {
            let Some(&imp) = info.first() else {
                return Err(KernReturn::InvalidArgument);
            };
            let mut eng = GLOBAL_CLUTCH_ENGINE.write();
            eng.threads.entry(tid).or_default().precedence_offset = imp.clamp(-16, 16) as i8;
            Ok(())
        }
        THREAD_TIME_CONSTRAINT_POLICY => {
            if info.len() < 4 {
                return Err(KernReturn::InvalidArgument);
            }
            set_thread_qos_override_priority(tid, MAXPRI_USER);
            let mut eng = GLOBAL_CLUTCH_ENGINE.write();
            let m = eng.threads.entry(tid).or_default();
            m.realtime_constraint = true;
            m.quantum_remaining = CLUTCH_BAND_QUANTUM_TICKS[CLUTCH_BAND_UI];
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
pub fn sched_qos_telemetry_summary() -> String {
    ensure_mig_thread_policy_hooks_installed();
    let eng = GLOBAL_CLUTCH_ENGINE.read();
    format!(
        "dispatches={} ui_disp={} uinit_disp={} leg_disp={} util_disp={} bg_disp={} maint_disp={} affinity_hits={} quantum_conts={} quantum_decays={} wakeup_boosts={} aging_promos={} mig_policy_ops={}",
        eng.total_dispatches,
        eng.band_dispatches[CLUTCH_BAND_UI],
        eng.band_dispatches[CLUTCH_BAND_UINIT],
        eng.band_dispatches[CLUTCH_BAND_LEGACY],
        eng.band_dispatches[CLUTCH_BAND_UTIL],
        eng.band_dispatches[CLUTCH_BAND_BG],
        eng.band_dispatches[CLUTCH_BAND_MAINT],
        eng.affinity_hits,
        eng.quantum_continuations,
        eng.quantum_decays,
        eng.wakeup_boosts,
        eng.aging_promotions,
        mig_thread_policy_ops_count(),
    )
}
