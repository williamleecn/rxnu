#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) hierarchical Clutch bucket/thread-group scheduler,
//! AMP E/P-cluster edge migration, EDF realtime queue, urgency accounting,
//! interrupt/preemption hygiene telemetry, and workload configuration parity.
//!
//! Grounded directly in:
//! - `osfmk/kern/sched.h` (`TH_BUCKET_*`)
//! - `osfmk/kern/sched_clutch.h`
//! - `osfmk/kern/sched_amp_common.h`
//! - `osfmk/kern/sched_rt.h`
//! - `osfmk/kern/sched_urgency.h`
//! - `osfmk/kern/sched_hygiene.h`
//! - `osfmk/kern/workload_config.h`

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// 1. Hierarchical Clutch Bucket & Thread-Group Scheduler (sched_clutch.h / sched.h)

pub const TH_BUCKET_FIXPRI: u8 = 0;
pub const TH_BUCKET_SHARE_FG: u8 = 1;
pub const TH_BUCKET_SHARE_IN: u8 = 2;
pub const TH_BUCKET_SHARE_DF: u8 = 3;
pub const TH_BUCKET_SHARE_UT: u8 = 4;
pub const TH_BUCKET_SHARE_BG: u8 = 5;
pub const TH_BUCKET_RUN: u8 = 6;
pub const TH_BUCKET_SCHED_MAX: usize = TH_BUCKET_RUN as usize;
pub const TH_BUCKET_MAX: usize = 7;

pub const CLUTCH_INTERACTIVITY_MAX: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SchedBucket {
    Fixpri = TH_BUCKET_FIXPRI,
    ShareFg = TH_BUCKET_SHARE_FG,
    ShareIn = TH_BUCKET_SHARE_IN,
    ShareDf = TH_BUCKET_SHARE_DF,
    ShareUt = TH_BUCKET_SHARE_UT,
    ShareBg = TH_BUCKET_SHARE_BG,
}

impl SchedBucket {
    pub const ALL: [Self; TH_BUCKET_SCHED_MAX] = [Self::Fixpri, Self::ShareFg, Self::ShareIn, Self::ShareDf, Self::ShareUt, Self::ShareBg];

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            TH_BUCKET_FIXPRI => Some(Self::Fixpri),
            TH_BUCKET_SHARE_FG => Some(Self::ShareFg),
            TH_BUCKET_SHARE_IN => Some(Self::ShareIn),
            TH_BUCKET_SHARE_DF => Some(Self::ShareDf),
            TH_BUCKET_SHARE_UT => Some(Self::ShareUt),
            TH_BUCKET_SHARE_BG => Some(Self::ShareBg),
            _ => None,
        }
    }

    /// Base EDF scheduling quantum/deadline offset (ns) per bucket.
    #[inline]
    pub const fn root_deadline_window_ns(self) -> u64 {
        match self {
            Self::Fixpri => 1_000_000,
            Self::ShareFg => 4_000_000,
            Self::ShareIn => 8_000_000,
            Self::ShareDf => 16_000_000,
            Self::ShareUt => 32_000_000,
            Self::ShareBg => 64_000_000,
        }
    }

    /// Default warp budget (ns) granted to avoid starvation on higher-bucket bursts.
    #[inline]
    pub const fn default_warp_budget_ns(self) -> u64 {
        match self {
            Self::Fixpri => 0,
            Self::ShareFg => 8_000_000,
            Self::ShareIn => 6_000_000,
            Self::ShareDf => 4_000_000,
            Self::ShareUt => 2_000_000,
            Self::ShareBg => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClutchBucket {
    pub thread_group_id: u64,
    pub bucket: SchedBucket,
    pub runnable_threads: u32,
    pub interactivity_score: u8,
    pub warp_remaining_ns: u64,
    pub bound: bool,
}

impl ClutchBucket {
    pub const fn new(thread_group_id: u64, bucket: SchedBucket, bound: bool) -> Self {
        Self {
            thread_group_id,
            bucket,
            runnable_threads: 0,
            interactivity_score: 0,
            warp_remaining_ns: bucket.default_warp_budget_ns(),
            bound,
        }
    }

    /// Updates interactivity score clamped to `[0..=16]` from CPU vs voluntary sleep times.
    pub fn update_interactivity(&mut self, cpu_time_ns: u64, sleep_time_ns: u64) {
        let total = cpu_time_ns.saturating_add(sleep_time_ns);
        if total == 0 {
            self.interactivity_score = 0;
            return;
        }
        let ratio = (sleep_time_ns.saturating_mul(CLUTCH_INTERACTIVITY_MAX as u64)) / total;
        self.interactivity_score = ratio.min(CLUTCH_INTERACTIVITY_MAX as u64) as u8;
    }

    /// Consumes warp budget if available; returns `true` if warp was granted.
    pub fn consume_warp(&mut self, delta_ns: u64) -> bool {
        if self.warp_remaining_ns == 0 {
            return false;
        }
        self.warp_remaining_ns = self.warp_remaining_ns.saturating_sub(delta_ns);
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClutchRootBucket {
    pub bucket: SchedBucket,
    pub runnable_count: u32,
    pub deadline_ns: u64,
    pub warp_available: bool,
}

impl ClutchRootBucket {
    pub const fn new(bucket: SchedBucket) -> Self {
        Self {
            bucket,
            runnable_count: 0,
            deadline_ns: u64::MAX,
            warp_available: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClutchRoot {
    pub pset_id: u32,
    pub unbound_buckets: [ClutchRootBucket; TH_BUCKET_SCHED_MAX],
    pub bound_buckets: [ClutchRootBucket; TH_BUCKET_SCHED_MAX],
    pub unbound_runnable_bitmap: u8,
    pub bound_runnable_bitmap: u8,
    pub unbound_warp_bitmap: u8,
}

impl ClutchRoot {
    pub const fn new(pset_id: u32) -> Self {
        Self {
            pset_id,
            unbound_buckets: [
                ClutchRootBucket::new(SchedBucket::Fixpri), ClutchRootBucket::new(SchedBucket::ShareFg),
                ClutchRootBucket::new(SchedBucket::ShareIn), ClutchRootBucket::new(SchedBucket::ShareDf),
                ClutchRootBucket::new(SchedBucket::ShareUt), ClutchRootBucket::new(SchedBucket::ShareBg),
            ],
            bound_buckets: [
                ClutchRootBucket::new(SchedBucket::Fixpri), ClutchRootBucket::new(SchedBucket::ShareFg),
                ClutchRootBucket::new(SchedBucket::ShareIn), ClutchRootBucket::new(SchedBucket::ShareDf),
                ClutchRootBucket::new(SchedBucket::ShareUt), ClutchRootBucket::new(SchedBucket::ShareBg),
            ],
            unbound_runnable_bitmap: 0,
            bound_runnable_bitmap: 0,
            unbound_warp_bitmap: 0,
        }
    }

    pub fn enqueue(&mut self, cb: &ClutchBucket, now_ns: u64) {
        let idx = cb.bucket.index();
        let bit = 1u8 << idx;
        let deadline = now_ns.saturating_add(cb.bucket.root_deadline_window_ns());
        let rb = if cb.bound {
            self.bound_runnable_bitmap |= bit;
            &mut self.bound_buckets[idx]
        } else {
            self.unbound_runnable_bitmap |= bit;
            if cb.warp_remaining_ns > 0 {
                self.unbound_warp_bitmap |= bit;
            }
            &mut self.unbound_buckets[idx]
        };
        rb.runnable_count = rb.runnable_count.saturating_add(cb.runnable_threads.max(1));
        rb.deadline_ns = rb.deadline_ns.min(deadline);
        rb.warp_available = cb.warp_remaining_ns > 0;
    }

    /// Selects the next runnable unbound root bucket:
    /// 1) `TH_BUCKET_FIXPRI` always wins when runnable.
    /// 2) Otherwise choose a bucket with `warp_available` and earliest deadline.
    /// 3) Otherwise EDF across all runnable unbound root buckets.
    pub fn select_next_unbound_edf(&self) -> Option<SchedBucket> {
        if (self.unbound_runnable_bitmap & (1u8 << TH_BUCKET_FIXPRI)) != 0 {
            return Some(SchedBucket::Fixpri);
        }
        let mut best: Option<(u64, SchedBucket)> = None;
        let warp_candidates = self.unbound_runnable_bitmap & self.unbound_warp_bitmap;
        let mask = if warp_candidates != 0 { warp_candidates } else { self.unbound_runnable_bitmap };
        for b in SchedBucket::ALL {
            let idx = b.index();
            if (mask & (1u8 << idx)) != 0 {
                let d = self.unbound_buckets[idx].deadline_ns;
                match best {
                    None => best = Some((d, b)),
                    Some((bd, bb)) if d < bd || (d == bd && b.index() < bb.index()) => {
                        best = Some((d, b));
                    }
                    _ => {}
                }
            }
        }
        best.map(|(_, b)| b)
    }
}

// 2. AMP P-Core / E-Core Edge Migration Policy (sched_amp_common.h)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PsetClusterType {
    Efficiency = 0,
    Performance = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmpEdgeConfig {
    pub spill_threshold: u32,
    pub steal_threshold: u32,
    pub migration_allowed: bool,
}

#[derive(Debug, Clone)]
pub struct AmpEdgeMatrix {
    pub e_load: u32,
    pub p_load: u32,
    pub edges: [[AmpEdgeConfig; TH_BUCKET_SCHED_MAX]; 2], // [src_cluster][bucket]
}

impl AmpEdgeMatrix {
    pub const fn default_darwin25() -> Self {
        let p_to_e = [
            AmpEdgeConfig { spill_threshold: 4, steal_threshold: 2, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 2, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 2, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 1, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 1, steal_threshold: 0, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 0, steal_threshold: 0, migration_allowed: false },
        ];
        let e_to_p = [
            AmpEdgeConfig { spill_threshold: 1, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 1, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 2, steal_threshold: 1, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 3, steal_threshold: 2, migration_allowed: true },
            AmpEdgeConfig { spill_threshold: 4, steal_threshold: 3, migration_allowed: false },
            AmpEdgeConfig { spill_threshold: 0, steal_threshold: 0, migration_allowed: false },
        ];
        Self {
            e_load: 0,
            p_load: 0,
            edges: [e_to_p, p_to_e],
        }
    }

    /// Recommends initial cluster for a thread's scheduling bucket (QoS pinning).
    #[inline]
    pub const fn recommend_cluster(&self, bucket: SchedBucket) -> PsetClusterType {
        match bucket {
            SchedBucket::Fixpri | SchedBucket::ShareFg | SchedBucket::ShareIn => PsetClusterType::Performance,
            SchedBucket::ShareDf | SchedBucket::ShareUt | SchedBucket::ShareBg => PsetClusterType::Efficiency,
        }
    }

    /// Determines whether a thread in `bucket` should spill from `src` to the peer cluster.
    #[inline]
    pub fn should_spill(&self, src: PsetClusterType, bucket: SchedBucket) -> bool {
        let edge = self.edges[src as usize][bucket.index()];
        if !edge.migration_allowed {
            return false;
        }
        let (src_load, dst_load) = match src {
            PsetClusterType::Efficiency => (self.e_load, self.p_load),
            PsetClusterType::Performance => (self.p_load, self.e_load),
        };
        src_load >= edge.spill_threshold && src_load > dst_load
    }

    /// Determines whether an idle `dst` cluster should steal a runnable thread from peer.
    #[inline]
    pub fn should_steal(&self, dst: PsetClusterType, bucket: SchedBucket, src_runnable: u32) -> bool {
        let src = match dst {
            PsetClusterType::Efficiency => PsetClusterType::Performance,
            PsetClusterType::Performance => PsetClusterType::Efficiency,
        };
        let edge = self.edges[src as usize][bucket.index()];
        edge.migration_allowed && src_runnable >= edge.steal_threshold
    }
}

// 3. Earliest-Deadline-First Realtime Queue (sched_rt.h)

pub const DEFAULT_RT_DEADLINE_EPSILON_NS: u64 = 50_000;
pub const DEFAULT_RT_CONSTRAINT_THRESHOLD_NS: u64 = 50_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtAdmissionError {
    ZeroComputation,
    ComputationExceedsConstraint,
    ConstraintExceedsThreshold,
    DeadlineBeforeComputation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtThreadEntry {
    pub thread_id: u64,
    pub period_ns: u64,
    pub computation_ns: u64,
    pub constraint_ns: u64,
    pub deadline_ns: u64,
}

#[derive(Debug, Clone)]
pub struct RtRunQueue {
    pub entries: Vec<RtThreadEntry>,
    pub constraint_threshold_ns: u64,
    pub deadline_epsilon_ns: u64,
    pub spill_pending: bool,
}

impl RtRunQueue {
    pub const fn new(constraint_threshold_ns: u64, deadline_epsilon_ns: u64) -> Self {
        Self {
            entries: Vec::new(),
            constraint_threshold_ns,
            deadline_epsilon_ns,
            spill_pending: false,
        }
    }

    #[inline]
    pub fn rt_deadline_add(d: u64, e: u64) -> u64 {
        d.saturating_add(e)
    }

    pub fn admit_and_enqueue(&mut self, entry: RtThreadEntry) -> Result<(), RtAdmissionError> {
        if entry.computation_ns == 0 {
            return Err(RtAdmissionError::ZeroComputation);
        }
        if entry.computation_ns > entry.constraint_ns {
            return Err(RtAdmissionError::ComputationExceedsConstraint);
        }
        if entry.constraint_ns > self.constraint_threshold_ns {
            return Err(RtAdmissionError::ConstraintExceedsThreshold);
        }
        if entry.deadline_ns < entry.computation_ns {
            return Err(RtAdmissionError::DeadlineBeforeComputation);
        }
        self.entries.push(entry);
        self.entries.sort_by_key(|e| (e.deadline_ns, e.thread_id));
        if self.entries.len() > 1 {
            self.spill_pending = true;
        }
        Ok(())
    }

    pub fn dequeue_earliest(&mut self) -> Option<RtThreadEntry> {
        if self.entries.is_empty() {
            return None;
        }
        let item = self.entries.remove(0);
        if self.entries.len() <= 1 {
            self.spill_pending = false;
        }
        Some(item)
    }

    pub fn earliest_deadline(&self) -> Option<u64> {
        self.entries.first().map(|e| e.deadline_ns)
    }
}

// 4. Thread Urgency & Interrupt/Preemption Hygiene (sched_urgency.h / sched_hygiene.h)

pub const THREAD_URGENCY_NONE: u32 = 0;
pub const THREAD_URGENCY_BACKGROUND: u32 = 1;
pub const THREAD_URGENCY_NORMAL: u32 = 2;
pub const THREAD_URGENCY_REAL_TIME: u32 = 3;
pub const THREAD_URGENCY_LOWPRI: u32 = 4;
pub const THREAD_URGENCY_MAX: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ThreadUrgency {
    None = THREAD_URGENCY_NONE,
    Background = THREAD_URGENCY_BACKGROUND,
    Normal = THREAD_URGENCY_NORMAL,
    RealTime = THREAD_URGENCY_REAL_TIME,
    LowPri = THREAD_URGENCY_LOWPRI,
}

impl ThreadUrgency {
    #[inline]
    pub const fn from_bucket(bucket: SchedBucket) -> Self {
        match bucket {
            SchedBucket::Fixpri => Self::RealTime,
            SchedBucket::ShareFg | SchedBucket::ShareIn | SchedBucket::ShareDf => Self::Normal,
            SchedBucket::ShareUt => Self::LowPri,
            SchedBucket::ShareBg => Self::Background,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SchedHygieneMode {
    Off = 0,
    Trace = 1,
    Panic = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HygieneVerdict {
    Ok,
    TraceViolation { elapsed_ns: u64, threshold_ns: u64 },
    PanicViolation { elapsed_ns: u64, threshold_ns: u64 },
}

#[derive(Debug, Clone)]
pub struct SchedHygieneMonitor {
    pub preemption_disable_mode: SchedHygieneMode,
    pub preemption_disable_threshold_mt_ns: u64,
    pub interrupt_masked_mode: SchedHygieneMode,
    pub interrupt_masked_timeout_ns: u64,
    pub stackshot_interrupt_masked_timeout_ns: u64,
    pub preemption_violations: u64,
    pub interrupt_masked_violations: u64,
    pub max_preemption_disable_ns: u64,
    pub max_interrupt_masked_ns: u64,
}

impl SchedHygieneMonitor {
    pub const fn new(preemption_disable_mode: SchedHygieneMode, preemption_disable_threshold_mt_ns: u64, interrupt_masked_mode: SchedHygieneMode, interrupt_masked_timeout_ns: u64, stackshot_interrupt_masked_timeout_ns: u64) -> Self {
        Self {
            preemption_disable_mode,
            preemption_disable_threshold_mt_ns,
            interrupt_masked_mode,
            interrupt_masked_timeout_ns,
            stackshot_interrupt_masked_timeout_ns,
            preemption_violations: 0,
            interrupt_masked_violations: 0,
            max_preemption_disable_ns: 0,
            max_interrupt_masked_ns: 0,
        }
    }

    pub fn record_preemption_disable(&mut self, elapsed_ns: u64) -> HygieneVerdict {
        if elapsed_ns > self.max_preemption_disable_ns {
            self.max_preemption_disable_ns = elapsed_ns;
        }
        Self::evaluate(self.preemption_disable_mode, elapsed_ns, self.preemption_disable_threshold_mt_ns, &mut self.preemption_violations)
    }

    pub fn record_interrupt_masked(&mut self, elapsed_ns: u64, is_stackshot: bool) -> HygieneVerdict {
        if elapsed_ns > self.max_interrupt_masked_ns {
            self.max_interrupt_masked_ns = elapsed_ns;
        }
        let threshold = if is_stackshot { self.stackshot_interrupt_masked_timeout_ns } else { self.interrupt_masked_timeout_ns };
        Self::evaluate(self.interrupt_masked_mode, elapsed_ns, threshold, &mut self.interrupt_masked_violations)
    }

    fn evaluate(mode: SchedHygieneMode, elapsed_ns: u64, threshold_ns: u64, counter: &mut u64) -> HygieneVerdict {
        if mode == SchedHygieneMode::Off || elapsed_ns <= threshold_ns {
            return HygieneVerdict::Ok;
        }
        *counter = counter.saturating_add(1);
        match mode {
            SchedHygieneMode::Trace => HygieneVerdict::TraceViolation { elapsed_ns, threshold_ns },
            SchedHygieneMode::Panic => HygieneVerdict::PanicViolation { elapsed_ns, threshold_ns },
            SchedHygieneMode::Off => HygieneVerdict::Ok,
        }
    }
}

// 5. Workload Configuration Table (workload_config.h)

pub const WLC_F_NONE: u32 = 0;
pub const WLC_F_THREAD_POLICY: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub wc_thread_group_flags: u32,
    pub wc_flags: u32,
    pub wc_create_flags: u32,
    pub wc_class_offset: u8,
    pub wc_class: u8,
}

#[derive(Debug, Default, Clone)]
pub struct WorkloadConfigCtx {
    pub initialized: bool,
    pub flags: u32,
    entries: BTreeMap<(String, String), WorkloadConfig>,
    defaults: BTreeMap<String, WorkloadConfig>,
}

impl WorkloadConfigCtx {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            flags: WLC_F_THREAD_POLICY,
            entries: BTreeMap::new(),
            defaults: BTreeMap::new(),
        }
    }

    pub fn init(&mut self) {
        self.initialized = true;
    }

    pub fn insert(&mut self, id: &str, phase: &str, config: WorkloadConfig) -> bool {
        if !self.initialized {
            return false;
        }
        self.entries.insert((id.to_string(), phase.to_string()), config);
        true
    }

    pub fn set_default(&mut self, id: &str, config: WorkloadConfig) -> bool {
        if !self.initialized {
            return false;
        }
        self.defaults.insert(id.to_string(), config);
        true
    }

    pub fn lookup(&self, id: &str, phase: &str) -> Option<WorkloadConfig> {
        if !self.initialized {
            return None;
        }
        self.entries.get(&(id.to_string(), phase.to_string())).copied().or_else(|| self.defaults.get(id).copied())
    }

    pub fn clear_flag(&mut self, flag: u32) {
        self.flags &= !flag;
    }

    pub fn available(&self) -> bool {
        self.initialized && (!self.entries.is_empty() || !self.defaults.is_empty())
    }
}
