#![forbid(unsafe_code)]

//! Stage M128 (`v24.3.0`, Phase XXVI) — Darwin Mach Realtime Deadline & Affinity Policies
//! (`MIG 3616/3617/3618/3624` `thread_policy_set` / `thread_policy_get`:
//! `THREAD_TIME_CONSTRAINT_POLICY` Band `97` EDF Admission Control, `THREAD_AFFINITY_POLICY`
//! 4-Core L2/L3 Cache Tags, `THREAD_PRECEDENCE_POLICY`, `THREAD_EXTENDED_POLICY`,
//! `THREAD_THROUGHPUT_QOS_POLICY`, `THREAD_LATENCY_QOS_POLICY`), `os_workgroup` / `thread_group`
//! Lifecycle, & `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`) Subsystem.

pub use crate::thread_rt_workgroup_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::errno::{BsdResult, Errno};

/// Per-thread `(pid, tid)` Mach scheduling, deadline, precedence, cache-affinity, and QoS state.
#[derive(Clone, Debug)]
struct ThreadPolicyState {
    timeshare: bool,
    band_priority: Option<u8>,
    rt_constraint: Option<TimeConstraintSpec>,
    precedence: i32,
    affinity_tag: u32,
    throughput_qos: u32,
    latency_qos: u32,
}

impl Default for ThreadPolicyState {
    fn default() -> Self {
        Self {
            timeshare: true,
            band_priority: None,
            rt_constraint: None,
            precedence: 0,
            affinity_tag: THREAD_AFFINITY_TAG_NULL,
            throughput_qos: 0,
            latency_qos: 0,
        }
    }
}

/// Active `os_workgroup` / `thread_group` descriptor and joined `(pid, tid) -> join_token` map.
#[derive(Clone, Debug)]
struct WorkgroupRecord {
    owner_pid: u32,
    interval_ns: u64,
    members: BTreeMap<(u32, u64), u64>,
}

/// Protected mutable state for thread policies and `os_workgroup` memberships.
struct ThreadRtWorkgroupInner {
    threads: BTreeMap<(u32, u64), ThreadPolicyState>,
    workgroups: BTreeMap<u32, WorkgroupRecord>,
    next_join_token: u64,
}

impl ThreadRtWorkgroupInner {
    const fn new() -> Self {
        Self {
            threads: BTreeMap::new(),
            workgroups: BTreeMap::new(),
            next_join_token: WORKGROUP_INITIAL_JOIN_TOKEN,
        }
    }
}

/// Kernel-wide Stage M128 (`v24.3.0`) Mach Thread Realtime Band `97` EDF Deadline Policy,
/// 4-Core L2/L3 Cache Affinity Tagging, Precedence/QoS Policies, and `os_workgroup` /
/// `thread_group` Subsystem (`sysctl [1, 209]` `kern.thread_rt_workgroup_summary`).
pub struct ThreadRtWorkgroupSubsystem {
    inner: IrqRwLock<ThreadRtWorkgroupInner>,
    policy_sets: AtomicU64,
    policy_gets: AtomicU64,
    affinity_binds: AtomicU64,
    wg_joins: AtomicU64,
    wg_leaves: AtomicU64,
}

impl Default for ThreadRtWorkgroupSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadRtWorkgroupSubsystem {
    /// Creates an empty, const-initialized `ThreadRtWorkgroupSubsystem`.
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(ThreadRtWorkgroupInner::new()),
            policy_sets: AtomicU64::new(0),
            policy_gets: AtomicU64::new(0),
            affinity_binds: AtomicU64::new(0),
            wg_joins: AtomicU64::new(0),
            wg_leaves: AtomicU64::new(0),
        }
    }

    /// Validates Band `97` EDF admission bounds for `THREAD_TIME_CONSTRAINT_POLICY`:
    /// - `RT_MIN_COMPUTATION_TICKS <= computation <= RT_MAX_COMPUTATION_TICKS`
    /// - `computation <= constraint`
    /// - `computation * 100 <= constraint * RT_MAX_DUTY_CYCLE_PCT` (`<= 90%` CPU duty cycle)
    /// - `period == 0 || constraint <= period`
    #[inline]
    pub fn validate_time_constraint(spec: TimeConstraintSpec) -> Result<(), KernReturn> {
        if spec.computation < RT_MIN_COMPUTATION_TICKS
            || spec.computation > RT_MAX_COMPUTATION_TICKS
            || spec.computation > spec.constraint
        {
            return Err(KernReturn::InvalidArgument);
        }
        let lhs = (spec.computation as u64) * 100;
        let rhs = (spec.constraint as u64) * RT_MAX_DUTY_CYCLE_PCT;
        if lhs > rhs {
            return Err(KernReturn::InvalidArgument);
        }
        if spec.period != 0 && spec.constraint > spec.period {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(())
    }

    /// Configures per-thread Mach scheduling policy (`MIG 3616/3617/3624` `thread_policy_set`):
    /// - `THREAD_EXTENDED_POLICY (1)`: 1 word (`timeshare`); when `timeshare != 0`, demotes thread
    ///   from Band `97` realtime back to timeshare.
    /// - `THREAD_TIME_CONSTRAINT_POLICY (2)`: 4 words (`period, computation, constraint, preemptible`),
    ///   enforces Band `97` EDF admission bounds and promotes `(pid, tid)` to Band `97`.
    /// - `THREAD_PRECEDENCE_POLICY (3)`: 1 word (`importance as i32` in `-63..=63`).
    /// - `THREAD_AFFINITY_POLICY (4)`: 1 word (`affinity_tag`, mapping `tag % 4` when non-zero).
    /// - `THREAD_THROUGHPUT_QOS_POLICY (9)` / `THREAD_LATENCY_QOS_POLICY (10)`: 1 word QoS tier.
    pub fn set_thread_policy_raw(
        &self,
        pid: u32,
        tid: u64,
        flavor: u32,
        words: &[u32],
    ) -> Result<(), KernReturn> {
        match flavor {
            THREAD_TIME_CONSTRAINT_POLICY => {
                let spec =
                    TimeConstraintSpec::from_words(words).ok_or(KernReturn::InvalidArgument)?;
                Self::validate_time_constraint(spec)?;
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.timeshare = false;
                entry.band_priority = Some(RT_BAND_PRIORITY_BASE);
                entry.rt_constraint = Some(spec);
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            THREAD_EXTENDED_POLICY => {
                if words.len() < THREAD_EXTENDED_POLICY_COUNT {
                    return Err(KernReturn::InvalidArgument);
                }
                let timeshare = words[0] != 0;
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.timeshare = timeshare;
                if timeshare {
                    entry.band_priority = None;
                    entry.rt_constraint = None;
                }
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            THREAD_PRECEDENCE_POLICY => {
                if words.len() < THREAD_PRECEDENCE_POLICY_COUNT {
                    return Err(KernReturn::InvalidArgument);
                }
                let importance = words[0] as i32;
                if !(THREAD_PRECEDENCE_MIN..=THREAD_PRECEDENCE_MAX).contains(&importance) {
                    return Err(KernReturn::InvalidArgument);
                }
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.precedence = importance;
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            THREAD_AFFINITY_POLICY => {
                if words.len() < THREAD_AFFINITY_POLICY_COUNT {
                    return Err(KernReturn::InvalidArgument);
                }
                let affinity_tag = words[0];
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.affinity_tag = affinity_tag;
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                self.affinity_binds.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            THREAD_THROUGHPUT_QOS_POLICY => {
                if words.len() < THREAD_QOS_TIER_POLICY_COUNT {
                    return Err(KernReturn::InvalidArgument);
                }
                let tier = words[0];
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.throughput_qos = tier;
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            THREAD_LATENCY_QOS_POLICY => {
                if words.len() < THREAD_QOS_TIER_POLICY_COUNT {
                    return Err(KernReturn::InvalidArgument);
                }
                let tier = words[0];
                let mut guard = self.inner.write();
                let entry = guard.threads.entry((pid, tid)).or_default();
                entry.latency_qos = tier;
                drop(guard);
                self.policy_sets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    /// Queries per-thread Mach scheduling policy (`MIG 3618` `thread_policy_get`) for `(pid, tid)`,
    /// incrementing `policy_gets` and returning the exact 4-word (`THREAD_TIME_CONSTRAINT_POLICY`)
    /// or 1-word (`THREAD_EXTENDED_POLICY`, `THREAD_PRECEDENCE_POLICY`, `THREAD_AFFINITY_POLICY`,
    /// `THREAD_THROUGHPUT_QOS_POLICY`, `THREAD_LATENCY_QOS_POLICY`) vector.
    pub fn get_thread_policy_raw(
        &self,
        pid: u32,
        tid: u64,
        flavor: u32,
        get_default: bool,
    ) -> Result<Vec<u32>, KernReturn> {
        if !matches!(
            flavor,
            THREAD_EXTENDED_POLICY
                | THREAD_TIME_CONSTRAINT_POLICY
                | THREAD_PRECEDENCE_POLICY
                | THREAD_AFFINITY_POLICY
                | THREAD_THROUGHPUT_QOS_POLICY
                | THREAD_LATENCY_QOS_POLICY
        ) {
            return Err(KernReturn::InvalidArgument);
        }

        let words = if get_default {
            match flavor {
                THREAD_EXTENDED_POLICY => vec![THREAD_EXTENDED_DEFAULT_TIMESHARE],
                THREAD_TIME_CONSTRAINT_POLICY => vec![0, 0, 0, 0],
                _ => vec![0],
            }
        } else {
            let guard = self.inner.read();
            if let Some(st) = guard.threads.get(&(pid, tid)) {
                match flavor {
                    THREAD_EXTENDED_POLICY => vec![u32::from(st.timeshare)],
                    THREAD_TIME_CONSTRAINT_POLICY => match st.rt_constraint {
                        Some(spec) => spec.to_words().to_vec(),
                        None => vec![0, 0, 0, 0],
                    },
                    THREAD_PRECEDENCE_POLICY => vec![st.precedence as u32],
                    THREAD_AFFINITY_POLICY => vec![st.affinity_tag],
                    THREAD_THROUGHPUT_QOS_POLICY => vec![st.throughput_qos],
                    THREAD_LATENCY_QOS_POLICY => vec![st.latency_qos],
                    _ => unreachable!(),
                }
            } else {
                match flavor {
                    THREAD_EXTENDED_POLICY => vec![THREAD_EXTENDED_DEFAULT_TIMESHARE],
                    THREAD_TIME_CONSTRAINT_POLICY => vec![0, 0, 0, 0],
                    _ => vec![0],
                }
            }
        };

        self.policy_gets.fetch_add(1, Ordering::Relaxed);
        Ok(words)
    }

    /// Maps a thread's non-zero L2/L3 `THREAD_AFFINITY_POLICY` tag onto preferred SMP CPU core
    /// `0..3` (`Some((tag as usize) % 4)`), or `None` when `affinity_tag == 0` / unset.
    #[inline]
    pub fn preferred_cpu_for_thread(&self, pid: u32, tid: u64) -> Option<usize> {
        let guard = self.inner.read();
        let tag = guard.threads.get(&(pid, tid))?.affinity_tag;
        if tag == THREAD_AFFINITY_TAG_NULL {
            None
        } else {
            Some((tag as usize) % THREAD_AFFINITY_SMP_CORES)
        }
    }

    /// Returns the active Band `97` `TimeConstraintSpec` for `(pid, tid)`, if promoted to realtime.
    #[inline]
    pub fn time_constraint_for_thread(&self, pid: u32, tid: u64) -> Option<TimeConstraintSpec> {
        self.inner.read().threads.get(&(pid, tid))?.rt_constraint
    }

    /// Returns `Some(RT_BAND_PRIORITY_BASE)` (`97`) when `(pid, tid)` is running under Band `97` EDF.
    #[inline]
    pub fn effective_band_for_thread(&self, pid: u32, tid: u64) -> Option<u8> {
        self.inner.read().threads.get(&(pid, tid))?.band_priority
    }

    /// Registers a new `os_workgroup` / `thread_group` `wg_id` owned by `owner_pid` with periodic
    /// deadline `interval_ns` (`wg_id != 0 && interval_ns >= 100_000`, `Eexist` on duplicate `wg_id`).
    pub fn create_workgroup_raw(
        &self,
        owner_pid: u32,
        wg_id: u32,
        interval_ns: u64,
    ) -> BsdResult<()> {
        if wg_id == WORKGROUP_ID_NULL || interval_ns < WORKGROUP_MIN_INTERVAL_NS {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        if guard.workgroups.contains_key(&wg_id) {
            return Err(Errno::Eexist);
        }
        guard.workgroups.insert(
            wg_id,
            WorkgroupRecord {
                owner_pid,
                interval_ns,
                members: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Joins `(pid, tid)` to `os_workgroup` `wg_id`, auto-creating `wg_id` with default `10ms`
    /// (`10_000_000` ns) audio/display interval if not yet registered, and returning a monotonic
    /// `join_token >= 1` (`Ebusy` if `(pid, tid)` is already joined to `wg_id`).
    pub fn join_workgroup_raw(&self, pid: u32, tid: u64, wg_id: u32) -> BsdResult<u64> {
        if wg_id == WORKGROUP_ID_NULL {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let token = guard.next_join_token;
        let wg = guard.workgroups.entry(wg_id).or_insert_with(|| WorkgroupRecord {
            owner_pid: pid,
            interval_ns: WORKGROUP_DEFAULT_INTERVAL_NS,
            members: BTreeMap::new(),
        });
        if wg.members.contains_key(&(pid, tid)) {
            return Err(Errno::Ebusy);
        }
        wg.members.insert((pid, tid), token);
        guard.next_join_token = token.saturating_add(1);
        drop(guard);

        self.wg_joins.fetch_add(1, Ordering::Relaxed);
        Ok(token)
    }

    /// Removes `(pid, tid)` from `os_workgroup` `wg_id` after verifying `join_token`
    /// (`Enoent` if workgroup or membership does not exist, `Einval` on `join_token` mismatch).
    pub fn leave_workgroup_raw(
        &self,
        pid: u32,
        tid: u64,
        wg_id: u32,
        join_token: u64,
    ) -> BsdResult<()> {
        if wg_id == WORKGROUP_ID_NULL {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let wg = guard.workgroups.get_mut(&wg_id).ok_or(Errno::Enoent)?;
        let &expected = wg.members.get(&(pid, tid)).ok_or(Errno::Enoent)?;
        if expected != join_token {
            return Err(Errno::Einval);
        }
        wg.members.remove(&(pid, tid));
        drop(guard);

        self.wg_leaves.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Decodes a 24-byte `ThreadRtCtlWire` written via `sysctl [1, 209]` `newp`/`newlen` and
    /// dispatches `THPOL_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = ThreadRtCtlWire::decode(raw).ok_or(Errno::Einval)?;
        let tid = wire.tid as u64;
        match wire.op {
            THPOL_OP_SET_RT_CONSTRAINT => self
                .set_thread_policy_raw(
                    pid,
                    tid,
                    THREAD_TIME_CONSTRAINT_POLICY,
                    &[wire.arg0, wire.arg1, wire.arg2, wire.arg3],
                )
                .map_err(Errno::from_kern_return),
            THPOL_OP_SET_AFFINITY => self
                .set_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, &[wire.arg0])
                .map_err(Errno::from_kern_return),
            THPOL_OP_WORKGROUP_JOIN => self.join_workgroup_raw(pid, tid, wire.arg0).map(|_| ()),
            THPOL_OP_WORKGROUP_LEAVE => {
                let join_token = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                self.leave_workgroup_raw(pid, tid, wire.arg0, join_token)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all thread policies, Band `97` EDF registrations, and owned/joined `os_workgroup`
    /// memberships belonging to `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        let mut guard = self.inner.write();
        guard.threads.retain(|&(t_pid, _), _| t_pid != pid);
        guard.workgroups.retain(|_, wg| {
            wg.members.retain(|&(m_pid, _), _| m_pid != pid);
            if wg.owner_pid == pid {
                if let Some((&(surviving_pid, _), _)) = wg.members.iter().next() {
                    wg.owner_pid = surviving_pid;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }

    /// Returns the number of threads currently promoted to Band `97` EDF realtime mode.
    #[inline]
    pub fn rt_threads_count(&self) -> usize {
        self.inner
            .read()
            .threads
            .values()
            .filter(|st| st.rt_constraint.is_some())
            .count()
    }

    /// Returns the number of currently active `os_workgroup` / `thread_group` instances.
    #[inline]
    pub fn active_workgroups_count(&self) -> usize {
        self.inner.read().workgroups.len()
    }

    /// Returns the periodic frame interval (ns) configured for `wg_id`, if active.
    #[inline]
    pub fn workgroup_interval_ns(&self, wg_id: u32) -> Option<u64> {
        self.inner
            .read()
            .workgroups
            .get(&wg_id)
            .map(|wg| wg.interval_ns)
    }

    /// Returns cumulative successful `thread_policy_set` calls.
    #[inline]
    pub fn policy_sets_count(&self) -> u64 {
        self.policy_sets.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `thread_policy_get` calls.
    #[inline]
    pub fn policy_gets_count(&self) -> u64 {
        self.policy_gets.load(Ordering::Relaxed)
    }

    /// Returns cumulative `THREAD_AFFINITY_POLICY` cache-tag bind calls.
    #[inline]
    pub fn affinity_binds_count(&self) -> u64 {
        self.affinity_binds.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `os_workgroup` join operations.
    #[inline]
    pub fn wg_joins_count(&self) -> u64 {
        self.wg_joins.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `os_workgroup` leave operations.
    #[inline]
    pub fn wg_leaves_count(&self) -> u64 {
        self.wg_leaves.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "rt_threads={} active_workgroups={} policy_sets={} policy_gets={} affinity_binds={} wg_joins={} wg_leaves={}",
            self.rt_threads_count(),
            self.active_workgroups_count(),
            self.policy_sets_count(),
            self.policy_gets_count(),
            self.affinity_binds_count(),
            self.wg_joins_count(),
            self.wg_leaves_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
