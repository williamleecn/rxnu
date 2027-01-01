#![forbid(unsafe_code)]

//! Stage M128 (`v24.3.0`, Phase XXVI) — Darwin Mach Realtime Deadline & Affinity Policies
//! (`MIG 3616/3617/3618/3624` `thread_policy_set` / `thread_policy_get`:
//! `THREAD_TIME_CONSTRAINT_POLICY` Band `97` EDF Admission Control, `THREAD_AFFINITY_POLICY`
//! 4-Core L2/L3 Cache Tags, `THREAD_PRECEDENCE_POLICY`, `THREAD_EXTENDED_POLICY`,
//! `THREAD_THROUGHPUT_QOS_POLICY`, `THREAD_LATENCY_QOS_POLICY`), `os_workgroup` / `thread_group`
//! Lifecycle, & `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`) Subsystem.

#[path = "thread_rt_workgroup_p63.rs"]
mod thread_rt_workgroup_p63;

pub use crate::thread_rt_workgroup_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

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
struct CountedWriteGuard<'a, T> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active: &'a AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for CountedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.guard
    }
}

impl<T> core::ops::DerefMut for CountedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.guard
    }
}

impl<T> Drop for CountedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active.store((self.len_fn)(&*self.guard), Ordering::Release);
    }
}

struct CountedRwLock<T> {
    inner: IrqRwLock<T>,
    active: AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> CountedRwLock<T> {
    const fn new(val: T, len_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            active: AtomicUsize::new(0),
            len_fn,
        }
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> CountedWriteGuard<'_, T> {
        CountedWriteGuard {
            guard: self.inner.write(),
            active: &self.active,
            len_fn: self.len_fn,
        }
    }
}

fn rt_inner_len(i: &ThreadRtWorkgroupInner) -> usize { i.threads.len().saturating_add(i.workgroups.len()) }

pub struct ThreadRtWorkgroupSubsystem {
    inner: CountedRwLock<ThreadRtWorkgroupInner>,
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
            inner: CountedRwLock::new(ThreadRtWorkgroupInner::new(), rt_inner_len),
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

        let words = if get_default || self.inner.active() == 0 {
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
        if self.inner.active() == 0 {
            return None;
        }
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
        if self.inner.active() == 0 {
            return None;
        }
        self.inner.read().threads.get(&(pid, tid))?.rt_constraint
    }

    /// Returns `Some(RT_BAND_PRIORITY_BASE)` (`97`) when `(pid, tid)` is running under Band `97` EDF.
    #[inline]
    pub fn effective_band_for_thread(&self, pid: u32, tid: u64) -> Option<u8> {
        if self.inner.active() == 0 {
            return None;
        }
        self.inner.read().threads.get(&(pid, tid))?.band_priority
    }
}
