#![forbid(unsafe_code)]

//! Stage M122 (`v23.2.0`, Phase XXV) — Darwin Mach `task_policy_set/get` (`MIG 3420/3421`),
//! `task_purgable_info` (`MIG 3437`), `processor_set_tasks_with_flavor` (`MIG 4010`),
//! Extended Mach Traps (`Trap #17 _kernelrpc_mach_port_get_set_status_trap`,
//! `Trap #51 thread_destruct_special_reply_port`, `Trap #62 clock_sleep_trap`), &
//! `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) Subsystem.

#[path = "mach_policy_pset_p64.rs"]
mod mach_policy_pset_p64;

pub use crate::mach_policy_pset_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

#[derive(Clone, Debug, Default)]
struct StoredTaskPolicy {
    record: TaskPolicyRecord,
    raw_base_qos: u32,
    raw_override_qos: u32,
    category_words: Option<Vec<u32>>,
    suppression_words: Option<Vec<u32>>,
    base_qos_words: Option<Vec<u32>>,
    override_qos_words: Option<Vec<u32>>,
    latency_qos_words: Option<Vec<u32>>,
    throughput_qos_words: Option<Vec<u32>>,
}

/// Kernel-wide Stage M122 (`v23.2.0`) Mach Task Policy (`MIG 3420/3421`), Purgable Info (`MIG 3437`),
/// Processor-Set Task Flavor Validation (`MIG 4010`), and Extended Mach Traps (`#17`, `#51`, `#62`)
/// Subsystem with `sysctl [1, 203]` telemetry.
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

fn policies_len(m: &BTreeMap<u32, StoredTaskPolicy>) -> usize { m.len() }

pub struct MachPolicyPsetSubsystem {
    policies: CountedRwLock<BTreeMap<u32, StoredTaskPolicy>>,
    policy_set_calls: AtomicU64,
    policy_get_calls: AtomicU64,
    pset_queries: AtomicU64,
    port_set_queries: AtomicU64,
    special_reply_destructs: AtomicU64,
    clock_sleep_calls: AtomicU64,
}

impl Default for MachPolicyPsetSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachPolicyPsetSubsystem {
    /// Creates an empty `MachPolicyPsetSubsystem` with zeroed task policies and telemetry counters.
    pub const fn new() -> Self {
        Self {
            policies: CountedRwLock::new(BTreeMap::new(), policies_len),
            policy_set_calls: AtomicU64::new(0),
            policy_get_calls: AtomicU64::new(0),
            pset_queries: AtomicU64::new(0),
            port_set_queries: AtomicU64::new(0),
            special_reply_destructs: AtomicU64::new(0),
            clock_sleep_calls: AtomicU64::new(0),
        }
    }

    #[inline]
    fn cap_policy_words(words: &[u32]) -> Vec<u32> {
        words[..words.len().min(MAX_TASK_POLICY_WORDS)].to_vec()
    }

    /// Updates per-task Mach policy (`MIG 3420 task_policy_set`) for `pid` across writable flavors
    /// (`TASK_CATEGORY_POLICY = 1`, `TASK_SUPPRESSION_POLICY = 3`, `TASK_BASE_QOS_POLICY = 8`,
    /// `TASK_OVERRIDE_QOS_POLICY = 9`, `TASK_LATENCY_QOS_POLICY = 10`, `TASK_THROUGHPUT_QOS_POLICY = 11`).
    ///
    /// Rejects empty `policy_words`, read-only `TASK_POLICY_STATE` (`4`), or unknown flavors with
    /// `Err(KernReturn::InvalidArgument)`.
    pub fn set_task_policy_raw(
        &self,
        pid: u32,
        flavor: u32,
        policy_words: &[u32],
    ) -> Result<(), KernReturn> {
        if policy_words.is_empty() || flavor == TASK_POLICY_STATE {
            return Err(KernReturn::InvalidArgument);
        }
        let w0 = policy_words[0];
        let capped = Self::cap_policy_words(policy_words);

        let mut map = self.policies.write();
        match flavor {
            TASK_CATEGORY_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.record.category_role = w0;
                entry.category_words = Some(capped);
            }
            TASK_SUPPRESSION_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.record.suppressed = w0 != 0;
                entry.suppression_words = Some(capped);
            }
            TASK_BASE_QOS_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.raw_base_qos = w0;
                entry.record.base_qos = if entry.raw_override_qos != 0 {
                    entry.raw_override_qos
                } else {
                    w0
                };
                entry.base_qos_words = Some(capped);
            }
            TASK_OVERRIDE_QOS_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.raw_override_qos = w0;
                entry.record.base_qos = if w0 != 0 { w0 } else { entry.raw_base_qos };
                entry.override_qos_words = Some(capped);
            }
            TASK_LATENCY_QOS_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.record.latency_qos = w0;
                entry.latency_qos_words = Some(capped);
            }
            TASK_THROUGHPUT_QOS_POLICY => {
                let entry = map.entry(pid).or_default();
                entry.record.throughput_qos = w0;
                entry.throughput_qos_words = Some(capped);
            }
            _ => return Err(KernReturn::InvalidArgument),
        }
        drop(map);

        self.policy_set_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries per-task Mach policy (`MIG 3421 task_policy_get`) for `pid` across flavors
    /// `1, 3, 4, 8, 9, 10, 11`. When `get_default` is `true` (or `pid` has no recorded value for
    /// `flavor`), returns default zeroed words (`TASK_POLICY_STATE = 4` returns 4 `u32` words
    /// `[category_role, suppressed as u32, latency_qos, throughput_qos]`).
    pub fn get_task_policy_raw(
        &self,
        pid: u32,
        flavor: u32,
        get_default: bool,
    ) -> Result<Vec<u32>, KernReturn> {
        if !matches!(
            flavor,
            TASK_CATEGORY_POLICY
                | TASK_SUPPRESSION_POLICY
                | TASK_POLICY_STATE
                | TASK_BASE_QOS_POLICY
                | TASK_OVERRIDE_QOS_POLICY
                | TASK_LATENCY_QOS_POLICY
                | TASK_THROUGHPUT_QOS_POLICY
        ) {
            return Err(KernReturn::InvalidArgument);
        }

        let words = if get_default || self.policies.active() == 0 {
            match flavor {
                TASK_POLICY_STATE => vec![0, 0, 0, 0],
                _ => vec![0],
            }
        } else {
            let map = self.policies.read();
            if let Some(st) = map.get(&pid) {
                match flavor {
                    TASK_CATEGORY_POLICY => st
                        .category_words
                        .clone()
                        .unwrap_or_else(|| vec![st.record.category_role]),
                    TASK_SUPPRESSION_POLICY => st
                        .suppression_words
                        .clone()
                        .unwrap_or_else(|| vec![u32::from(st.record.suppressed)]),
                    TASK_POLICY_STATE => vec![
                        st.record.category_role,
                        u32::from(st.record.suppressed),
                        st.record.latency_qos,
                        st.record.throughput_qos,
                    ],
                    TASK_BASE_QOS_POLICY => st
                        .base_qos_words
                        .clone()
                        .unwrap_or_else(|| vec![st.raw_base_qos]),
                    TASK_OVERRIDE_QOS_POLICY => st
                        .override_qos_words
                        .clone()
                        .unwrap_or_else(|| vec![st.raw_override_qos]),
                    TASK_LATENCY_QOS_POLICY => st
                        .latency_qos_words
                        .clone()
                        .unwrap_or_else(|| vec![st.record.latency_qos]),
                    TASK_THROUGHPUT_QOS_POLICY => st
                        .throughput_qos_words
                        .clone()
                        .unwrap_or_else(|| vec![st.record.throughput_qos]),
                    _ => unreachable!(),
                }
            } else {
                match flavor {
                    TASK_POLICY_STATE => vec![0, 0, 0, 0],
                    _ => vec![0],
                }
            }
        };

        self.policy_get_calls.fetch_add(1, Ordering::Relaxed);
        Ok(words)
    }

    /// Returns a snapshot of `TaskPolicyRecord` for `pid` (or `TaskPolicyRecord::default()` if unset).
    #[inline]
    pub fn policy_record_for_pid(&self, pid: u32) -> TaskPolicyRecord {
        if self.policies.active() == 0 {
            return TaskPolicyRecord::default();
        }
        self.policies
            .read()
            .get(&pid)
            .map(|s| s.record)
            .unwrap_or_default()
    }

    /// Synthesizes a 68-word (`272`-byte) Darwin `vm_purgable_info_t` payload for `MIG 3437`
    /// (`task_purgable_info`).
    #[inline]
    pub fn build_task_purgable_info_words(&self, volatile_bytes: u64) -> [u32; TASK_PURGABLE_INFO_WORDS] {
        let mut words = [0u32; TASK_PURGABLE_INFO_WORDS];
        if volatile_bytes > 0 {
            // Populate FIFO tier-0 count (`1` u64) and byte size (`volatile_bytes` u64).
            words[0] = 1;
            words[2] = volatile_bytes as u32;
            words[3] = (volatile_bytes >> 32) as u32;
        }
        words
    }

    /// Validates `processor_set_tasks_with_flavor` (`MIG 4010`):
    /// - Rejects `flavor > TASK_FLAVOR_NAME` (`3`) with `Err(KernReturn::InvalidArgument)`.
    /// - Rejects `!has_control_right` with `Err(KERN_POLICY_CAP_DENIED)` (`KernReturn::NoAccess`).
    /// - Increments `pset_queries` and returns `Ok(flavor)`.
    pub fn validate_pset_flavor_raw(
        &self,
        has_control_right: bool,
        flavor: u32,
    ) -> Result<u32, KernReturn> {
        if flavor > TASK_FLAVOR_NAME {
            return Err(KernReturn::InvalidArgument);
        }
        if !has_control_right {
            return Err(KERN_POLICY_CAP_DENIED);
        }
        self.pset_queries.fetch_add(1, Ordering::Relaxed);
        Ok(flavor)
    }

    /// Validates `clock_sleep_trap` (`Trap -62`) parameters and computes target monotonic wake time (ns):
    /// - Rejects `sleep_type` outside `{TIME_ABSOLUTE, TIME_RELATIVE}` or `ts.tv_nsec` outside
    ///   `0..1_000_000_000` with `Err(KernReturn::InvalidArgument)`.
    /// - Computes `wake_ns`, increments `clock_sleep_calls`, and returns `Ok(wake_ns)`.
    pub fn evaluate_clock_sleep_raw(
        &self,
        sleep_type: i32,
        ts: MachTimespecWire,
        now_ns: u64,
    ) -> Result<u64, KernReturn> {
        if (sleep_type != TIME_ABSOLUTE && sleep_type != TIME_RELATIVE)
            || !(0..MACH_TIMESPEC_NSEC_MAX).contains(&ts.tv_nsec)
        {
            return Err(KernReturn::InvalidArgument);
        }
        let spec_ns = (ts.tv_sec as u64)
            .saturating_mul(MACH_NSEC_PER_SEC)
            .saturating_add(ts.tv_nsec as u64);
        let wake_ns = if sleep_type == TIME_RELATIVE {
            now_ns.saturating_add(spec_ns)
        } else {
            spec_ns.max(now_ns)
        };
        self.clock_sleep_calls.fetch_add(1, Ordering::Relaxed);
        Ok(wake_ns)
    }
}
