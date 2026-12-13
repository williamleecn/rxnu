#![forbid(unsafe_code)]

//! Stage M122 (`v23.2.0`, Phase XXV) — Darwin Mach `task_policy_set/get` (`MIG 3420/3421`),
//! `task_purgable_info` (`MIG 3437`), `processor_set_tasks_with_flavor` (`MIG 4010`),
//! Extended Mach Traps (`Trap #17 _kernelrpc_mach_port_get_set_status_trap`,
//! `Trap #51 thread_destruct_special_reply_port`, `Trap #62 clock_sleep_trap`), &
//! `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) Subsystem.

pub use crate::mach_policy_pset_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{
    KernReturn, MACH_PORT_NULL, MACH_PORT_RIGHT_SEND, MACH_PORT_RIGHT_SEND_ONCE, PortName,
};

use crate::proc::BsdProcess;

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
pub struct MachPolicyPsetSubsystem {
    policies: IrqRwLock<BTreeMap<u32, StoredTaskPolicy>>,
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
            policies: IrqRwLock::new(BTreeMap::new()),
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

        let words = if get_default {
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

    /// Handles Mach `Trap -17` (`0x0100_0011` `_kernelrpc_mach_port_get_set_status_trap`):
    /// `(target = arg0_rdi as u32, pset_name = arg1_rsi as u32, members_va = arg2_rdx, count_va = arg3_r10)`.
    pub fn handle_trap_port_get_set_status(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let _target = frame.arg0_rdi as u32;
        let pset_name = PortName(frame.arg1_rsi as u32);
        let members_va = frame.arg2_rdx;
        let count_va = frame.arg3_r10;

        if count_va == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }

        let caller_cap = match proc.task.vm.lock().read_user_bytes(count_va, MACH_U32_WIRE_LEN) {
            Ok(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize,
            Err(kr) => return kr.code() as i64,
        };

        let members = match proc.task.ipc.lock().get_pset_members(pset_name) {
            Ok(m) => m,
            Err(kr) => return kr.code() as i64,
        };

        let copy_len = members.len().min(caller_cap);
        if copy_len > 0 {
            if members_va == 0 {
                return KernReturn::InvalidAddress.code() as i64;
            }
            let mut raw = Vec::with_capacity(copy_len * MACH_U32_WIRE_LEN);
            for &name_raw in &members[..copy_len] {
                raw.extend_from_slice(&name_raw.to_le_bytes());
            }
            if let Err(kr) = proc.task.vm.lock().write_user_bytes(members_va, &raw) {
                return kr.code() as i64;
            }
        }

        let actual_count = members.len() as u32;
        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(count_va, &actual_count.to_le_bytes())
        {
            return kr.code() as i64;
        }

        self.port_set_queries.fetch_add(1, Ordering::Relaxed);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -51` (`0x0100_0033` `thread_destruct_special_reply_port`):
    /// `(port_name = arg0_rdi as u32, disposition = arg1_rsi as u32)`.
    pub fn handle_trap_destruct_special_reply_port(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> i64 {
        let port_raw = frame.arg0_rdi as u32;
        let disposition = frame.arg1_rsi as u32;

        if disposition > THREAD_SPECIAL_REPLY_PORT_MAX_DISPOSITION {
            return KernReturn::InvalidArgument.code() as i64;
        }

        if port_raw != MACH_PORT_NULL {
            let pname = PortName(port_raw);
            if pname != proc.task_self_port
                && pname != proc.thread_self_port
                && pname != proc.host_self_port
            {
                let mut ipc = proc.task.ipc.lock();
                match disposition {
                    THREAD_SPECIAL_REPLY_PORT_RECEIVE_ONLY => {
                        let _ = ipc.destruct_port(pname, 0);
                    }
                    THREAD_SPECIAL_REPLY_PORT_SEND_ONLY => {
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND, -1);
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND_ONCE, -1);
                    }
                    _ => {
                        let _ = ipc.destruct_port(pname, -1);
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND_ONCE, -1);
                        let _ = ipc.deallocate_port(pname);
                    }
                }
            }
        }

        self.special_reply_destructs.fetch_add(1, Ordering::Relaxed);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -62` (`0x0100_003E` `clock_sleep_trap`):
    /// `(clock_name = arg0_rdi as u32, sleep_type = arg1_rsi as i32, sleep_sec = arg2_rdx as u32,
    ///   sleep_nsec = arg3_r10 as i32, wakeup_time_va = arg4_r8)`.
    pub fn handle_trap_clock_sleep(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let _clock_name = frame.arg0_rdi as u32;
        let sleep_type = frame.arg1_rsi as i32;
        let ts = MachTimespecWire::new(frame.arg2_rdx as u32, frame.arg3_r10 as i32);
        let wakeup_time_va = frame.arg4_r8;

        let now = monotonic_ns();
        let wake_ns = match self.evaluate_clock_sleep_raw(sleep_type, ts, now) {
            Ok(w) => w,
            Err(kr) => return kr.code() as i64,
        };

        if wake_ns > now {
            let cap = now.saturating_add((wake_ns - now).min(CLOCK_SLEEP_TRAP_MAX_SPIN_NS));
            let mut spins = 0u32;
            while monotonic_ns() < cap && spins < 4096 {
                if spins >= 8 && monotonic_ns() == now {
                    break;
                }
                spins += 1;
                core::hint::spin_loop();
            }
        }

        if wakeup_time_va != 0 {
            let sampled_ns = monotonic_ns().max(wake_ns);
            let wake_wire = MachTimespecWire::from_nanos(sampled_ns);
            if let Err(kr) = proc
                .task
                .vm
                .lock()
                .write_user_bytes(wakeup_time_va, &wake_wire.encode())
            {
                return kr.code() as i64;
            }
        }

        KernReturn::Success.code() as i64
    }

    /// Reclaims stored task policy records when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        self.policies.write().remove(&pid);
    }

    #[inline]
    pub fn active_policies_count(&self) -> usize {
        self.policies.read().len()
    }

    #[inline]
    pub fn policy_set_calls_count(&self) -> u64 {
        self.policy_set_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn policy_get_calls_count(&self) -> u64 {
        self.policy_get_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pset_queries_count(&self) -> u64 {
        self.pset_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn port_set_queries_count(&self) -> u64 {
        self.port_set_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn special_reply_destructs_count(&self) -> u64 {
        self.special_reply_destructs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn clock_sleep_calls_count(&self) -> u64 {
        self.clock_sleep_calls.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_policies={} policy_sets={} policy_gets={} pset_queries={} portset_status_calls={} special_reply_destructs={} clock_sleeps={}",
            self.active_policies_count(),
            self.policy_set_calls_count(),
            self.policy_get_calls_count(),
            self.pset_queries_count(),
            self.port_set_queries_count(),
            self.special_reply_destructs_count(),
            self.clock_sleep_calls_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.mach_policy_pset_summary` (`[1, 203]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
