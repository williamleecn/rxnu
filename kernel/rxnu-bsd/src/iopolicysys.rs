#![forbid(unsafe_code)]

//! Stage M113 (`v21.3.0`) — Darwin `#322 iopolicysys` (`_iopol_param_t` Disk/VFS I/O Tier Engine),
//! `#323 process_policy`, `#186 thread_selfcounts` (`THSC_CPI`), `#451 telemetry`,
//! `#477 proc_trace_log` & `sysctl kern.iopolicysys_summary` (`[1, 194]`) Subsystem.

#[path = "iopolicysys_p63.rs"]
mod iopolicysys_p63;

pub use crate::iopolicysys_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

struct ProcTraceRing {
    slots: [Option<ProcTraceLogEntry>; PROC_TRACE_RING_CAPACITY],
    write_head: usize,
}

impl ProcTraceRing {
    const fn new() -> Self {
        Self {
            slots: [None; PROC_TRACE_RING_CAPACITY],
            write_head: 0,
        }
    }

    fn push(&mut self, entry: ProcTraceLogEntry) {
        let idx = self.write_head % PROC_TRACE_RING_CAPACITY;
        self.slots[idx] = Some(entry);
        self.write_head = self.write_head.wrapping_add(1);
    }

    fn latest(&self) -> Option<ProcTraceLogEntry> {
        if self.write_head == 0 {
            return None;
        }
        let idx = self.write_head.wrapping_sub(1) % PROC_TRACE_RING_CAPACITY;
        self.slots[idx]
    }

    fn snapshot(&self) -> Vec<ProcTraceLogEntry> {
        let count = self.write_head.min(PROC_TRACE_RING_CAPACITY);
        let mut out = Vec::with_capacity(count);
        let start = self.write_head.saturating_sub(count);
        let mut step = 0usize;
        while step < count {
            let idx = start.wrapping_add(step) % PROC_TRACE_RING_CAPACITY;
            if let Some(entry) = self.slots[idx] {
                out.push(entry);
            }
            step += 1;
        }
        out
    }
}

/// Cache-line-aligned shard protecting a subset of per-PID policy entries.
#[repr(align(64))]
struct PolicyShard<K, V> {
    lock: IrqRwLock<BTreeMap<K, V>>,
}

impl<K, V> PolicyShard<K, V> {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

/// 16-shard 64B-aligned `IrqRwLock` map with an atomic `active_entries` counter
/// enabling 0-lock fast-path reads and process-exit checks when empty.
struct ShardedTrackedMap<K, V> {
    shards: [PolicyShard<K, V>; IOPOL_SHARD_COUNT],
    active_entries: AtomicUsize,
}

impl<K, V> ShardedTrackedMap<K, V> {
    const fn new() -> Self {
        Self {
            shards: [
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
                PolicyShard::new(),
            ],
            active_entries: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_entries.load(Ordering::Acquire)
    }

    #[inline]
    fn read_pid(&self, pid: u32) -> IrqRwReadGuard<'_, BTreeMap<K, V>> {
        self.shards[iopol_shard_index(pid)].lock.read()
    }

    #[inline]
    fn write_pid(&self, pid: u32) -> IrqRwWriteGuard<'_, BTreeMap<K, V>> {
        self.shards[iopol_shard_index(pid)].lock.write()
    }

    #[inline]
    fn record_insert_result(&self, prev_was_none: bool) {
        if prev_was_none {
            self.active_entries.fetch_add(1, Ordering::Release);
        }
    }

    #[inline]
    fn record_removed(&self, removed: usize) {
        if removed > 0 {
            self.active_entries.fetch_sub(removed, Ordering::Release);
        }
    }
}

/// Kernel-wide Stage M113 (`v21.3.0`) Disk/VFS I/O Tier Engine (`#322 iopolicysys`),
/// Per-Process Lifecycle/Background Policy Controller (`#323 process_policy`),
/// Thread CPI/Energy Self-Counters (`#186 thread_selfcounts`), Telemetry Command Sink
/// (`#451 telemetry`), and 32-Slot Process Trace Ring (`#477 proc_trace_log`).
pub struct IoPolicySysSubsystem {
    /// 16-shard map keyed by `(pid, scoped_tid, iop_scope, iop_iotype) -> iop_policy`,
    /// where `scoped_tid == tid` for `IOPOL_SCOPE_THREAD` and `0` for process scopes.
    iopol_table: ShardedTrackedMap<(u32, u64, i32, i32), i32>,
    /// 16-shard map keyed by `(eff_pid, policy) -> state_value`.
    proc_policies: ShardedTrackedMap<(u32, i32), i32>,
    /// 32-slot circular ring of `#477 proc_trace_log` `(pid, trace_addr)` entries.
    trace_ring: IrqRwLock<ProcTraceRing>,
    last_telemetry_arg: AtomicU64,
    throttled_scopes: AtomicUsize,
    iopol_calls: AtomicU64,
    proc_policy_calls: AtomicU64,
    selfcounts_calls: AtomicU64,
    telemetry_calls: AtomicU64,
    trace_logs: AtomicU64,
}

impl Default for IoPolicySysSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl IoPolicySysSubsystem {
    /// Constructs a new `IoPolicySysSubsystem` with empty 16-shard policy maps and trace ring.
    pub const fn new() -> Self {
        Self {
            iopol_table: ShardedTrackedMap::new(),
            proc_policies: ShardedTrackedMap::new(),
            trace_ring: IrqRwLock::new(ProcTraceRing::new()),
            last_telemetry_arg: AtomicU64::new(0),
            throttled_scopes: AtomicUsize::new(0),
            iopol_calls: AtomicU64::new(0),
            proc_policy_calls: AtomicU64::new(0),
            selfcounts_calls: AtomicU64::new(0),
            telemetry_calls: AtomicU64::new(0),
            trace_logs: AtomicU64::new(0),
        }
    }

    /// Returns the shard index (`0..16`) assigned to `pid`.
    #[inline]
    pub const fn shard_for_pid(pid: u32) -> usize {
        iopol_shard_index(pid)
    }

    /// Returns the number of active `#322 iopolicysys` entries across all 16 shards.
    #[inline]
    pub fn active_iopol_entries(&self) -> usize {
        self.iopol_table.active_count()
    }

    /// Returns the number of active `#323 process_policy` entries across all 16 shards.
    #[inline]
    pub fn active_proc_policy_entries(&self) -> usize {
        self.proc_policies.active_count()
    }

    /// Evaluates Darwin `#322 iopolicysys` (`IOPOL_CMD_GET` / `IOPOL_CMD_SET`) for `(pid, tid)`.
    pub fn iopolicysys_raw(
        &self,
        pid: u32,
        tid: u64,
        cmd: i32,
        param: IoPolParamWire,
    ) -> BsdResult<i32> {
        if !is_valid_iopol_scope(param.iop_scope) || !is_valid_iopol_iotype(param.iop_iotype) {
            return Err(Errno::Einval);
        }
        // `xnu-12377.121.6/bsd/kern/kern_resource.c`: entitled reserve access accepts
        // only `IOPOL_SCOPE_PROCESS` or `IOPOL_SCOPE_THREAD`.
        if param.iop_iotype == IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS
            && !matches!(param.iop_scope, IOPOL_SCOPE_PROCESS | IOPOL_SCOPE_THREAD)
        {
            return Err(Errno::Einval);
        }
        let scoped_tid = if param.iop_scope == IOPOL_SCOPE_THREAD {
            tid
        } else {
            0
        };
        let key = (pid, scoped_tid, param.iop_scope, param.iop_iotype);

        match cmd {
            IOPOL_CMD_SET => {
                if param.iop_iotype == IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS {
                    if !is_valid_entitled_reserve_access_policy(param.iop_policy) {
                        return Err(Errno::Einval);
                    }
                } else if !is_valid_iopol_policy(param.iop_policy) {
                    return Err(Errno::Einval);
                }
                {
                    let mut table = self.iopol_table.write_pid(pid);
                    let prev = table.insert(key, param.iop_policy);
                    self.iopol_table.record_insert_result(prev.is_none());
                    let prev_throttled = prev.map(is_throttled_iopol_policy).unwrap_or(false);
                    let new_throttled = is_throttled_iopol_policy(param.iop_policy);
                    if !prev_throttled && new_throttled {
                        self.throttled_scopes.fetch_add(1, Ordering::Release);
                    } else if prev_throttled && !new_throttled {
                        self.throttled_scopes.fetch_sub(1, Ordering::Release);
                    }
                }
                self.iopol_calls.fetch_add(1, Ordering::Relaxed);
                Ok(param.iop_policy)
            }
            IOPOL_CMD_GET => {
                let default_pol = default_iopol_policy(param.iop_scope, param.iop_iotype);
                // 0-lock fast-path when no policy overrides exist in the subsystem.
                let policy = if self.iopol_table.active_count() == 0 {
                    default_pol
                } else {
                    self.iopol_table
                        .read_pid(pid)
                        .get(&key)
                        .copied()
                        .unwrap_or(default_pol)
                };
                self.iopol_calls.fetch_add(1, Ordering::Relaxed);
                Ok(policy)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates Darwin `#323 process_policy` per-`(eff_pid, policy)` lifecycle/background state.
    #[allow(clippy::too_many_arguments)]
    pub fn process_policy_raw(
        &self,
        caller_euid: u32,
        caller_pid: u32,
        scope: i32,
        action: i32,
        policy: i32,
        subtype: i32,
        target_pid: u32,
    ) -> BsdResult<i32> {
        if !is_valid_proc_policy_scope(scope)
            || !is_valid_proc_policy_action(action)
            || !is_valid_proc_policy_kind(policy)
        {
            return Err(Errno::Einval);
        }
        if target_pid != 0 && target_pid != caller_pid && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let eff_pid = if target_pid == 0 {
            caller_pid
        } else {
            target_pid
        };

        let val = match action {
            PROC_POLICY_ACTION_ENABLE => {
                let prev = self
                    .proc_policies
                    .write_pid(eff_pid)
                    .insert((eff_pid, policy), 1);
                self.proc_policies.record_insert_result(prev.is_none());
                1
            }
            PROC_POLICY_ACTION_DISABLE => {
                let prev = self
                    .proc_policies
                    .write_pid(eff_pid)
                    .insert((eff_pid, policy), 0);
                self.proc_policies.record_insert_result(prev.is_none());
                0
            }
            PROC_POLICY_ACTION_SET => {
                let prev = self
                    .proc_policies
                    .write_pid(eff_pid)
                    .insert((eff_pid, policy), subtype);
                self.proc_policies.record_insert_result(prev.is_none());
                subtype
            }
            PROC_POLICY_ACTION_GET => {
                if self.proc_policies.active_count() == 0 {
                    0
                } else {
                    self.proc_policies
                        .read_pid(eff_pid)
                        .get(&(eff_pid, policy))
                        .copied()
                        .unwrap_or(0)
                }
            }
            _ => return Err(Errno::Einval),
        };

        self.proc_policy_calls.fetch_add(1, Ordering::Relaxed);
        Ok(val)
    }

    /// Samples Darwin `#186 thread_selfcounts` (`THSC_CPI`, `THSC_THC_CPI_PER_PERF_LEVEL`, `THSC_ENERGY`).
    pub fn sample_thread_selfcounts_raw(
        &self,
        flavor: i32,
        mono_ns: u64,
        syscalls_hint: u64,
    ) -> BsdResult<Vec<u8>> {
        let instructions = mono_ns
            .saturating_mul(2)
            .saturating_add(syscalls_hint.saturating_mul(768))
            .max(3072);
        let cycles = mono_ns
            .saturating_mul(3)
            .saturating_add(syscalls_hint.saturating_mul(1024))
            .max(4096);

        let out = match flavor {
            THSC_CPI => {
                let wire = ThscCpiWire::new(instructions, cycles).encode();
                wire.to_vec()
            }
            THSC_THC_CPI_PER_PERF_LEVEL => {
                let p_wire = ThscCpiWire::new(instructions, cycles).encode();
                let e_inst = (instructions / 2).max(1024);
                let e_cyc = (cycles / 2).max(1536);
                let e_wire = ThscCpiWire::new(e_inst, e_cyc).encode();
                let mut buf = Vec::with_capacity(THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN);
                buf.extend_from_slice(&p_wire);
                buf.extend_from_slice(&e_wire);
                buf
            }
            THSC_ENERGY => {
                let user_mach = mono_ns / 2;
                let sys_mach = mono_ns / 4;
                let mut buf = Vec::with_capacity(THSC_TIME_CPI_WIRE_LEN);
                buf.extend_from_slice(&instructions.to_le_bytes());
                buf.extend_from_slice(&cycles.to_le_bytes());
                buf.extend_from_slice(&user_mach.to_le_bytes());
                buf.extend_from_slice(&sys_mach.to_le_bytes());
                buf
            }
            THSC_TIME_CPI_PER_PERF_LEVEL => {
                let user_mach = mono_ns / 2;
                let sys_mach = mono_ns / 4;
                let mut buf = Vec::with_capacity(THSC_TIME_CPI_PER_PERF_LEVEL_WIRE_LEN);
                for div in [1u64, 2u64] {
                    buf.extend_from_slice(&(instructions / div).to_le_bytes());
                    buf.extend_from_slice(&(cycles / div).to_le_bytes());
                    buf.extend_from_slice(&(user_mach / div).to_le_bytes());
                    buf.extend_from_slice(&(sys_mach / div).to_le_bytes());
                }
                buf
            }
            THSC_TIME_ENERGY_CPI => {
                let user_mach = mono_ns / 2;
                let sys_mach = mono_ns / 4;
                let energy_nj = (mono_ns / 4)
                    .saturating_add(syscalls_hint.saturating_mul(250))
                    .max(1000);
                let mut buf = Vec::with_capacity(THSC_TIME_ENERGY_CPI_WIRE_LEN);
                buf.extend_from_slice(&instructions.to_le_bytes());
                buf.extend_from_slice(&cycles.to_le_bytes());
                buf.extend_from_slice(&user_mach.to_le_bytes());
                buf.extend_from_slice(&sys_mach.to_le_bytes());
                buf.extend_from_slice(&energy_nj.to_le_bytes());
                buf
            }
            THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL => {
                let user_mach = mono_ns / 2;
                let sys_mach = mono_ns / 4;
                let energy_nj = (mono_ns / 4)
                    .saturating_add(syscalls_hint.saturating_mul(250))
                    .max(1000);
                let mut buf = Vec::with_capacity(THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL_WIRE_LEN);
                for div in [1u64, 2u64] {
                    buf.extend_from_slice(&(instructions / div).to_le_bytes());
                    buf.extend_from_slice(&(cycles / div).to_le_bytes());
                    buf.extend_from_slice(&(user_mach / div).to_le_bytes());
                    buf.extend_from_slice(&(sys_mach / div).to_le_bytes());
                    buf.extend_from_slice(&(energy_nj / div).to_le_bytes());
                }
                buf
            }
            _ => return Err(Errno::Enotsup),
        };

        self.selfcounts_calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    /// Records a Darwin `#451 telemetry` control command, enforcing root privilege for PMI setup.
    pub fn record_telemetry_cmd_raw(&self, caller_euid: u32, cmd: u32, arg: u64) -> BsdResult<()> {
        if cmd > TELEMETRY_CMD_MAX {
            return Err(Errno::Einval);
        }
        if cmd == TELEMETRY_CMD_PMI_SETUP && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        self.last_telemetry_arg
            .store(arg ^ ((cmd as u64) << 56), Ordering::Relaxed);
        self.telemetry_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Records a Darwin `#477 proc_trace_log` `(pid, trace_addr)` entry in the 32-slot circular ring.
    pub fn record_proc_trace_log_raw(&self, pid: u32, trace_addr: u64) -> BsdResult<()> {
        if trace_addr == 0 {
            return Err(Errno::Einval);
        }
        self.trace_ring
            .write()
            .push(ProcTraceLogEntry { pid, trace_addr });
        self.trace_logs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the most recently recorded `#477 proc_trace_log` entry, if any.
    #[inline]
    pub fn latest_proc_trace(&self) -> Option<ProcTraceLogEntry> {
        self.trace_ring.read().latest()
    }

    /// Returns a chronological snapshot (up to `PROC_TRACE_RING_CAPACITY = 32`) of the trace ring.
    pub fn proc_trace_entries(&self) -> Vec<ProcTraceLogEntry> {
        self.trace_ring.read().snapshot()
    }

    /// Purges all I/O tier and `process_policy` entries owned by exiting process `pid`
    /// and updates `active_entries` and `throttled_scopes` for its shard.
    pub fn on_process_exit(&self, pid: u32) {
        if self.iopol_table.active_count() > 0
            && self
                .iopol_table
                .read_pid(pid)
                .keys()
                .any(|&(p, _, _, _)| p == pid)
        {
            let mut table = self.iopol_table.write_pid(pid);
            let mut removed = 0usize;
            let mut removed_throttled = 0usize;
            table.retain(|&(p, _, _, _), &mut pol| {
                if p == pid {
                    removed += 1;
                    if is_throttled_iopol_policy(pol) {
                        removed_throttled += 1;
                    }
                    false
                } else {
                    true
                }
            });
            self.iopol_table.record_removed(removed);
            if removed_throttled > 0 {
                self.throttled_scopes
                    .fetch_sub(removed_throttled, Ordering::Release);
            }
        }
        if self.proc_policies.active_count() > 0
            && self
                .proc_policies
                .read_pid(pid)
                .keys()
                .any(|&(p, _)| p == pid)
        {
            let mut map = self.proc_policies.write_pid(pid);
            let before = map.len();
            map.retain(|&(p, _), _| p != pid);
            self.proc_policies
                .record_removed(before.saturating_sub(map.len()));
        }
    }

    #[inline]
    pub fn iopol_calls_count(&self) -> u64 {
        self.iopol_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn proc_policy_calls_count(&self) -> u64 {
        self.proc_policy_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn throttled_scopes_count(&self) -> usize {
        self.throttled_scopes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn selfcounts_calls_count(&self) -> u64 {
        self.selfcounts_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn telemetry_calls_count(&self) -> u64 {
        self.telemetry_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn trace_logs_count(&self) -> u64 {
        self.trace_logs.load(Ordering::Relaxed)
    }
}
