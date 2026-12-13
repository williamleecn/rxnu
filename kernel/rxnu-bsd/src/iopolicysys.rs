#![forbid(unsafe_code)]

//! Stage M113 (`v21.3.0`) — Darwin `#322 iopolicysys` (`_iopol_param_t` Disk/VFS I/O Tier Engine),
//! `#323 process_policy`, `#186 thread_selfcounts` (`THSC_CPI`), `#451 telemetry`,
//! `#477 proc_trace_log` & `sysctl kern.iopolicysys_summary` (`[1, 194]`) Subsystem.

pub use crate::iopolicysys_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallFrame};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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

/// Kernel-wide Stage M113 (`v21.3.0`) Disk/VFS I/O Tier Engine (`#322 iopolicysys`),
/// Per-Process Lifecycle/Background Policy Controller (`#323 process_policy`),
/// Thread CPI/Energy Self-Counters (`#186 thread_selfcounts`), Telemetry Command Sink
/// (`#451 telemetry`), and 32-Slot Process Trace Ring (`#477 proc_trace_log`).
pub struct IoPolicySysSubsystem {
    /// Keyed by `(pid, scoped_tid, iop_scope, iop_iotype) -> iop_policy`,
    /// where `scoped_tid == tid` for `IOPOL_SCOPE_THREAD` and `0` for process scopes.
    iopol_table: IrqRwLock<BTreeMap<(u32, u64, i32, i32), i32>>,
    /// Keyed by `(eff_pid, policy) -> state_value`.
    proc_policies: IrqRwLock<BTreeMap<(u32, i32), i32>>,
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
    /// Constructs a new `IoPolicySysSubsystem` with empty policy maps and trace ring.
    pub const fn new() -> Self {
        Self {
            iopol_table: IrqRwLock::new(BTreeMap::new()),
            proc_policies: IrqRwLock::new(BTreeMap::new()),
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

    #[inline]
    fn resolve_active_tid(proc: &BsdProcess) -> u64 {
        let gs = current_syscall_user_gs_base();
        if gs != 0 {
            if let Some(t) = proc
                .threads
                .lock()
                .iter()
                .find(|t| t.active && t.user_gs_base == gs)
            {
                return t.tid;
            }
        }
        proc.main_tid()
    }

    #[inline]
    fn count_throttled_entries(map: &BTreeMap<(u32, u64, i32, i32), i32>) -> usize {
        map.values()
            .filter(|&&pol| is_throttled_iopol_policy(pol))
            .count()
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
        let scoped_tid = if param.iop_scope == IOPOL_SCOPE_THREAD {
            tid
        } else {
            0
        };
        let key = (pid, scoped_tid, param.iop_scope, param.iop_iotype);

        match cmd {
            IOPOL_CMD_SET => {
                if !is_valid_iopol_policy(param.iop_policy) {
                    return Err(Errno::Einval);
                }
                {
                    let mut table = self.iopol_table.write();
                    table.insert(key, param.iop_policy);
                    let throttled = Self::count_throttled_entries(&table);
                    self.throttled_scopes.store(throttled, Ordering::Release);
                }
                self.iopol_calls.fetch_add(1, Ordering::Relaxed);
                Ok(param.iop_policy)
            }
            IOPOL_CMD_GET => {
                let default_pol = if param.iop_scope == IOPOL_SCOPE_DARWIN_BG {
                    IOPOL_THROTTLE
                } else {
                    IOPOL_DEFAULT
                };
                let policy = self
                    .iopol_table
                    .read()
                    .get(&key)
                    .copied()
                    .unwrap_or(default_pol);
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
                self.proc_policies.write().insert((eff_pid, policy), 1);
                1
            }
            PROC_POLICY_ACTION_DISABLE => {
                self.proc_policies.write().insert((eff_pid, policy), 0);
                0
            }
            PROC_POLICY_ACTION_SET => {
                self.proc_policies
                    .write()
                    .insert((eff_pid, policy), subtype);
                subtype
            }
            PROC_POLICY_ACTION_GET => self
                .proc_policies
                .read()
                .get(&(eff_pid, policy))
                .copied()
                .unwrap_or(0),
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
                let energy_nj = (mono_ns / 4)
                    .saturating_add(syscalls_hint.saturating_mul(250))
                    .max(1000);
                energy_nj.to_le_bytes().to_vec()
            }
            _ => return Err(Errno::Einval),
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
    /// and recalculates `throttled_scopes`.
    pub fn on_process_exit(&self, pid: u32) {
        {
            let mut table = self.iopol_table.write();
            table.retain(|&(p, _, _, _), _| p != pid);
            let throttled = Self::count_throttled_entries(&table);
            self.throttled_scopes.store(throttled, Ordering::Release);
        }
        self.proc_policies.write().retain(|&(p, _), _| p != pid);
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

    /// Handles Darwin BSD syscall `#322 iopolicysys(int cmd, struct _iopol_param_t *arg)`.
    pub fn handle_sys_iopolicysys(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cmd = frame.arg0_rdi as i32;
        let arg_va = frame.arg1_rsi;
        if arg_va == 0 {
            return Err(Errno::Efault);
        }

        let (raw, copy_len) = {
            let mut vm = proc.task.vm.lock();
            match vm.read_user_bytes(arg_va, IOPOL_PARAM_WIRE_LEN) {
                Ok(b) => (b, IOPOL_PARAM_WIRE_LEN),
                Err(_) => {
                    let b12 = vm
                        .read_user_bytes(arg_va, IOPOL_PARAM_MIN_DECODE_LEN)
                        .map_err(Errno::from_kern_return)?;
                    (b12, IOPOL_PARAM_MIN_DECODE_LEN)
                }
            }
        };

        let param = IoPolParamWire::decode(&raw).ok_or(Errno::Einval)?;
        let tid = Self::resolve_active_tid(proc);
        let policy = self.iopolicysys_raw(proc.pid, tid, cmd, param)?;

        if cmd == IOPOL_CMD_GET {
            let updated = IoPolParamWire::new(param.iop_scope, param.iop_iotype, policy).encode();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_va, &updated[..copy_len])
                .map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#323 process_policy(int scope, int action, int policy, int subtype, user_addr_t attrp, pid_t target_pid, ...)`.
    pub fn handle_sys_process_policy(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let scope = frame.arg0_rdi as i32;
        let action = frame.arg1_rsi as i32;
        let policy = frame.arg2_rdx as i32;
        let subtype = frame.arg3_r10 as i32;
        let attrp_va = frame.arg4_r8;
        let target_pid_i32 = frame.arg5_r9 as i32;
        if target_pid_i32 < 0 {
            return Err(Errno::Einval);
        }

        let caller_euid = proc.euid.load(Ordering::Acquire);
        let val = self.process_policy_raw(
            caller_euid,
            proc.pid,
            scope,
            action,
            policy,
            subtype,
            target_pid_i32 as u32,
        )?;

        if action == PROC_POLICY_ACTION_GET {
            if attrp_va != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(attrp_va, &val.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(val as i64);
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#186 thread_selfcounts(int type, user_addr_t buf, user_size_t nbytes)`.
    pub fn handle_sys_thread_selfcounts(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let flavor = frame.arg0_rdi as i32;
        let buf_va = frame.arg1_rsi;
        let nbytes = frame.arg2_rdx as usize;

        let required_len = match flavor {
            THSC_CPI => THSC_CPI_WIRE_LEN,
            THSC_THC_CPI_PER_PERF_LEVEL => THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN,
            THSC_ENERGY => THSC_ENERGY_WIRE_LEN,
            _ => return Err(Errno::Einval),
        };
        if buf_va == 0 {
            return Err(Errno::Efault);
        }
        if nbytes < required_len {
            return Err(Errno::Einval);
        }

        let hint = self
            .selfcounts_calls_count()
            .saturating_add(self.iopol_calls_count())
            .saturating_add(1);
        let sample = self.sample_thread_selfcounts_raw(flavor, monotonic_ns(), hint)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(buf_va, &sample)
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#451 telemetry(uint64_t cmd, uint64_t arg, ...)`.
    pub fn handle_sys_telemetry(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if frame.arg0_rdi > (u32::MAX as u64) {
            return Err(Errno::Einval);
        }
        let cmd = frame.arg0_rdi as u32;
        let arg = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.record_telemetry_cmd_raw(caller_euid, cmd, arg)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#477 proc_trace_log(pid_t pid, uint64_t uniqueid)`.
    pub fn handle_sys_proc_trace_log(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let pid_arg = frame.arg0_rdi as i32;
        let trace_addr = frame.arg1_rsi;
        if pid_arg < 0 {
            return Err(Errno::Einval);
        }
        let eff_pid = if pid_arg == 0 {
            proc.pid
        } else {
            let target_pid = pid_arg as u32;
            if target_pid != proc.pid && proc.euid.load(Ordering::Acquire) != 0 {
                return Err(Errno::Eperm);
            }
            target_pid
        };
        self.record_proc_trace_log_raw(eff_pid, trace_addr)?;
        Ok(0)
    }

    /// Formats `sysctl kern.iopolicysys_summary` (`[1, 194]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "iopol_calls={} proc_policy_calls={} throttled_scopes={} selfcounts_calls={} telemetry_calls={} trace_logs={}",
            self.iopol_calls_count(),
            self.proc_policy_calls_count(),
            self.throttled_scopes_count(),
            self.selfcounts_calls_count(),
            self.telemetry_calls_count(),
            self.trace_logs_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
