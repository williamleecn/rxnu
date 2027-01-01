#![forbid(unsafe_code)]

//! Stage M148 (`v28.3.0`) of Phase XXX — Darwin `kperf` / `kpc` (`/dev/kperf`) Hardware PMU
//! Counter Sampling, Mach `MIG 3603/3604` `x86_FLOAT/AVX/DEBUG_STATE64` Ring 3 Address
//! Sanitization, and `TASK_POWER_INFO_V2` Accounting:
//! - Privileged `kpc` PMU Counter Class Configuration (`caller_euid == 0` -> `Eperm`,
//!   `class_mask & !0x3 == 0` & `period_ns >= 1_000` when active -> `Einval`)
//! - Per-Task `TASK_POWER_INFO_V2` `(total_cycles, total_instrs)` Accumulation
//! - XNU Hardware Debug Register (`DR0..DR3`, `DR6`, `DR7`) Canonical Kernel Floor Security Gate
//!   (`>= 0xFFFF_8000_0000_0000` -> `kernel_dr_rejects++` & `Err(Errno::Einval)`) and `DR7_GD_BIT`
//!   / `G0..G3` / upper-32-bit Stripping
//! - Crash-Safe Process Exit Reaping (`on_process_exit`) and `sysctl [1, 229]`
//!   (`kern.kperf_x86_state_summary`).

pub use crate::kperf_x86_state_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/kperf` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_KPERF_X86_STATE: KperfX86StateSubsystem = KperfX86StateSubsystem::new();

/// Read-only per-task `TASK_POWER_INFO_V2` PMU hardware counter snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TaskPowerInfoV2Snapshot {
    pub pid: u32,
    pub total_cycles: u64,
    pub total_instrs: u64,
}

#[derive(Clone, Copy, Default)]
struct TaskPowerCounters {
    total_cycles: u64,
    total_instrs: u64,
}

struct KperfStateTable {
    kpc_class_mask: u32,
    kpc_period_ns: u32,
    debug_states: BTreeMap<u32, X86DebugState64Wire>,
    power_tasks: BTreeMap<u32, TaskPowerCounters>,
}

impl KperfStateTable {
    const fn new() -> Self {
        Self {
            kpc_class_mask: 0,
            kpc_period_ns: 0,
            debug_states: BTreeMap::new(),
            power_tasks: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M148 (`v28.3.0`) Darwin `kperf` / `kpc` (`/dev/kperf`) hardware PMU counter
/// sampling, `TASK_POWER_INFO_V2` accounting, and `x86_DEBUG_STATE64` sanitization subsystem.
struct KperfTrackedRwLock {
    inner: IrqRwLock<KperfStateTable>,
    active_items: AtomicUsize,
}

struct KperfTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, KperfStateTable>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for KperfTrackedRwLockWriteGuard<'_> {
    type Target = KperfStateTable;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for KperfTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for KperfTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.debug_states.len().saturating_add(s.power_tasks.len()), Ordering::Release);
    }
}

impl KperfTrackedRwLock {
    const fn new(inner: KperfStateTable) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, KperfStateTable> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> KperfTrackedRwLockWriteGuard<'_> {
        KperfTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct KperfX86StateSubsystem {
    table: KperfTrackedRwLock,
    pmu_samples: AtomicU64,
    state_ops: AtomicU64,
    kernel_dr_rejects: AtomicU64,
}

impl Default for KperfX86StateSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl KperfX86StateSubsystem {
    /// Const-constructible `KperfX86StateSubsystem` with disabled `kpc` mask and zeroed telemetry.
    pub const fn new() -> Self {
        Self {
            table: KperfTrackedRwLock::new(KperfStateTable::new()),
            pmu_samples: AtomicU64::new(0),
            state_ops: AtomicU64::new(0),
            kernel_dr_rejects: AtomicU64::new(0),
        }
    }

    /// Configures active Darwin `kpc` PMU counter classes and sampling period:
    /// - Requires root (`caller_euid == 0`, otherwise `Err(Errno::Eperm)`).
    /// - Rejects unknown class bits `(class_mask & !0x3) != 0` or sub-microsecond periods
    ///   `(class_mask != 0 && period_ns < 1_000)` with `Err(Errno::Einval)`.
    pub fn configure_kpc_classes_raw(
        &self,
        caller_euid: u32,
        class_mask: u32,
        period_ns: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if (class_mask & !KPC_CLASS_VALID_MASK) != 0
            || (class_mask != 0 && period_ns < KPC_MIN_PERIOD_NS)
        {
            return Err(Errno::Einval);
        }
        let mut tbl = self.table.write();
        tbl.kpc_class_mask = class_mask;
        tbl.kpc_period_ns = if class_mask == 0 { 0 } else { period_ns };
        Ok(())
    }

    /// Accumulates per-task `TASK_POWER_INFO_V2` `(total_cycles, total_instrs)` PMU deltas for
    /// `pid` (`Err(Errno::Einval)` if `pid == 0`), increments `pmu_samples`, and returns
    /// `Ok((total_cycles, total_instrs))`.
    pub fn sample_pmu_counters_raw(
        &self,
        pid: u32,
        delta_cycles: u64,
        delta_instrs: u64,
    ) -> BsdResult<(u64, u64)> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        let totals = {
            let mut tbl = self.table.write();
            let entry = tbl.power_tasks.entry(pid).or_default();
            entry.total_cycles = entry.total_cycles.saturating_add(delta_cycles);
            entry.total_instrs = entry.total_instrs.saturating_add(delta_instrs);
            (entry.total_cycles, entry.total_instrs)
        };
        self.pmu_samples.fetch_add(1, Ordering::Relaxed);
        Ok(totals)
    }

    /// Validates and sanitizes an `x86_DEBUG_STATE64` register payload for `pid` (`MIG 3604`):
    /// - Rejects `pid == 0` with `Err(Errno::Einval)`.
    /// - Enforces the XNU Hardware Debug Register Security Gate: if ANY of `dr0..dr3` is
    ///   `>= KERNEL_CANONICAL_ADDR_FLOOR` (`0xFFFF_8000_0000_0000`), increments
    ///   `kernel_dr_rejects` and returns `Err(Errno::Einval)`.
    /// - Strips `DR7_GD_BIT`, `DR7_GLOBAL_ENABLE_BITS` (`G0..G3`), and bits `32..63` from `dr7`,
    ///   clears `dr6` reserved bits, records sanitized state for `pid`, increments `state_ops`,
    ///   and returns `Ok(sanitized)`.
    pub fn set_thread_debug_state64_raw(
        &self,
        pid: u32,
        state: X86DebugState64Wire,
    ) -> BsdResult<X86DebugState64Wire> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        if [state.dr0, state.dr1, state.dr2, state.dr3]
            .iter()
            .any(|&addr| addr >= KERNEL_CANONICAL_ADDR_FLOOR)
        {
            self.kernel_dr_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }
        let sanitized = X86DebugState64Wire {
            dr0: state.dr0,
            dr1: state.dr1,
            dr2: state.dr2,
            dr3: state.dr3,
            dr6: state.dr6 & DR6_VALID_STATUS_MASK,
            dr7: (state.dr7 & DR7_LOWER32_MASK) & !(DR7_GD_BIT | DR7_GLOBAL_ENABLE_BITS),
        };
        {
            let mut tbl = self.table.write();
            tbl.debug_states.insert(pid, sanitized);
        }
        self.state_ops.fetch_add(1, Ordering::Relaxed);
        Ok(sanitized)
    }

    /// Returns the sanitized `X86DebugState64Wire` currently recorded for `pid` (`MIG 3603`).
    #[inline]
    pub fn get_thread_debug_state64_raw(&self, pid: u32) -> Option<X86DebugState64Wire> {
        self.table.read().debug_states.get(&pid).copied()
    }

    /// Returns a read-only `TASK_POWER_INFO_V2` PMU counter snapshot for `pid` if sampled.
    pub fn get_task_power_info_v2_raw(&self, pid: u32) -> Option<TaskPowerInfoV2Snapshot> {
        self.table
            .read()
            .power_tasks
            .get(&pid)
            .map(|c| TaskPowerInfoV2Snapshot {
                pid,
                total_cycles: c.total_cycles,
                total_instrs: c.total_instrs,
            })
    }

    /// Serves a newline-terminated human-readable `/dev/kperf` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/kperf`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/kperf` character device `ioctl` commands:
    /// - `KPERF_IOC_CONFIG_PMU` (`0xC010_4B01`): configures `kpc` classes and, when
    ///   `class_mask != 0`, samples `(250_000, 180_000)` into `proc.pid` writing `out_fixed_cycles`.
    /// - `KPERF_IOC_SANITIZE_DEBUG64` (`0xC030_4B02`): validates and sanitizes `DR0..DR7` for
    ///   `proc.pid` and writes the sanitized `X86DebugState64Wire` back to user memory.
    pub fn ioctl_dev_kperf(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            KPERF_IOC_CONFIG_PMU => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, KPERF_PMU_CFG_WIRE_LEN)?;
                let mut req = KperfPmuCfgWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                self.configure_kpc_classes_raw(caller_euid, req.class_mask, req.period_ns)?;
                if req.class_mask != 0 {
                    let (total_cycles, _) = self.sample_pmu_counters_raw(
                        proc.pid,
                        KPERF_DEFAULT_SAMPLE_CYCLES,
                        KPERF_DEFAULT_SAMPLE_INSTRS,
                    )?;
                    req.out_fixed_cycles = total_cycles;
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            KPERF_IOC_SANITIZE_DEBUG64 => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, X86_DEBUG_STATE64_WIRE_LEN)?;
                let req = X86DebugState64Wire::decode(&raw).ok_or(Errno::Einval)?;
                let sanitized = self.set_thread_debug_state64_raw(proc.pid, req)?;
                Self::write_user(proc, ptr, &sanitized.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit cleanup: reaps per-PID `x86_DEBUG_STATE64` and `TASK_POWER_INFO_V2`
    /// records associated with `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.table.active_count() == 0 {
            return;
        }
        let has_pid = {
            let tbl = self.table.read();
            tbl.debug_states.contains_key(&pid) || tbl.power_tasks.contains_key(&pid)
        };
        if !has_pid {
            return;
        }
        let mut tbl = self.table.write();
        tbl.debug_states.remove(&pid);
        tbl.power_tasks.remove(&pid);
    }

    #[inline]
    pub fn active_kpc_mask(&self) -> u32 {
        self.table.read().kpc_class_mask
    }

    #[inline]
    pub fn active_kpc_period_ns(&self) -> u32 {
        self.table.read().kpc_period_ns
    }

    #[inline]
    pub fn tracked_debug_pids_count(&self) -> usize {
        self.table.read().debug_states.len()
    }

    #[inline]
    pub fn pmu_samples_count(&self) -> u64 {
        self.pmu_samples.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn state_ops_count(&self) -> u64 {
        self.state_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn kernel_dr_rejects_count(&self) -> u64 {
        self.kernel_dr_rejects.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.kperf_x86_state_summary` (`[1, 229]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "kpc_mask=0x{:x} debug_pids={} pmu_samples={} state_ops={} kernel_dr_rejects={}",
            self.active_kpc_mask(),
            self.tracked_debug_pids_count(),
            self.pmu_samples_count(),
            self.state_ops_count(),
            self.kernel_dr_rejects_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase30Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
