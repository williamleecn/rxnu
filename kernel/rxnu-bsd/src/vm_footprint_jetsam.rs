#![forbid(unsafe_code)]

//! Stage M173 (`v33.3.0`, Phase XXXV) — Darwin Mach `TASK_VM_INFO_REV5` `phys_footprint`
//! Physical Memory Ledger & `Jetsam` `kern_memorystatus` Watermark Freeze-to-Compressor
//! Arbiter (`/dev/vmledger`):
//! - Per-PID Physical Memory Ledger (`VMLEDGER_MAX_PROCS = 64`) tracking `internal_dirty`,
//!   `compressed`, `iokit_wired`, and `purgeable_volatile`, computing Darwin's exact
//!   `TASK_VM_INFO_REV5` `phys_footprint = internal_dirty + compressed + iokit_wired`
//!   (excluding `purgeable_volatile`)
//! - `Jetsam` Priority Banding (`0..=20`) with `RunningBoard` Foreground Assertion Grant
//!   (`effective_band = if rbs_fg { base_band.max(JETSAM_BAND_FOREGROUND) } else { base_band }`)
//! - Two-Pass `kern_memorystatus` Watermark Sweep (`VMLEDGER_IOC_WATERMARK_SWEEP`) in ascending
//!   `(effective_band, pid)` order restricted strictly to `effective_band as u32 <= max_band_to_sweep`:
//!   Pass 1 purges `purgeable_volatile`, and Pass 2 (`MEMSTAT_SWEEP_FREEZE_COMPRESS`) freezes
//!   eligible `internal_dirty` pages in-RAM at `50%` `WKdm` compression ratio
//! - Crash-safe `on_process_exit(pid)` reclamation and `sysctl [1, 254]`
//!   (`kern.vm_footprint_jetsam_summary`).

pub use crate::vm_footprint_jetsam_consts::*;

#[path = "vm_footprint_jetsam_p62.rs"]
mod vm_footprint_jetsam_p62;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/vmledger` subsystem instance for kernel, VFS, and `sysctl [1, 254]` callers.
pub static GLOBAL_VM_FOOTPRINT_JETSAM: VmFootprintJetsamSubsystem =
    VmFootprintJetsamSubsystem::new();

/// Read-only snapshot of a tracked process's `TASK_VM_INFO_REV5` memory ledger & `Jetsam` state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcVmLedgerSnapshot {
    pub pid: u32,
    pub base_band: u8,
    pub rbs_fg: bool,
    pub effective_band: u8,
    pub highwater_limit: u64,
    pub internal_dirty: u64,
    pub compressed: u64,
    pub iokit_wired: u64,
    pub purgeable_volatile: u64,
    pub phys_footprint: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcVmLedgerState {
    pid: u32,
    base_band: u8,
    rbs_fg: bool,
    highwater_limit: u64,
    internal_dirty: u64,
    compressed: u64,
    iokit_wired: u64,
    purgeable_volatile: u64,
}

impl ProcVmLedgerState {
    #[inline]
    const fn new(pid: u32) -> Self {
        Self {
            pid,
            base_band: JETSAM_BAND_IDLE,
            rbs_fg: false,
            highwater_limit: 0,
            internal_dirty: 0,
            compressed: 0,
            iokit_wired: 0,
            purgeable_volatile: 0,
        }
    }

    #[inline]
    const fn effective_band(&self) -> u8 {
        compute_effective_jetsam_band(self.base_band, self.rbs_fg)
    }

    #[inline]
    const fn phys_footprint(&self) -> u64 {
        compute_darwin_phys_footprint(self.internal_dirty, self.compressed, self.iokit_wired)
    }

    #[inline]
    const fn to_snapshot(&self) -> ProcVmLedgerSnapshot {
        ProcVmLedgerSnapshot {
            pid: self.pid,
            base_band: self.base_band,
            rbs_fg: self.rbs_fg,
            effective_band: self.effective_band(),
            highwater_limit: self.highwater_limit,
            internal_dirty: self.internal_dirty,
            compressed: self.compressed,
            iokit_wired: self.iokit_wired,
            purgeable_volatile: self.purgeable_volatile,
            phys_footprint: self.phys_footprint(),
        }
    }
}

struct VmFootprintJetsamTable {
    procs_by_pid: BTreeMap<u32, ProcVmLedgerState>,
}

impl VmFootprintJetsamTable {
    const fn new() -> Self {
        Self {
            procs_by_pid: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M173 (`v33.3.0`) Darwin Mach `TASK_VM_INFO_REV5` `phys_footprint`
/// Physical Memory Ledger & `Jetsam` `kern_memorystatus` Watermark Freeze-to-Compressor Arbiter.

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct VmFootprintJetsamSubsystem {
    table: ActiveTrackedRwLock<VmFootprintJetsamTable>,
    ledger_updates: AtomicU64,
    volatile_purged_bytes: AtomicU64,
    frozen_to_comp: AtomicU64,
    unpriv_denials: AtomicU64,
}

impl Default for VmFootprintJetsamSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl VmFootprintJetsamSubsystem {
    /// Const-constructible `VmFootprintJetsamSubsystem` with empty process ledger table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedRwLock::new(VmFootprintJetsamTable::new(), |tbl| tbl.procs_by_pid.len()),
            ledger_updates: AtomicU64::new(0),
            volatile_purged_bytes: AtomicU64::new(0),
            frozen_to_comp: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/vmledger` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `VMLEDGER_IOC_UPDATE_QUERY` (`0xC030_4C01`, `48` bytes)
    /// - `VMLEDGER_IOC_WATERMARK_SWEEP` (`0xC020_4C02`, `32` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            VMLEDGER_IOC_UPDATE_QUERY => {
                let mut wire = VmFootprintLedgerWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let snap = match wire.op {
                    VMLEDGER_OP_CONFIGURE_PROC => self.configure_proc_raw(
                        caller_pid,
                        caller_euid,
                        wire.target_pid,
                        wire.jetsam_band,
                        wire.rbs_foreground_grant != 0,
                        wire.delta_or_limit_bytes,
                    )?,
                    VMLEDGER_OP_ACCOUNT_DELTA => self.account_delta_raw(
                        caller_pid,
                        caller_euid,
                        wire.target_pid,
                        wire.tag,
                        wire.is_debit != 0,
                        wire.delta_or_limit_bytes,
                    )?,
                    VMLEDGER_OP_QUERY => self.query_proc_raw(wire.target_pid)?,
                    _ => return Err(Errno::Einval),
                };
                wire.out_phys_footprint = snap.phys_footprint;
                wire.out_purgeable_volatile = snap.purgeable_volatile;
                wire.out_effective_band = u32::from(snap.effective_band);
                wire.encode_into(arg_buf);
                Ok(VM_FOOTPRINT_LEDGER_WIRE_LEN)
            }
            VMLEDGER_IOC_WATERMARK_SWEEP => {
                let mut wire = JetsamWatermarkSweepWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (reclaimed, frozen_procs, purged_procs) = self.watermark_sweep_raw(
                    caller_euid,
                    wire.target_reclaim_bytes,
                    wire.max_band_to_sweep,
                    wire.action_mode,
                )?;
                wire.out_reclaimed_bytes = reclaimed;
                wire.out_frozen_procs = frozen_procs;
                wire.out_purged_procs = purged_procs;
                wire.encode_into(arg_buf);
                Ok(JETSAM_WATERMARK_SWEEP_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Configures `target_pid` `Jetsam` base priority band (`<= 20`), `RunningBoard` foreground
    /// grant (`rbs_fg`), and `highwater_limit` bytes:
    /// - Validates `target_pid != 0` and `jetsam_band <= JETSAM_BAND_MAX (20)` (`Err(Errno::Einval)` otherwise).
    /// - Enforces `target_pid == caller_pid || caller_euid == 0`; otherwise increments
    ///   `unpriv_denials` and returns `Err(Errno::Eperm)`.
    /// - Enforces `VMLEDGER_MAX_PROCS` (`64`) capacity (`Err(Errno::Enomem)` when inserting a new PID into a full table).
    pub fn configure_proc_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        target_pid: u32,
        jetsam_band: u8,
        rbs_fg: bool,
        highwater_limit: u64,
    ) -> BsdResult<ProcVmLedgerSnapshot> {
        if target_pid == 0 || jetsam_band > JETSAM_BAND_MAX {
            return Err(Errno::Einval);
        }
        if target_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let mut tbl = self.table.write();
        if !tbl.procs_by_pid.contains_key(&target_pid)
            && tbl.procs_by_pid.len() >= VMLEDGER_MAX_PROCS
        {
            return Err(Errno::Enomem);
        }
        let entry = tbl
            .procs_by_pid
            .entry(target_pid)
            .or_insert_with(|| ProcVmLedgerState::new(target_pid));
        entry.base_band = jetsam_band;
        entry.rbs_fg = rbs_fg;
        entry.highwater_limit = highwater_limit;
        Ok(entry.to_snapshot())
    }

    /// Credits (`!is_debit`) or debits (`is_debit`, saturating at `0`) a `target_pid` memory ledger
    /// bucket (`1..=4`) by `delta_bytes`:
    /// - Validates `target_pid != 0`, `tag` in `1..=4`, and `delta_bytes > 0` (`Err(Errno::Einval)` otherwise).
    /// - Enforces `target_pid == caller_pid || caller_euid == 0`; otherwise increments
    ///   `unpriv_denials` and returns `Err(Errno::Eperm)`.
    /// - Enforces `VMLEDGER_MAX_PROCS` (`64`) capacity (`Err(Errno::Enomem)` when inserting a new PID into a full table).
    /// - Increments `ledger_updates` and returns the updated `ProcVmLedgerSnapshot`.
    pub fn account_delta_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        target_pid: u32,
        tag: u8,
        is_debit: bool,
        delta_bytes: u64,
    ) -> BsdResult<ProcVmLedgerSnapshot> {
        if target_pid == 0 || !is_valid_vmledger_tag(tag) || delta_bytes == 0 {
            return Err(Errno::Einval);
        }
        if target_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let snap = {
            let mut tbl = self.table.write();
            if !tbl.procs_by_pid.contains_key(&target_pid)
                && tbl.procs_by_pid.len() >= VMLEDGER_MAX_PROCS
            {
                return Err(Errno::Enomem);
            }
            let entry = tbl
                .procs_by_pid
                .entry(target_pid)
                .or_insert_with(|| ProcVmLedgerState::new(target_pid));
            let bucket = match tag {
                VMLEDGER_TAG_INTERNAL_DIRTY => &mut entry.internal_dirty,
                VMLEDGER_TAG_COMPRESSED => &mut entry.compressed,
                VMLEDGER_TAG_IOKIT_WIRED => &mut entry.iokit_wired,
                VMLEDGER_TAG_PURGEABLE_VOLATILE => &mut entry.purgeable_volatile,
                _ => return Err(Errno::Einval),
            };
            if is_debit {
                *bucket = bucket.saturating_sub(delta_bytes);
            } else {
                *bucket = bucket.saturating_add(delta_bytes);
            }
            entry.to_snapshot()
        };

        self.ledger_updates.fetch_add(1, Ordering::Relaxed);
        Ok(snap)
    }

    /// Reads `target_pid` physical memory ledger & `Jetsam` band (`Err(Errno::Enoent)` if absent).
    pub fn query_proc_raw(&self, target_pid: u32) -> BsdResult<ProcVmLedgerSnapshot> {
        if target_pid == 0 {
            return Err(Errno::Enoent);
        }
        let tbl = self.table.read();
        tbl.procs_by_pid
            .get(&target_pid)
            .map(ProcVmLedgerState::to_snapshot)
            .ok_or(Errno::Enoent)
    }
}
