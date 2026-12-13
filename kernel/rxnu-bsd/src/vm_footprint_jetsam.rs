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

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct VmFootprintJetsamSubsystem {
    table: IrqRwLock<VmFootprintJetsamTable>,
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
            table: IrqRwLock::new(VmFootprintJetsamTable::new()),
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

    /// Executes a privileged `Jetsam` `kern_memorystatus` watermark sweep:
    /// - Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`).
    /// - Validates `target_reclaim_bytes > 0`, `max_band_to_sweep <= 20`, and `action_mode` in `1..=2`
    ///   (`Err(Errno::Einval)` otherwise).
    /// - Sweeps tracked processes in ascending `(effective_band, pid)` order restricted strictly to
    ///   `effective_band as u32 <= max_band_to_sweep`:
    ///   1. Pass 1 (`PURGE_VOLATILE`): zeroes `purgeable_volatile` on qualifying processes with
    ///      `purgeable_volatile > 0` until `reclaimed >= target_reclaim_bytes`.
    ///   2. Pass 2 (when `action_mode == MEMSTAT_SWEEP_FREEZE_COMPRESS` and `reclaimed < target_reclaim_bytes`):
    ///      compresses `internal_dirty` pages in-RAM at `50%` `WKdm` compression ratio
    ///      (`new_comp = internal_dirty / 2`, `saved = internal_dirty - new_comp`,
    ///      `internal_dirty = 0`, `compressed += new_comp`).
    /// - Returns `Ok((out_reclaimed_bytes, out_frozen_procs, out_purged_procs))`.
    pub fn watermark_sweep_raw(
        &self,
        caller_euid: u32,
        target_reclaim_bytes: u64,
        max_band_to_sweep: u32,
        action_mode: u32,
    ) -> BsdResult<(u64, u32, u32)> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if target_reclaim_bytes == 0
            || max_band_to_sweep > u32::from(JETSAM_BAND_MAX)
            || !is_valid_memstat_sweep_mode(action_mode)
        {
            return Err(Errno::Einval);
        }

        let (reclaimed, frozen_procs, purged_procs, purged_bytes) = {
            let mut tbl = self.table.write();
            let mut candidates: Vec<(u8, u32)> = tbl
                .procs_by_pid
                .values()
                .filter_map(|p| {
                    let eff = p.effective_band();
                    if u32::from(eff) <= max_band_to_sweep {
                        Some((eff, p.pid))
                    } else {
                        None
                    }
                })
                .collect();
            candidates.sort_unstable();

            let mut reclaimed: u64 = 0;
            let mut purged_procs: u32 = 0;
            let mut purged_bytes: u64 = 0;
            let mut frozen_procs: u32 = 0;

            for &(_, pid) in &candidates {
                if reclaimed >= target_reclaim_bytes {
                    break;
                }
                if let Some(entry) = tbl.procs_by_pid.get_mut(&pid) {
                    if entry.purgeable_volatile > 0 {
                        let freed = entry.purgeable_volatile;
                        entry.purgeable_volatile = 0;
                        reclaimed = reclaimed.saturating_add(freed);
                        purged_bytes = purged_bytes.saturating_add(freed);
                        purged_procs = purged_procs.saturating_add(1);
                    }
                }
            }

            if action_mode == MEMSTAT_SWEEP_FREEZE_COMPRESS && reclaimed < target_reclaim_bytes {
                for &(_, pid) in &candidates {
                    if reclaimed >= target_reclaim_bytes {
                        break;
                    }
                    if let Some(entry) = tbl.procs_by_pid.get_mut(&pid) {
                        if entry.internal_dirty > 0 {
                            let dirty = entry.internal_dirty;
                            let new_comp = dirty / 2;
                            let saved = dirty - new_comp;
                            entry.internal_dirty = 0;
                            entry.compressed = entry.compressed.saturating_add(new_comp);
                            reclaimed = reclaimed.saturating_add(saved);
                            frozen_procs = frozen_procs.saturating_add(1);
                        }
                    }
                }
            }

            (reclaimed, frozen_procs, purged_procs, purged_bytes)
        };

        if purged_bytes > 0 {
            self.volatile_purged_bytes
                .fetch_add(purged_bytes, Ordering::Relaxed);
        }
        if frozen_procs > 0 {
            self.frozen_to_comp
                .fetch_add(u64::from(frozen_procs), Ordering::Relaxed);
        }
        Ok((reclaimed, frozen_procs, purged_procs))
    }

    /// Services VFS `/dev/vmledger` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_vmledger(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            VMLEDGER_IOC_UPDATE_QUERY => VM_FOOTPRINT_LEDGER_WIRE_LEN,
            VMLEDGER_IOC_WATERMARK_SWEEP => JETSAM_WATERMARK_SWEEP_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw[..wire_len])?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/vmledger` status snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/vmledger`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/vmledger` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!("dev={} {}\n", DEV_VMLEDGER_PATH, self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.vm_footprint_jetsam_summary` (`[1, 254]`) exact telemetry summary string:
    /// `tracked_procs={} ledger_updates={} volatile_purged_bytes={} frozen_to_comp={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "tracked_procs={} ledger_updates={} volatile_purged_bytes={} frozen_to_comp={} unpriv_denials={}",
            self.tracked_procs_count(),
            self.ledger_updates_count(),
            self.volatile_purged_bytes_count(),
            self.frozen_to_comp_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit cleanup: removes any tracked `phys_footprint` ledger entry for `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.table.write().procs_by_pid.remove(&pid);
    }

    /// Resets all tracked process ledgers and atomic telemetry counters for deterministic tests.
    pub fn reset_for_test(&self) {
        self.table.write().procs_by_pid.clear();
        self.ledger_updates.store(0, Ordering::Relaxed);
        self.volatile_purged_bytes.store(0, Ordering::Relaxed);
        self.frozen_to_comp.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a read-only snapshot of `pid`'s `phys_footprint` ledger & `Jetsam` band, if tracked.
    pub fn proc_snapshot(&self, pid: u32) -> Option<ProcVmLedgerSnapshot> {
        if pid == 0 {
            return None;
        }
        self.table
            .read()
            .procs_by_pid
            .get(&pid)
            .map(ProcVmLedgerState::to_snapshot)
    }

    /// Returns snapshots of all currently tracked processes ordered by ascending `pid`.
    pub fn snapshot_all_procs(&self) -> Vec<ProcVmLedgerSnapshot> {
        self.table
            .read()
            .procs_by_pid
            .values()
            .map(ProcVmLedgerState::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn tracked_procs_count(&self) -> usize {
        self.table.read().procs_by_pid.len()
    }

    #[inline]
    pub fn ledger_updates_count(&self) -> u64 {
        self.ledger_updates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn volatile_purged_bytes_count(&self) -> u64 {
        self.volatile_purged_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn frozen_to_comp_count(&self) -> u64 {
        self.frozen_to_comp.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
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
