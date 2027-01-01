#![forbid(unsafe_code)]

//! Stage M173 (`v33.3.0`) `Jetsam` Two-Pass Watermark Sweep, `/dev/vmledger` VFS Device Operations,
//! Process Exit Reclamation, & `sysctl [1, 254]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vm_footprint_jetsam_consts::*;

use super::{ProcVmLedgerSnapshot, ProcVmLedgerState, VmFootprintJetsamSubsystem};

impl VmFootprintJetsamSubsystem {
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
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().procs_by_pid.contains_key(&pid) {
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
