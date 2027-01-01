#![forbid(unsafe_code)]

//! `/dev/ktrrseal` character device VFS entry points, process-exit teardown,
//! snapshots, and `sysctl [1, 281]` (`kern.ktrr_lockdown_v39_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl KtrrLockdownV39Subsystem {
    /// Services VFS `/dev/ktrrseal` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_ktrrseal(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            KTRR_IOC_REGISTER_ANCHOR => KTRR_ANCHOR_WIRE_LEN,
            KTRR_IOC_ATTEST_INVARIANT => KTRR_ATTEST_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == KTRR_IOC_ATTEST_INVARIANT => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/ktrrseal` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/ktrrseal`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/ktrrseal` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_KTRRSEAL_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.ktrr_lockdown_v39_summary` (`[1, 281]`) exact `v39.0.0` Bicentennial GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let (locked_anchors, lockdown_frozen) = {
            let tbl = self.table.read();
            (
                tbl.anchors.len(),
                u32::from(!tbl.lockdown_frozen_pids.is_empty()),
            )
        };
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} locked_anchors={} lockdown_frozen={} attestations_passed={} ktrr_violation_traps={}",
            RXNU_V39_RELEASE_TAG,
            RXNU_V39_MILESTONE_COUNT,
            RXNU_V39_VTD_DOMAINS,
            RXNU_V39_BSD_SYSCALLS,
            RXNU_V39_BSD_SYSCALLS,
            locked_anchors,
            lockdown_frozen,
            self.attestations_passed_count(),
            self.ktrr_violation_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all locked `RoZone` anchors and clears per-PID `KTRR` lockdown freeze state owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        let has_pid = {
            let tbl = self.table.read();
            tbl.anchors.iter().any(|rec| rec.owner_pid == pid)
                || tbl.lockdown_frozen_pids.contains(&pid)
        };
        if !has_pid {
            return;
        }
        let mut tbl = self.table.write();
        tbl.anchors.retain(|rec| rec.owner_pid != pid);
        tbl.lockdown_frozen_pids.retain(|&frozen_pid| frozen_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, `RoZone` anchor table, freeze state, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = KTRR_DEFAULT_BOOT_K0;
            tbl.boot_k1 = KTRR_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.anchors.clear();
            tbl.lockdown_frozen_pids.clear();
        }
        self.attestations_passed.store(0, Ordering::Relaxed);
        self.ktrr_violation_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently locked `RoZone` anchors.
    pub fn snapshot_locked_anchors(&self) -> Vec<RoZoneAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .copied()
            .map(RoZoneAnchorRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn locked_anchors_count(&self) -> usize {
        self.table.read().anchors.len()
    }

    #[inline]
    pub fn is_lockdown_frozen(&self) -> bool {
        !self.table.read().lockdown_frozen_pids.is_empty()
    }

    #[inline]
    pub fn is_pid_lockdown_frozen(&self, pid: u32) -> bool {
        self.table.read().lockdown_frozen_pids.contains(&pid)
    }

    #[inline]
    pub fn frozen_pids_count(&self) -> usize {
        self.table.read().lockdown_frozen_pids.len()
    }

    #[inline]
    pub fn attestations_passed_count(&self) -> u64 {
        self.attestations_passed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ktrr_violation_traps_count(&self) -> u64 {
        self.ktrr_violation_traps.load(Ordering::Relaxed)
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
