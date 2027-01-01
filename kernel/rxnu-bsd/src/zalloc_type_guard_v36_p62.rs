#![forbid(unsafe_code)]

//! Stage M185 (`v36.0.0` Major GA) `/dev/zoneguard` VFS Character Device `ioctl`/`read`/`poll`,
//! Audit Tamper Probe, Process Exit Cleanup, Snapshots, & `sysctl [1, 266]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::zalloc_type_guard_v36_consts::*;

use super::{TypedZoneElemRecord, TypedZoneElemSnapshot, ZallocTypeGuardV36Subsystem};

impl ZallocTypeGuardV36Subsystem {
    /// Simulates an in-kernel `auth_tag` corruption on a live element for deterministic
    /// MAC/PAC tamper-trap auditing; returns `true` if `elem_handle` was found and updated.
    pub fn corrupt_live_auth_tag_for_audit(&self, elem_handle: u64, forged_tag: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .live_elems
            .iter_mut()
            .find(|e| e.elem_handle == elem_handle)
        {
            slot.auth_tag = forged_tag;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/zoneguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_zoneguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            ZGUARD_IOC_ALLOC_FREE => ZALLOC_TYPED_ELEM_WIRE_LEN,
            ZGUARD_IOC_ZONE_REQUIRE => ZONE_REQUIRE_VERIFY_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == ZGUARD_IOC_ZONE_REQUIRE => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/zoneguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/zoneguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/zoneguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_ZONEGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.zalloc_type_guard_v36_summary` (`[1, 266]`) exact `v36.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_elems={} typed_allocs={} zone_verifications={} type_confusion_traps={}",
            RXNU_V36_RELEASE_TAG,
            RXNU_V36_MILESTONE_COUNT,
            RXNU_V36_VTD_DOMAINS,
            RXNU_V36_BSD_SYSCALLS,
            RXNU_V36_BSD_SYSCALLS,
            self.active_elems_count(),
            self.typed_allocs_count(),
            self.zone_verifications_count(),
            self.type_confusion_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase37Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all live typed zone elements and quarantine tombstones owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        {
            let tbl = self.table.read();
            if !tbl.live_elems.iter().any(|r| r.owner_pid == pid)
                && !tbl.quarantine_ring.iter().any(|r| r.owner_pid == pid)
            {
                return;
            }
        }
        let mut tbl = self.table.write();
        tbl.live_elems.retain(|rec| rec.owner_pid != pid);
        tbl.quarantine_ring.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence/epoch counters, live & quarantined records,
    /// and all telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = ZGUARD_DEFAULT_BOOT_K0;
            tbl.boot_k1 = ZGUARD_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.next_epoch = 0;
            tbl.live_elems.clear();
            tbl.quarantine_ring.clear();
        }
        self.typed_allocs.store(0, Ordering::Relaxed);
        self.zone_verifications.store(0, Ordering::Relaxed);
        self.type_confusion_traps.store(0, Ordering::Relaxed);
    }

    /// Returns snapshots of all currently active live typed zone elements.
    pub fn snapshot_live_elems(&self) -> Vec<TypedZoneElemSnapshot> {
        self.table
            .read()
            .live_elems
            .iter()
            .copied()
            .map(TypedZoneElemRecord::to_snapshot)
            .collect()
    }

    /// Returns snapshots of all quarantined tombstones currently in the bounded 64-entry ring.
    pub fn snapshot_quarantined_elems(&self) -> Vec<TypedZoneElemSnapshot> {
        self.table
            .read()
            .quarantine_ring
            .iter()
            .copied()
            .map(TypedZoneElemRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_elems_count(&self) -> usize {
        self.table.read().live_elems.len()
    }

    #[inline]
    pub fn quarantined_elems_count(&self) -> usize {
        self.table.read().quarantine_ring.len()
    }

    #[inline]
    pub fn typed_allocs_count(&self) -> u64 {
        self.typed_allocs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn zone_verifications_count(&self) -> u64 {
        self.zone_verifications.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn type_confusion_traps_count(&self) -> u64 {
        self.type_confusion_traps.load(Ordering::Relaxed)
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
