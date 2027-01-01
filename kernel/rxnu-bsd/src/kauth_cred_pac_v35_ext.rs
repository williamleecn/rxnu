#![forbid(unsafe_code)]

//! `/dev/credguard` character device VFS entry points, process-exit teardown,
//! snapshots, and `sysctl [1, 261]` (`kern.kauth_cred_pac_v35_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl KauthCredPacV35Subsystem {
    /// Services VFS `/dev/credguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_credguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            CGUARD_IOC_SEAL_ANCHOR => CRED_ANCHOR_SEAL_WIRE_LEN,
            CGUARD_IOC_VERIFY_MUTATION => CRED_INTEGRITY_VERIFY_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == CGUARD_IOC_VERIFY_MUTATION => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/credguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/credguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/credguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_CREDGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.kauth_cred_pac_v35_summary` (`[1, 261]`) exact `v35.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} anchored_procs={} seals_issued={} integrity_audits={} escalation_traps={}",
            RXNU_V35_RELEASE_TAG,
            RXNU_V35_MILESTONE_COUNT,
            RXNU_V35_VTD_DOMAINS,
            RXNU_V35_XNU_BSD_SYSCALLS,
            RXNU_V35_XNU_BSD_SYSCALLS,
            self.anchored_procs_count(),
            self.seals_issued_count(),
            self.integrity_audits_count(),
            self.escalation_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps any read-only `ucred` integrity anchor belonging to exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().anchors.iter().any(|s| s.pid == pid) {
            return;
        }
        let mut tbl = self.table.write();
        tbl.anchors.retain(|slot| slot.pid != pid);
    }

    /// Resets per-boot SipHash-2-4 `ucred` keys, clears all anchored processes, and zeroes telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.cred_k0 = CRED_PAC_DEFAULT_BOOT_K0;
            tbl.cred_k1 = CRED_PAC_DEFAULT_BOOT_K1;
            tbl.anchors.clear();
        }
        self.seals_issued.store(0, Ordering::Relaxed);
        self.integrity_audits.store(0, Ordering::Relaxed);
        self.escalation_traps.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently anchored process `ucred` seals.
    pub fn snapshot_anchors(&self) -> Vec<CredAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .map(|a| CredAnchorSnapshot {
                pid: a.pid,
                euid: a.euid,
                ruid: a.ruid,
                svuid: a.svuid,
                mac_label_slot: a.mac_label_slot,
                generation: a.generation,
                pac_tag: a.pac_tag,
            })
            .collect()
    }

    /// Returns the read-only `ucred` anchor snapshot for `pid` if currently anchored.
    pub fn snapshot_anchor_for_pid(&self, pid: u32) -> Option<CredAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .find(|a| a.pid == pid)
            .map(|a| CredAnchorSnapshot {
                pid: a.pid,
                euid: a.euid,
                ruid: a.ruid,
                svuid: a.svuid,
                mac_label_slot: a.mac_label_slot,
                generation: a.generation,
                pac_tag: a.pac_tag,
            })
    }

    #[inline]
    pub fn anchored_procs_count(&self) -> usize {
        self.table.read().anchors.len()
    }

    #[inline]
    pub fn seals_issued_count(&self) -> u64 {
        self.seals_issued.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn integrity_audits_count(&self) -> u64 {
        self.integrity_audits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn escalation_traps_count(&self) -> u64 {
        self.escalation_traps.load(Ordering::Relaxed)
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
