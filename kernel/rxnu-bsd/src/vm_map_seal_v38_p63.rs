#![forbid(unsafe_code)]

//! `/dev/vmmapseal` character-device `ioctl_dev_vmmapseal`, tamper-audit hook,
//! status/sysctl formatters, process-exit cleanup, and telemetry counters.

use super::*;
use alloc::format;
use alloc::string::String;

use crate::proc::BsdProcess;

impl VmMapSealV38Subsystem {
    /// Simulates an in-kernel `seal_tag` corruption on an active sealed VMA region for
    /// deterministic SipHash-2-4 MAC tamper auditing; returns `true` if found and updated.
    pub fn corrupt_live_seal_tag_for_audit(&self, seal_handle: u64, forged_tag: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .sealed_regions
            .iter_mut()
            .find(|r| r.seal_handle == seal_handle)
        {
            slot.seal_tag = forged_tag;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/vmmapseal` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_vmmapseal(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            VMSEAL_IOC_SEAL_REGION => VMMAP_REGION_SEAL_WIRE_LEN,
            VMSEAL_IOC_AUDIT_MUTATION => VMMAP_MUTATION_AUDIT_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == VMSEAL_IOC_AUDIT_MUTATION => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/vmmapseal` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/vmmapseal`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/vmmapseal` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_VMMAPSEAL_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.vm_map_seal_v38_summary` (`[1, 276]`) exact `v38.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} sealed_regions={} seals_applied={} valid_narrowings={} vma_seal_guard_traps={}",
            RXNU_V38_RELEASE_TAG,
            RXNU_V38_MILESTONE_COUNT,
            RXNU_V38_VTD_DOMAINS,
            RXNU_V38_BSD_SYSCALLS,
            RXNU_V38_BSD_SYSCALLS,
            self.sealed_regions_count(),
            self.seals_applied_count(),
            self.valid_narrowings_count(),
            self.vma_seal_guard_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active sealed VMA regions owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self
            .table
            .read()
            .sealed_regions
            .iter()
            .any(|rec| rec.owner_pid == pid)
        {
            return;
        }
        let mut tbl = self.table.write();
        tbl.sealed_regions.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, sealed VMA region table, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = VMSEAL_DEFAULT_BOOT_K0;
            tbl.boot_k1 = VMSEAL_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.sealed_regions.clear();
        }
        self.seals_applied.store(0, Ordering::Relaxed);
        self.valid_narrowings.store(0, Ordering::Relaxed);
        self.vma_seal_guard_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently active sealed VMA regions.
    pub fn snapshot_sealed_regions(&self) -> Vec<SealedVmaRegionSnapshot> {
        self.table
            .read()
            .sealed_regions
            .iter()
            .copied()
            .map(SealedVmaRegionRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn sealed_regions_count(&self) -> usize {
        self.table.read().sealed_regions.len()
    }

    #[inline]
    pub fn seals_applied_count(&self) -> u64 {
        self.seals_applied.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn valid_narrowings_count(&self) -> u64 {
        self.valid_narrowings.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vma_seal_guard_traps_count(&self) -> u64 {
        self.vma_seal_guard_traps.load(Ordering::Relaxed)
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
