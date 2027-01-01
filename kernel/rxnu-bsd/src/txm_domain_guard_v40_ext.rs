//! `/dev/txmguard` character device `ioctl_dev_txmguard` / `read_at` / `poll_readiness`
//! entry points, `sysctl [1, 286]` Quadragesimal `v40.0.0` GA summary formatters, tamper
//! audit helper, process-exit reaping, and counter accessors for `TxmDomainGuardV40Subsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    SptmFrameRecord, SptmFrameSnapshot, TxmDomainGuardV40Subsystem, DEV_TXMGUARD_PATH,
    RXNU_V40_MILESTONE_COUNT, RXNU_V40_RELEASE_VERSION, RXNU_V40_VTD_DOMAIN_COUNT,
    RXNU_V40_XNU_BSD_SYSCALL_COUNT, TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN, TXM_DEFAULT_BOOT_K0,
    TXM_DEFAULT_BOOT_K1, TXM_FRAME_TYPE_BIND_WIRE_LEN, TXM_IOC_AUDIT_INVARIANT,
    TXM_IOC_BIND_RETYPE,
};

impl TxmDomainGuardV40Subsystem {
    /// Simulates an in-kernel `ownership_token64` corruption on an active SPTM frame for
    /// deterministic SipHash-2-4 tamper auditing; returns `true` if found and updated.
    pub fn corrupt_live_ownership_token_for_audit(&self, frame_id: u32, forged_tok: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .active_frames
            .iter_mut()
            .find(|r| r.frame_id == frame_id)
        {
            slot.ownership_token64 = forged_tok;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/txmguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_txmguard(
        &self,
        cmd: u64,
        arg_uptr: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            TXM_IOC_BIND_RETYPE => TXM_FRAME_TYPE_BIND_WIRE_LEN,
            TXM_IOC_AUDIT_INVARIANT => TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_uptr)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == TXM_IOC_BIND_RETYPE => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/txmguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/txmguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/txmguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_TXMGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.txm_domain_guard_v40_summary` (`[1, 286]`) exact `v40.0.0` Quadragesimal GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_frames={} frames_bound={} valid_retypes={} txm_retype_traps={}",
            RXNU_V40_RELEASE_VERSION,
            RXNU_V40_MILESTONE_COUNT,
            RXNU_V40_VTD_DOMAIN_COUNT,
            RXNU_V40_XNU_BSD_SYSCALL_COUNT,
            RXNU_V40_XNU_BSD_SYSCALL_COUNT,
            self.active_frames_count(),
            self.frames_bound_count(),
            self.valid_retypes_count(),
            self.txm_retype_traps_count(),
        )
    }

    /// Canonical summary formatter invoked by `sysctl [1, 286]` (`kern.txm_domain_guard_v40_summary`).
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase41Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active SPTM typed physical frames owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self
            .table
            .read()
            .active_frames
            .iter()
            .any(|rec| rec.owner_pid == pid)
        {
            return;
        }
        let mut tbl = self.table.write();
        tbl.active_frames.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, SPTM active frame table, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = TXM_DEFAULT_BOOT_K0;
            tbl.boot_k1 = TXM_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.active_frames.clear();
        }
        self.frames_bound.store(0, Ordering::Relaxed);
        self.valid_retypes.store(0, Ordering::Relaxed);
        self.txm_retype_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently active typed SPTM physical frames.
    pub fn snapshot_active_frames(&self) -> Vec<SptmFrameSnapshot> {
        self.table
            .read()
            .active_frames
            .iter()
            .copied()
            .map(SptmFrameRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_frames_count(&self) -> usize {
        self.table.read().active_frames.len()
    }

    #[inline]
    pub fn frames_bound_count(&self) -> u64 {
        self.frames_bound.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn valid_retypes_count(&self) -> u64 {
        self.valid_retypes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn txm_retype_traps_count(&self) -> u64 {
        self.txm_retype_traps.load(Ordering::Relaxed)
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
