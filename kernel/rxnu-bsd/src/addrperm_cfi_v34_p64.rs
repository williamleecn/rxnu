#![forbid(unsafe_code)]

//! `/dev/krngguard` VFS character-device `ioctl` / `read` / `poll` handlers, process-exit
//! cleanup, and `sysctl kern.addrperm_cfi_v34_summary` (`[1, 256]`) telemetry for `AddrpermCfiV34Subsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    AddrpermCfiV34Subsystem, CfiActiveFrameSnapshot, ADDRPERM_DEFAULT_BOOT_K0,
    ADDRPERM_DEFAULT_BOOT_K1, CFI_DEFAULT_BOOT_K0, CFI_DEFAULT_BOOT_K1, CFI_FRAME_AUTH_WIRE_LEN,
    DEV_KRNGGUARD_PATH, KERNEL_ADDRPERM_WIRE_LEN, KGUARD_IOC_ADDRPERM, KGUARD_IOC_CFI_AUTH,
    RXNU_V34_MILESTONE_COUNT, RXNU_V34_RELEASE_TAG, RXNU_V34_VTD_DOMAINS,
    RXNU_V34_XNU_BSD_SYSCALLS,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

impl AddrpermCfiV34Subsystem {
    /// Services VFS `/dev/krngguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_krngguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            KGUARD_IOC_ADDRPERM => KERNEL_ADDRPERM_WIRE_LEN,
            KGUARD_IOC_CFI_AUTH => CFI_FRAME_AUTH_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/krngguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/krngguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/krngguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_KRNGGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.addrperm_cfi_v34_summary` (`[1, 256]`) exact `v34.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_frames={} addrperm_ops={} cfi_signs={} cfi_auths={} cfi_violations={}",
            RXNU_V34_RELEASE_TAG,
            RXNU_V34_MILESTONE_COUNT,
            RXNU_V34_VTD_DOMAINS,
            RXNU_V34_XNU_BSD_SYSCALLS,
            RXNU_V34_XNU_BSD_SYSCALLS,
            self.active_frames_count(),
            self.addrperm_ops_count(),
            self.cfi_signs_count(),
            self.cfi_auths_count(),
            self.cfi_violations_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active signed control-flow frames owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().frames.iter().any(|slot| slot.pid == pid) {
            return;
        }
        let mut tbl = self.table.write();
        tbl.frames.retain(|slot| slot.pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, clears all active CFI frames, and zeroes telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = ADDRPERM_DEFAULT_BOOT_K0;
            tbl.boot_k1 = ADDRPERM_DEFAULT_BOOT_K1;
            tbl.cfi_k0 = CFI_DEFAULT_BOOT_K0;
            tbl.cfi_k1 = CFI_DEFAULT_BOOT_K1;
            tbl.frames.clear();
        }
        self.addrperm_ops.store(0, Ordering::Relaxed);
        self.cfi_signs.store(0, Ordering::Relaxed);
        self.cfi_auths.store(0, Ordering::Relaxed);
        self.cfi_violations.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently active signed control-flow return frames.
    pub fn snapshot_frames(&self) -> Vec<CfiActiveFrameSnapshot> {
        self.table
            .read()
            .frames
            .iter()
            .map(|f| CfiActiveFrameSnapshot {
                pid: f.pid,
                tid: f.tid,
                sp_anchor: f.sp_anchor,
                return_pc: f.return_pc,
                pac_signature: f.pac_signature,
            })
            .collect()
    }

    #[inline]
    pub fn active_frames_count(&self) -> usize {
        self.table.read().frames.len()
    }

    #[inline]
    pub fn addrperm_ops_count(&self) -> u64 {
        self.addrperm_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_signs_count(&self) -> u64 {
        self.cfi_signs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_auths_count(&self) -> u64 {
        self.cfi_auths.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_violations_count(&self) -> u64 {
        self.cfi_violations.load(Ordering::Relaxed)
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
