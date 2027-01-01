#![forbid(unsafe_code)]

//! Stage M190 (`v37.0.0` Major GA) — `/dev/thstatepac` VFS Character Device `ioctl` / `read_at`
//! Handlers, Thread/Process Exit Cleanup, Frame Snapshots, and `sysctl [1, 271]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{PacThreadStateV37Subsystem, SealedThreadStateRecord, SealedThreadStateSnapshot};
use crate::errno::{BsdResult, Errno};
use crate::pac_thread_state_v37_consts::{
    DEV_THSTATEPAC_PATH, RXNU_V37_BSD_SYSCALLS, RXNU_V37_MILESTONE_COUNT, RXNU_V37_RELEASE_TAG,
    RXNU_V37_VTD_DOMAINS, THREAD_STATE_AUTH_WIRE_LEN, THREAD_STATE_SEAL_WIRE_LEN,
    TSPAC_DEFAULT_BOOT_K0, TSPAC_DEFAULT_BOOT_K1, TSPAC_IOC_AUTH_RESTORE, TSPAC_IOC_SEAL_FRAME,
};
use crate::proc::BsdProcess;

impl PacThreadStateV37Subsystem {
    /// Simulates an in-kernel `pac_tag` corruption on an active frame for deterministic
    /// MAC/PAC tamper-trap auditing; returns `true` if `frame_handle` was found and updated.
    pub fn corrupt_live_pac_tag_for_audit(&self, frame_handle: u64, forged_tag: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .active_frames
            .iter_mut()
            .find(|f| f.frame_handle == frame_handle)
        {
            slot.pac_tag = forged_tag;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/thstatepac` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_thstatepac(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            TSPAC_IOC_SEAL_FRAME => THREAD_STATE_SEAL_WIRE_LEN,
            TSPAC_IOC_AUTH_RESTORE => THREAD_STATE_AUTH_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == TSPAC_IOC_AUTH_RESTORE => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/thstatepac` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/thstatepac`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/thstatepac` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_THSTATEPAC_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.pac_thread_state_v37_summary` (`[1, 271]`) exact `v37.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_frames={} frames_sealed={} frames_restored={} srop_guard_traps={}",
            RXNU_V37_RELEASE_TAG,
            RXNU_V37_MILESTONE_COUNT,
            RXNU_V37_VTD_DOMAINS,
            RXNU_V37_BSD_SYSCALLS,
            RXNU_V37_BSD_SYSCALLS,
            self.active_frames_count(),
            self.frames_sealed_count(),
            self.frames_restored_count(),
            self.srop_guard_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase38Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase38Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps active sealed thread-state frames and tombstones belonging to `(pid, tid)` on thread exit.
    pub fn on_thread_exit(&self, pid: u32, tid: u32) {
        if pid == 0 || tid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.active_frames
            .retain(|rec| !(rec.owner_pid == pid && rec.tid == tid));
        tbl.consumed_ring
            .retain(|rec| !(rec.owner_pid == pid && rec.tid == tid));
    }

    /// Reaps all active sealed thread-state frames and consumed-sigframe tombstones owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        {
            let tbl = self.table.read();
            if !tbl.active_frames.iter().any(|r| r.owner_pid == pid)
                && !tbl.consumed_ring.iter().any(|r| r.owner_pid == pid)
            {
                return;
            }
        }
        let mut tbl = self.table.write();
        tbl.active_frames.retain(|rec| rec.owner_pid != pid);
        tbl.consumed_ring.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, active & consumed records, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = TSPAC_DEFAULT_BOOT_K0;
            tbl.boot_k1 = TSPAC_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.active_frames.clear();
            tbl.consumed_ring.clear();
        }
        self.frames_sealed.store(0, Ordering::Relaxed);
        self.frames_restored.store(0, Ordering::Relaxed);
        self.srop_guard_traps.store(0, Ordering::Relaxed);
    }

    /// Returns snapshots of all currently active sealed thread-state frames.
    pub fn snapshot_active_frames(&self) -> Vec<SealedThreadStateSnapshot> {
        self.table
            .read()
            .active_frames
            .iter()
            .copied()
            .map(SealedThreadStateRecord::to_snapshot)
            .collect()
    }

    /// Returns snapshots of all consumed `SIGRETURN_UC` tombstones in the bounded 64-entry ring.
    pub fn snapshot_consumed_frames(&self) -> Vec<SealedThreadStateSnapshot> {
        self.table
            .read()
            .consumed_ring
            .iter()
            .copied()
            .map(SealedThreadStateRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_frames_count(&self) -> usize {
        self.table.read().active_frames.len()
    }

    #[inline]
    pub fn consumed_frames_count(&self) -> usize {
        self.table.read().consumed_ring.len()
    }

    #[inline]
    pub fn frames_sealed_count(&self) -> u64 {
        self.frames_sealed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn frames_restored_count(&self) -> u64 {
        self.frames_restored.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn srop_guard_traps_count(&self) -> u64 {
        self.srop_guard_traps.load(Ordering::Relaxed)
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
