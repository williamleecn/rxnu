#![forbid(unsafe_code)]

//! `/dev/machkmsgsig` Character Device `ioctl`, VFS `read_at`, Process-Exit Cleanup, and
//! `sysctl kern.mach_kmsg_sig_guard_summary` (`[1, 277]`) Telemetry
//! (extracted from `mach_kmsg_sig_guard.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    MachKmsgSigGuardState, MachKmsgSigGuardSubsystem, QueuedMachKmsgRecord, QueuedMachKmsgSnapshot,
};
use crate::errno::{BsdResult, Errno};
use crate::mach_kmsg_sig_guard_consts::*;
use crate::proc::BsdProcess;

impl MachKmsgSigGuardSubsystem {
    /// Services Darwin `/dev/machkmsgsig` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machkmsgsig(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MKMSG_IOC_ENQUEUE_SIGN => MACH_KMSG_SIGN_WIRE_LEN,
            MKMSG_IOC_VERIFY_DEQUEUE => MACH_KMSG_VERIFY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut buf) {
            Ok(written) => {
                Self::write_user(proc, ptr, &buf[..written])?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == MKMSG_IOC_VERIFY_DEQUEUE => {
                Self::write_user(proc, ptr, &buf[..wire_len])?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a human-readable `/dev/machkmsgsig` status snapshot for VFS `read` / `pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machkmsgsig`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the newline-terminated human-readable `/dev/machkmsgsig` character device status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHKMSGSIG_PATH,
            KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_kmsg_sig_guard_summary` (`[1, 277]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "queued_kmsgs={} kmsgs_signed={} kmsgs_verified_dequeued={} ikm_sig_traps={} perm_denials={}",
            st.queued.len(),
            st.kmsgs_signed,
            st.kmsgs_verified_dequeued,
            st.ikm_sig_traps,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching RXNU `sysctl` & phase hub conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active queued `ipc_kmsg` descriptors owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().queued.values().any(|rec| rec.owner_pid == pid) {
            return;
        }
        self.state
            .write()
            .queued
            .retain(|_, rec| rec.owner_pid != pid);
    }

    /// Atomically resets per-boot `SipHash-2-4` keys, handle sequence, queued `ipc_kmsg` table, and counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachKmsgSigGuardState::new();
    }

    #[inline]
    pub fn queued_kmsgs_count(&self) -> usize {
        self.state.read().queued.len()
    }

    #[inline]
    pub fn kmsgs_signed_count(&self) -> u64 {
        self.state.read().kmsgs_signed
    }

    #[inline]
    pub fn kmsgs_verified_dequeued_count(&self) -> u64 {
        self.state.read().kmsgs_verified_dequeued
    }

    #[inline]
    pub fn ikm_sig_traps_count(&self) -> u64 {
        self.state.read().ikm_sig_traps
    }

    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns a diagnostic snapshot of `kmsg_handle`, if still queued.
    #[inline]
    pub fn kmsg_snapshot(&self, kmsg_handle: u64) -> Option<QueuedMachKmsgSnapshot> {
        self.state
            .read()
            .queued
            .get(&kmsg_handle)
            .copied()
            .map(QueuedMachKmsgRecord::to_snapshot)
    }

    /// Returns read-only snapshots of all currently queued `ipc_kmsg` descriptors in handle order.
    pub fn snapshot_queued_kmsgs(&self) -> Vec<QueuedMachKmsgSnapshot> {
        self.state
            .read()
            .queued
            .values()
            .copied()
            .map(QueuedMachKmsgRecord::to_snapshot)
            .collect()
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
