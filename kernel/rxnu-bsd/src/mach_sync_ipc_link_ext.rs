#![forbid(unsafe_code)]

//! `/dev/machsynclink` VFS character device operations (`ioctl_dev_machsynclink`, `read_at`,
//! `poll_readiness`), `sysctl kern.mach_sync_ipc_link_summary` (`[1, 267]`) formatters,
//! `on_process_exit`, and telemetry counters.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    MachSyncIpcLinkState, MachSyncIpcLinkSubsystem, SyncWaitEdge, SyncWaitEdgeSnapshot,
    DEV_MACHSYNCLINK_PATH, KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID, MACH_SYNC_CHAIN_WIRE_LEN,
    MACH_SYNC_DIRECT_WIRE_LEN, MSYNC_IOC_CHAIN_CONTROL, MSYNC_IOC_DIRECT_HANDOFF,
};

impl MachSyncIpcLinkSubsystem {
    /// Services Darwin `/dev/machsynclink` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machsynclink(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MSYNC_IOC_CHAIN_CONTROL => MACH_SYNC_CHAIN_WIRE_LEN,
            MSYNC_IOC_DIRECT_HANDOFF => MACH_SYNC_DIRECT_WIRE_LEN,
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
            Err(err @ (Errno::Eperm | Errno::Edeadlk)) if cmd == MSYNC_IOC_CHAIN_CONTROL => {
                Self::write_user(proc, ptr, &buf[..wire_len])?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a human-readable `/dev/machsynclink` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machsynclink`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machsynclink` character device status snapshot.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHSYNCLINK_PATH,
            KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_sync_ipc_link_summary` (`[1, 267]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_edges={} direct_handoffs={} cycle_deadlocks_prevented={} send_once_redeemed={} perm_denials={}",
            st.edges.len(),
            st.direct_handoffs,
            st.cycle_deadlocks_prevented,
            st.send_once_redeemed,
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

    /// Reaps all active synchronous wait edges owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().edges.values().any(|e| e.owner_pid == pid) {
            return;
        }
        self.state.write().edges.retain(|_, edge| edge.owner_pid != pid);
    }

    /// Atomically clears all active wait edges, consumed `SEND_ONCE` tombstones, epoch state,
    /// and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachSyncIpcLinkState::new();
    }

    /// Returns the number of currently active synchronous Mach IPC wait edges.
    #[inline]
    pub fn active_edges_count(&self) -> usize {
        self.state.read().edges.len()
    }

    /// Returns the cumulative count of zero-runqueue `thread_handoff_try` direct handoffs.
    #[inline]
    pub fn direct_handoffs_count(&self) -> u64 {
        self.state.read().direct_handoffs
    }

    /// Returns the cumulative count of synchronous cycle deadlocks prevented (`Edeadlk`).
    #[inline]
    pub fn cycle_deadlocks_prevented_count(&self) -> u64 {
        self.state.read().cycle_deadlocks_prevented
    }

    /// Returns the cumulative count of single-use `SEND_ONCE` reply tokens redeemed.
    #[inline]
    pub fn send_once_redeemed_count(&self) -> u64 {
        self.state.read().send_once_redeemed
    }

    /// Returns the cumulative count of `Eperm` privilege, token-forgery, and replay denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns the cumulative count of replayed `SEND_ONCE` tokens blocked by the tombstone ring.
    #[inline]
    pub fn reply_replays_blocked_count(&self) -> u64 {
        self.state.read().reply_replays_blocked
    }

    /// Returns the current occupancy of the bounded 64-entry consumed-token tombstone ring.
    #[inline]
    pub fn tombstone_count(&self) -> usize {
        self.state.read().consumed_tombstones.len()
    }

    /// Returns a diagnostic snapshot of the active wait edge for `client_tid`, if present.
    #[inline]
    pub fn edge_snapshot(&self, client_tid: u32) -> Option<SyncWaitEdgeSnapshot> {
        self.state
            .read()
            .edges
            .get(&client_tid)
            .copied()
            .map(SyncWaitEdge::to_snapshot)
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
