#![forbid(unsafe_code)]

//! Stage M182 (`v35.2.0`, Phase XXXVII) — `/dev/mptcpsched` Character Device `ioctl` / `read_at`
//! Dispatchers, Session Snapshots, Process Exit Reaping, and `sysctl [1, 263]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{MptcpSessionSlot, MptcpSessionSnapshot, NetMptcpBlestSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::net_mptcp_blest_consts::{
    MptcpAddrHmacSwitchWire, MptcpSubflowScheduleWire, MPSCHED_IOC_ADDR_PRIO,
    MPSCHED_IOC_SELECT_SEND, MPSCHED_MAX_SESSIONS, MPTCP_ADDR_HMAC_WIRE_LEN, MPTCP_SCHED_BLEST,
    MPTCP_SUBFLOW_SCHED_WIRE_LEN,
};
use crate::proc::BsdProcess;

impl NetMptcpBlestSubsystem {
    /// Queries a read-only snapshot of `session_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_session(&self, session_id: u32) -> BsdResult<MptcpSessionSnapshot> {
        self.state
            .read()
            .find_slot(session_id)
            .copied()
            .map(MptcpSessionSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active `MPTCP` session entries.
    pub fn snapshot_sessions(&self) -> Vec<MptcpSessionSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(MptcpSessionSlot::to_snapshot)
            .collect()
    }

    /// Buffer-oriented `/dev/mptcpsched` `ioctl` dispatcher supporting:
    /// - `MPSCHED_IOC_SELECT_SEND` (`0xC030_4D01`, `48` bytes)
    /// - `MPSCHED_IOC_ADDR_PRIO` (`0xC028_4D02`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MPSCHED_IOC_SELECT_SEND => {
                let mut req = MptcpSubflowScheduleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.select_send_subflow(&mut req)?;
                arg_buf[..MPTCP_SUBFLOW_SCHED_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MPTCP_SUBFLOW_SCHED_WIRE_LEN)
            }
            MPSCHED_IOC_ADDR_PRIO => {
                let mut req = MptcpAddrHmacSwitchWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.addr_prio_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..MPTCP_ADDR_HMAC_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MPTCP_ADDR_HMAC_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/mptcpsched` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_mptcpsched(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MPSCHED_IOC_SELECT_SEND => MPTCP_SUBFLOW_SCHED_WIRE_LEN,
            MPSCHED_IOC_ADDR_PRIO => MPTCP_ADDR_HMAC_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/mptcpsched` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/mptcpsched`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/mptcpsched` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_mptcp_blest {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_mptcp_blest_summary` (`[1, 263]`) telemetry summary string:
    /// `active_sessions={} sched_decisions={} blest_hol_avoided={} backup_failovers={} hmac_spoof_drops={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_sessions={} sched_decisions={} blest_hol_avoided={} backup_failovers={} hmac_spoof_drops={}",
            self.active_sessions_count(),
            self.sched_decisions_count(),
            self.blest_hol_avoided_count(),
            self.backup_failovers_count(),
            self.hmac_spoof_drops_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase36Hub` / `Phase37Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `MPTCP` session entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().slots.iter().any(|s| s.active && s.owner_pid == pid) {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = MptcpSessionSlot::empty();
            }
        }
    }

    /// Resets all active `MPTCP` sessions, default policy, and telemetry counters for testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [MptcpSessionSlot::empty(); MPSCHED_MAX_SESSIONS];
        }
        self.default_policy
            .store(MPTCP_SCHED_BLEST, Ordering::Relaxed);
        self.sched_decisions.store(0, Ordering::Relaxed);
        self.blest_hol_avoided.store(0, Ordering::Relaxed);
        self.backup_failovers.store(0, Ordering::Relaxed);
        self.hmac_spoof_drops.store(0, Ordering::Relaxed);
    }

    /// Count of currently active `MPTCP` sessions.
    #[inline]
    pub fn active_sessions_count(&self) -> usize {
        self.state.read().active_sessions_count()
    }

    /// Cumulative `MPSCHED_IOC_SELECT_SEND` subflow scheduling decisions executed.
    #[inline]
    pub fn sched_decisions_count(&self) -> u64 {
        self.sched_decisions.load(Ordering::Relaxed)
    }

    /// Cumulative `BLEST` decisions that waited for the fast subflow to prevent HoL window blocking.
    #[inline]
    pub fn blest_hol_avoided_count(&self) -> u64 {
        self.blest_hol_avoided.load(Ordering::Relaxed)
    }

    /// Cumulative authenticated `MP_PRIO` (`backup_prio == 1`) failovers to the slow/backup subflow.
    #[inline]
    pub fn backup_failovers_count(&self) -> u64 {
        self.backup_failovers.load(Ordering::Relaxed)
    }

    /// Cumulative `VERIFY_AND_PRIO` requests dropped due to unknown session or `ADD_ADDR` HMAC mismatch.
    #[inline]
    pub fn hmac_spoof_drops_count(&self) -> u64 {
        self.hmac_spoof_drops.load(Ordering::Relaxed)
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
