#![forbid(unsafe_code)]

//! Stage M137 (`v26.2.0`, Phase XXVIII) — `/dev/nstat` Character Device `ioctl` Dispatcher,
//! Process Exit Cleanup, and `sysctl [1, 218]` (`kern.nstat_mptcp_summary`) Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::NstatMptcpSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::nstat_mptcp_consts::{
    MptcpSubflowWire, NstatCountsWire, NstatSrcAddWire, MPTCP_DEFAULT_SUBFLOW_RTT_STEP_US,
    MPTCP_OP_CLOSE, MPTCP_OP_CREATE_SESSION, MPTCP_OP_FAILOVER_SEND, MPTCP_OP_JOIN_SUBFLOW,
    MPTCP_SUBFLOW_WIRE_LEN, NSTAT_COUNTS_WIRE_LEN, NSTAT_IOC_ADD_SRC, NSTAT_IOC_MPTCP_SUBFLOW,
    NSTAT_IOC_QUERY_COUNTS, NSTAT_SRC_ADD_WIRE_LEN,
};
use crate::proc::BsdProcess;

impl NstatMptcpSubsystem {
    /// Services `/dev/nstat` character device `NSTAT_IOC_*` `ioctl` commands.
    pub fn ioctl_dev_nstat(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            NSTAT_IOC_ADD_SRC => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, NSTAT_SRC_ADD_WIRE_LEN)?;
                let mut wire = NstatSrcAddWire::decode(&raw).ok_or(Errno::Einval)?;
                let src_ref =
                    self.add_nstat_source_raw(proc.pid, wire.provider_id, wire.if_index)?;
                wire.out_src_ref = src_ref;
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            NSTAT_IOC_QUERY_COUNTS => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, NSTAT_COUNTS_WIRE_LEN)?;
                let req = NstatCountsWire::decode(&raw).ok_or(Errno::Einval)?;
                let counts = self.query_nstat_counts_raw(req.src_ref)?;
                Self::write_user(proc, ptr, &counts.encode())?;
                Ok(0)
            }
            NSTAT_IOC_MPTCP_SUBFLOW => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MPTCP_SUBFLOW_WIRE_LEN)?;
                let mut wire = MptcpSubflowWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    MPTCP_OP_CREATE_SESSION => {
                        let sid = self.create_mptcp_session_raw(proc.pid)?;
                        wire.session_id = sid;
                        wire.out_active_subflows = 0;
                        wire.out_selected_if = 0;
                    }
                    MPTCP_OP_JOIN_SUBFLOW => {
                        let rtt_us = if wire.payload_bytes != 0 {
                            wire.payload_bytes
                        } else {
                            MPTCP_DEFAULT_SUBFLOW_RTT_STEP_US.saturating_mul(wire.subflow_if_idx)
                        };
                        let active = self.join_mptcp_subflow_raw(
                            wire.session_id,
                            wire.subflow_if_idx,
                            rtt_us,
                        )?;
                        wire.out_active_subflows = active as u32;
                        wire.out_selected_if = 0;
                    }
                    MPTCP_OP_FAILOVER_SEND => {
                        if wire.subflow_if_idx != 0 {
                            self.mark_mptcp_subflow_lossy_raw(
                                wire.session_id,
                                wire.subflow_if_idx,
                            )?;
                        }
                        let selected = self.mptcp_schedule_send_raw(
                            wire.session_id,
                            wire.payload_bytes as usize,
                        )?;
                        wire.out_selected_if = selected;
                        wire.out_active_subflows =
                            self.healthy_subflows_in_session(wire.session_id) as u32;
                    }
                    MPTCP_OP_CLOSE => {
                        self.close_mptcp_session_raw(proc.pid, wire.session_id)?;
                        wire.out_active_subflows = 0;
                        wire.out_selected_if = 0;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reclaims all `NSTAT` telemetry sources and `MPTCP` sessions owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.state.active_pid_items() == 0 {
            return;
        }
        {
            let st = self.state.read();
            let has_owned = st.nstat_sources.values().any(|src| src.owner_pid == pid)
                || st.mptcp_sessions.values().any(|sess| sess.owner_pid == pid);
            if !has_owned {
                return;
            }
        }
        let mut st = self.state.write();
        st.nstat_sources.retain(|_, src| src.owner_pid != pid);
        st.mptcp_sessions.retain(|_, sess| sess.owner_pid != pid);
    }

    /// Number of currently registered active `NSTAT` flow/interface telemetry sources.
    #[inline]
    pub fn active_nstat_sources_count(&self) -> usize {
        self.state.read().nstat_sources.len()
    }

    /// Number of currently open `AF_MULTIPATH` (`39`) `MPTCP` sessions.
    #[inline]
    pub fn active_mptcp_sessions_count(&self) -> usize {
        self.state.read().mptcp_sessions.len()
    }

    /// Cumulative `NSTAT` sources registered via `add_nstat_source_raw`.
    #[inline]
    pub fn nstat_sources_added_count(&self) -> u64 {
        self.nstat_sources_added.load(Ordering::Relaxed)
    }

    /// Cumulative `NSTAT` counter queries serviced via `query_nstat_counts_raw`.
    #[inline]
    pub fn nstat_queries_count(&self) -> u64 {
        self.nstat_queries.load(Ordering::Relaxed)
    }

    /// Cumulative `AF_MULTIPATH` (`39`) `MPTCP` sessions created.
    #[inline]
    pub fn mptcp_sessions_created_count(&self) -> u64 {
        self.mptcp_sessions_created.load(Ordering::Relaxed)
    }

    /// Cumulative `MPTCP` member subflows joined across all sessions.
    #[inline]
    pub fn subflows_joined_count(&self) -> u64 {
        self.subflows_joined.load(Ordering::Relaxed)
    }

    /// Cumulative `MPTCP` lossy-subflow failover scheduling decisions.
    #[inline]
    pub fn mptcp_failovers_count(&self) -> u64 {
        self.mptcp_failovers.load(Ordering::Relaxed)
    }

    /// Cumulative `MPTCP` payload bytes scheduled across healthy subflows.
    #[inline]
    pub fn mptcp_tx_bytes_count(&self) -> u64 {
        self.mptcp_tx_bytes.load(Ordering::Relaxed)
    }

    /// Number of currently active configured `gif0..gif3` IP-in-IP tunnel interfaces.
    #[inline]
    pub fn gif_tunnels_count(&self) -> usize {
        self.state
            .read()
            .gif_tunnels
            .iter()
            .filter(|g| g.active)
            .count()
    }

    /// Cumulative `configure_gif_tunnel_raw` operations completed.
    #[inline]
    pub fn gif_tunnels_configured_count(&self) -> u64 {
        self.gif_tunnels_configured.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.nstat_mptcp_summary` (`[1, 218]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_nstat_srcs={} active_mptcp={} nstat_queries={} subflows_joined={} mptcp_failovers={} mptcp_tx_bytes={} gif_tunnels={}",
            self.active_nstat_sources_count(),
            self.active_mptcp_sessions_count(),
            self.nstat_queries_count(),
            self.subflows_joined_count(),
            self.mptcp_failovers_count(),
            self.mptcp_tx_bytes_count(),
            self.gif_tunnels_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase28Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    fn healthy_subflows_in_session(&self, session_id: u32) -> usize {
        self.state
            .read()
            .mptcp_sessions
            .get(&session_id)
            .map(|sess| sess.subflows.iter().filter(|sf| !sf.lossy).count())
            .unwrap_or(0)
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
