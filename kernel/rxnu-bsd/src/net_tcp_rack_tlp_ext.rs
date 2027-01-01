#![forbid(unsafe_code)]

//! `/dev/tcprack` character device `ioctl` / `read_at` / `poll_readiness` entry points,
//! `sysctl kern.net_tcp_rack_tlp_summary` (`[1, 268]`) formatters, `on_process_exit`,
//! and counter accessors for `NetTcpRackTlpSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    NetTcpRackTlpSubsystem, TcpRackFlowSlot, TcpRackSegmentAckWire, TcpTlpProbeEvalWire,
    TCP_RACK_ACK_WIRE_LEN, TCP_TLP_EVAL_WIRE_LEN, TRACK_DEFAULT_MIN_PTO_US, TRACK_IOC_EVAL_TLP,
    TRACK_IOC_RECORD_ACK, TRACK_MAX_FLOWS,
};

impl NetTcpRackTlpSubsystem {
    /// Buffer-oriented `/dev/tcprack` `ioctl` dispatcher supporting:
    /// - `TRACK_IOC_RECORD_ACK` (`0xC030_5201`, `48` bytes)
    /// - `TRACK_IOC_EVAL_TLP` (`0xC028_5202`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TRACK_IOC_RECORD_ACK => {
                let mut req = TcpRackSegmentAckWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.record_ack_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..TCP_RACK_ACK_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_RACK_ACK_WIRE_LEN)
            }
            TRACK_IOC_EVAL_TLP => {
                let mut req = TcpTlpProbeEvalWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.eval_tlp_wire(&mut req)?;
                arg_buf[..TCP_TLP_EVAL_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_TLP_EVAL_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/tcprack` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_tcprack(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            TRACK_IOC_RECORD_ACK => TCP_RACK_ACK_WIRE_LEN,
            TRACK_IOC_EVAL_TLP => TCP_TLP_EVAL_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/tcprack` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcprack`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/tcprack` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_tcp_rack_tlp {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_tcp_rack_tlp_summary` (`[1, 268]`) telemetry summary string:
    /// `active_flows={} rack_loss_recoveries={} tlp_probes_sent={} dsack_reo_adaptations={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} rack_loss_recoveries={} tlp_probes_sent={} dsack_reo_adaptations={} unpriv_denials={}",
            self.active_flows_count(),
            self.rack_loss_recoveries_count(),
            self.tlp_probes_sent_count(),
            self.dsack_reo_adaptations_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase37Hub` / `Phase38Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active TCP `RACK-TLP` flow entries owned by `pid` upon process exit.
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
                *slot = TcpRackFlowSlot::empty();
            }
        }
    }

    /// Resets all active TCP `RACK-TLP` flows, `min_pto_us`, and telemetry counters for isolated runs.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [TcpRackFlowSlot::empty(); TRACK_MAX_FLOWS];
        }
        self.min_pto_us
            .store(TRACK_DEFAULT_MIN_PTO_US, Ordering::Relaxed);
        self.rack_loss_recoveries.store(0, Ordering::Relaxed);
        self.tlp_probes_sent.store(0, Ordering::Relaxed);
        self.dsack_reo_adaptations.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Count of currently active TCP `RACK-TLP` flow entries.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative RFC 8985 RACK loss recovery episodes triggered (`newly_lost > 0`).
    #[inline]
    pub fn rack_loss_recoveries_count(&self) -> u64 {
        self.rack_loss_recoveries.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 8985 §7.2 Tail Loss Probes fired by `TRACK_IOC_EVAL_TLP`.
    #[inline]
    pub fn tlp_probes_sent_count(&self) -> u64 {
        self.tlp_probes_sent.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 8985 §6.2 `DSACK` reordering window widening adaptations.
    #[inline]
    pub fn dsack_reo_adaptations_count(&self) -> u64 {
        self.dsack_reo_adaptations.load(Ordering::Relaxed)
    }

    /// Cumulative unprivileged (`caller_euid != 0`) `TRACK_OP_SET_GLOBAL_MIN_PTO` denials.
    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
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
