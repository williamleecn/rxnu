#![forbid(unsafe_code)]

//! `/dev/bbrpace` character-device `ioctl` dispatcher, flow snapshots, status/sysctl
//! formatters, process-exit cleanup, and telemetry counters for `NetTcpBbrV3Subsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

impl NetTcpBbrV3Subsystem {
    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<TcpBbrFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(TcpBbrFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active TCP `BBRv3` flow entries.
    pub fn snapshot_flows(&self) -> Vec<TcpBbrFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(TcpBbrFlowSlot::to_snapshot)
            .collect()
    }

    /// Buffer-oriented `/dev/bbrpace` `ioctl` dispatcher supporting:
    /// - `BBR_IOC_INGEST_SAMPLE` (`0xC030_4201`, `48` bytes)
    /// - `BBR_IOC_QUERY_PACING` (`0x4028_4202`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            BBR_IOC_INGEST_SAMPLE => {
                let mut req = TcpBbrRateSampleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.ingest_sample_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..TCP_BBR_SAMPLE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_BBR_SAMPLE_WIRE_LEN)
            }
            BBR_IOC_QUERY_PACING => {
                let mut req = TcpBbrPacingQueryWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.query_pacing_wire(&mut req)?;
                arg_buf[..TCP_BBR_QUERY_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(TCP_BBR_QUERY_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/bbrpace` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_bbrpace(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            BBR_IOC_INGEST_SAMPLE => TCP_BBR_SAMPLE_WIRE_LEN,
            BBR_IOC_QUERY_PACING => TCP_BBR_QUERY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/bbrpace` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/bbrpace`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/bbrpace` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_tcp_bbr_v3 {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_tcp_bbr_v3_summary` (`[1, 273]`) telemetry summary string:
    /// `active_flows={} rate_samples={} probe_bw_transitions={} ecn_loss_headroom_cuts={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} rate_samples={} probe_bw_transitions={} ecn_loss_headroom_cuts={} unpriv_denials={}",
            self.active_flows_count(),
            self.rate_samples_count(),
            self.probe_bw_transitions_count(),
            self.ecn_loss_headroom_cuts_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase38Hub` / `Phase39Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active TCP `BBRv3` flow entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self
            .state
            .read()
            .slots
            .iter()
            .any(|slot| slot.active && slot.owner_pid == pid)
        {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = TcpBbrFlowSlot::empty();
            }
        }
    }

    /// Resets all active TCP `BBRv3` flows, `global_max_rate_bps`, and telemetry counters for isolated runs.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [TcpBbrFlowSlot::empty(); BBR_MAX_FLOWS];
        }
        self.global_max_rate_bps
            .store(BBR_DEFAULT_GLOBAL_MAX_RATE_BPS, Ordering::Relaxed);
        self.rate_samples.store(0, Ordering::Relaxed);
        self.probe_bw_transitions.store(0, Ordering::Relaxed);
        self.ecn_loss_headroom_cuts.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Count of currently active TCP `BBRv3` flow entries.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative BBRv3 rate/RTT/loss/ECN samples ingested via `BBR_OP_INGEST_SAMPLE`.
    #[inline]
    pub fn rate_samples_count(&self) -> u64 {
        self.rate_samples.load(Ordering::Relaxed)
    }

    /// Cumulative `DRAIN -> PROBE_BW` steady-state BBRv3 phase transitions.
    #[inline]
    pub fn probe_bw_transitions_count(&self) -> u64 {
        self.probe_bw_transitions.load(Ordering::Relaxed)
    }

    /// Cumulative `0.85x` headroom cuts triggered by `loss_pct_bp >= 200` or `ecn_ce_pct_bp >= 2_000`.
    #[inline]
    pub fn ecn_loss_headroom_cuts_count(&self) -> u64 {
        self.ecn_loss_headroom_cuts.load(Ordering::Relaxed)
    }

    /// Cumulative unprivileged (`caller_euid != 0`) `BBR_OP_SET_GLOBAL_MAX_RATE` denials.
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
