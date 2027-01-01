#![forbid(unsafe_code)]

//! `/dev/quicpace` character-device `ioctl` dispatcher, flow inspection, status/sysctl
//! formatters, process-exit cleanup, and telemetry counters for `NetQuicGsoPacingSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

impl NetQuicGsoPacingSubsystem {
    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not configured).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<EdtFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(EdtFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Buffer-oriented `/dev/quicpace` `ioctl` dispatcher supporting:
    /// - `QPACE_IOC_GSO_GRO` (`0xC028_5101`, `40` bytes)
    /// - `QPACE_IOC_EDT_PACE` (`0xC030_5102`, `48` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            QPACE_IOC_GSO_GRO => {
                let mut req = QuicUdpGsoBatchWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.evaluate_gso_gro_batch(&mut req)?;
                arg_buf[..QUIC_UDP_GSO_BATCH_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(QUIC_UDP_GSO_BATCH_WIRE_LEN)
            }
            QPACE_IOC_EDT_PACE => {
                let mut req = EdtPacingScheduleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.edt_pace_wire(caller_pid, caller_euid, &mut req) {
                    Ok(()) => {
                        arg_buf[..EDT_PACING_WIRE_LEN].copy_from_slice(&req.encode());
                        Ok(EDT_PACING_WIRE_LEN)
                    }
                    Err(Errno::Eagain) => {
                        arg_buf[36..40].copy_from_slice(&req.out_paced_pkts.to_le_bytes());
                        arg_buf[40..48].copy_from_slice(&req.out_departure_ns.to_le_bytes());
                        Err(Errno::Eagain)
                    }
                    Err(e) => Err(e),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/quicpace` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_quicpace(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            QPACE_IOC_GSO_GRO => QUIC_UDP_GSO_BATCH_WIRE_LEN,
            QPACE_IOC_EDT_PACE => EDT_PACING_WIRE_LEN,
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
            Err(Errno::Eagain) => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eagain)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/quicpace` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/quicpace`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/quicpace` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_quic_gso_pacing {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_quic_gso_pacing_summary` (`[1, 258]`) telemetry summary string:
    /// `active_flows={} gso_batches={} gro_batches={} edt_scheduled_pkts={} horizon_backpressures={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_flows={} gso_batches={} gro_batches={} edt_scheduled_pkts={} horizon_backpressures={}",
            self.active_flows_count(),
            self.gso_batches_count(),
            self.gro_batches_count(),
            self.edt_scheduled_pkts_count(),
            self.horizon_backpressures_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase35Hub` / `Phase36Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `EDT` pacing flow entries owned by `pid` upon process exit.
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
                *slot = EdtFlowSlot::empty();
            }
        }
    }

    /// Resets all configured `EDT` pacing flows and `GSO` / `GRO` / `EDT` telemetry counters for testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [EdtFlowSlot::empty(); QUIC_MAX_FLOWS];
        }
        self.gso_batches.store(0, Ordering::Relaxed);
        self.gro_batches.store(0, Ordering::Relaxed);
        self.edt_scheduled_pkts.store(0, Ordering::Relaxed);
        self.horizon_backpressures.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot vector of all currently active `EDT` pacing flow entries.
    pub fn snapshot_flows(&self) -> Vec<EdtFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(EdtFlowSlot::to_snapshot)
            .collect()
    }

    /// Count of currently active `EDT` pacing flows.
    #[inline]
    pub fn active_flows_count(&self) -> usize {
        self.state.read().active_flows_count()
    }

    /// Cumulative `QUIC_OP_GSO_SEGMENT` (`1`) batches processed.
    #[inline]
    pub fn gso_batches_count(&self) -> u64 {
        self.gso_batches.load(Ordering::Relaxed)
    }

    /// Cumulative `QUIC_OP_GRO_COALESCE` (`2`) batches processed.
    #[inline]
    pub fn gro_batches_count(&self) -> u64 {
        self.gro_batches.load(Ordering::Relaxed)
    }

    /// Cumulative packets scheduled across all `EDT` flows (`EDT_OP_SCHEDULE_PKT`).
    #[inline]
    pub fn edt_scheduled_pkts_count(&self) -> u64 {
        self.edt_scheduled_pkts.load(Ordering::Relaxed)
    }

    /// Cumulative `EDT_OP_SCHEDULE_PKT` attempts rejected with `Eagain` due to horizon backpressure.
    #[inline]
    pub fn horizon_backpressures_count(&self) -> u64 {
        self.horizon_backpressures.load(Ordering::Relaxed)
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
