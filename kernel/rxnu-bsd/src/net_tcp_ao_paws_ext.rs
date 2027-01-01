//! `/dev/tcpao` character device `ioctl` / `read_at` / `poll_readiness` entry points,
//! `sysctl [1, 278]` telemetry formatters, process-exit reaping, and counter accessors
//! for `NetTcpAoPawsSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    NetTcpAoPawsSubsystem, TcpAoConnSlot, TcpAoMktControlWire, TcpAoSegmentVerifyWire,
    TCPAO_IOC_MKT_CONTROL, TCPAO_IOC_VERIFY_SEGMENT, TCPAO_MAX_CONNS, TCPAO_MKT_WIRE_LEN,
    TCPAO_VERIFY_WIRE_LEN,
};

impl NetTcpAoPawsSubsystem {
    /// Buffer-oriented `/dev/tcpao` `ioctl` dispatcher.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TCPAO_IOC_MKT_CONTROL => {
                let mut req = TcpAoMktControlWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.mkt_control_wire(caller_pid, caller_euid, &mut req)?;
                req.encode_into(arg_buf);
                Ok(TCPAO_MKT_WIRE_LEN)
            }
            TCPAO_IOC_VERIFY_SEGMENT => {
                let mut req = TcpAoSegmentVerifyWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.verify_segment_wire(&mut req) {
                    Ok(()) => {
                        req.encode_into(arg_buf);
                        Ok(TCPAO_VERIFY_WIRE_LEN)
                    }
                    Err(err @ (Errno::Eperm | Errno::Einval)) => {
                        req.encode_into(arg_buf);
                        Err(err)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/tcpao` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_tcpao(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            TCPAO_IOC_MKT_CONTROL => TCPAO_MKT_WIRE_LEN,
            TCPAO_IOC_VERIFY_SEGMENT => TCPAO_VERIFY_WIRE_LEN,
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
            Err(err @ (Errno::Eperm | Errno::Einval)) if cmd == TCPAO_IOC_VERIFY_SEGMENT => {
                Self::write_user(proc, ptr, &raw)?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/tcpao` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcpao`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/tcpao` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_tcp_ao_paws {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_tcp_ao_paws_summary` (`[1, 278]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_conns={} segments_authenticated={} mkt_rotations={} ao_mac_drops={} paws_rst_drops={}",
            self.active_conns_count(),
            self.segments_authenticated_count(),
            self.mkt_rotations_count(),
            self.ao_mac_drops_count(),
            self.paws_rst_drops_count(),
        )
    }

    /// Alias for `format_sysctl_summary()`.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()`.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `TCP-AO` + `PAWS` connection entries owned by `pid` upon process exit.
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
                *slot = TcpAoConnSlot::empty();
            }
        }
    }

    /// Resets all active `TCP-AO` connections, strict policy, and telemetry counters for isolated runs.
    pub fn reset_for_test(&self) {
        self.state.write().slots = [TcpAoConnSlot::empty(); TCPAO_MAX_CONNS];
        self.global_strict.store(false, Ordering::Relaxed);
        self.segments_authenticated.store(0, Ordering::Relaxed);
        self.mkt_rotations.store(0, Ordering::Relaxed);
        self.ao_mac_drops.store(0, Ordering::Relaxed);
        self.paws_rst_drops.store(0, Ordering::Relaxed);
    }

    /// Count of currently active `TCP-AO` + `PAWS` protected connections.
    #[inline]
    pub fn active_conns_count(&self) -> usize {
        self.state.read().active_conns_count()
    }

    /// Cumulative inbound segments authenticated and accepted by `TCP-AO` + `PAWS` + `RST` guards.
    #[inline]
    pub fn segments_authenticated_count(&self) -> u64 {
        self.segments_authenticated.load(Ordering::Relaxed)
    }

    /// Cumulative zero-downtime `RNextKeyID` `MKT` rotations completed via `TCPAO_OP_ROTATE_RNEXT`.
    #[inline]
    pub fn mkt_rotations_count(&self) -> u64 {
        self.mkt_rotations.load(Ordering::Relaxed)
    }

    /// Cumulative inbound segments dropped due to `TCP-AO` `KeyID` or constant-time `MAC` mismatch.
    #[inline]
    pub fn ao_mac_drops_count(&self) -> u64 {
        self.ao_mac_drops.load(Ordering::Relaxed)
    }

    /// Cumulative authenticated segments dropped due to RFC 7323 `PAWS` or RFC 5961 blind `RST`.
    #[inline]
    pub fn paws_rst_drops_count(&self) -> u64 {
        self.paws_rst_drops.load(Ordering::Relaxed)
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
