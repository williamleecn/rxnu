//! `/dev/tcptfo` character device `ioctl` / `read_at` / `poll_readiness` entry points,
//! `sysctl [1, 283]` telemetry formatters, process-exit reaping, and counter accessors
//! for `NetTcpTfoCookieSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    NetTcpTfoCookieSubsystem, TcpTfoCookieIssueWire, TcpTfoListenerSlot, TcpTfoZeroRttVerifyWire,
    TCPTFO_IOC_ISSUE_ROTATE, TCPTFO_IOC_VERIFY_0RTT, TCPTFO_ISSUE_WIRE_LEN,
    TCPTFO_VERIFY_WIRE_LEN, TFO_MAX_LISTENERS,
};

impl NetTcpTfoCookieSubsystem {
    /// Buffer-oriented `/dev/tcptfo` `ioctl` dispatcher.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TCPTFO_IOC_ISSUE_ROTATE => {
                let mut req = TcpTfoCookieIssueWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.issue_rotate_wire(caller_pid, caller_euid, &mut req)?;
                req.encode_into(arg_buf);
                Ok(TCPTFO_ISSUE_WIRE_LEN)
            }
            TCPTFO_IOC_VERIFY_0RTT => {
                let mut req = TcpTfoZeroRttVerifyWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.verify_zero_rtt_wire(&mut req) {
                    Ok(()) => {
                        req.encode_into(arg_buf);
                        Ok(TCPTFO_VERIFY_WIRE_LEN)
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

    /// Process-VM-backed `/dev/tcptfo` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_tcptfo(&self, cmd: u64, arg_uptr: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            TCPTFO_IOC_ISSUE_ROTATE => TCPTFO_ISSUE_WIRE_LEN,
            TCPTFO_IOC_VERIFY_0RTT => TCPTFO_VERIFY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_uptr)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(err @ (Errno::Eperm | Errno::Einval)) if cmd == TCPTFO_IOC_VERIFY_0RTT => {
                Self::write_user(proc, ptr, &raw)?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/tcptfo` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcptfo`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/tcptfo` character device status line.
    pub fn format_status(&self) -> String {
        format!(
            "net_tcp_tfo_cookie {} amp_budget_drops={}\n",
            self.format_sysctl_summary(),
            self.amp_budget_drops_count(),
        )
    }

    /// Formats `sysctl kern.net_tcp_tfo_cookie_summary` (`[1, 283]`) telemetry summary string:
    /// `active_listeners=<N> zero_rtt_accepted=<N> key_rotations=<N> zero_rtt_replay_drops=<N> invalid_cookie_fallbacks=<N> unpriv_denials=<N>`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_listeners={} zero_rtt_accepted={} key_rotations={} zero_rtt_replay_drops={} invalid_cookie_fallbacks={} unpriv_denials={}",
            self.active_listeners_count(),
            self.zero_rtt_accepted_count(),
            self.key_rotations_count(),
            self.zero_rtt_replay_drops_count(),
            self.invalid_cookie_fallbacks_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase41Hub` and `sysctl [1, 283]` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `TCP Fast Open` listener entries owned by `pid` upon process exit.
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
                *slot = TcpTfoListenerSlot::empty();
            }
        }
    }

    /// Resets all active `TCP Fast Open` listeners, strict policy, and telemetry counters.
    pub fn reset_for_test(&self) {
        self.state.write().slots = [TcpTfoListenerSlot::empty(); TFO_MAX_LISTENERS];
        self.global_strict.store(false, Ordering::Relaxed);
        self.zero_rtt_accepted.store(0, Ordering::Relaxed);
        self.key_rotations.store(0, Ordering::Relaxed);
        self.zero_rtt_replay_drops.store(0, Ordering::Relaxed);
        self.invalid_cookie_fallbacks.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
        self.amp_budget_drops.store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn active_listeners_count(&self) -> usize {
        self.state.read().active_listeners_count()
    }

    #[inline]
    pub fn zero_rtt_accepted_count(&self) -> u64 {
        self.zero_rtt_accepted.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn key_rotations_count(&self) -> u64 {
        self.key_rotations.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn zero_rtt_replay_drops_count(&self) -> u64 {
        self.zero_rtt_replay_drops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn invalid_cookie_fallbacks_count(&self) -> u64 {
        self.invalid_cookie_fallbacks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn amp_budget_drops_count(&self) -> u64 {
        self.amp_budget_drops.load(Ordering::Relaxed)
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
