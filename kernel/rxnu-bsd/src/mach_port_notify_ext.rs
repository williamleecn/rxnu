#![forbid(unsafe_code)]

//! `/dev/machnotify` VFS character device operations (`ioctl_dev_machnotify`, `read_at`,
//! `poll_readiness`), `sysctl kern.mach_port_notify_summary` (`[1, 247]`) formatters,
//! `on_process_exit`, and telemetry counters.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    MachPortNotifyState, MachPortNotifySubsystem, DEV_MACHNOTIFY_PATH, MACH_NOTIFY_REG_WIRE_LEN,
    MACH_PORT_QLIMIT_WIRE_LEN, MIG_REQUEST_NOTIFICATION_ID, MNOTIFY_IOC_QUEUE_OP,
    MNOTIFY_IOC_REQUEST,
};

impl MachPortNotifySubsystem {
    /// Services Darwin `/dev/machnotify` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machnotify(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            MNOTIFY_IOC_REQUEST => MACH_NOTIFY_REG_WIRE_LEN,
            MNOTIFY_IOC_QUEUE_OP => MACH_PORT_QLIMIT_WIRE_LEN,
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
            Err(Errno::Eagain) if cmd == MNOTIFY_IOC_QUEUE_OP => {
                Self::write_user(proc, ptr, &buf[..wire_len])?;
                Err(Errno::Eagain)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a human-readable `/dev/machnotify` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machnotify`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machnotify` character device status snapshot.
    pub fn format_status(&self) -> String {
        let st = self.state.read();
        format!(
            "dev={} mig_id={} active_ports={} reg_requests={} no_senders_fired={} dead_name_fired={} qlimit_backpressures={} port_destroyed_fired={} user_msgs_enqueued={}\n",
            DEV_MACHNOTIFY_PATH,
            MIG_REQUEST_NOTIFICATION_ID,
            st.ports.len(),
            st.reg_requests,
            st.no_senders_fired,
            st.dead_name_fired,
            st.qlimit_backpressures,
            st.port_destroyed_fired,
            st.user_msgs_enqueued,
        )
    }

    /// Formats `sysctl kern.mach_port_notify_summary` (`[1, 247]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_ports={} reg_requests={} no_senders_fired={} dead_name_fired={} qlimit_backpressures={}",
            st.ports.len(),
            st.reg_requests,
            st.no_senders_fired,
            st.dead_name_fired,
            st.qlimit_backpressures,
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

    /// Reaps all managed ports owned by `pid` (firing `dead_name_fired` for any subscriptions
    /// belonging to other PIDs) and removes `dead_name` subscriptions belonging to `pid` across
    /// all surviving ports.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        {
            let st = self.state.read();
            let has_match = st.ports.values().any(|port| {
                port.owner_pid == pid
                    || port.dead_name_subs.iter().any(|&(sub_pid, _)| sub_pid == pid)
            });
            if !has_match {
                return;
            }
        }
        let mut st = self.state.write();
        let mut fired_dead_names: u64 = 0;
        st.ports.retain(|_, port| {
            if port.owner_pid == pid {
                let other_subs = port
                    .dead_name_subs
                    .iter()
                    .filter(|&&(sub_pid, _)| sub_pid != pid)
                    .count() as u64;
                fired_dead_names = fired_dead_names.saturating_add(other_subs);
                false
            } else {
                port.dead_name_subs.retain(|&(sub_pid, _)| sub_pid != pid);
                true
            }
        });
        st.dead_name_fired = st.dead_name_fired.saturating_add(fired_dead_names);
    }

    /// Atomically clears all managed ports, resets port allocation cursor to `MNOTIFY_PORT_BASE`
    /// (`0xA101`), and zeroes all notification and `mpl_qlimit` telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachPortNotifyState::new();
    }

    /// Returns the number of currently active managed Mach ports.
    #[inline]
    pub fn active_ports_count(&self) -> usize {
        self.state.read().ports.len()
    }

    /// Returns the cumulative count of valid `MIG 3206` notification registrations.
    #[inline]
    pub fn reg_requests_count(&self) -> u64 {
        self.state.read().reg_requests
    }

    /// Returns the cumulative count of fired `MACH_NOTIFY_NO_SENDERS` (`70`) notifications.
    #[inline]
    pub fn no_senders_fired_count(&self) -> u64 {
        self.state.read().no_senders_fired
    }

    /// Returns the cumulative count of fired `MACH_NOTIFY_PORT_DESTROYED` (`69`) notifications.
    #[inline]
    pub fn port_destroyed_fired_count(&self) -> u64 {
        self.state.read().port_destroyed_fired
    }

    /// Returns the cumulative count of fired `MACH_NOTIFY_DEAD_NAME` (`72`) notifications.
    #[inline]
    pub fn dead_name_fired_count(&self) -> u64 {
        self.state.read().dead_name_fired
    }

    /// Returns the cumulative count of user messages enqueued across managed ports.
    #[inline]
    pub fn user_msgs_enqueued_count(&self) -> u64 {
        self.state.read().user_msgs_enqueued
    }

    /// Returns the cumulative count of `mpl_qlimit` `EAGAIN` backpressure events.
    #[inline]
    pub fn qlimit_backpressures_count(&self) -> u64 {
        self.state.read().qlimit_backpressures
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
