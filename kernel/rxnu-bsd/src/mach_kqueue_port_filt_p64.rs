#![forbid(unsafe_code)]

//! `/dev/machknote` character-device user-VM `ioctl` bridge, status/sysctl formatters,
//! process-exit cleanup, and telemetry counters for `MachKqueuePortFiltSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::proc::BsdProcess;

impl MachKqueuePortFiltSubsystem {
    /// Services Darwin `/dev/machknote` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machknote(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MKNOTE_IOC_ATTACH_DETACH => MACH_KNOTE_ATTACH_WIRE_LEN,
            MKNOTE_IOC_POST_WAKE => MACH_KNOTE_WAKE_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machknote` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machknote`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machknote` character device status snapshot.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHKNOTE_PATH,
            KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_kqueue_port_filt_summary` (`[1, 272]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_knotes={} direct_inline_rcvs={} single_consumer_wakes={} qos_boost_propagations={} perm_denials={}",
            st.knotes.len(),
            st.direct_inline_rcvs,
            st.single_consumer_wakes,
            st.qos_boost_propagations,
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

    /// Reaps all active `EVFILT_MACHPORT` knotes owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().knotes.values().any(|kn| kn.owner_pid == pid) {
            return;
        }
        self.state
            .write()
            .knotes
            .retain(|_, kn| kn.owner_pid != pid);
    }

    /// Atomically clears all active knotes, ID allocator state, and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachKqueuePortFiltState::new();
    }

    /// Returns the number of currently active `EVFILT_MACHPORT` knotes.
    #[inline]
    pub fn active_knotes_count(&self) -> usize {
        self.state.read().knotes.len()
    }

    /// Returns the cumulative count of zero-copy inline Mach message receives (`MACH_RCV_MSG`).
    #[inline]
    pub fn direct_inline_rcvs_count(&self) -> u64 {
        self.state.read().direct_inline_rcvs
    }

    /// Returns the cumulative count of `DISPATCH_SINGLE_CONSUMER` single-waiter wakes.
    #[inline]
    pub fn single_consumer_wakes_count(&self) -> u64 {
        self.state.read().single_consumer_wakes
    }

    /// Returns the cumulative count of sender-over-waiter Turnstile QoS boost propagations.
    #[inline]
    pub fn qos_boost_propagations_count(&self) -> u64 {
        self.state.read().qos_boost_propagations
    }

    /// Returns the cumulative count of `Eperm` detach and broadcast-override denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns a diagnostic snapshot of `knote_id`, if currently active.
    #[inline]
    pub fn knote_snapshot(&self, knote_id: u32) -> Option<MachPortKnoteSnapshot> {
        self.state
            .read()
            .knotes
            .get(&knote_id)
            .copied()
            .map(MachPortKnote::to_snapshot)
    }

    /// Returns the current maximum propagated waiter QoS across active knotes on `port_name`.
    #[inline]
    pub fn port_propagated_qos(&self, port_name: u32) -> u32 {
        self.state.read().max_waiter_qos_on_port(port_name)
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
