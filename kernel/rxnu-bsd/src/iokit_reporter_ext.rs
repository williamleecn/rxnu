#![forbid(unsafe_code)]

//! `/dev/ioreport` VFS character device operations (`ioctl_dev_ioreport`, `read_at`,
//! `poll_readiness`), `sysctl kern.iokit_reporter_summary` (`[1, 249]`) formatters,
//! `on_process_exit`, and snapshots.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    IoKitReporterSubsystem, IoReportChannelSnapshot, IoServiceInterestSubSnapshot,
    DEV_IOREPORT_PATH, IOREPORT_SAMPLE_WIRE_LEN, IOREP_IOC_INTEREST_NOTIFY,
    IOREP_IOC_UPDATE_SAMPLE, IOSERVICE_INTEREST_WIRE_LEN, MIG_IOSERVICE_ADD_INTEREST_ID,
};

impl IoKitReporterSubsystem {
    /// Services VFS `/dev/ioreport` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_ioreport(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            IOREP_IOC_UPDATE_SAMPLE => IOREPORT_SAMPLE_WIRE_LEN,
            IOREP_IOC_INTEREST_NOTIFY => IOSERVICE_INTEREST_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/ioreport` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/ioreport`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/ioreport` human-readable subsystem status including MIG 2807 and telemetry counters.
    pub fn format_status(&self) -> String {
        format!(
            "ioreport dev={} mig_interest_id={} {}\n",
            DEV_IOREPORT_PATH,
            MIG_IOSERVICE_ADD_INTEREST_ID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.iokit_reporter_summary` (`[1, 249]`) telemetry summary string:
    /// `active_channels={} active_interest_subs={} sample_updates={} interest_events={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let (active_channels, active_interest_subs) = {
            let tbl = self.table.read();
            (tbl.channels.len(), tbl.subscriptions.len())
        };
        format!(
            "active_channels={} active_interest_subs={} sample_updates={} interest_events={} unpriv_denials={}",
            active_channels,
            active_interest_subs,
            self.sample_updates.load(Ordering::Relaxed),
            self.interest_events.load(Ordering::Relaxed),
            self.unpriv_denials.load(Ordering::Relaxed),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all `IOService` interest subscriptions owned by
    /// `pid` while keeping kernel `IOReport` hardware telemetry channels intact across exits.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self
            .table
            .read()
            .subscriptions
            .iter()
            .any(|sub| sub.owner_pid == pid)
        {
            return;
        }
        self.table
            .write()
            .subscriptions
            .retain(|sub| sub.owner_pid != pid);
    }

    /// Resets all channels, interest subscriptions, and atomic telemetry counters for deterministic tests.
    pub fn reset_for_test(&self) {
        let mut tbl = self.table.write();
        tbl.next_sub_id = 1;
        tbl.channels.clear();
        tbl.subscriptions.clear();
        self.sample_updates.store(0, Ordering::Relaxed);
        self.interest_events.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a read-only snapshot of an active `IOReport` channel by `channel_id`, if present.
    pub fn channel_snapshot(&self, channel_id: u64) -> Option<IoReportChannelSnapshot> {
        if channel_id == 0 {
            return None;
        }
        self.table
            .read()
            .channels
            .get(&channel_id)
            .map(|ch| IoReportChannelSnapshot {
                channel_id: ch.channel_id,
                registry_entry_id: ch.registry_entry_id,
                format: ch.format,
                current_state_index: ch.current_state_index,
                category: ch.category,
                sample_count: ch.sample_count,
                simple_val: ch.simple_val,
                state_residency: ch.state_residency,
                accum_latency: ch.accum_latency,
                hist: ch.hist,
            })
    }

    /// Returns a read-only snapshot of an active `IOService` interest subscription by `sub_id`, if present.
    pub fn subscription_snapshot(&self, sub_id: u32) -> Option<IoServiceInterestSubSnapshot> {
        if sub_id == 0 {
            return None;
        }
        self.table
            .read()
            .subscriptions
            .iter()
            .find(|s| s.sub_id == sub_id)
            .map(|s| IoServiceInterestSubSnapshot {
                sub_id: s.sub_id,
                owner_pid: s.owner_pid,
                registry_entry_id: s.registry_entry_id,
                interest_type: s.interest_type,
                pending_events: s.queue.len(),
            })
    }

    #[inline]
    pub fn active_channels_count(&self) -> usize {
        self.table.read().channels.len()
    }

    #[inline]
    pub fn active_interest_subs_count(&self) -> usize {
        self.table.read().subscriptions.len()
    }

    #[inline]
    pub fn sample_updates_count(&self) -> u64 {
        self.sample_updates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn interest_events_count(&self) -> u64 {
        self.interest_events.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
