#![forbid(unsafe_code)]

//! `/dev/darkwake` VFS character device operations (`ioctl_dev_darkwake`, `read_at`,
//! `poll_readiness`), `sysctl kern.iokit_darkwake_summary` (`[1, 259]`) formatters,
//! `on_process_exit`, and diagnostic snapshots.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    pm_phase_name, thermal_level_name, wake_reason_name, DarkWakeStateSnapshot, IoKitDarkWakeState,
    IoKitDarkWakeSubsystem, RegisteredDriverSnapshot, RegisteredDriverState,
    WakeReasonLedgerSnapshot, DARKWAKE_TRANSITION_WIRE_LEN, DEV_DARKWAKE_PATH,
    DRIVER_SLEEP_ACK_WIRE_LEN, DWAKE_IOC_DRIVER_ACK, DWAKE_IOC_TRANSITION, WAKE_REASON_SLOT_COUNT,
};

impl IoKitDarkWakeSubsystem {
    /// Services VFS `/dev/darkwake` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_darkwake(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            DWAKE_IOC_TRANSITION => DARKWAKE_TRANSITION_WIRE_LEN,
            DWAKE_IOC_DRIVER_ACK => DRIVER_SLEEP_ACK_WIRE_LEN,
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

    /// Serves a human-readable `/dev/darkwake` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/darkwake`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/darkwake` human-readable subsystem status including wake attribution & thermal level.
    pub fn format_status(&self) -> String {
        let (phase_label, wake_reason, thermal_level, pending_acks, summary) = {
            let st = self.state.read();
            let s = format!(
                "phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}",
                st.phase,
                st.drivers.len(),
                st.darkwake_entries,
                st.thermal_aborts,
                st.tardy_timeouts,
            );
            (
                pm_phase_name(st.phase),
                wake_reason_name(st.last_wake_reason),
                thermal_level_name(st.thermal_level),
                st.pending_acks_count(),
                s,
            )
        };
        format!(
            "darkwake dev={} state={} wake_reason={} thermal={} pending_acks={} {}\n",
            DEV_DARKWAKE_PATH, phase_label, wake_reason, thermal_level, pending_acks, summary,
        )
    }

    /// Formats `sysctl kern.iokit_darkwake_summary` (`[1, 259]`) exact summary string:
    /// `phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}",
            st.phase,
            st.drivers.len(),
            st.darkwake_entries,
            st.thermal_aborts,
            st.tardy_timeouts,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all registered sleep-ack barrier drivers owned
    /// by `pid` so crashed listeners never wedge `PM_PHASE_SYSTEM_SLEEP`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().drivers.iter().any(|d| d.owner_pid == pid) {
            return;
        }
        self.state
            .write()
            .drivers
            .retain(|drv| drv.owner_pid != pid);
    }

    /// Resets power state back to `PM_PHASE_FULL_WAKE` (`1`), clears all drivers, and zeroes counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitDarkWakeState::new();
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a complete lock-consistent snapshot of `IoKitDarkWakeSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> DarkWakeStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of a registered driver by `driver_id`, if present.
    pub fn driver_snapshot(&self, driver_id: u32) -> Option<RegisteredDriverSnapshot> {
        if driver_id == 0 {
            return None;
        }
        self.state
            .read()
            .drivers
            .iter()
            .find(|d| d.driver_id == driver_id)
            .map(RegisteredDriverState::to_snapshot)
    }

    /// Returns snapshots of all currently registered sleep-ack barrier drivers.
    pub fn snapshot_all_drivers(&self) -> Vec<RegisteredDriverSnapshot> {
        self.state
            .read()
            .drivers
            .iter()
            .map(RegisteredDriverState::to_snapshot)
            .collect()
    }

    /// Returns a lock-consistent snapshot of the `WakeReason` attribution ledger.
    pub fn wake_ledger_snapshot(&self) -> WakeReasonLedgerSnapshot {
        let st = self.state.read();
        WakeReasonLedgerSnapshot {
            last_wake_reason: st.last_wake_reason,
            counts_by_reason: st.wake_reason_counts,
            darkwake_entries: st.darkwake_entries,
            thermal_aborts: st.thermal_aborts,
        }
    }

    /// Returns attributed wake entry count for `wake_reason` (`0..=4`), or `0` if out of range.
    #[inline]
    pub fn wake_reason_count(&self, wake_reason: u32) -> u64 {
        let idx = wake_reason as usize;
        if idx >= WAKE_REASON_SLOT_COUNT {
            return 0;
        }
        self.state.read().wake_reason_counts[idx]
    }

    #[inline]
    pub fn current_phase(&self) -> u32 {
        self.state.read().phase
    }

    #[inline]
    pub fn current_sleep_wake_uuid(&self) -> [u8; 16] {
        self.state.read().sleep_wake_uuid
    }

    #[inline]
    pub fn current_thermal_level(&self) -> u32 {
        self.state.read().thermal_level
    }

    #[inline]
    pub fn last_wake_reason(&self) -> u32 {
        self.state.read().last_wake_reason
    }

    #[inline]
    pub fn registered_drivers_count(&self) -> usize {
        self.state.read().drivers.len()
    }

    #[inline]
    pub fn pending_acks_count(&self) -> u32 {
        self.state.read().pending_acks_count()
    }

    #[inline]
    pub fn darkwake_entries_count(&self) -> u32 {
        self.state.read().darkwake_entries
    }

    #[inline]
    pub fn thermal_aborts_count(&self) -> u32 {
        self.state.read().thermal_aborts
    }

    #[inline]
    pub fn tardy_timeouts_count(&self) -> u32 {
        self.state.read().tardy_timeouts
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
