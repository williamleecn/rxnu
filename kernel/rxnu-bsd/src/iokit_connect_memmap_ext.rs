#![forbid(unsafe_code)]

//! `/dev/iomemmap` character device VFS entry points, process-exit retainer teardown,
//! snapshots, and `sysctl [1, 279]` (`kern.iokit_connect_memmap_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl IoKitConnectMemMapSubsystem {
    /// Services VFS `/dev/iomemmap` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_iomemmap(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            IOMMAP_IOC_MAP_UNMAP => IOCONNECT_MEMMAP_WIRE_LEN,
            IOMMAP_IOC_QUERY_BACKING => IOMEMMAP_QUERY_WIRE_LEN,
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

    /// Serves a human-readable `/dev/iomemmap` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iomemmap`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/iomemmap` human-readable status including backing bytes, retainers, and telemetry.
    pub fn format_status(&self) -> String {
        let snap = self.state.read().to_snapshot();
        format!(
            "iomemmap dev={} backing_bytes={} active_retainers={} active_backings={} mappings_established={} unmaps_completed={} ebusy_teardown_interlocks={} guard_denials={}\n",
            DEV_IOMEMMAP_PATH,
            snap.total_backing_bytes,
            snap.active_retainers_total,
            snap.active_backings,
            snap.mappings_established,
            snap.unmaps_completed,
            snap.ebusy_teardown_interlocks,
            snap.guard_denials,
        )
    }

    /// Formats `sysctl kern.iokit_connect_memmap_summary` (`[1, 279]`) exact summary string:
    /// `active_backings={} mappings_established={} unmaps_completed={} ebusy_teardown_interlocks={} guard_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_backings={} mappings_established={} unmaps_completed={} ebusy_teardown_interlocks={} guard_denials={}",
            st.backings.len(),
            st.mappings_established,
            st.unmaps_completed,
            st.ebusy_teardown_interlocks,
            st.guard_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase40Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: releases any cross-task retainers mapped into `pid` on
    /// surviving backings and removes all shared backings owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self
            .state
            .read()
            .backings
            .iter()
            .any(|b| b.owner_pid == pid || b.retainer_pids.contains(&pid))
        {
            return;
        }
        let mut st = self.state.write();
        for b in st.backings.iter_mut() {
            if b.owner_pid != pid && !b.retainer_pids.is_empty() {
                b.retainer_pids.retain(|&p| p != pid);
                b.retainer_count = b.retainer_pids.len() as u32;
            }
        }
        st.backings.retain(|b| b.owner_pid != pid);
    }

    /// Resets `IoKitConnectMemMapSubsystem` backings, sequence allocator, and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitConnectMemMapState::new();
    }

    /// Returns a complete lock-consistent snapshot of `IoKitConnectMemMapSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> IoConnectMemMapStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of an active backing by `backing_id`, if present.
    pub fn backing_snapshot(&self, backing_id: u32) -> Option<IoMemoryMapBackingSnapshot> {
        if backing_id == 0 {
            return None;
        }
        self.state
            .read()
            .backings
            .iter()
            .find(|b| b.backing_id == backing_id)
            .map(IoMemoryMapBackingEntry::to_snapshot)
    }

    /// Returns snapshots of all currently active `IOMemoryMap` shared backings.
    pub fn snapshot_all_backings(&self) -> Vec<IoMemoryMapBackingSnapshot> {
        self.state
            .read()
            .backings
            .iter()
            .map(IoMemoryMapBackingEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_backings_count(&self) -> usize {
        self.state.read().backings.len()
    }

    #[inline]
    pub fn active_retainers_total(&self) -> u64 {
        self.state.read().total_active_retainers()
    }

    #[inline]
    pub fn mappings_established_count(&self) -> u64 {
        self.state.read().mappings_established
    }

    #[inline]
    pub fn unmaps_completed_count(&self) -> u64 {
        self.state.read().unmaps_completed
    }

    #[inline]
    pub fn ebusy_teardown_interlocks_count(&self) -> u64 {
        self.state.read().ebusy_teardown_interlocks
    }

    #[inline]
    pub fn guard_denials_count(&self) -> u64 {
        self.state.read().guard_denials
    }
}
