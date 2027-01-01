#![forbid(unsafe_code)]

//! `/dev/iodmasg` character device VFS entry points, process-exit teardown,
//! snapshots, and `sysctl [1, 284]` (`kern.iokit_dma_sg_mapper_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};

use super::*;

impl IoKitDmaSgMapperSubsystem {
    /// Services VFS `/dev/iodmasg` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_iodmasg(
        &self,
        cmd: u64,
        arg_uptr: u64,
        proc: &Process,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            IODMASG_IOC_PREPARE_SPEC => IODMASG_PREPARE_SPEC_WIRE_LEN,
            IODMASG_IOC_GEN_SEGMENTS => IODMASG_GEN_SEGMENTS_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_uptr == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_uptr, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_uptr, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/iodmasg` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iodmasg`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/iodmasg` newline-terminated human-readable character device status.
    pub fn format_status(&self) -> String {
        format!("iodmasg dev={} {}\n", DEV_IODMASG_PATH, self.format_summary())
    }

    /// Formats `sysctl kern.iokit_dma_sg_mapper_summary` (`[1, 284]`) exact summary string:
    /// `active_specs=<N> sg_lists_generated=<N> coalesced_merges=<N> boundary_splits=<N> alignment_mask_rejects=<N> perm_denials=<N>`
    pub fn format_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_specs={} sg_lists_generated={} coalesced_merges={} boundary_splits={} alignment_mask_rejects={} perm_denials={}",
            st.specs.len(),
            st.sg_lists_generated,
            st.coalesced_merges,
            st.boundary_splits,
            st.alignment_mask_rejects,
            st.perm_denials,
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase41Hub` sysctl conventions.
    #[inline]
    pub fn format_sysctl_summary(&self) -> String {
        self.format_summary()
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase41Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    /// Crash-safe process exit teardown: removes all `IODMACommand` specs owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().specs.iter().any(|s| s.owner_pid == pid) {
            return;
        }
        self.state.write().specs.retain(|s| s.owner_pid != pid);
    }

    /// Resets `IoKitDmaSgMapperSubsystem` registered specs and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitDmaSgMapperState::new();
    }

    /// Returns a complete lock-consistent snapshot of `IoKitDmaSgMapperSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> IoDmaSgMapperStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of a registered spec by `cmd_id`, if present.
    pub fn spec_snapshot(&self, cmd_id: u32) -> Option<IoDmaCommandSpecSnapshot> {
        if cmd_id == 0 {
            return None;
        }
        self.state
            .read()
            .specs
            .iter()
            .find(|s| s.cmd_id == cmd_id)
            .map(IoDmaCommandSpecEntry::to_snapshot)
    }

    /// Returns snapshots of all currently registered `IODMACommand` specs.
    pub fn snapshot_all_specs(&self) -> Vec<IoDmaCommandSpecSnapshot> {
        self.state
            .read()
            .specs
            .iter()
            .map(IoDmaCommandSpecEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_specs_count(&self) -> usize {
        self.state.read().specs.len()
    }

    #[inline]
    pub fn sg_lists_generated_count(&self) -> u64 {
        self.state.read().sg_lists_generated
    }

    #[inline]
    pub fn coalesced_merges_count(&self) -> u64 {
        self.state.read().coalesced_merges
    }

    #[inline]
    pub fn boundary_splits_count(&self) -> u64 {
        self.state.read().boundary_splits
    }

    #[inline]
    pub fn alignment_mask_rejects_count(&self) -> u64 {
        self.state.read().alignment_mask_rejects
    }

    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }
}
