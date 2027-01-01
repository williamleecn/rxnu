//! `/dev/iomempool` VFS character device operations (`ioctl_dev_iomempool`, `read_at`,
//! `poll_readiness`), `sysctl [1, 269]` summary formatters, subslice-before-root
//! `on_process_exit` teardown, snapshots, and counters for `IoKitIoMemPoolSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    IoKitIoMemPoolState, IoKitIoMemPoolSubsystem, IoMemDescEntry, IoMemDescSnapshot,
    IoMemPoolStateSnapshot, DEV_IOMEMPOOL_PATH, IOBUFFER_ALLOC_SLICE_WIRE_LEN,
    IODMA_COMMAND_SEG_WIRE_LEN, IOMPOOL_IOC_ALLOC_SLICE, IOMPOOL_IOC_DMA_PREPARE,
};

impl IoKitIoMemPoolSubsystem {
    /// Services VFS `/dev/iomempool` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_iomempool(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            IOMPOOL_IOC_ALLOC_SLICE => IOBUFFER_ALLOC_SLICE_WIRE_LEN,
            IOMPOOL_IOC_DMA_PREPARE => IODMA_COMMAND_SEG_WIRE_LEN,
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

    /// Serves a human-readable `/dev/iomempool` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iomempool`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/iomempool` human-readable status including total root bytes & pool telemetry.
    pub fn format_status(&self) -> String {
        let snap = self.state.read().to_snapshot();
        format!(
            "iomempool dev={} root_bytes={} active_descs={} subslices_created={} dma_prepares={} pinned_descs={} guard_denials={}\n",
            DEV_IOMEMPOOL_PATH,
            snap.total_root_bytes,
            snap.active_descs,
            snap.subslices_created,
            snap.dma_prepares,
            snap.pinned_descs,
            snap.guard_denials,
        )
    }

    /// Formats `sysctl kern.iokit_iomem_pool_summary` (`[1, 269]`) exact summary string:
    /// `active_descs={} subslices_created={} dma_prepares={} pinned_descs={} guard_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_descs={} subslices_created={} dma_prepares={} pinned_descs={} guard_denials={}",
            st.descs.len(),
            st.subslices_created,
            st.dma_prepares,
            st.pinned_count(),
            st.guard_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase38Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase38Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: unpins all descriptors owned by `pid`, releases owned
    /// `IOSubMemoryDescriptor` sub-slices first (decrementing parent `child_count` across both
    /// same-PID and shared cross-PID parents), and then releases root `IOBufferMemoryDescriptor`
    /// buffers owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().descs.iter().any(|d| d.owner_pid == pid) {
            return;
        }
        let mut st = self.state.write();
        if !st.descs.iter().any(|d| d.owner_pid == pid) {
            return;
        }

        // 1. Unpin all descriptors owned by `pid`.
        for d in st.descs.iter_mut() {
            if d.owner_pid == pid {
                d.pinned = false;
            }
        }

        // 2. Release leaf sub-slices owned by `pid` iteratively (supports nested sub-slices)
        //    and decrement their parents' `child_count`.
        loop {
            let leaf_pos = st.descs.iter().position(|d| {
                d.owner_pid == pid && d.parent_desc_id != 0 && d.child_count == 0
            });
            let Some(idx) = leaf_pos else {
                break;
            };
            let removed = st.descs.remove(idx);
            if let Some(parent) = st
                .descs
                .iter_mut()
                .find(|d| d.desc_id == removed.parent_desc_id)
            {
                parent.child_count = parent.child_count.saturating_sub(1);
            }
        }

        // 3. Release any remaining sub-slices owned by `pid` (if a surviving cross-PID child
        //    nested under `pid`'s sub-slice), decrementing their parents' `child_count`.
        loop {
            let sub_pos = st
                .descs
                .iter()
                .position(|d| d.owner_pid == pid && d.parent_desc_id != 0);
            let Some(idx) = sub_pos else {
                break;
            };
            let removed = st.descs.remove(idx);
            if let Some(parent) = st
                .descs
                .iter_mut()
                .find(|d| d.desc_id == removed.parent_desc_id)
            {
                parent.child_count = parent.child_count.saturating_sub(1);
            }
        }

        // 4. Release root buffers owned by `pid`.
        st.descs.retain(|d| d.owner_pid != pid);
    }

    /// Resets `IoKitIoMemPoolSubsystem` pool descriptors, sequence counters, and guard counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitIoMemPoolState::new();
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a complete lock-consistent snapshot of `IoKitIoMemPoolSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> IoMemPoolStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of an active descriptor by `desc_id`, if present.
    pub fn desc_snapshot(&self, desc_id: u32) -> Option<IoMemDescSnapshot> {
        if desc_id == 0 {
            return None;
        }
        self.state
            .read()
            .descs
            .iter()
            .find(|d| d.desc_id == desc_id)
            .map(IoMemDescEntry::to_snapshot)
    }

    /// Returns snapshots of all currently active root and sub-slice descriptors.
    pub fn snapshot_all_descs(&self) -> Vec<IoMemDescSnapshot> {
        self.state
            .read()
            .descs
            .iter()
            .map(IoMemDescEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_descs_count(&self) -> usize {
        self.state.read().descs.len()
    }

    #[inline]
    pub fn subslices_created_count(&self) -> u64 {
        self.state.read().subslices_created
    }

    #[inline]
    pub fn dma_prepares_count(&self) -> u64 {
        self.state.read().dma_prepares
    }

    #[inline]
    pub fn pinned_descs_count(&self) -> usize {
        self.state.read().pinned_count()
    }

    #[inline]
    pub fn guard_denials_count(&self) -> u64 {
        self.state.read().guard_denials
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
