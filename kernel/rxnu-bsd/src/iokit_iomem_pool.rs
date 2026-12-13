#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`) of Phase XXXVIII — Darwin 24.2 IOKit `IOBufferMemoryDescriptor` /
//! `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only Sub-Slice Guard &
//! `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`):
//! - Bounded 64-entry (`IOMPOOL_MAX_DESCS = 64`) zero-copy shared DMA descriptor table with
//!   deterministic page-aligned synthetic VT-d/DART IOVAs (`0x5800_0000 + seq * 0x0100_0000`)
//! - `IOMEM_OPT_CONTIGUOUS_WIRED` (`> 1 MiB` requires `caller_euid == 0`), `IOSubMemoryDescriptor`
//!   checked-bounds zero-copy slicing, and Read-Only (`IOMEM_DIR_IN_RO`) writable-slice elevation
//!   guard (`Eperm` + `guard_denials`)
//! - Dangling-DMA release prevention (`Ebusy` + `guard_denials` when `pinned || child_count > 0`),
//!   `IODMACommand` 64-bit alignment & segment auditor, crash-safe `on_process_exit(pid)`
//!   subslice-before-root teardown, and `sysctl [1, 269]` (`kern.iokit_iomem_pool_summary`).

pub use crate::iokit_iomem_pool_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/iomempool` IOKit shared DMA memory pool instance for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_IOMEM_POOL: IoKitIoMemPoolSubsystem = IoKitIoMemPoolSubsystem::new();

/// Read-only snapshot of an active root `IOBufferMemoryDescriptor` or child `IOSubMemoryDescriptor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoMemDescSnapshot {
    pub desc_id: u32,
    pub parent_desc_id: u32,
    pub owner_pid: u32,
    pub dir_flags: u32,
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub iova_base: u64,
    pub pinned: bool,
    pub child_count: u32,
}

/// Complete lock-consistent snapshot of `IoKitIoMemPoolSubsystem` pool & DMA telemetry state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoMemPoolStateSnapshot {
    pub active_descs: usize,
    pub subslices_created: u64,
    pub dma_prepares: u64,
    pub pinned_descs: usize,
    pub guard_denials: u64,
    pub total_root_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct IoMemDescEntry {
    desc_id: u32,
    parent_desc_id: u32,
    owner_pid: u32,
    dir_flags: u32,
    offset_bytes: u64,
    length_bytes: u64,
    iova_base: u64,
    pinned: bool,
    child_count: u32,
}

impl IoMemDescEntry {
    #[inline]
    const fn to_snapshot(&self) -> IoMemDescSnapshot {
        IoMemDescSnapshot {
            desc_id: self.desc_id,
            parent_desc_id: self.parent_desc_id,
            owner_pid: self.owner_pid,
            dir_flags: self.dir_flags,
            offset_bytes: self.offset_bytes,
            length_bytes: self.length_bytes,
            iova_base: self.iova_base,
            pinned: self.pinned,
            child_count: self.child_count,
        }
    }
}

struct IoKitIoMemPoolState {
    next_desc_id: u32,
    next_iova_seq: u64,
    subslices_created: u64,
    dma_prepares: u64,
    guard_denials: u64,
    descs: Vec<IoMemDescEntry>,
}

impl IoKitIoMemPoolState {
    const fn new() -> Self {
        Self {
            next_desc_id: 1,
            next_iova_seq: 0,
            subslices_created: 0,
            dma_prepares: 0,
            guard_denials: 0,
            descs: Vec::new(),
        }
    }

    fn alloc_desc_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_desc_id == 0 {
            1
        } else {
            self.next_desc_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.descs.iter().any(|d| d.desc_id == candidate) {
                self.next_desc_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }

    #[inline]
    fn pinned_count(&self) -> usize {
        self.descs.iter().filter(|d| d.pinned).count()
    }

    #[inline]
    fn total_root_bytes(&self) -> u64 {
        self.descs
            .iter()
            .filter(|d| d.parent_desc_id == 0)
            .fold(0u64, |acc, d| acc.saturating_add(d.length_bytes))
    }

    #[inline]
    fn to_snapshot(&self) -> IoMemPoolStateSnapshot {
        IoMemPoolStateSnapshot {
            active_descs: self.descs.len(),
            subslices_created: self.subslices_created,
            dma_prepares: self.dma_prepares,
            pinned_descs: self.pinned_count(),
            guard_denials: self.guard_denials,
            total_root_bytes: self.total_root_bytes(),
        }
    }
}

/// Kernel-wide Stage M188 (`v36.3.0`) Darwin 24.2 IOKit `IOBufferMemoryDescriptor` /
/// `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only Sub-Slice Guard &
/// `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`).
pub struct IoKitIoMemPoolSubsystem {
    state: IrqRwLock<IoKitIoMemPoolState>,
    unpriv_denials: AtomicU64,
}

impl Default for IoKitIoMemPoolSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitIoMemPoolSubsystem {
    /// Const-constructible `IoKitIoMemPoolSubsystem` with an empty 64-slot zero-copy DMA pool.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoKitIoMemPoolState::new()),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/iomempool` buffer-oriented `ioctl` commands:
    /// - `IOMPOOL_IOC_ALLOC_SLICE` (`0xC030_4901`, `48` bytes): root buffer allocation,
    ///   zero-copy `IOSubMemoryDescriptor` creation with RO guard, and safe descriptor release.
    /// - `IOMPOOL_IOC_DMA_PREPARE` (`0xC028_4902`, `40` bytes): `IODMACommand` 64-bit alignment
    ///   auditing, segment generation + pin, and DMA completion unpin.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            IOMPOOL_IOC_ALLOC_SLICE => {
                let mut req = IoBufferPoolAllocSliceWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOMPOOL_OP_ALLOC_BUFFER => {
                        self.handle_alloc_buffer(caller_pid, caller_euid, &mut req)?;
                    }
                    IOMPOOL_OP_CREATE_SUBSLICE => {
                        self.handle_create_subslice(caller_pid, &mut req)?;
                    }
                    IOMPOOL_OP_RELEASE_DESC => {
                        self.handle_release_desc(caller_pid, caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IOBUFFER_ALLOC_SLICE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IOBUFFER_ALLOC_SLICE_WIRE_LEN)
            }
            IOMPOOL_IOC_DMA_PREPARE => {
                let mut req = IoDmaCommandSegmentWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOMPOOL_DMA_OP_PREPARE_PIN => {
                        self.handle_dma_prepare_pin(&mut req)?;
                    }
                    IOMPOOL_DMA_OP_COMPLETE_UNPIN => {
                        self.handle_dma_complete_unpin(&mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IODMA_COMMAND_SEG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IODMA_COMMAND_SEG_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_alloc_buffer(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoBufferPoolAllocSliceWire,
    ) -> BsdResult<()> {
        if caller_pid == 0
            || !is_valid_iomem_dir(req.dir_flags)
            || !is_valid_root_buffer_len(req.length_bytes)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if requires_root_for_contiguous(req.dir_flags, req.length_bytes) && caller_euid != 0 {
            st.guard_denials = st.guard_denials.saturating_add(1);
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        if st.descs.len() >= IOMPOOL_MAX_DESCS {
            return Err(Errno::Enomem);
        }

        let desc_id = st.alloc_desc_id()?;
        let seq = st.next_iova_seq;
        st.next_iova_seq = st.next_iova_seq.wrapping_add(1);
        let iova_base = synthesize_root_iova_base(seq);

        st.descs.push(IoMemDescEntry {
            desc_id,
            parent_desc_id: 0,
            owner_pid: caller_pid,
            dir_flags: req.dir_flags,
            offset_bytes: 0,
            length_bytes: req.length_bytes,
            iova_base,
            pinned: false,
            child_count: 0,
        });

        req.out_desc_id = desc_id;
        req.out_active_descs = st.descs.len() as u32;
        req.out_iova_base = iova_base;
        Ok(())
    }

    fn handle_create_subslice(
        &self,
        caller_pid: u32,
        req: &mut IoBufferPoolAllocSliceWire,
    ) -> BsdResult<()> {
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }
        if req.parent_desc_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let parent_idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.parent_desc_id)
            .ok_or(Errno::Enoent)?;

        let parent_len = st.descs[parent_idx].length_bytes;
        let parent_dir_flags = st.descs[parent_idx].dir_flags;
        let parent_iova_base = st.descs[parent_idx].iova_base;

        if !is_valid_iomem_dir(req.dir_flags) || req.length_bytes == 0 {
            return Err(Errno::Einval);
        }
        let Some(slice_end) = req.offset_bytes.checked_add(req.length_bytes) else {
            return Err(Errno::Einval);
        };
        if slice_end > parent_len {
            return Err(Errno::Einval);
        }

        if violates_ro_subslice_guard(parent_dir_flags, req.dir_flags) {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if st.descs.len() >= IOMPOOL_MAX_DESCS {
            return Err(Errno::Enomem);
        }

        let iova_base = parent_iova_base
            .checked_add(req.offset_bytes)
            .ok_or(Errno::Einval)?;
        let desc_id = st.alloc_desc_id()?;

        st.descs[parent_idx].child_count = st.descs[parent_idx].child_count.saturating_add(1);
        st.subslices_created = st.subslices_created.saturating_add(1);
        st.descs.push(IoMemDescEntry {
            desc_id,
            parent_desc_id: req.parent_desc_id,
            owner_pid: caller_pid,
            dir_flags: req.dir_flags,
            offset_bytes: req.offset_bytes,
            length_bytes: req.length_bytes,
            iova_base,
            pinned: false,
            child_count: 0,
        });

        req.out_desc_id = desc_id;
        req.out_active_descs = st.descs.len() as u32;
        req.out_iova_base = iova_base;
        Ok(())
    }

    fn handle_release_desc(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoBufferPoolAllocSliceWire,
    ) -> BsdResult<()> {
        if req.desc_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id_in)
            .ok_or(Errno::Enoent)?;

        if st.descs[idx].owner_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        if st.descs[idx].pinned || st.descs[idx].child_count > 0 {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Ebusy);
        }

        let removed = st.descs.remove(idx);
        if removed.parent_desc_id != 0 {
            if let Some(parent) = st
                .descs
                .iter_mut()
                .find(|d| d.desc_id == removed.parent_desc_id)
            {
                parent.child_count = parent.child_count.saturating_sub(1);
            }
        }

        req.out_desc_id = removed.desc_id;
        req.out_active_descs = st.descs.len() as u32;
        req.out_iova_base = removed.iova_base;
        Ok(())
    }

    fn handle_dma_prepare_pin(&self, req: &mut IoDmaCommandSegmentWire) -> BsdResult<()> {
        if req.desc_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id)
            .ok_or(Errno::Enoent)?;

        if !is_valid_dma_align_mask(req.align_mask) || req.max_seg_len < IOMPOOL_MIN_DMA_SEG_LEN {
            return Err(Errno::Einval);
        }

        let desc_iova = st.descs[idx].iova_base;
        let desc_len = st.descs[idx].length_bytes;
        if !is_iova_aligned(desc_iova, req.align_mask) {
            return Err(Errno::Einval);
        }

        st.descs[idx].pinned = true;
        st.dma_prepares = st.dma_prepares.saturating_add(1);
        let (seg0_len, seg_count) = compute_dma_segments(desc_len, req.max_seg_len);

        req.out_seg0_iova = desc_iova;
        req.out_seg0_len = seg0_len;
        req.out_segment_count = seg_count;
        req.out_pinned_descs = st.pinned_count() as u32;
        Ok(())
    }

    fn handle_dma_complete_unpin(&self, req: &mut IoDmaCommandSegmentWire) -> BsdResult<()> {
        if req.desc_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id)
            .ok_or(Errno::Enoent)?;

        if !st.descs[idx].pinned {
            return Err(Errno::Einval);
        }

        st.descs[idx].pinned = false;
        let desc_iova = st.descs[idx].iova_base;

        req.out_seg0_iova = desc_iova;
        req.out_seg0_len = 0;
        req.out_segment_count = 0;
        req.out_pinned_descs = st.pinned_count() as u32;
        Ok(())
    }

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
        if pid == 0 {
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
