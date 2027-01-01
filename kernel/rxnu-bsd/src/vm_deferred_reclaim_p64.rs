#![forbid(unsafe_code)]

//! Stage M163 (`v31.3.0` / `M320`) — `/dev/vmreclaim` Snapshots, Character Device `ioctl` / `read_at`
//! / `poll_readiness` Dispatch, Crash-Safe Exit Reaping, & `sysctl [1, 244]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::VmDeferredReclaimSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vm_deferred_reclaim_consts::*;

/// Read-only snapshot of a staged deferred virtual memory reclamation entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmReclaimEntrySnapshot {
    pub region_va: u64,
    pub region_bytes: u64,
    pub behavior: u8,
}

/// Read-only snapshot of an active per-PID deferred reclamation ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmReclaimRingSnapshot {
    pub pid: u32,
    pub ring_id: u32,
    pub ring_va: u64,
    pub capacity: u32,
    pub head_idx: u32,
    pub queued_entries: usize,
}

impl VmDeferredReclaimSubsystem {
    /// Returns a snapshot of the active ring owned by `pid`, if any.
    pub fn ring_snapshot(&self, pid: u32) -> Option<VmReclaimRingSnapshot> {
        if pid == 0 {
            return None;
        }
        let tbl = self.table.read();
        tbl.rings_by_pid.get(&pid).map(|r| VmReclaimRingSnapshot {
            pid,
            ring_id: r.ring_id,
            ring_va: r.ring_va,
            capacity: r.capacity,
            head_idx: r.head_idx,
            queued_entries: r.entries.len(),
        })
    }

    /// Returns snapshots of all currently staged entries in `(pid, ring_id)`.
    pub fn snapshot_ring_entries(
        &self,
        pid: u32,
        ring_id: u32,
    ) -> BsdResult<Vec<VmReclaimEntrySnapshot>> {
        if pid == 0 || ring_id == 0 {
            return Err(Errno::Enoent);
        }
        let tbl = self.table.read();
        let Some(ring) = tbl.rings_by_pid.get(&pid) else {
            return Err(Errno::Enoent);
        };
        if ring.ring_id != ring_id {
            return Err(Errno::Enoent);
        }
        Ok(ring
            .entries
            .iter()
            .map(|e| VmReclaimEntrySnapshot {
                region_va: e.region_va,
                region_bytes: e.region_bytes,
                behavior: e.behavior,
            })
            .collect())
    }

    /// Serves a newline-terminated human-readable `/dev/vmreclaim` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/vmreclaim`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/vmreclaim` character device `ioctl` commands:
    /// - `VMRECLAIM_IOC_INIT_RING` (`0xC018_5601`): initializes a per-PID deferred reclaim ring.
    /// - `VMRECLAIM_IOC_ENQUEUE_FLUSH` (`0xC020_5602`): stages an entry (`op == 1`) or drains/flushes
    ///   staged entries in batch (`op == 2`), writing back `out_reclaimed_pages`.
    pub fn ioctl_dev_vmreclaim(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            VMRECLAIM_IOC_INIT_RING => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, VM_RECLAIM_RING_INIT_WIRE_LEN)?;
                let mut req = VmReclaimRingInitWire::decode(&raw).ok_or(Errno::Einval)?;
                if req.max_capacity != 0 && req.max_capacity < req.capacity {
                    return Err(Errno::Einval);
                }
                let ring_id = self.init_reclaim_ring_raw(proc.pid, req.ring_va, req.capacity)?;
                req.out_ring_id = ring_id;
                req.out_head_idx = 0;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            VMRECLAIM_IOC_ENQUEUE_FLUSH => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN)?;
                let mut req = VmReclaimEntryFlushWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    VM_RECLAIM_OP_ENQUEUE_ENTRY => {
                        if req.behavior > (u8::MAX as u32) {
                            return Err(Errno::Einval);
                        }
                        self.stage_reclaim_entry_raw(
                            proc.pid,
                            req.ring_id,
                            req.region_va,
                            req.region_bytes,
                            req.behavior as u8,
                        )?;
                        req.out_reclaimed_pages = 0;
                    }
                    VM_RECLAIM_OP_FLUSH_DRAIN => {
                        let max_entries = if req.region_va == 0 && req.region_bytes > 0 {
                            req.region_bytes.min(usize::MAX as u64) as usize
                        } else {
                            0
                        };
                        let reclaimed =
                            self.flush_reclaim_ring_raw(proc.pid, req.ring_id, max_entries)?;
                        req.out_reclaimed_pages = reclaimed.min(u32::MAX as u64) as u32;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit cleanup: reaps any active deferred reclamation ring owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().rings_by_pid.contains_key(&pid) {
            return;
        }
        self.table.write().rings_by_pid.remove(&pid);
    }

    #[inline]
    pub fn active_rings_count(&self) -> usize {
        self.table.read().rings_by_pid.len()
    }

    #[inline]
    pub fn rings_initialized_count(&self) -> u64 {
        self.rings_initialized.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn entries_staged_count(&self) -> u64 {
        self.entries_staged.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn flushes_executed_count(&self) -> u64 {
        self.flushes_executed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pages_reclaimed_count(&self) -> u64 {
        self.pages_reclaimed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn invalid_va_rejects_count(&self) -> u64 {
        self.invalid_va_rejects.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.vm_deferred_reclaim_summary` (`[1, 244]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_rings={} rings_init={} staged={} pages_reclaimed={} va_rejects={}",
            self.active_rings_count(),
            self.rings_initialized_count(),
            self.entries_staged_count(),
            self.pages_reclaimed_count(),
            self.invalid_va_rejects_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase33Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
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
