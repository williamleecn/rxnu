#![forbid(unsafe_code)]

//! Stage M163 (`v31.3.0`) of Phase XXXIII — Darwin Mach `#551 mach_vm_deferred_reclamation`
//! Syscall-Free Shared Ring Batch Virtual Memory Reclamation Engine (`/dev/vmreclaim`):
//! - Per-PID Power-of-Two Shared Reclamation Ring Registry (`init_reclaim_ring_raw`, `8..=512` entries)
//! - Canonical Lower-Half User-VA (`< 0x0000_8000_0000_0000`) & Page-Alignment Region Sanitizer
//!   (`stage_reclaim_entry_raw`, rejecting kernel/non-canonical/unaligned/overflowing spans with `EINVAL`)
//! - Batch Ring Drain & Page Accounting Engine (`flush_reclaim_ring_raw`)
//! - Crash-Safe Process Exit Ring Reaping (`on_process_exit`) and `sysctl [1, 244]`
//!   (`kern.vm_deferred_reclaim_summary`).

#[path = "vm_deferred_reclaim_p64.rs"]
mod vm_deferred_reclaim_p64;
pub use vm_deferred_reclaim_p64::*;

pub use crate::vm_deferred_reclaim_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/vmreclaim` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VM_DEFERRED_RECLAIM: VmDeferredReclaimSubsystem =
    VmDeferredReclaimSubsystem::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StagedReclaimEntry {
    pub(super) region_va: u64,
    pub(super) region_bytes: u64,
    pub(super) behavior: u8,
}

pub(super) struct ReclaimRingState {
    pub(super) ring_id: u32,
    pub(super) ring_va: u64,
    pub(super) capacity: u32,
    pub(super) head_idx: u32,
    pub(super) entries: VecDeque<StagedReclaimEntry>,
}

pub(super) struct VmDeferredReclaimTable {
    next_ring_id: u32,
    pub(super) rings_by_pid: BTreeMap<u32, ReclaimRingState>,
}

impl VmDeferredReclaimTable {
    const fn new() -> Self {
        Self {
            next_ring_id: 1,
            rings_by_pid: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M163 (`v31.3.0`) Darwin Mach `#551 mach_vm_deferred_reclamation`
/// Syscall-Free Shared Ring Batch Virtual Memory Reclamation Engine (`/dev/vmreclaim`).

pub(super) struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

pub(super) struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    pub(super) fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    pub(super) fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct VmDeferredReclaimSubsystem {
    pub(super) table: ActiveTrackedRwLock<VmDeferredReclaimTable>,
    pub(super) rings_initialized: AtomicU64,
    pub(super) entries_staged: AtomicU64,
    pub(super) flushes_executed: AtomicU64,
    pub(super) pages_reclaimed: AtomicU64,
    pub(super) invalid_va_rejects: AtomicU64,
}

impl Default for VmDeferredReclaimSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl VmDeferredReclaimSubsystem {
    /// Const-constructible `VmDeferredReclaimSubsystem` with empty ring table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedRwLock::new(VmDeferredReclaimTable::new(), |tbl| tbl.rings_by_pid.len()),
            rings_initialized: AtomicU64::new(0),
            entries_staged: AtomicU64::new(0),
            flushes_executed: AtomicU64::new(0),
            pages_reclaimed: AtomicU64::new(0),
            invalid_va_rejects: AtomicU64::new(0),
        }
    }

    /// Initializes a per-PID shared deferred virtual memory reclamation ring:
    /// - Returns `Err(Errno::Einval)` if `pid == 0`, `ring_va == 0`, `(ring_va & 0xFFF) != 0`,
    ///   `ring_va >= VM_RECLAIM_MAX_USER_VA`, `capacity` is outside
    ///   `VM_RECLAIM_RING_MIN_ENTRIES..=VM_RECLAIM_RING_MAX_ENTRIES` (`8..=512`), or
    ///   `!capacity.is_power_of_two()`.
    /// - Returns `Err(Errno::Eexist)` if `pid` already owns an active reclamation ring.
    /// - Allocates monotonic `ring_id >= 1`, increments `rings_initialized`, and returns `Ok(ring_id)`.
    pub fn init_reclaim_ring_raw(&self, pid: u32, ring_va: u64, capacity: u32) -> BsdResult<u32> {
        if pid == 0
            || ring_va == 0
            || (ring_va & VM_RECLAIM_PAGE_OFFSET_MASK) != 0
            || ring_va >= VM_RECLAIM_MAX_USER_VA
            || !(VM_RECLAIM_RING_MIN_ENTRIES..=VM_RECLAIM_RING_MAX_ENTRIES).contains(&capacity)
            || !capacity.is_power_of_two()
        {
            return Err(Errno::Einval);
        }

        let ring_id = {
            let mut tbl = self.table.write();
            if tbl.rings_by_pid.contains_key(&pid) {
                return Err(Errno::Eexist);
            }
            if tbl.next_ring_id == 0 {
                tbl.next_ring_id = 1;
            }
            let id = tbl.next_ring_id;
            tbl.next_ring_id = tbl.next_ring_id.checked_add(1).ok_or(Errno::Enomem)?;
            tbl.rings_by_pid.insert(
                pid,
                ReclaimRingState {
                    ring_id: id,
                    ring_va,
                    capacity,
                    head_idx: 0,
                    entries: VecDeque::with_capacity(capacity as usize),
                },
            );
            id
        };

        self.rings_initialized.fetch_add(1, Ordering::Relaxed);
        Ok(ring_id)
    }

    /// Stages a deferred reclamation region `[region_va, region_va + region_bytes)` into `(pid, ring_id)`:
    /// - Returns `Err(Errno::Enoent)` if `(pid, ring_id)` does not match an active ring.
    /// - If `region_va == 0`, `(region_va & 0xFFF) != 0`, `region_bytes == 0`,
    ///   `(region_bytes & 0xFFF) != 0`, or `region_va + region_bytes` overflows / exceeds
    ///   `VM_RECLAIM_MAX_USER_VA`, increments `invalid_va_rejects` and returns `Err(Errno::Einval)`.
    /// - Rejects unknown `behavior` (`> VM_RECLAIM_BEHAVIOR_REUSABLE`) with `Err(Errno::Einval)`.
    /// - Returns `Err(Errno::Enospc)` if queued entries `>= capacity`.
    /// - Appends the entry, increments `entries_staged`, and returns the updated queued entry count.
    pub fn stage_reclaim_entry_raw(
        &self,
        pid: u32,
        ring_id: u32,
        region_va: u64,
        region_bytes: u64,
        behavior: u8,
    ) -> BsdResult<usize> {
        let mut tbl = self.table.write();
        if pid == 0 || ring_id == 0 {
            return Err(Errno::Enoent);
        }
        let Some(ring) = tbl.rings_by_pid.get_mut(&pid) else {
            return Err(Errno::Enoent);
        };
        if ring.ring_id != ring_id {
            return Err(Errno::Enoent);
        }

        if !is_valid_user_reclaim_range(region_va, region_bytes) {
            self.invalid_va_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }
        if behavior != VM_RECLAIM_BEHAVIOR_DEALLOCATE && behavior != VM_RECLAIM_BEHAVIOR_REUSABLE {
            return Err(Errno::Einval);
        }
        if ring.entries.len() >= ring.capacity as usize {
            return Err(Errno::Enospc);
        }

        ring.entries.push_back(StagedReclaimEntry {
            region_va,
            region_bytes,
            behavior,
        });
        let queued = ring.entries.len();
        drop(tbl);

        self.entries_staged.fetch_add(1, Ordering::Relaxed);
        Ok(queued)
    }

    /// Synchronously drains up to `max_entries` (`0` = drain all) from `(pid, ring_id)`:
    /// - Returns `Err(Errno::Enoent)` if `(pid, ring_id)` is unknown.
    /// - Sums `reclaimed_pages = region_bytes / 4096` across drained entries, advances `head_idx`,
    ///   increments `flushes_executed` and `pages_reclaimed`, and returns `Ok(reclaimed_pages)`.
    pub fn flush_reclaim_ring_raw(
        &self,
        pid: u32,
        ring_id: u32,
        max_entries: usize,
    ) -> BsdResult<u64> {
        let reclaimed_pages = {
            let mut tbl = self.table.write();
            if pid == 0 || ring_id == 0 {
                return Err(Errno::Enoent);
            }
            let Some(ring) = tbl.rings_by_pid.get_mut(&pid) else {
                return Err(Errno::Enoent);
            };
            if ring.ring_id != ring_id {
                return Err(Errno::Enoent);
            }

            let to_drain = if max_entries == 0 {
                ring.entries.len()
            } else {
                max_entries.min(ring.entries.len())
            };
            let cap_mask = ring.capacity.saturating_sub(1);
            let mut pages: u64 = 0;
            let mut drained = 0usize;
            while drained < to_drain {
                if let Some(entry) = ring.entries.pop_front() {
                    if is_valid_user_reclaim_range(entry.region_va, entry.region_bytes)
                        && (entry.behavior == VM_RECLAIM_BEHAVIOR_DEALLOCATE
                            || entry.behavior == VM_RECLAIM_BEHAVIOR_REUSABLE)
                    {
                        pages = pages.saturating_add(entry.region_bytes / VM_RECLAIM_PAGE_SIZE);
                    }
                    ring.head_idx = ring.head_idx.wrapping_add(1) & cap_mask;
                }
                drained += 1;
            }
            pages
        };

        self.flushes_executed.fetch_add(1, Ordering::Relaxed);
        if reclaimed_pages > 0 {
            self.pages_reclaimed
                .fetch_add(reclaimed_pages, Ordering::Relaxed);
        }
        Ok(reclaimed_pages)
    }
}
