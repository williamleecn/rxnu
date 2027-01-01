#![forbid(unsafe_code)]

//! Stage M138 (`v26.3.0`, Phase XXVIII) — Darwin `dyld` Cross-Process Image Load Notification
//! (`MIG 3434` `task_register_dyld_image_infos`, `Trap #90` `dyld_process_info_notify_get`),
//! Mach Named Memory Entries (`IKOT_NAMED_ENTRY` `MIG 4815` `mach_make_memory_entry_64` Zero-Copy
//! Cross-Task W^X Sharing), `MIG 4813` `mach_vm_region_recurse` (`vm_region_submap_info_64_t`),
//! and `sysctl kern.dyld_named_entry_summary` (`[1, 219]`) Subsystem.

#[path = "dyld_named_entry_ext.rs"]
mod dyld_named_entry_ext;

pub use crate::dyld_named_entry_consts::*;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Per-task registered `dyld_all_image_infos` descriptor (`MIG 3434`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DyldTaskInfoRecord {
    all_image_info_va: u64,
    all_image_info_size: u64,
    last_loaded_count: u32,
}

/// Active cross-process `Trap #90` `dyld` image-load notification port subscription.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DyldNotifyWatcherSlot {
    delivered_events: u64,
    last_loaded_count: u32,
}

/// Active `IKOT_NAMED_ENTRY` zero-copy shared memory handle (`MIG 4815`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct NamedMemoryEntryRecord {
    owner_pid: u32,
    size_bytes: u64,
    max_prot: i32,
    map_count: u64,
}

/// Per-PID mapped `IKOT_NAMED_ENTRY` virtual region (`MIG 4811` / `MIG 4813`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TaskNamedEntryMapping {
    entry_id: u32,
    address: u64,
    size: u64,
    protection: i32,
}

/// Lock-protected mutable tables for `DyldNamedEntrySubsystem`.
struct DyldNamedEntryInner {
    dyld_tasks: BTreeMap<u32, DyldTaskInfoRecord>,
    watchers_by_target: BTreeMap<u32, BTreeMap<(u32, u32), DyldNotifyWatcherSlot>>,
    entries: BTreeMap<u32, NamedMemoryEntryRecord>,
    pid_mappings: BTreeMap<u32, BTreeMap<u64, TaskNamedEntryMapping>>,
    next_entry_id: u32,
}

impl DyldNamedEntryInner {
    const fn new() -> Self {
        Self {
            dyld_tasks: BTreeMap::new(),
            watchers_by_target: BTreeMap::new(),
            entries: BTreeMap::new(),
            pid_mappings: BTreeMap::new(),
            next_entry_id: 1,
        }
    }
}

/// Kernel-wide Stage M138 (`v26.3.0`) Darwin `dyld` Cross-Process Image Load Notification,
/// `IKOT_NAMED_ENTRY` Zero-Copy W^X Shared Memory, & `mach_vm_region_recurse` Subsystem
/// (`sysctl [1, 219]` `kern.dyld_named_entry_summary`).
struct DyldNamedEntryLock {
    lock: IrqRwLock<DyldNamedEntryInner>,
    active_pid_items: AtomicUsize,
}

impl DyldNamedEntryLock {
    const fn new(inner: DyldNamedEntryInner) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, DyldNamedEntryInner> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> DyldNamedEntryWriteGuard<'_> {
        DyldNamedEntryWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct DyldNamedEntryWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, DyldNamedEntryInner>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for DyldNamedEntryWriteGuard<'_> {
    type Target = DyldNamedEntryInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for DyldNamedEntryWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for DyldNamedEntryWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &DyldNamedEntryInner = &guard;
            self.active_pid_items
                .store(inner.dyld_tasks.len() + inner.watchers_by_target.len() + inner.entries.len() + inner.pid_mappings.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct DyldNamedEntrySubsystem {
    inner: DyldNamedEntryLock,
    dyld_registrations: AtomicU64,
    dyld_notifications: AtomicU64,
    entries_created: AtomicU64,
    cross_maps: AtomicU64,
    wx_rejects: AtomicU64,
    recurse_queries: AtomicU64,
}

impl Default for DyldNamedEntrySubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DyldNamedEntrySubsystem {
    /// Creates an empty, const-initialized `DyldNamedEntrySubsystem`.
    pub const fn new() -> Self {
        Self {
            inner: DyldNamedEntryLock::new(DyldNamedEntryInner::new()),
            dyld_registrations: AtomicU64::new(0),
            dyld_notifications: AtomicU64::new(0),
            entries_created: AtomicU64::new(0),
            cross_maps: AtomicU64::new(0),
            wx_rejects: AtomicU64::new(0),
            recurse_queries: AtomicU64::new(0),
        }
    }

    /// Registers `pid`'s user-space `dyld_all_image_infos` region (`MIG 3434`
    /// `task_register_dyld_image_infos`), validating canonical user bounds
    /// (`0x1000 <= all_image_info_va < 0x0000_7FFF_FFFF_F000`) and byte size (`32..=65536`).
    pub fn register_dyld_image_infos_raw(
        &self,
        pid: u32,
        all_image_info_va: u64,
        all_image_info_size: u64,
    ) -> BsdResult<()> {
        if !(DYLD_IMAGE_INFOS_MIN_VA..DYLD_IMAGE_INFOS_MAX_VA_EXCL).contains(&all_image_info_va)
            || !(DYLD_IMAGE_INFOS_MIN_SIZE..=DYLD_IMAGE_INFOS_MAX_SIZE)
                .contains(&all_image_info_size)
        {
            return Err(Errno::Einval);
        }

        let mut guard = self.inner.write();
        let prev_loaded = guard
            .dyld_tasks
            .get(&pid)
            .map_or(0, |rec| rec.last_loaded_count);
        guard.dyld_tasks.insert(
            pid,
            DyldTaskInfoRecord {
                all_image_info_va,
                all_image_info_size,
                last_loaded_count: prev_loaded,
            },
        );
        drop(guard);

        self.dyld_registrations.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Subscribes `watcher_pid`'s Mach port `port_name` (`Trap #90`
    /// `dyld_process_info_notify_get`) to receive cross-process image-load notifications
    /// emitted by `target_pid` (`Einval` if `port_name == 0`).
    pub fn subscribe_dyld_notify_port_raw(
        &self,
        watcher_pid: u32,
        target_pid: u32,
        port_name: u32,
    ) -> BsdResult<()> {
        if port_name == 0 {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        guard
            .watchers_by_target
            .entry(target_pid)
            .or_default()
            .entry((watcher_pid, port_name))
            .or_insert(DyldNotifyWatcherSlot {
                delivered_events: 0,
                last_loaded_count: 0,
            });
        Ok(())
    }

    /// Fan-outs an image-load notification (`loaded_count` Mach-O images) from `target_pid`
    /// to all subscribed watcher ports, incrementing `dyld_notifications` by the delivered count.
    pub fn emit_dyld_image_load_notify_raw(&self, target_pid: u32, loaded_count: u32) -> usize {
        let mut guard = self.inner.write();
        if let Some(task_rec) = guard.dyld_tasks.get_mut(&target_pid) {
            task_rec.last_loaded_count = loaded_count;
        }
        let delivered = match guard.watchers_by_target.get_mut(&target_pid) {
            Some(subscribers) => {
                for slot in subscribers.values_mut() {
                    slot.delivered_events = slot.delivered_events.saturating_add(1);
                    slot.last_loaded_count = loaded_count;
                }
                subscribers.len()
            }
            None => 0,
        };
        drop(guard);

        if delivered > 0 {
            self.dyld_notifications
                .fetch_add(delivered as u64, Ordering::Relaxed);
        }
        delivered
    }

    /// Allocates a new `IKOT_NAMED_ENTRY` memory entry (`MIG 4815` `mach_make_memory_entry_64`),
    /// enforcing 4 KiB page alignment (`<= 64 MiB`), valid non-zero protection bits (`0x1..=0x7`),
    /// and the Framekernel W^X hardware invariant (`Err(Errno::Eacces)` if both `VM_PROT_WRITE`
    /// and `VM_PROT_EXECUTE` are requested).
    pub fn make_named_memory_entry_64_raw(
        &self,
        owner_pid: u32,
        size_bytes: u64,
        max_prot: i32,
    ) -> BsdResult<u32> {
        if size_bytes == 0
            || (size_bytes & NAMED_ENTRY_PAGE_MASK) != 0
            || size_bytes > NAMED_ENTRY_MAX_BYTES
        {
            return Err(Errno::Einval);
        }
        if max_prot == 0 || (max_prot & !VM_PROT_ALL) != 0 {
            return Err(Errno::Einval);
        }
        let wx_mask = VM_PROT_WRITE | VM_PROT_EXECUTE;
        if (max_prot & wx_mask) == wx_mask {
            self.wx_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eacces);
        }

        let mut guard = self.inner.write();
        let entry_id = guard.next_entry_id;
        guard.next_entry_id = entry_id.saturating_add(1);
        guard.entries.insert(
            entry_id,
            NamedMemoryEntryRecord {
                owner_pid,
                size_bytes,
                max_prot,
                map_count: 0,
            },
        );
        drop(guard);

        self.entries_created.fetch_add(1, Ordering::Relaxed);
        Ok(entry_id)
    }

    /// Maps an existing `IKOT_NAMED_ENTRY` (`entry_id`) zero-copy into `target_pid` (`MIG 4811`
    /// `mach_vm_map_kernel`) at deterministic canonical VA
    /// `0x0000_0003_0000_0000 + (entry_id as u64) * 0x0010_0000`, enforcing W^X (`Eacces` +
    /// `wx_rejects`) and `max_prot` capability bounds (`Eacces`).
    pub fn map_named_entry_into_pid_raw(
        &self,
        target_pid: u32,
        entry_id: u32,
        req_prot: i32,
    ) -> BsdResult<u64> {
        let wx_mask = VM_PROT_WRITE | VM_PROT_EXECUTE;
        if (req_prot & wx_mask) == wx_mask {
            self.wx_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eacces);
        }

        let mut guard = self.inner.write();
        let (size_bytes, max_prot) = {
            let entry = guard.entries.get(&entry_id).ok_or(Errno::Enoent)?;
            (entry.size_bytes, entry.max_prot)
        };
        if req_prot == 0 || (req_prot & !VM_PROT_ALL) != 0 {
            return Err(Errno::Einval);
        }
        if (req_prot & !max_prot) != 0 {
            return Err(Errno::Eacces);
        }

        if let Some(entry) = guard.entries.get_mut(&entry_id) {
            entry.map_count = entry.map_count.saturating_add(1);
        }

        let mapped_va = NAMED_ENTRY_MAP_BASE_VA
            .saturating_add((entry_id as u64).saturating_mul(NAMED_ENTRY_MAP_STRIDE));
        guard
            .pid_mappings
            .entry(target_pid)
            .or_default()
            .insert(
                mapped_va,
                TaskNamedEntryMapping {
                    entry_id,
                    address: mapped_va,
                    size: size_bytes,
                    protection: req_prot,
                },
            );
        drop(guard);

        self.cross_maps.fetch_add(1, Ordering::Relaxed);
        Ok(mapped_va)
    }

    /// Queries `pid`'s virtual address space starting at `probe_va` via `MIG 4813`
    /// (`mach_vm_region_recurse`), returning the first mapped `IKOT_NAMED_ENTRY` region covering or
    /// above `probe_va`, or a default user submap summary (`nesting_depth = depth.min(1)`).
    pub fn query_vm_region_recurse_raw(
        &self,
        pid: u32,
        probe_va: u64,
        depth: u32,
    ) -> BsdResult<VmSubmapInfo64Tuple> {
        if probe_va >= USER_CANONICAL_VA_LIMIT {
            return Err(Errno::Einval);
        }

        let guard = self.inner.read();
        let found = guard.pid_mappings.get(&pid).and_then(|mappings| {
            mappings
                .values()
                .find(|m| m.address >= probe_va || m.address.saturating_add(m.size) > probe_va)
                .copied()
        });
        drop(guard);

        self.recurse_queries.fetch_add(1, Ordering::Relaxed);

        let clamped_depth = depth.min(1);
        match found {
            Some(m) => Ok(VmSubmapInfo64Tuple::new(
                m.address,
                m.size,
                m.protection,
                SM_SHARED,
                clamped_depth,
            )),
            None => {
                let default_va = (probe_va & !NAMED_ENTRY_PAGE_MASK).max(DYLD_IMAGE_INFOS_MIN_VA);
                Ok(VmSubmapInfo64Tuple::new(
                    default_va,
                    0x1000,
                    VM_PROT_READ,
                    SM_PRIVATE,
                    clamped_depth,
                ))
            }
        }
    }

    /// Releases an active `IKOT_NAMED_ENTRY` handle (`entry_id`), returning `Err(Errno::Enoent)`
    /// if `entry_id` is not present.
    pub fn release_named_entry_raw(&self, entry_id: u32) -> BsdResult<()> {
        let mut guard = self.inner.write();
        if guard.entries.remove(&entry_id).is_none() {
            return Err(Errno::Enoent);
        }
        for mappings in guard.pid_mappings.values_mut() {
            mappings.retain(|_, m| m.entry_id != entry_id);
        }
        guard.pid_mappings.retain(|_, mappings| !mappings.is_empty());
        Ok(())
    }

    /// Returns `(all_image_info_va, all_image_info_size, last_loaded_count)` registered for `pid`.
    #[inline]
    pub fn inspect_dyld_image_infos(&self, pid: u32) -> Option<(u64, u64, u32)> {
        self.inner.read().dyld_tasks.get(&pid).map(|rec| {
            (
                rec.all_image_info_va,
                rec.all_image_info_size,
                rec.last_loaded_count,
            )
        })
    }

    /// Returns `(delivered_events, last_loaded_count)` for a subscribed `(watcher_pid, port_name)`
    /// watching `target_pid`.
    #[inline]
    pub fn inspect_watcher_delivery(
        &self,
        target_pid: u32,
        watcher_pid: u32,
        port_name: u32,
    ) -> Option<(u64, u32)> {
        self.inner
            .read()
            .watchers_by_target
            .get(&target_pid)
            .and_then(|m| m.get(&(watcher_pid, port_name)))
            .map(|slot| (slot.delivered_events, slot.last_loaded_count))
    }

    /// Returns `(owner_pid, size_bytes, max_prot, map_count)` for an active `entry_id`.
    #[inline]
    pub fn inspect_named_entry(&self, entry_id: u32) -> Option<(u32, u64, i32, u64)> {
        self.inner.read().entries.get(&entry_id).map(|e| {
            (e.owner_pid, e.size_bytes, e.max_prot, e.map_count)
        })
    }
}
