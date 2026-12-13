#![forbid(unsafe_code)]

//! Stage M126 (`v24.1.0`, Phase XXVI) — Darwin IOKit `IOUserClient` External Selector Extensions
//! (`MIG 2862..2875`) & `IOSurfaceRootUserClient` Shared Surface Lock / Seed / Purgeable Aperture
//! Engine + `/dev/iosurface` Character Device `ioctl` Bridge + `sysctl kern.iosurface_mig_summary`
//! (`[1, 207]`).

pub use crate::iosurface_mig_consts::*;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

struct SurfaceRecord {
    desc: IoSurfaceDescriptor,
    attached_pids: BTreeSet<u32>,
}

struct IosurfaceTable {
    surfaces: BTreeMap<u32, SurfaceRecord>,
    next_surface_id: u32,
}

impl IosurfaceTable {
    const fn new() -> Self {
        Self {
            surfaces: BTreeMap::new(),
            next_surface_id: 1,
        }
    }

    fn alloc_surface_id(&mut self) -> BsdResult<u32> {
        let start = self.next_surface_id.max(1);
        let mut candidate = start;
        loop {
            if !self.surfaces.contains_key(&candidate) {
                self.next_surface_id = if candidate == u32::MAX {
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
}

/// Kernel-wide Darwin IOKit `IOUserClient` (`MIG 2862..2875`) & `IOSurfaceRootUserClient`
/// Shared Surface Lock / Mutation `seed` / 4-State Purgeable Aperture Engine backed by an
/// `IrqRwLock` surface registry and atomic `sysctl [1, 207]` telemetry counters.
pub struct IosurfaceMigSubsystem {
    table: IrqRwLock<IosurfaceTable>,
    create_ops: AtomicU64,
    lookup_ops: AtomicU64,
    lock_ops: AtomicU64,
    unlock_ops: AtomicU64,
    purgeable_ops: AtomicU64,
    aperture_maps: AtomicU64,
    release_ops: AtomicU64,
}

impl Default for IosurfaceMigSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl IosurfaceMigSubsystem {
    /// Const-constructible `IosurfaceMigSubsystem` with zero boot-time heap allocation.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(IosurfaceTable::new()),
            create_ops: AtomicU64::new(0),
            lookup_ops: AtomicU64::new(0),
            lock_ops: AtomicU64::new(0),
            unlock_ops: AtomicU64::new(0),
            purgeable_ops: AtomicU64::new(0),
            aperture_maps: AtomicU64::new(0),
            release_ops: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `msgh_id` falls within the `IOUserClient` `MIG 2862..=2875` range.
    #[inline]
    pub const fn is_io_connect_mig_routine(msgh_id: u32) -> bool {
        msgh_id >= MIG_IO_CONNECT_MAP_MEMORY && msgh_id <= MIG_IO_CONNECT_ADD_CLIENT
    }

    /// Read-only snapshot of `surface_id` without modifying `ref_count` or operation counters.
    pub fn inspect_surface(&self, surface_id: u32) -> Option<IoSurfaceDescriptor> {
        self.table
            .read()
            .surfaces
            .get(&surface_id)
            .map(|rec| rec.desc.clone())
    }

    /// Creates a shared `IOSurface` (`IOSURFACE_SEL_CREATE = 0`), validating dimensions
    /// (`1..=MAX_IOSURFACE_DIM`) and `bytes_per_elem in [1, 2, 4, 8, 16]` (`Einval`), enforcing
    /// `MAX_IOSURFACES` (`Enomem`), aligning `bytes_per_row` to `64` bytes and `alloc_bytes` to
    /// `4096` bytes, initializing `surface_id >= 1`, `seed = 1`, `ref_count = 1`, and
    /// `purgeable_state = 0` (`NONVOLATILE`), and incrementing `create_ops`.
    pub fn create_surface_raw(
        &self,
        pid: u32,
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
    ) -> BsdResult<IoSurfaceDescriptor> {
        if width == 0
            || width > MAX_IOSURFACE_DIM
            || height == 0
            || height > MAX_IOSURFACE_DIM
            || !matches!(bytes_per_elem, 1 | 2 | 4 | 8 | 16)
        {
            return Err(Errno::Einval);
        }

        let raw_bpr = (width as usize)
            .checked_mul(bytes_per_elem as usize)
            .ok_or(Errno::Einval)?;
        let aligned_bpr = raw_bpr
            .checked_add(IOSURFACE_ROW_ALIGN_BYTES - 1)
            .ok_or(Errno::Einval)?
            & !(IOSURFACE_ROW_ALIGN_BYTES - 1);
        let bytes_per_row = u32::try_from(aligned_bpr).map_err(|_| Errno::Einval)?;

        let raw_bytes = aligned_bpr
            .checked_mul(height as usize)
            .ok_or(Errno::Einval)?;
        let alloc_bytes = raw_bytes
            .checked_add(IOSURFACE_PAGE_ALIGN_BYTES - 1)
            .ok_or(Errno::Einval)?
            & !(IOSURFACE_PAGE_ALIGN_BYTES - 1);

        let desc = {
            let mut tbl = self.table.write();
            if tbl.surfaces.len() >= MAX_IOSURFACES {
                return Err(Errno::Enomem);
            }
            let surface_id = tbl.alloc_surface_id()?;
            let desc = IoSurfaceDescriptor {
                surface_id,
                owner_pid: pid,
                width,
                height,
                bytes_per_row,
                alloc_bytes,
                pixel_format,
                seed: 1,
                lock_count: 0,
                write_locked: false,
                purgeable_state: IOSURFACE_PURGEABLE_NONVOLATILE,
                ref_count: 1,
            };
            let mut attached_pids = BTreeSet::new();
            attached_pids.insert(pid);
            tbl.surfaces.insert(
                surface_id,
                SurfaceRecord {
                    desc: desc.clone(),
                    attached_pids,
                },
            );
            desc
        };

        self.create_ops.fetch_add(1, Ordering::Relaxed);
        Ok(desc)
    }

    /// Looks up `surface_id` for `pid` (`IOSURFACE_SEL_LOOKUP = 4`), attaching `pid` as a shared
    /// consumer (`ref_count += 1` if `pid` was not yet attached, `Enoent` if missing) and
    /// incrementing `lookup_ops`.
    pub fn lookup_surface_for_pid_raw(
        &self,
        pid: u32,
        surface_id: u32,
    ) -> BsdResult<IoSurfaceDescriptor> {
        let desc = {
            let mut tbl = self.table.write();
            let rec = tbl.surfaces.get_mut(&surface_id).ok_or(Errno::Enoent)?;
            if rec.attached_pids.insert(pid) {
                rec.desc.ref_count = rec.desc.ref_count.saturating_add(1);
            }
            rec.desc.clone()
        };
        self.lookup_ops.fetch_add(1, Ordering::Relaxed);
        Ok(desc)
    }

    /// Locks `surface_id` (`IOSURFACE_SEL_LOCK = 2`), validating `(options & !0x3) == 0` (`Einval`),
    /// rejecting a write lock when already `write_locked` (`Ebusy`), incrementing `lock_count`
    /// (setting `write_locked = true` when `(options & IOSURFACE_LOCK_READ_ONLY) == 0`),
    /// incrementing `lock_ops`, and returning `Ok(current_seed)`.
    pub fn lock_surface_raw(&self, surface_id: u32, options: u32) -> BsdResult<u32> {
        if (options & !IOSURFACE_LOCK_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let is_read_only = (options & IOSURFACE_LOCK_READ_ONLY) != 0;
        let current_seed = {
            let mut tbl = self.table.write();
            let rec = tbl.surfaces.get_mut(&surface_id).ok_or(Errno::Enoent)?;
            if !is_read_only && rec.desc.write_locked {
                return Err(Errno::Ebusy);
            }
            rec.desc.lock_count = rec.desc.lock_count.checked_add(1).ok_or(Errno::Eoverflow)?;
            if !is_read_only {
                rec.desc.write_locked = true;
            }
            rec.desc.seed
        };
        self.lock_ops.fetch_add(1, Ordering::Relaxed);
        Ok(current_seed)
    }

    /// Unlocks `surface_id` (`IOSURFACE_SEL_UNLOCK = 3`), rejecting unlock when `lock_count == 0`
    /// (`Einval`), decrementing `lock_count`, clearing `write_locked` and incrementing `seed` by
    /// `1` on write unlock (`(options & IOSURFACE_LOCK_READ_ONLY) == 0`), incrementing
    /// `unlock_ops`, and returning `Ok(new_seed)`.
    pub fn unlock_surface_raw(&self, surface_id: u32, options: u32) -> BsdResult<u32> {
        if (options & !IOSURFACE_LOCK_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let is_read_only = (options & IOSURFACE_LOCK_READ_ONLY) != 0;
        let new_seed = {
            let mut tbl = self.table.write();
            let rec = tbl.surfaces.get_mut(&surface_id).ok_or(Errno::Enoent)?;
            if rec.desc.lock_count == 0 {
                return Err(Errno::Einval);
            }
            rec.desc.lock_count -= 1;
            if !is_read_only {
                rec.desc.write_locked = false;
                rec.desc.seed = rec.desc.seed.wrapping_add(1);
            }
            rec.desc.seed
        };
        self.unlock_ops.fetch_add(1, Ordering::Relaxed);
        Ok(new_seed)
    }

    /// Transitions `surface_id` across the XNU 4-state purgeable state machine
    /// (`IOSURFACE_SEL_SET_PURGEABLE = 11`: `NONVOLATILE=0, VOLATILE=1, EMPTY=2, DENY=3`),
    /// enforcing the one-way `DENY` lock (`Einval`) and `EMPTY -> NONVOLATILE` returning previous
    /// `EMPTY`, incrementing `purgeable_ops`, and returning `Ok(old_state)`.
    pub fn set_surface_purgeable_raw(&self, surface_id: u32, new_state: i32) -> BsdResult<i32> {
        if !(IOSURFACE_PURGEABLE_NONVOLATILE..=IOSURFACE_PURGEABLE_DENY).contains(&new_state) {
            return Err(Errno::Einval);
        }
        let old_state = {
            let mut tbl = self.table.write();
            let rec = tbl.surfaces.get_mut(&surface_id).ok_or(Errno::Enoent)?;
            let old = rec.desc.purgeable_state;
            if old == IOSURFACE_PURGEABLE_DENY && new_state != IOSURFACE_PURGEABLE_DENY {
                return Err(Errno::Einval);
            }
            rec.desc.purgeable_state =
                if old == IOSURFACE_PURGEABLE_EMPTY && new_state == IOSURFACE_PURGEABLE_VOLATILE {
                    IOSURFACE_PURGEABLE_EMPTY
                } else {
                    new_state
                };
            old
        };
        self.purgeable_ops.fetch_add(1, Ordering::Relaxed);
        Ok(old_state)
    }

    /// Enforces RXNU Framekernel W^X protection on `MIG 2862 io_connect_map_memory` shared
    /// surface aperture mappings (`PROT_EXEC = 0x04` -> `Err(Errno::Eacces)`), incrementing
    /// `aperture_maps` on permitted read / read-write mappings.
    pub fn map_aperture_wx_check_raw(&self, prot_mask: u32) -> BsdResult<()> {
        if (prot_mask & IOSURFACE_APERTURE_PROT_EXEC) != 0 {
            return Err(Errno::Eacces);
        }
        self.aperture_maps.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Releases `pid`'s reference on `surface_id` (`IOSURFACE_SEL_RELEASE = 1`), decrementing
    /// `ref_count`, removing the surface when `ref_count == 0`, incrementing `release_ops`, and
    /// returning `Ok(true)` if the surface was destroyed (`Ok(false)` if references remain).
    pub fn release_surface_raw(&self, pid: u32, surface_id: u32) -> BsdResult<bool> {
        let removed = {
            let mut tbl = self.table.write();
            let rec = tbl.surfaces.get_mut(&surface_id).ok_or(Errno::Enoent)?;
            if !rec.attached_pids.remove(&pid) {
                return Err(Errno::Eperm);
            }
            rec.desc.ref_count = rec.desc.ref_count.saturating_sub(1);
            let destroy = rec.desc.ref_count == 0;
            if destroy {
                tbl.surfaces.remove(&surface_id);
            }
            destroy
        };
        self.release_ops.fetch_add(1, Ordering::Relaxed);
        Ok(removed)
    }

    /// Character device `ioctl` entry point for `/dev/iosurface`:
    /// - `IOSURF_IOC_CREATE` (`0xC018_5301`, `24B` `IosurfCreateWire`)
    /// - `IOSURF_IOC_LOCK_UNLOCK` (`0xC010_5302`, `16B` `IosurfLockWire`)
    /// - `IOSURF_IOC_SET_PURGEABLE` (`0xC00C_5303`, `12B` `IosurfPurgeableWire`)
    /// - `IOSURF_IOC_RELEASE` (`0x8004_5304`, `4B` `surface_id: u32`)
    pub fn ioctl_dev_iosurface(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            IOSURF_IOC_CREATE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IOSURF_CREATE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = IosurfCreateWire::decode(&raw).ok_or(Errno::Einval)?;
                let desc = self.create_surface_raw(
                    proc.pid,
                    wire.width,
                    wire.height,
                    wire.bytes_per_elem,
                    wire.pixel_format,
                )?;
                wire.out_surface_id = desc.surface_id;
                wire.out_alloc_pages = (desc.alloc_bytes / IOSURFACE_PAGE_ALIGN_BYTES) as u32;
                let out = wire.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            IOSURF_IOC_LOCK_UNLOCK => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IOSURF_LOCK_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = IosurfLockWire::decode(&raw).ok_or(Errno::Einval)?;
                let seed = match wire.is_unlock {
                    0 => self.lock_surface_raw(wire.surface_id, wire.options)?,
                    1 => self.unlock_surface_raw(wire.surface_id, wire.options)?,
                    _ => return Err(Errno::Einval),
                };
                wire.out_seed = seed;
                let out = wire.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            IOSURF_IOC_SET_PURGEABLE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IOSURF_PURGEABLE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = IosurfPurgeableWire::decode(&raw).ok_or(Errno::Einval)?;
                wire.out_old_state =
                    self.set_surface_purgeable_raw(wire.surface_id, wire.new_state)?;
                let out = wire.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            IOSURF_IOC_RELEASE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IOSURF_RELEASE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let surface_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let _ = self.release_surface_raw(proc.pid, surface_id)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Detaches exiting process `pid` from all shared `IOSurface` allocations, destroying any
    /// surface whose `ref_count` drops to `0`.
    pub fn on_process_exit(&self, pid: u32) {
        let mut tbl = self.table.write();
        let mut to_remove = Vec::new();
        for (&surface_id, rec) in tbl.surfaces.iter_mut() {
            if rec.attached_pids.remove(&pid) {
                rec.desc.ref_count = rec.desc.ref_count.saturating_sub(1);
                if rec.desc.ref_count == 0 {
                    to_remove.push(surface_id);
                }
            }
        }
        for surface_id in to_remove {
            tbl.surfaces.remove(&surface_id);
        }
    }

    #[inline]
    pub fn active_surfaces_count(&self) -> usize {
        self.table.read().surfaces.len()
    }

    #[inline]
    pub fn create_ops_count(&self) -> u64 {
        self.create_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn lookup_ops_count(&self) -> u64 {
        self.lookup_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn lock_ops_count(&self) -> u64 {
        self.lock_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unlock_ops_count(&self) -> u64 {
        self.unlock_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn purgeable_ops_count(&self) -> u64 {
        self.purgeable_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn aperture_maps_count(&self) -> u64 {
        self.aperture_maps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn release_ops_count(&self) -> u64 {
        self.release_ops.load(Ordering::Relaxed)
    }

    /// Formats the `sysctl kern.iosurface_mig_summary` (`[1, 207]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_surfaces={} create_ops={} lookup_ops={} lock_ops={} unlock_ops={} purgeable_ops={} aperture_maps={}",
            self.active_surfaces_count(),
            self.create_ops_count(),
            self.lookup_ops_count(),
            self.lock_ops_count(),
            self.unlock_ops_count(),
            self.purgeable_ops_count(),
            self.aperture_maps_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU `Phase20Hub..Phase26Hub` conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
