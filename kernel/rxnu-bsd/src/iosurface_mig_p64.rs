#![forbid(unsafe_code)]

//! `/dev/iosurface` character-device `ioctl` bridge, process-exit surface reaping,
//! and `sysctl [1, 207]` telemetry counters for `IosurfaceMigSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

impl IosurfaceMigSubsystem {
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
        if self.table.active() == 0 {
            return;
        }
        let has_any = self
            .table
            .read()
            .surfaces
            .values()
            .any(|rec| rec.attached_pids.contains(&pid));
        if !has_any {
            return;
        }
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
        self.table.active()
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
