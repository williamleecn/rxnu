#![forbid(unsafe_code)]

//! Stage M126 (`v24.1.0`, Phase XXVI) — Darwin IOKit `IOUserClient` External Selector Extensions
//! (`xnu/iokit/IOKit/iokitmig.defs` `MIG 2862..2875`), `IOSurfaceRootUserClient` External Method
//! Selectors (`IOSURFACE_SEL_*`), Shared Surface Lock / Seed / 4-State Purgeable Constants,
//! `/dev/iosurface` `ioctl` Bridge Wire Codecs (`0xC018_5301`..`0x8004_5304`), and
//! `sysctl kern.iosurface_mig_summary` (`[1, 207]`) OID Definitions.

/// VFS character device path for the `IOSurfaceRootUserClient` BSD `ioctl` bridge `/dev/iosurface`.
pub const DEV_IOSURFACE_PATH: &str = "/dev/iosurface";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iosurface_mig_summary` (`[1, 207]`).
pub const KERN_IOSURFACE_MIG_SUMMARY_OID: i32 = 207;

/// Alias for `KERN_IOSURFACE_MIG_SUMMARY_OID` (`207`) matching BSD `CTL_KERN_*` conventions.
pub const CTL_KERN_IOSURFACE_MIG_SUMMARY: i32 = KERN_IOSURFACE_MIG_SUMMARY_OID;

// --- Authentic XNU `iokit/IOKit/iokitmig.defs` (`device.defs`) `IOUserClient` MIG IDs (`2862..=2875`) ---

/// `MIG 2862`: `io_connect_map_memory_into_task` / `io_connect_map_memory`.
pub const MIG_IO_CONNECT_MAP_MEMORY: u32 = 2862;
/// `MIG 2863`: `io_connect_unmap_memory_from_task` / `io_connect_unmap_memory`.
pub const MIG_IO_CONNECT_UNMAP_MEMORY: u32 = 2863;
/// `MIG 2864`: `io_connect_set_notification_port`.
pub const MIG_IO_CONNECT_SET_NOTIFICATION_PORT: u32 = 2864;
/// `MIG 2865`: `io_connect_method` (`IOConnectCallMethod` external selector dispatch).
pub const MIG_IO_CONNECT_METHOD: u32 = 2865;
/// `MIG 2866`: `io_connect_async_method` (`IOConnectCallAsyncMethod`).
pub const MIG_IO_CONNECT_ASYNC_METHOD: u32 = 2866;
/// `MIG 2867`: `io_connect_trap0`.
pub const MIG_IO_CONNECT_TRAP0: u32 = 2867;
/// `MIG 2868`: `io_connect_trap1`.
pub const MIG_IO_CONNECT_TRAP1: u32 = 2868;
/// `MIG 2869`: `io_connect_trap2`.
pub const MIG_IO_CONNECT_TRAP2: u32 = 2869;
/// `MIG 2870`: `io_connect_trap3`.
pub const MIG_IO_CONNECT_TRAP3: u32 = 2870;
/// `MIG 2871`: `io_connect_trap4`.
pub const MIG_IO_CONNECT_TRAP4: u32 = 2871;
/// `MIG 2872`: `io_connect_method_var_output`.
pub const MIG_IO_CONNECT_METHOD_VAR_OUTPUT: u32 = 2872;
/// `MIG 2873`: `io_connect_get_service`.
pub const MIG_IO_CONNECT_GET_SERVICE: u32 = 2873;
/// `MIG 2874`: `io_connect_set_properties` (`IOConnectSetCFProperties`).
pub const MIG_IO_CONNECT_SET_PROPERTIES: u32 = 2874;
/// `MIG 2875`: `io_connect_add_client` (`IOConnectAddClient`).
pub const MIG_IO_CONNECT_ADD_CLIENT: u32 = 2875;

// --- Authentic Apple `IOSurfaceRootUserClient` External Method Selectors (`MIG 2865`) ---

/// `IOSurfaceRootUserClient` selector `0`: `s_create_surface`.
pub const IOSURFACE_SEL_CREATE: u32 = 0;
/// `IOSurfaceRootUserClient` selector `1`: `s_release_surface`.
pub const IOSURFACE_SEL_RELEASE: u32 = 1;
/// `IOSurfaceRootUserClient` selector `2`: `s_lock_surface`.
pub const IOSURFACE_SEL_LOCK: u32 = 2;
/// `IOSurfaceRootUserClient` selector `3`: `s_unlock_surface`.
pub const IOSURFACE_SEL_UNLOCK: u32 = 3;
/// `IOSurfaceRootUserClient` selector `4`: `s_lookup_surface`.
pub const IOSURFACE_SEL_LOOKUP: u32 = 4;
/// `IOSurfaceRootUserClient` selector `11`: `s_set_purgeable`.
pub const IOSURFACE_SEL_SET_PURGEABLE: u32 = 11;

// --- `IOSurfaceLockOptions`, Purgeable 4-State Machine, Pixel Format & Aperture Bounds ---

/// Read-only surface lock (`kIOSurfaceLockReadOnly = 0x0000_0001`); unlock does not increment `seed`.
pub const IOSURFACE_LOCK_READ_ONLY: u32 = 0x0000_0001;
/// Suppress GPU/accelerator synchronization on lock/unlock (`kIOSurfaceLockAvoidSync = 0x0000_0002`).
pub const IOSURFACE_LOCK_AVOID_SYNC: u32 = 0x0000_0002;
/// Bitmask of valid `IOSurfaceLock` / `IOSurfaceUnlock` option flags (`0x0000_0003`).
pub const IOSURFACE_LOCK_VALID_MASK: u32 = IOSURFACE_LOCK_READ_ONLY | IOSURFACE_LOCK_AVOID_SYNC;

/// `kIOSurfacePurgeableNonVolatile` (`0`): backing pages wired against memory-pressure reclamation.
pub const IOSURFACE_PURGEABLE_NONVOLATILE: i32 = 0;
/// `kIOSurfacePurgeableVolatile` (`1`): backing pages eligible for kernel purge without writeback.
pub const IOSURFACE_PURGEABLE_VOLATILE: i32 = 1;
/// `kIOSurfacePurgeableEmpty` (`2`): backing pages were discarded; contents must be regenerated.
pub const IOSURFACE_PURGEABLE_EMPTY: i32 = 2;
/// `kIOSurfacePurgeableKeepCurrent` / XNU `VM_PURGABLE_DENY` (`3`): permanent one-way purgeable lock.
pub const IOSURFACE_PURGEABLE_DENY: i32 = 3;

/// FourCC pixel format `'BGRA'` (`kCVPixelFormatType_32BGRA = 0x4247_5241`).
pub const IOSURFACE_PIXEL_BGRA8888: u32 = 0x4247_5241;
/// Maximum supported `IOSurface` width or height in pixels (`16384`).
pub const MAX_IOSURFACE_DIM: u32 = 16384;
/// Maximum concurrently active shared `IOSurface` allocations system-wide (`256`).
pub const MAX_IOSURFACES: usize = 256;

/// Hardware cache-line pitch alignment for `bytes_per_row` (`64` bytes).
pub const IOSURFACE_ROW_ALIGN_BYTES: usize = 64;
/// Canonical 4 KiB page alignment for `alloc_bytes` (`4096` bytes).
pub const IOSURFACE_PAGE_ALIGN_BYTES: usize = 4096;

/// `PROT_READ` (`0x01`) aperture mapping protection bit for `MIG 2862 io_connect_map_memory`.
pub const IOSURFACE_APERTURE_PROT_READ: u32 = 0x01;
/// `PROT_WRITE` (`0x02`) aperture mapping protection bit for `MIG 2862 io_connect_map_memory`.
pub const IOSURFACE_APERTURE_PROT_WRITE: u32 = 0x02;
/// `PROT_EXEC` (`0x04`) forbidden by RXNU Framekernel W^X on `MIG 2862` (`Err(Errno::Eacces)`).
pub const IOSURFACE_APERTURE_PROT_EXEC: u32 = 0x04;

// --- `/dev/iosurface` BSD `ioctl` Bridge Commands & Fixed Wire Lengths ---

/// Serialized byte width of `IosurfCreateWire` (`24` bytes).
pub const IOSURF_CREATE_WIRE_LEN: usize = 24;
/// Serialized byte width of `IosurfLockWire` (`16` bytes).
pub const IOSURF_LOCK_WIRE_LEN: usize = 16;
/// Serialized byte width of `IosurfPurgeableWire` (`12` bytes).
pub const IOSURF_PURGEABLE_WIRE_LEN: usize = 12;
/// Serialized byte width of `IOSURF_IOC_RELEASE` `surface_id: u32` argument (`4` bytes).
pub const IOSURF_RELEASE_WIRE_LEN: usize = 4;

/// Darwin `_IOWR('S', 1, IosurfCreateWire)` (`24B`): creates a 64B-row / 4KiB-page aligned shared `IOSurface`.
pub const IOSURF_IOC_CREATE: u64 = 0xC018_5301;
/// Darwin `_IOWR('S', 2, IosurfLockWire)` (`16B`): locks or unlocks a shared `IOSurface` returning `out_seed`.
pub const IOSURF_IOC_LOCK_UNLOCK: u64 = 0xC010_5302;
/// Darwin `_IOWR('S', 3, IosurfPurgeableWire)` (`12B`): transitions 4-state purgeable status returning `out_old_state`.
pub const IOSURF_IOC_SET_PURGEABLE: u64 = 0xC00C_5303;
/// Darwin `_IOW('S', 4, u32)` (`4B`): decrements `ref_count` and releases a shared `IOSurface`.
pub const IOSURF_IOC_RELEASE: u64 = 0x8004_5304;

/// 24-byte wire payload transferred by `ioctl(fd, IOSURF_IOC_CREATE, &mut wire)` (`0xC018_5301`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IosurfCreateWire {
    pub width: u32,
    pub height: u32,
    pub bytes_per_elem: u32,
    pub pixel_format: u32,
    pub out_surface_id: u32,
    pub out_alloc_pages: u32,
}

impl IosurfCreateWire {
    pub const SIZE: usize = IOSURF_CREATE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            width: 0,
            height: 0,
            bytes_per_elem: 0,
            pixel_format: 0,
            out_surface_id: 0,
            out_alloc_pages: 0,
        }
    }

    #[inline]
    pub const fn new_req(
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
    ) -> Self {
        Self {
            width,
            height,
            bytes_per_elem,
            pixel_format,
            out_surface_id: 0,
            out_alloc_pages: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOSURF_CREATE_WIRE_LEN] {
        let mut out = [0u8; IOSURF_CREATE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.width.to_le_bytes());
        out[4..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.bytes_per_elem.to_le_bytes());
        out[12..16].copy_from_slice(&self.pixel_format.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_surface_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_alloc_pages.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOSURF_CREATE_WIRE_LEN {
            return None;
        }
        Some(Self {
            width: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            height: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            bytes_per_elem: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pixel_format: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_surface_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_alloc_pages: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 16-byte wire payload transferred by `ioctl(fd, IOSURF_IOC_LOCK_UNLOCK, &mut wire)` (`0xC010_5302`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IosurfLockWire {
    pub surface_id: u32,
    pub is_unlock: u32,
    pub options: u32,
    pub out_seed: u32,
}

impl IosurfLockWire {
    pub const SIZE: usize = IOSURF_LOCK_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            surface_id: 0,
            is_unlock: 0,
            options: 0,
            out_seed: 0,
        }
    }

    #[inline]
    pub const fn new_req(surface_id: u32, is_unlock: u32, options: u32) -> Self {
        Self {
            surface_id,
            is_unlock,
            options,
            out_seed: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOSURF_LOCK_WIRE_LEN] {
        let mut out = [0u8; IOSURF_LOCK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.surface_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.is_unlock.to_le_bytes());
        out[8..12].copy_from_slice(&self.options.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_seed.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOSURF_LOCK_WIRE_LEN {
            return None;
        }
        Some(Self {
            surface_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            is_unlock: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            options: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_seed: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 12-byte wire payload transferred by `ioctl(fd, IOSURF_IOC_SET_PURGEABLE, &mut wire)` (`0xC00C_5303`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IosurfPurgeableWire {
    pub surface_id: u32,
    pub new_state: i32,
    pub out_old_state: i32,
}

impl IosurfPurgeableWire {
    pub const SIZE: usize = IOSURF_PURGEABLE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            surface_id: 0,
            new_state: 0,
            out_old_state: 0,
        }
    }

    #[inline]
    pub const fn new_req(surface_id: u32, new_state: i32) -> Self {
        Self {
            surface_id,
            new_state,
            out_old_state: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOSURF_PURGEABLE_WIRE_LEN] {
        let mut out = [0u8; IOSURF_PURGEABLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.surface_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.new_state.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_old_state.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOSURF_PURGEABLE_WIRE_LEN {
            return None;
        }
        Some(Self {
            surface_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            new_state: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_old_state: i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}

/// Shared `IOSurface` kernel descriptor tracking geometry, 64B row stride, 4KiB page allocation,
/// `IOSurfaceUnlock` mutation generation `seed`, read/write lock state, 4-state purgeability, and `ref_count`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoSurfaceDescriptor {
    pub surface_id: u32,
    pub owner_pid: u32,
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub alloc_bytes: usize,
    pub pixel_format: u32,
    pub seed: u32,
    pub lock_count: u32,
    pub write_locked: bool,
    pub purgeable_state: i32,
    pub ref_count: u32,
}
