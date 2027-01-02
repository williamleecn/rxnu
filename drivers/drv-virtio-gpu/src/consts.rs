//! VirtIO-GPU 2D (`VirtIO 1.2 §5.7`), Intel VT-d DMA `controlq` + `cursorq`, VESA EDID 1.4
//! (`VIRTIO_GPU_F_EDID` + `VIRTIO_GPU_CMD_GET_EDID`), Dynamic Multi-Resolution Mode Switching,
//! Double-Buffered Damage-Rect Compositor & `IOSurfaceRootUserClient` Constants (`Stage M40..M54` — `v9.4.0`).

pub const VIRTIO_GPU_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_GPU_DEVICE_ID: u16 = 0x1050;

// Intel VT-d IOMMU Domain & Non-Identity IOVA Windows for `virtio-gpu-pci`
pub const VIRTIO_GPU_VTD_DOMAIN_ID: u16 = 7;
pub const VIRTIO_GPU_IOVA_BASE: u64 = 0x0000_0000_D070_0000;
pub const VIRTIO_GPU_CURSOR_IOVA_BASE: u64 = 0x0000_0000_D078_0000;
pub const VIRTIO_GPU_SURFACE_IOVA_BASE: u64 = 0x0000_0000_D080_0000;

pub const VIRTIO_GPU_CONTROLQ_INDEX: u16 = 0;
pub const VIRTIO_GPU_CURSORQ_INDEX: u16 = 1;
pub const VIRTIO_GPU_CONTROLQ_SIZE: u16 = 8;
pub const VIRTIO_GPU_CURSORQ_SIZE: u16 = 8;
/// Additional 4 KiB command buffer pages chained after the primary `controlq` page (`1 + 31 = 32`
/// pages = `128 KiB`, fitting in `VIRTIO_GPU_IOVA_BASE + 0x3000..0x22000` well below
/// `VIRTIO_GPU_CURSOR_IOVA_BASE` and carrying up to `8,190` fragmented SG backing entries for
/// 2.5K/Retina/4K UHD (`3840x2160x32bpp = 32 MiB`) scanout surfaces when `iommu_platform=off`).
pub const VIRTIO_GPU_EXTRA_CMD_PAGES: usize = 31;

// VirtIO 1.0 Modern Device Status & Feature Bits
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// Feature word `0` (`device_feature_select = 0`): `VIRTIO_GPU_F_EDID` (`bit 1`).
pub const VIRTIO_GPU_F_EDID_LO: u32 = 1 << 1;
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

// VirtIO-GPU 2D `controlq` command & response types (`VirtIO 1.2 §5.7.6.7`)
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
pub const VIRTIO_GPU_CMD_GET_CAPSET_INFO: u32 = 0x0108;
pub const VIRTIO_GPU_CMD_GET_CAPSET: u32 = 0x0109;
pub const VIRTIO_GPU_CMD_GET_EDID: u32 = 0x010A;

// VirtIO-GPU 2D `cursorq` command types (`VirtIO 1.2 §5.7.6.10`)
pub const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
pub const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;
pub const VIRTIO_GPU_CURSOR_CMD_LEN: usize = 56;
pub const VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID: u32 = 256;
pub const VIRTIO_GPU_CURSOR_WIDTH: u32 = 64;
pub const VIRTIO_GPU_CURSOR_HEIGHT: u32 = 64;
pub const VIRTIO_GPU_CURSOR_PAGES: usize = 4;
pub const VIRTIO_GPU_CURSOR_BYTES: usize = 64 * 64 * 4;

pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_RESP_OK_CAPSET_INFO: u32 = 0x1102;
pub const VIRTIO_GPU_RESP_OK_CAPSET: u32 = 0x1103;
pub const VIRTIO_GPU_RESP_OK_EDID: u32 = 0x1104;
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;
pub const VIRTIO_GPU_DISPLAY_INFO_RESP_LEN: usize = 24 + 16 * 24; // 408 bytes
pub const VIRTIO_GPU_GET_EDID_CMD_LEN: usize = 32;
pub const VIRTIO_GPU_EDID_RESP_LEN: usize = 24 + 8 + 1024; // 1056 bytes

pub const VESA_EDID_BASE_BLOCK_LEN: usize = 128;
pub const VESA_EDID_MAGIC: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
pub const VESA_DESC_TAG_MONITOR_NAME: u8 = 0xFC;
pub const VESA_DESC_TAG_MONITOR_SERIAL: u8 = 0xFF;

// VirtIO-GPU 2D pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;

// `IOSurfaceRootUserClient` external method selectors (`IOSurface.framework` + RXNU M49..M54 compositor)
pub const K_IOSURFACE_CREATE: u32 = 0;
pub const K_IOSURFACE_RELEASE: u32 = 1;
pub const K_IOSURFACE_LOCK: u32 = 2;
pub const K_IOSURFACE_UNLOCK: u32 = 3;
pub const K_IOSURFACE_LOOKUP: u32 = 4;
pub const K_IOSURFACE_PRESENT_SCANOUT: u32 = 5;
pub const K_IOSURFACE_PRESENT_DAMAGE_RECT: u32 = 6;
pub const K_IOSURFACE_UPDATE_CURSOR: u32 = 7;
pub const K_IOSURFACE_MOVE_CURSOR: u32 = 8;
pub const K_IOSURFACE_GET_EDID: u32 = 9;
pub const K_IOSURFACE_SET_DISPLAY_MODE: u32 = 10;

pub const IOSURFACE_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241; // 'BGRA'
pub const IOSURFACE_MAX_DIMENSION: u32 = 8192;
pub const IOSURFACE_MAX_SURFACES: usize = 128;

// macOS 15.2 `IOGraphicsFamily` / `IOAcceleratorFamily2` bridge constants for VirtIO-GPU
pub const VIRTIO_FB_DRIVER_CLASS_NAME: &str = "AppleVirtIOFramebuffer";
pub const VIRTIO_ACCEL_DRIVER_CLASS_NAME: &str = "RXNUVirtIOAccelerator";
pub const VIRTIO_ACCEL_MODEL_NAME: &str = "RXNU VirtIO-GPU 2D/IOAccelerator";
pub const VIRTIO_ACCEL_METAL_PLUGIN_NAME: &str = "RXNUVirtIOMTLDriver";
pub const VIRTIO_ACCEL_METAL_PLUGIN_CLASS_NAME: &str = "RXNUVirtIOMTLDevice";
pub const VIRTIO_ACCEL_IOGL_BUNDLE_NAME: &str = "RXNUVirtIOGLDriver";
pub const VIRTIO_ACCEL_TYPES: &str = "IOAccel";
pub const VIRTIO_ACCEL_VRAM_TOTAL_MB: u32 = 64;
pub const VIRTIO_ACCEL_RENDERER_ID: u32 = 0x0002_0400;
pub const VIRTIO_ACCEL_MAX_BUFFER_LENGTH: u64 = 64 * 1024 * 1024;
pub const VIRTIO_ACCEL_GPU_VA_STRIDE: u64 = 0x0100_0000;
pub const VIRTIO_FB_DEFAULT_REFRESH_HZ: u32 = 60;
pub const VIRTIO_FB_DEFAULT_BPP: u32 = 32;

// === WAVE 26 TRACK 2: VIRTIO-GPU 1.2 3D/BLOB/UUID/CTX & EDID 1.4 ===

// VirtIO 1.2 §5.7 `virtio-gpu` Feature Bits (`device_feature_select = 0`)
pub const VIRTIO_GPU_F_VIRGL_LO: u32 = 1 << 0;
pub const VIRTIO_GPU_F_RESOURCE_UUID_LO: u32 = 1 << 2;
pub const VIRTIO_GPU_F_RESOURCE_BLOB_LO: u32 = 1 << 3;
pub const VIRTIO_GPU_F_CONTEXT_INIT_LO: u32 = 1 << 4;

pub const VIRTIO_GPU_FLAG_INFO_RING_IDX: u32 = 1 << 1;
pub const VIRTIO_GPU_MAX_SCANOUTS: usize = 16;

// Remaining `virtio_gpu_ctrl_type` commands (`VirtIO 1.2 §5.7.6.7`)
pub const VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID: u32 = 0x010B;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB: u32 = 0x010C;
pub const VIRTIO_GPU_CMD_SET_SCANOUT_BLOB: u32 = 0x010D;

pub const VIRTIO_GPU_CMD_CTX_CREATE: u32 = 0x0200;
pub const VIRTIO_GPU_CMD_CTX_DESTROY: u32 = 0x0201;
pub const VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub const VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
pub const VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub const VIRTIO_GPU_CMD_SUBMIT_3D: u32 = 0x0207;
pub const VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB: u32 = 0x0208;
pub const VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB: u32 = 0x0209;

// Remaining Success & Error responses (`VirtIO 1.2 §5.7.6.7`)
pub const VIRTIO_GPU_RESP_OK_RESOURCE_UUID: u32 = 0x1105;
pub const VIRTIO_GPU_RESP_OK_MAP_INFO: u32 = 0x1106;

pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Remaining `virtio_gpu_formats` (32-bit UNORM)
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
pub const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 68;
pub const VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM: u32 = 121;
pub const VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM: u32 = 134;

// Blob Memory Types, Flags & Map Cache Types (`VirtIO 1.2 §5.7.6.8`)
pub const VIRTIO_GPU_BLOB_MEM_GUEST: u32 = 1;
pub const VIRTIO_GPU_BLOB_MEM_HOST3D: u32 = 2;
pub const VIRTIO_GPU_BLOB_MEM_HOST3D_GUEST: u32 = 3;

pub const VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE: u32 = 0x0001;
pub const VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE: u32 = 0x0002;
pub const VIRTIO_GPU_BLOB_FLAG_USE_CROSS_DEVICE: u32 = 0x0004;

pub const VIRTIO_GPU_MAP_CACHE_MASK: u32 = 0x0F;
pub const VIRTIO_GPU_MAP_CACHE_NONE: u32 = 0x00;
pub const VIRTIO_GPU_MAP_CACHE_CACHED: u32 = 0x01;
pub const VIRTIO_GPU_MAP_CACHE_UNCACHED: u32 = 0x02;
pub const VIRTIO_GPU_MAP_CACHE_WC: u32 = 0x03;

// Capset IDs & Context Init (`VirtIO 1.2 §5.7.6.8`)
pub const VIRTIO_GPU_CAPSET_VIRGL: u32 = 1;
pub const VIRTIO_GPU_CAPSET_VIRGL2: u32 = 2;
pub const VIRTIO_GPU_CAPSET_GFXSTREAM_VULKAN: u32 = 3;
pub const VIRTIO_GPU_CAPSET_VENUS: u32 = 4;
pub const VIRTIO_GPU_CAPSET_CROSS_DOMAIN: u32 = 5;
pub const VIRTIO_GPU_CAPSET_DRM: u32 = 6;
pub const VIRTIO_GPU_CONTEXT_INIT_CAPSET_ID_MASK: u32 = 0x0000_00FF;

// VESA EDID 1.4 Base Block, Extension Tags & Descriptor Tags
pub const EDID_BLOCK_BYTES: usize = 128;
pub const EDID_HEADER_MAGIC: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];

pub const EDID_EXT_TAG_CEA_861: u8 = 0x02;
pub const EDID_EXT_TAG_VTB: u8 = 0x10;
pub const EDID_EXT_TAG_DI: u8 = 0x40;
pub const EDID_EXT_TAG_LS: u8 = 0x50;
pub const EDID_EXT_TAG_DISPLAYID: u8 = 0x70;
pub const EDID_EXT_TAG_BLOCK_MAP: u8 = 0xF0;

pub const EDID_DESC_TAG_SERIAL: u8 = 0xFF;
pub const EDID_DESC_TAG_ASCII: u8 = 0xFE;
pub const EDID_DESC_TAG_RANGE_LIMITS: u8 = 0xFD;
pub const EDID_DESC_TAG_MONITOR_NAME: u8 = 0xFC;
pub const EDID_DESC_TAG_COLOR_POINT: u8 = 0xFB;
pub const EDID_DESC_TAG_STD_TIMINGS: u8 = 0xFA;
pub const EDID_DESC_TAG_DUMMY: u8 = 0x10;

/// Returns the bytes per pixel for a supported `virtio_gpu_formats` value.
#[inline]
pub const fn virtio_gpu_format_bytes_per_pixel(fmt: u32) -> Option<u32> {
    match fmt {
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM
        | VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
        | VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM
        | VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM
        | VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM
        | VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
        | VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM
        | VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM => Some(4),
        _ => None,
    }
}

/// Returns `true` when `resp_type` is a VirtIO-GPU error response (`0x1200..=0x1205`).
#[inline]
pub const fn virtio_gpu_is_error_resp(resp_type: u32) -> bool {
    resp_type >= VIRTIO_GPU_RESP_ERR_UNSPEC
        && resp_type <= VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER
}

/// Verifies that a 128-byte VESA EDID 1.4 block starts with `EDID_HEADER_MAGIC`
/// and has a zero wrapping byte sum.
pub fn verify_edid_128_checksum(block: &[u8; 128]) -> bool {
    if block[..8] != EDID_HEADER_MAGIC {
        return false;
    }
    let mut sum: u8 = 0;
    let mut i = 0;
    while i < EDID_BLOCK_BYTES {
        sum = sum.wrapping_add(block[i]);
        i += 1;
    }
    sum == 0
}
