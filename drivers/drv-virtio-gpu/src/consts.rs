//! VirtIO-GPU 2D (`VirtIO 1.2 §5.7`), Intel VT-d DMA `controlq` + `cursorq`, Double-Buffered
//! Damage-Rect Compositor & `IOSurfaceRootUserClient` Protocol/ABI Constants (`Stage M40..M49` — `v8.4.0`).

pub const VIRTIO_GPU_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_GPU_DEVICE_ID: u16 = 0x1050;

// Intel VT-d IOMMU Domain & Non-Identity IOVA Windows for `virtio-gpu-pci`
pub const VIRTIO_GPU_VTD_DOMAIN_ID: u16 = 7;
pub const VIRTIO_GPU_IOVA_BASE: u64 = 0x0000_0000_D070_0000;
pub const VIRTIO_GPU_CURSOR_IOVA_BASE: u64 = 0x0000_0000_D071_0000;
pub const VIRTIO_GPU_SURFACE_IOVA_BASE: u64 = 0x0000_0000_D080_0000;

pub const VIRTIO_GPU_CONTROLQ_INDEX: u16 = 0;
pub const VIRTIO_GPU_CURSORQ_INDEX: u16 = 1;
pub const VIRTIO_GPU_CONTROLQ_SIZE: u16 = 8;
pub const VIRTIO_GPU_CURSORQ_SIZE: u16 = 8;

// VirtIO 1.0 Modern Device Status & Feature Bits
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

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
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;
pub const VIRTIO_GPU_DISPLAY_INFO_RESP_LEN: usize = 24 + 16 * 24; // 408 bytes

// VirtIO-GPU 2D pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;

// `IOSurfaceRootUserClient` external method selectors (`IOSurface.framework` + RXNU M49 compositor)
pub const K_IOSURFACE_CREATE: u32 = 0;
pub const K_IOSURFACE_RELEASE: u32 = 1;
pub const K_IOSURFACE_LOCK: u32 = 2;
pub const K_IOSURFACE_UNLOCK: u32 = 3;
pub const K_IOSURFACE_LOOKUP: u32 = 4;
pub const K_IOSURFACE_PRESENT_SCANOUT: u32 = 5;
pub const K_IOSURFACE_PRESENT_DAMAGE_RECT: u32 = 6;
pub const K_IOSURFACE_UPDATE_CURSOR: u32 = 7;
pub const K_IOSURFACE_MOVE_CURSOR: u32 = 8;

pub const IOSURFACE_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241; // 'BGRA'
pub const IOSURFACE_MAX_DIMENSION: u32 = 8192;
pub const IOSURFACE_MAX_SURFACES: usize = 128;
