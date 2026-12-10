//! VirtIO-GPU 2D (`VirtIO 1.2 §5.7`) & `IOSurfaceRootUserClient` Protocol/ABI Constants (`Stage M40` — `v7.0.0` GA).

pub const VIRTIO_GPU_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_GPU_DEVICE_ID: u16 = 0x1050;

// VirtIO-GPU 2D controlq command & response types
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;

pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

// VirtIO-GPU 2D pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;

// `IOSurfaceRootUserClient` external method selectors (`IOSurface.framework`)
pub const K_IOSURFACE_CREATE: u32 = 0;
pub const K_IOSURFACE_RELEASE: u32 = 1;
pub const K_IOSURFACE_LOCK: u32 = 2;
pub const K_IOSURFACE_UNLOCK: u32 = 3;
pub const K_IOSURFACE_LOOKUP: u32 = 4;

pub const IOSURFACE_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241; // 'BGRA'
pub const IOSURFACE_MAX_DIMENSION: u32 = 8192;
pub const IOSURFACE_MAX_SURFACES: usize = 128;
