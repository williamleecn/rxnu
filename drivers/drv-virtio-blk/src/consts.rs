//! VirtIO 1.2 Block Device (`virtio-blk-pci`, Device ID `2`) PCIe, Virtqueue & VT-d IOMMU Constants.

/// Red Hat / VirtIO PCI Vendor ID.
pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;

/// Modern Non-Transitional PCI Device ID for VirtIO Block Device (`0x1040 + 2`).
pub const VIRTIO_BLK_MODERN_DEV_ID: u16 = 0x1042;

/// Transitional PCI Device ID for VirtIO Block Device.
pub const VIRTIO_BLK_TRANSITIONAL_DEV_ID: u16 = 0x1001;

/// Isolated Intel VT-d IOMMU Domain ID for PCIe `virtio-blk-pci`.
pub const VIRTIO_BLK_VTD_DOMAIN_ID: u16 = 14;

/// Base IOVA (`0x3700_0000`) mapped in VT-d Domain `14`:
/// - `+0x0000`: Virtqueue `0` (`requestq`) vring (`4 KiB`)
/// - `+0x1000`: Request control page (`16B` outhdr + `1B` status + `20B` serial ID)
/// - `+0x2000..+0xA000`: `8 * 4 KiB` (`32 KiB`, `64` sectors) chained DMA bounce pages
pub const VIRTIO_BLK_IOVA_BASE: u64 = 0x3700_0000;

/// VirtIO Block feature bits (`device_feature_select = 0`, VirtIO 1.2 §5.2.3).
pub const VIRTIO_BLK_F_SIZE_MAX: u32 = 1 << 1;
pub const VIRTIO_BLK_F_SEG_MAX: u32 = 1 << 2;
pub const VIRTIO_BLK_F_RO: u32 = 1 << 5;
pub const VIRTIO_BLK_F_BLK_SIZE: u32 = 1 << 6;
pub const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;

/// VirtIO 1.0+ high feature bits (`device_feature_select = 1`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO device status bits (`VirtIO 1.2 §2.1`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// Virtqueue descriptor flags (`VirtIO 1.2 §2.7.5`).
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

/// VirtIO Block request types (`struct virtio_blk_req.type`, VirtIO 1.2 §5.2.6).
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

/// VirtIO Block completion status codes (`VirtIO 1.2 §5.2.6`).
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;
pub const VIRTIO_BLK_S_PENDING_SENTINEL: u8 = 0xFF;

/// Device serial ID byte length for `VIRTIO_BLK_T_GET_ID` (`VirtIO 1.2 §5.2.6`).
pub const VIRTIO_BLK_ID_BYTES: usize = 20;

/// Device config (`struct virtio_blk_config`) register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const VIRTIO_BLK_CFG_CAPACITY_LO_OFF: usize = 0x00;
pub const VIRTIO_BLK_CFG_CAPACITY_HI_OFF: usize = 0x04;
pub const VIRTIO_BLK_CFG_SIZE_MAX_OFF: usize = 0x08;
pub const VIRTIO_BLK_CFG_SEG_MAX_OFF: usize = 0x0C;
pub const VIRTIO_BLK_CFG_BLK_SIZE_OFF: usize = 0x14;

/// Request control DMA page (`+0x1000`) sub-offsets.
pub const VIRTIO_BLK_CTRL_HDR_OFF: usize = 0x000;
pub const VIRTIO_BLK_CTRL_HDR_BYTES: usize = 16;
pub const VIRTIO_BLK_CTRL_STATUS_OFF: usize = 0x100;
pub const VIRTIO_BLK_CTRL_ID_OFF: usize = 0x200;

/// Virtqueue ring parameters & multi-page DMA bounce window (`8 * 4 KiB = 32 KiB = 64 sectors`).
pub const VIRTIO_BLK_QUEUE_SIZE: u16 = 16;
pub const VIRTIO_BLK_PAGE_BYTES: usize = 4096;
pub const VIRTIO_BLK_SECTOR_BYTES: usize = 512;
pub const VIRTIO_BLK_BOUNCE_PAGES: usize = 8;
pub const VIRTIO_BLK_MAX_BATCH_BYTES: usize = VIRTIO_BLK_BOUNCE_PAGES * VIRTIO_BLK_PAGE_BYTES;
pub const VIRTIO_BLK_MAX_BATCH_SECTORS: usize =
    VIRTIO_BLK_MAX_BATCH_BYTES / VIRTIO_BLK_SECTOR_BYTES;
pub const VIRTIO_BLK_POLL_SPINS: usize = 500_000;
