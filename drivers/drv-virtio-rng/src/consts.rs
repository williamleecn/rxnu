//! VirtIO 1.2 Entropy Device (`virtio-rng-pci`, Device ID `4`) PCIe & VT-d IOMMU Constants.

/// Red Hat / VirtIO PCI Vendor ID.
pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;

/// Modern Non-Transitional PCI Device ID for VirtIO Entropy Source (`0x1040 + 4`).
pub const VIRTIO_RNG_MODERN_DEV_ID: u16 = 0x1044;

/// Transitional PCI Device ID for VirtIO Entropy Source.
pub const VIRTIO_RNG_TRANSITIONAL_DEV_ID: u16 = 0x1005;

/// Isolated Intel VT-d IOMMU Domain ID for PCIe `virtio-rng-pci`.
pub const VIRTIO_RNG_VTD_DOMAIN_ID: u16 = 12;

/// Base IOVA (`0x3500_0000`) mapped in VT-d Domain `12` (`+0x0000` vring, `+0x1000` entropy buffer).
pub const VIRTIO_RNG_IOVA_BASE: u64 = 0x3500_0000;

/// VirtIO 1.0+ high feature bits (`device_feature_select = 1`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO device status bits (`VirtIO 1.2 §2.1`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;

/// Virtqueue descriptor flag: buffer is device-writable (`VRING_DESC_F_WRITE`).
pub const VRING_DESC_F_WRITE: u16 = 2;

/// Virtqueue ring size (`8` descriptors) and per-request DMA chunk size (`64` bytes).
pub const VIRTIO_RNG_QUEUE_SIZE: u16 = 8;
pub const VIRTIO_RNG_CHUNK_BYTES: usize = 64;
pub const VIRTIO_RNG_POLL_SPINS: usize = 250_000;
