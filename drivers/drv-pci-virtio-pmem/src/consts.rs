#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — Secondary PCIe `Bus 4` (`04:00.0` behind `00:1e.3`
//! `pcie-root-port` `rp4` `1b36:000c`) OASIS VirtIO 1.2 Byte-Addressable Physical Persistent
//! Memory Window & Async Flush Virtqueue Controller (`virtio-pmem-pci` `1af4:105b`, pure single
//! `BAR4` `16 KiB` 64-bit MMIO + `64 MiB` byte-addressable window at `0x1_0400_0000` + `req_vq`
//! Virtqueue `0` `FLUSH` Bus-Master DMA under Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`),
//! Live QEMU 7.2.22 Verified `16B` `virtio_pmem_config`, `4B` `VirtioPmemReqWire`, `4B`
//! `VirtioPmemRespWire` Wire Codecs, and `VirtioPmemTelemetry`.

/// Red Hat / OASIS VirtIO PCI Vendor ID (`1af4:105b`).
pub const PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const VIRTIO_PMEM_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
/// OASIS VirtIO 1.2 Modern `virtio-pmem-pci` PCI Device ID (`0x1040 + 27 = 0x105B`).
pub const VIRTIO_PMEM_PCI_DEVICE_ID: u16 = 0x105B;
pub const VIRTIO_PMEM_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_PMEM_PCI_SUBSYSTEM_ID: u16 = 0x1100;
/// Live QEMU 7.2.22 `virtio-pmem-pci` PCI Class / Subclass / Prog-IF / Revision (`0x05/0x80/0x00`, rev `1`).
pub const VIRTIO_PMEM_PCI_CLASS: u8 = 0x05;
pub const VIRTIO_PMEM_PCI_SUBCLASS: u8 = 0x80;
pub const VIRTIO_PMEM_PCI_PROG_IF: u8 = 0x00;
pub const VIRTIO_PMEM_PCI_REVISION_ID: u8 = 0x01;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 4` at `00:1e.3` (`rp4`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP4_FUNC: u8 = 0x03;
pub const VIRTIO_PMEM_SECONDARY_BUS_DEFAULT: u8 = 4;

/// PCIe Extended Capabilities (`AER = 0x0001` at `0x100`, `ATS = 0x000F` at `0x148` on QEMU 7.2.22).
pub const PCI_EXT_CAP_OFFSET_START: usize = 0x0100;
pub const PCI_EXT_CAP_MAX_HOPS: usize = 32;
pub const PCI_EXT_CAP_ID_AER: u16 = 0x0001;
pub const PCI_EXT_CAP_ID_ATS: u16 = 0x000F;
pub const VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT: u16 = 0x0100;
pub const VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT: u16 = 0x0148;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 37`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_VIRTIO_PMEM_DOMAIN_ID: u16 = 37;
pub const VIRTIO_PMEM_VTD_DOMAIN_ID: u16 = VTD_VIRTIO_PMEM_DOMAIN_ID;
pub const VIRTIO_PMEM_DMA_IOVA_BASE: u64 = 0x0000_0000_4E00_0000;
pub const VIRTIO_PMEM_PAGE_SHIFT: u32 = 12;
pub const VIRTIO_PMEM_DMA_PAGE_BYTES: usize = 4096;
pub const VIRTIO_PMEM_WINDOW_PAGE_BYTES: usize = 4096;
pub const VIRTIO_PMEM_DMA_PAGES: usize = 4;
pub const VIRTIO_PMEM_DMA_NUM_PAGES: usize = VIRTIO_PMEM_DMA_PAGES;
pub const VIRTIO_PMEM_DMA_REGION_BYTES: usize = VIRTIO_PMEM_DMA_PAGE_BYTES * VIRTIO_PMEM_DMA_PAGES;

/// 4-page Virtqueue `0` (`req_vq`) & payload/staging DMA indices inside `0x4E00_0000..0x4E00_4000`.
pub const VIRTIO_PMEM_DMA_DESC_PAGE_IDX: usize = 0;
pub const VIRTIO_PMEM_DMA_AVAIL_PAGE_IDX: usize = 1;
pub const VIRTIO_PMEM_DMA_USED_PAGE_IDX: usize = 2;
pub const VIRTIO_PMEM_DMA_PAYLOAD_PAGE_IDX: usize = 3;

pub const VIRTIO_PMEM_DESC_DMA_IOVA: u64 = VIRTIO_PMEM_DMA_IOVA_BASE;
pub const VIRTIO_PMEM_AVAIL_DMA_IOVA: u64 = VIRTIO_PMEM_DMA_IOVA_BASE + 0x1000;
pub const VIRTIO_PMEM_USED_DMA_IOVA: u64 = VIRTIO_PMEM_DMA_IOVA_BASE + 0x2000;
pub const VIRTIO_PMEM_PAYLOAD_DMA_IOVA: u64 = VIRTIO_PMEM_DMA_IOVA_BASE + 0x3000;

pub const VIRTIO_PMEM_REQ_DMA_OFFSET: usize = 0x0000;
pub const VIRTIO_PMEM_RESP_DMA_OFFSET: usize = 0x0040;
pub const VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET: usize = 0x0100;
pub const VIRTIO_PMEM_STAGING_DMA_OFFSET: usize = 0x0200;
pub const VIRTIO_PMEM_STAGING_PATTERN_BYTES: usize = 8;

pub const VIRTIO_PMEM_REQ_DMA_IOVA: u64 =
    VIRTIO_PMEM_PAYLOAD_DMA_IOVA + (VIRTIO_PMEM_REQ_DMA_OFFSET as u64);
pub const VIRTIO_PMEM_RESP_DMA_IOVA: u64 =
    VIRTIO_PMEM_PAYLOAD_DMA_IOVA + (VIRTIO_PMEM_RESP_DMA_OFFSET as u64);
pub const VIRTIO_PMEM_CFG_MIRROR_DMA_IOVA: u64 =
    VIRTIO_PMEM_PAYLOAD_DMA_IOVA + (VIRTIO_PMEM_CFG_MIRROR_DMA_OFFSET as u64);
pub const VIRTIO_PMEM_STAGING_DMA_IOVA: u64 =
    VIRTIO_PMEM_PAYLOAD_DMA_IOVA + (VIRTIO_PMEM_STAGING_DMA_OFFSET as u64);

// ---------------------------------------------------------------------------
// Live QEMU 7.2.22 Verified `BAR4` (`16 KiB` 64-Bit MMIO) & `4 KiB` Host `IoMem` Layout
// ---------------------------------------------------------------------------

pub const VIRTIO_PMEM_BAR4_MMIO_INDEX: usize = 4;
pub const VIRTIO_PMEM_BAR4_MMIO_BYTES: usize = 0x4000;
pub const VIRTIO_PMEM_MIN_MMIO_BYTES: usize = 0x1000;

pub const VIRTIO_PMEM_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_PMEM_ISR_CFG_OFFSET: usize = 0x1000;
pub const VIRTIO_PMEM_DEVICE_CFG_OFFSET: usize = 0x2000;
pub const VIRTIO_PMEM_NOTIFY_CFG_OFFSET: usize = 0x3000;
pub const VIRTIO_PMEM_NOTIFY_OFF_MULTIPLIER_DEFAULT: usize = 4;

/// Compact non-overlapping offsets when bound to a `4096`-byte `IoMem::alloc_ram_backed_test_window`.
pub const VIRTIO_PMEM_COMPACT_4K_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_PMEM_COMPACT_4K_ISR_CFG_OFFSET: usize = 0x0100;
pub const VIRTIO_PMEM_COMPACT_4K_DEVICE_CFG_OFFSET: usize = 0x0200;
pub const VIRTIO_PMEM_COMPACT_4K_NOTIFY_CFG_OFFSET: usize = 0x0300;
pub const VIRTIO_PMEM_NOTIFY_DOORBELL_IDLE: u16 = 0xFFFF;

/// VirtIO 1.2 `virtio_pci_common_cfg` register offsets (`BAR4 + 0x0000`).
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_MSIX: usize = 0x10;
pub const COMMON_CFG_NUMQ: usize = 0x12;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_CFGGEN: usize = 0x15;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_DESCHI: usize = 0x24;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_AVAILHI: usize = 0x2C;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;
pub const COMMON_CFG_Q_USEDHI: usize = 0x34;

/// VirtIO 1.2 Device Status bits (`COMMON_CFG_STATUS`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
pub const VIRTIO_STATUS_FAILED: u8 = 128;

/// VirtIO 1.2 §5.13.3 `virtio-pmem` feature bits (bank 0 `0..31` & bank 1 `32..63`).
pub const VIRTIO_PMEM_F_SHMEM_REGION: u32 = 1 << 0;
pub const VIRTIO_F_INDIRECT_DESC_LO: u32 = 1 << 28;
pub const VIRTIO_F_EVENT_IDX_LO: u32 = 1 << 29;

pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;
pub const VIRTIO_F_ORDER_PLATFORM_HI: u32 = 1 << 8;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;

/// Live QEMU 7.2.22 `virtio-pmem-pci` (`iommu_platform=on`) verified device feature banks.
pub const VIRTIO_PMEM_QEMU_DF0_DEFAULT: u32 = VIRTIO_F_INDIRECT_DESC_LO | VIRTIO_F_EVENT_IDX_LO;
pub const VIRTIO_PMEM_QEMU_DF1_DEFAULT: u32 =
    VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI | VIRTIO_F_ORDER_PLATFORM_HI;

/// Split Virtqueue `0` (`req_vq`) layout & descriptor flags.
pub const VIRTIO_PMEM_VQ_REQ: u16 = 0;
pub const VIRTIO_PMEM_QEMU_NUM_QUEUES: u16 = 1;
pub const VIRTIO_PMEM_QUEUE_SIZE_DEFAULT: u16 = 128;
pub const VIRTIO_PMEM_POLL_MAX_SPINS: usize = 65_536;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_FLAGS_OFF: usize = 0x000;
pub const VRING_AVAIL_IDX_OFF: usize = 0x002;
pub const VRING_AVAIL_RING_OFF: usize = 0x004;
pub const VRING_USED_FLAGS_OFF: usize = 0x000;
pub const VRING_USED_IDX_OFF: usize = 0x002;
pub const VRING_USED_RING_OFF: usize = 0x004;
pub const VRING_USED_ELEM_STRIDE: usize = 8;

// ---------------------------------------------------------------------------
// OASIS VirtIO 1.2 §5.13.4 `virtio_pmem_config` (`16` Bytes at `BAR4 + 0x2000`)
// ---------------------------------------------------------------------------

pub const VIRTIO_PMEM_CONFIG_BYTES: usize = 16;
pub const VIRTIO_PMEM_CFG_START_OFFSET: usize = 0x00;
pub const VIRTIO_PMEM_CFG_SIZE_OFFSET: usize = 0x08;

pub const VIRTIO_PMEM_BYTES_PER_MB: u64 = 1024 * 1024;
/// Live QEMU 7.2.22 `virtio-pmem-pci` default `start` PA (`4 GiB + 64 MiB = 0x0000_0001_0400_0000`).
pub const VIRTIO_PMEM_DEFAULT_START_PA: u64 = 0x0000_0001_0400_0000;
pub const VIRTIO_PMEM_DEFAULT_REGION_BASE_PA: u64 = VIRTIO_PMEM_DEFAULT_START_PA;
/// Live QEMU 7.2.22 `-object memory-backend-ram,id=vpmem0,size=64M` byte-addressable window size.
pub const VIRTIO_PMEM_DEFAULT_SIZE_BYTES: u64 = 64 * VIRTIO_PMEM_BYTES_PER_MB;
pub const VIRTIO_PMEM_DEFAULT_REGION_SIZE_BYTES: u64 = VIRTIO_PMEM_DEFAULT_SIZE_BYTES;
pub const VIRTIO_PMEM_DEFAULT_WINDOW_PAGES_4K: u32 =
    (VIRTIO_PMEM_DEFAULT_SIZE_BYTES / (VIRTIO_PMEM_WINDOW_PAGE_BYTES as u64)) as u32;

// ---------------------------------------------------------------------------
// OASIS VirtIO 1.2 §5.13.6 Request (`4B`) & Response (`4B`) Constants
// ---------------------------------------------------------------------------

pub const VIRTIO_PMEM_REQ_BYTES: usize = 4;
pub const VIRTIO_PMEM_REQ_TYPE_OFFSET: usize = 0;
pub const VIRTIO_PMEM_REQ_TYPE_FLUSH: u32 = 0;

pub const VIRTIO_PMEM_RESP_BYTES: usize = 4;
pub const VIRTIO_PMEM_RESP_RET_OFFSET: usize = 0;
pub const VIRTIO_PMEM_RESP_RET_OK: u32 = 0;
pub const VIRTIO_PMEM_RESP_RET_EIO: u32 = 1;

pub const IOREG_VIRTIO_PMEM_CLASS: &str = "AppleVirtIOPmemController";
pub const IOREG_VIRTIO_PMEM_DRIVER_NAME: &str = "drv-pci-virtio-pmem";
pub const IOREG_VIRTIO_PMEM_BUNDLE_ID: &str = "com.rxnu.driver.AppleVirtIOPmemController";
pub const IOREG_VIRTIO_PMEM_TRANSPORT: &str = "PCIe-Bus4-VirtIO1.2-BAR4-ByteAddressable-Pmem";

// ---------------------------------------------------------------------------
// Authentic QEMU 7.2.22 `virtio_pmem_config`, `VirtioPmemReqWire` & `VirtioPmemRespWire` Codecs
// ---------------------------------------------------------------------------

#[path = "consts_p65.rs"]
mod consts_p65;
pub use self::consts_p65::*;
#[path = "consts_spec_w29.rs"]
mod consts_spec_w29;
pub use self::consts_spec_w29::*;
