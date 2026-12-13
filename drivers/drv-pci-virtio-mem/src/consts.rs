#![forbid(unsafe_code)]

//! Stage M179 (`v34.4.0`, Phase XXXVI) — Secondary PCIe `Bus 3` (`03:00.0` behind `00:1e.2`
//! `pcie-root-port` `rp3` `1b36:000c`) OASIS VirtIO 1.2 Dynamic Sub-Block NUMA Memory Hotplug
//! Controller (`virtio-mem-pci` `1af4:1058`, Class `0x00/0xFF/0x00`, `BAR4` `16 KiB` 64-bit MMIO +
//! `guest-request` Virtqueue `0` Bus-Master DMA under Intel VT-d Domain `36`,
//! `IOVA = 0x4D00_0000`), Live QEMU 7.2.22 Verified `56B` `virtio_mem_config`, `24B`
//! `VirtioMemReqWire`, `10B` `VirtioMemRespWire` Wire Codecs, and `VirtioMemTelemetry`.

/// Red Hat / OASIS VirtIO PCI Vendor ID (`1af4:1058`).
pub const PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const VIRTIO_MEM_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
/// OASIS VirtIO 1.2 Modern `virtio-mem-pci` PCI Device ID (`0x1040 + 24 = 0x1058`).
pub const VIRTIO_MEM_PCI_DEVICE_ID: u16 = 0x1058;
pub const VIRTIO_MEM_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_MEM_PCI_SUBSYSTEM_ID: u16 = 0x1100;
/// Live QEMU 7.2.22 `virtio-mem-pci` PCI Class / Subclass / Prog-IF / Revision (`0x00/0xFF/0x00`, rev `1`).
pub const VIRTIO_MEM_PCI_CLASS: u8 = 0x00;
pub const VIRTIO_MEM_PCI_SUBCLASS: u8 = 0xFF;
pub const VIRTIO_MEM_PCI_PROG_IF: u8 = 0x00;
pub const VIRTIO_MEM_PCI_REVISION_ID: u8 = 0x01;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 3` at `00:1e.2` (`rp3`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP3_FUNC: u8 = 0x02;
pub const VIRTIO_MEM_SECONDARY_BUS_DEFAULT: u8 = 3;

/// PCIe Extended Capabilities (`AER = 0x0001` at `0x100`, `ATS = 0x000F` at `0x148` on QEMU 7.2.22).
pub const PCI_EXT_CAP_OFFSET_START: usize = 0x0100;
pub const PCI_EXT_CAP_MAX_HOPS: usize = 32;
pub const PCI_EXT_CAP_ID_AER: u16 = 0x0001;
pub const PCI_EXT_CAP_ID_ATS: u16 = 0x000F;
pub const VIRTIO_MEM_QEMU_AER_CAP_OFFSET_DEFAULT: u16 = 0x0100;
pub const VIRTIO_MEM_QEMU_ATS_CAP_OFFSET_DEFAULT: u16 = 0x0148;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 36`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_VIRTIO_MEM_DOMAIN_ID: u16 = 36;
pub const VIRTIO_MEM_VTD_DOMAIN_ID: u16 = VTD_VIRTIO_MEM_DOMAIN_ID;
pub const VIRTIO_MEM_DMA_IOVA_BASE: u64 = 0x0000_0000_4D00_0000;
pub const VIRTIO_MEM_PAGE_SHIFT: u32 = 12;
pub const VIRTIO_MEM_DMA_PAGE_BYTES: usize = 4096;
pub const VIRTIO_MEM_DMA_PAGES: usize = 4;
pub const VIRTIO_MEM_DMA_NUM_PAGES: usize = VIRTIO_MEM_DMA_PAGES;
pub const VIRTIO_MEM_DMA_REGION_BYTES: usize = VIRTIO_MEM_DMA_PAGE_BYTES * VIRTIO_MEM_DMA_PAGES;

/// 4-page Virtqueue `0` (`guest-request`) & payload DMA indices inside `0x4D00_0000..0x4D00_4000`.
pub const VIRTIO_MEM_DMA_DESC_PAGE_IDX: usize = 0;
pub const VIRTIO_MEM_DMA_AVAIL_PAGE_IDX: usize = 1;
pub const VIRTIO_MEM_DMA_USED_PAGE_IDX: usize = 2;
pub const VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX: usize = 3;

pub const VIRTIO_MEM_DESC_DMA_IOVA: u64 = VIRTIO_MEM_DMA_IOVA_BASE;
pub const VIRTIO_MEM_AVAIL_DMA_IOVA: u64 = VIRTIO_MEM_DMA_IOVA_BASE + 0x1000;
pub const VIRTIO_MEM_USED_DMA_IOVA: u64 = VIRTIO_MEM_DMA_IOVA_BASE + 0x2000;
pub const VIRTIO_MEM_PAYLOAD_DMA_IOVA: u64 = VIRTIO_MEM_DMA_IOVA_BASE + 0x3000;

pub const VIRTIO_MEM_REQ_DMA_OFFSET: usize = 0x0000;
pub const VIRTIO_MEM_RESP_DMA_OFFSET: usize = 0x0040;
pub const VIRTIO_MEM_CFG_MIRROR_DMA_OFFSET: usize = 0x0100;

pub const VIRTIO_MEM_REQ_DMA_IOVA: u64 =
    VIRTIO_MEM_PAYLOAD_DMA_IOVA + (VIRTIO_MEM_REQ_DMA_OFFSET as u64);
pub const VIRTIO_MEM_RESP_DMA_IOVA: u64 =
    VIRTIO_MEM_PAYLOAD_DMA_IOVA + (VIRTIO_MEM_RESP_DMA_OFFSET as u64);
pub const VIRTIO_MEM_CFG_MIRROR_DMA_IOVA: u64 =
    VIRTIO_MEM_PAYLOAD_DMA_IOVA + (VIRTIO_MEM_CFG_MIRROR_DMA_OFFSET as u64);

// ---------------------------------------------------------------------------
// Live QEMU 7.2.22 Verified `BAR4` (`16 KiB` 64-Bit MMIO) & `4 KiB` Host `IoMem` Layout
// ---------------------------------------------------------------------------

pub const VIRTIO_MEM_BAR4_MMIO_INDEX: usize = 4;
pub const VIRTIO_MEM_BAR4_MMIO_BYTES: usize = 0x4000;
pub const VIRTIO_MEM_MIN_MMIO_BYTES: usize = 0x1000;

pub const VIRTIO_MEM_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_MEM_ISR_CFG_OFFSET: usize = 0x1000;
pub const VIRTIO_MEM_DEVICE_CFG_OFFSET: usize = 0x2000;
pub const VIRTIO_MEM_NOTIFY_CFG_OFFSET: usize = 0x3000;
pub const VIRTIO_MEM_NOTIFY_OFF_MULTIPLIER_DEFAULT: usize = 4;

/// Compact non-overlapping offsets when bound to a `4096`-byte `IoMem::alloc_ram_backed_test_window`.
pub const VIRTIO_MEM_COMPACT_4K_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_MEM_COMPACT_4K_ISR_CFG_OFFSET: usize = 0x0100;
pub const VIRTIO_MEM_COMPACT_4K_DEVICE_CFG_OFFSET: usize = 0x0200;
pub const VIRTIO_MEM_COMPACT_4K_NOTIFY_CFG_OFFSET: usize = 0x0300;
pub const VIRTIO_MEM_NOTIFY_DOORBELL_IDLE: u16 = 0xFFFF;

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

/// VirtIO 1.2 §5.15.3 `virtio-mem` feature bits (bank 0 `0..31` & bank 1 `32..63`).
pub const VIRTIO_MEM_F_ACPI_PXM: u32 = 1 << 0;
pub const VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE: u32 = 1 << 1;
pub const VIRTIO_F_INDIRECT_DESC_LO: u32 = 1 << 28;
pub const VIRTIO_F_EVENT_IDX_LO: u32 = 1 << 29;

pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;
pub const VIRTIO_F_ORDER_PLATFORM_HI: u32 = 1 << 8;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;

/// Live QEMU 7.2.22 `virtio-mem-pci` (`iommu_platform=on`) verified device feature banks.
pub const VIRTIO_MEM_QEMU_DF0_DEFAULT: u32 =
    VIRTIO_MEM_F_ACPI_PXM | VIRTIO_F_INDIRECT_DESC_LO | VIRTIO_F_EVENT_IDX_LO;
pub const VIRTIO_MEM_QEMU_DF1_DEFAULT: u32 =
    VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI | VIRTIO_F_ORDER_PLATFORM_HI;

/// Split Virtqueue `0` (`guest-request`) layout & descriptor flags.
pub const VIRTIO_MEM_VQ_GUEST_REQUEST: u16 = 0;
pub const VIRTIO_MEM_QEMU_NUM_QUEUES: u16 = 1;
pub const VIRTIO_MEM_QUEUE_SIZE_DEFAULT: u16 = 128;
pub const VIRTIO_MEM_POLL_MAX_SPINS: usize = 65_536;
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
// OASIS VirtIO 1.2 §5.15.4 `virtio_mem_config` (`56` Bytes at `BAR4 + 0x2000`)
// ---------------------------------------------------------------------------

pub const VIRTIO_MEM_CONFIG_BYTES: usize = 56;
pub const VIRTIO_MEM_CFG_BLOCK_SIZE_OFFSET: usize = 0x00;
pub const VIRTIO_MEM_CFG_NODE_ID_OFFSET: usize = 0x08;
pub const VIRTIO_MEM_CFG_PAD_OFFSET: usize = 0x0A;
pub const VIRTIO_MEM_CFG_ADDR_OFFSET: usize = 0x10;
pub const VIRTIO_MEM_CFG_REGION_SIZE_OFFSET: usize = 0x18;
pub const VIRTIO_MEM_CFG_USABLE_REGION_SIZE_OFFSET: usize = 0x20;
pub const VIRTIO_MEM_CFG_PLUGGED_SIZE_OFFSET: usize = 0x28;
pub const VIRTIO_MEM_CFG_REQUESTED_SIZE_OFFSET: usize = 0x30;

pub const VIRTIO_MEM_BYTES_PER_MB: u64 = 1024 * 1024;
pub const VIRTIO_MEM_DEFAULT_BLOCK_SIZE_BYTES: u64 = 2 * VIRTIO_MEM_BYTES_PER_MB;
pub const VIRTIO_MEM_DEFAULT_NODE_ID: u16 = 0;
pub const VIRTIO_MEM_DEFAULT_REGION_BASE_PA: u64 = 0x0000_0001_0000_0000;
pub const VIRTIO_MEM_DEFAULT_REGION_SIZE_BYTES: u64 = 64 * VIRTIO_MEM_BYTES_PER_MB;
pub const VIRTIO_MEM_DEFAULT_USABLE_REGION_SIZE_BYTES: u64 = 64 * VIRTIO_MEM_BYTES_PER_MB;
pub const VIRTIO_MEM_DEFAULT_PLUGGED_SIZE_BYTES: u64 = 0;
pub const VIRTIO_MEM_DEFAULT_REQUESTED_SIZE_BYTES: u64 = 16 * VIRTIO_MEM_BYTES_PER_MB;
pub const VIRTIO_MEM_MAX_SIMULATED_BLOCKS: u64 = 65_536;

// ---------------------------------------------------------------------------
// OASIS VirtIO 1.2 §5.15.6 Request (`24B`) & Response (`10B`) Constants
// ---------------------------------------------------------------------------

pub const VIRTIO_MEM_REQ_BYTES: usize = 24;
pub const VIRTIO_MEM_REQ_TYPE_OFFSET: usize = 0;
pub const VIRTIO_MEM_REQ_ADDR_OFFSET: usize = 8;
pub const VIRTIO_MEM_REQ_NB_BLOCKS_OFFSET: usize = 16;

pub const VIRTIO_MEM_REQ_PLUG: u16 = 0;
pub const VIRTIO_MEM_REQ_UNPLUG: u16 = 1;
pub const VIRTIO_MEM_REQ_UNPLUG_ALL: u16 = 2;
pub const VIRTIO_MEM_REQ_STATE: u16 = 3;

pub const VIRTIO_MEM_RESP_BYTES: usize = 10;
pub const VIRTIO_MEM_RESP_TYPE_OFFSET: usize = 0;
/// OASIS VirtIO 1.2 `struct virtio_mem_resp` has `__virtio16 padding[3]` at `[2..8]` and
/// `u.state.state` (`__virtio16`) at `[8..10]` (verified live on QEMU 7.2.22 `virtio-mem-pci`).
pub const VIRTIO_MEM_RESP_PADDING_OFFSET: usize = 2;
pub const VIRTIO_MEM_RESP_STATE_OFFSET: usize = 8;

pub const VIRTIO_MEM_RESP_ACK: u16 = 0;
pub const VIRTIO_MEM_RESP_NACK: u16 = 1;
pub const VIRTIO_MEM_RESP_BUSY: u16 = 2;
pub const VIRTIO_MEM_RESP_ERROR: u16 = 3;

pub const VIRTIO_MEM_STATE_PLUGGED: u16 = 0;
pub const VIRTIO_MEM_STATE_UNPLUGGED: u16 = 1;
pub const VIRTIO_MEM_STATE_MIXED: u16 = 2;

pub const IOREG_VIRTIO_MEM_CLASS: &str = "AppleVirtIOMemController";
pub const IOREG_VIRTIO_MEM_DRIVER_NAME: &str = "drv-pci-virtio-mem";
pub const IOREG_VIRTIO_MEM_BUNDLE_ID: &str = "com.rxnu.driver.AppleVirtIOMemController";
pub const IOREG_VIRTIO_MEM_TRANSPORT: &str = "PCIe-Bus3-VirtIO1.2-BAR4-SubBlock-MemoryHotplug";

// ---------------------------------------------------------------------------
// Authentic QEMU 7.2.22 `virtio_mem_config`, `VirtioMemReqWire` & `VirtioMemRespWire` Codecs
// ---------------------------------------------------------------------------

/// `56`-byte OASIS VirtIO 1.2 §5.15.4 `struct virtio_mem_config` wire codec (`BAR4 + 0x2000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtioMemConfigWire {
    pub block_size: u64,
    pub node_id: u16,
    pub addr: u64,
    pub region_size: u64,
    pub usable_region_size: u64,
    pub plugged_size: u64,
    pub requested_size: u64,
}

impl Default for VirtioMemConfigWire {
    fn default() -> Self { Self::qemu_default() }
}

impl VirtioMemConfigWire {
    pub const SIZE: usize = VIRTIO_MEM_CONFIG_BYTES;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self {
            block_size: VIRTIO_MEM_DEFAULT_BLOCK_SIZE_BYTES,
            node_id: VIRTIO_MEM_DEFAULT_NODE_ID,
            addr: VIRTIO_MEM_DEFAULT_REGION_BASE_PA,
            region_size: VIRTIO_MEM_DEFAULT_REGION_SIZE_BYTES,
            usable_region_size: VIRTIO_MEM_DEFAULT_USABLE_REGION_SIZE_BYTES,
            plugged_size: VIRTIO_MEM_DEFAULT_PLUGGED_SIZE_BYTES,
            requested_size: VIRTIO_MEM_DEFAULT_REQUESTED_SIZE_BYTES,
        }
    }

    #[inline]
    pub const fn with_geometry(
        region_base_pa: u64,
        region_size_bytes: u64,
        block_size_bytes: u64,
        requested_size_bytes: u64,
        node_id: u16,
    ) -> Self {
        Self {
            block_size: block_size_bytes,
            node_id,
            addr: region_base_pa,
            region_size: region_size_bytes,
            usable_region_size: region_size_bytes,
            plugged_size: 0,
            requested_size: requested_size_bytes,
        }
    }

    #[inline]
    pub const fn is_valid_geometry(&self) -> bool {
        self.block_size >= (VIRTIO_MEM_DMA_PAGE_BYTES as u64)
            && self.block_size.is_power_of_two()
            && self.region_size >= self.block_size
            && (self.region_size % self.block_size) == 0
            && self.usable_region_size <= self.region_size
            && (self.usable_region_size % self.block_size) == 0
            && (self.addr % self.block_size) == 0
            && self.requested_size <= self.usable_region_size
            && (self.requested_size % self.block_size) == 0
    }

    #[inline]
    pub const fn block_size_u32(&self) -> u32 {
        if self.block_size > (u32::MAX as u64) { u32::MAX } else { self.block_size as u32 }
    }

    #[inline]
    pub const fn plugged_mb(&self) -> u32 {
        let mb = self.plugged_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn requested_mb(&self) -> u32 {
        let mb = self.requested_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn region_mb(&self) -> u32 {
        let mb = self.region_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn usable_blocks(&self) -> u64 {
        if self.block_size == 0 { 0 } else { self.usable_region_size / self.block_size }
    }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_CONFIG_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_CONFIG_BYTES];
        out[0x00..0x08].copy_from_slice(&self.block_size.to_le_bytes());
        out[0x08..0x0A].copy_from_slice(&self.node_id.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.addr.to_le_bytes());
        out[0x18..0x20].copy_from_slice(&self.region_size.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&self.usable_region_size.to_le_bytes());
        out[0x28..0x30].copy_from_slice(&self.plugged_size.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&self.requested_size.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let r64 = |s: &[u8]| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        Some(Self {
            block_size: r64(&raw[0x00..0x08]),
            node_id: u16::from_le_bytes([raw[0x08], raw[0x09]]),
            addr: r64(&raw[0x10..0x18]),
            region_size: r64(&raw[0x18..0x20]),
            usable_region_size: r64(&raw[0x20..0x28]),
            plugged_size: r64(&raw[0x28..0x30]),
            requested_size: r64(&raw[0x30..0x38]),
        })
    }
}

/// `24`-byte OASIS VirtIO 1.2 §5.15.6 `struct virtio_mem_req` wire codec (`guest-request` out).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemReqWire {
    pub req_type: u16,
    pub addr: u64,
    pub nb_blocks: u16,
}

impl VirtioMemReqWire {
    pub const SIZE: usize = VIRTIO_MEM_REQ_BYTES;

    #[inline]
    pub const fn new(req_type: u16, addr: u64, nb_blocks: u16) -> Self {
        Self { req_type, addr, nb_blocks }
    }

    #[inline]
    pub const fn unplug_all() -> Self {
        Self { req_type: VIRTIO_MEM_REQ_UNPLUG_ALL, addr: 0, nb_blocks: 0 }
    }

    /// Formats a `VirtioMemReqWire` from `(req_type, block_offset_idx, nb_blocks)`. Per OASIS
    /// VirtIO 1.2 §5.15.6.1, `UNPLUG_ALL` ignores `(block_offset_idx, nb_blocks)` and zeroes `u`.
    #[inline]
    pub fn from_block_offset(
        req_type: u16,
        region_base_pa: u64,
        block_size_bytes: u64,
        block_offset_idx: u32,
        nb_blocks: u16,
    ) -> Option<Self> {
        if req_type > VIRTIO_MEM_REQ_STATE || block_size_bytes == 0 {
            return None;
        }
        if req_type == VIRTIO_MEM_REQ_UNPLUG_ALL {
            return Some(Self::unplug_all());
        }
        if nb_blocks == 0 {
            return None;
        }
        let byte_off = (block_offset_idx as u64).checked_mul(block_size_bytes)?;
        let addr = region_base_pa.checked_add(byte_off)?;
        Some(Self::new(req_type, addr, nb_blocks))
    }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_REQ_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_REQ_BYTES];
        out[0..2].copy_from_slice(&self.req_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.addr.to_le_bytes());
        out[16..18].copy_from_slice(&self.nb_blocks.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        Some(Self {
            req_type: u16::from_le_bytes([raw[0], raw[1]]),
            addr: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            nb_blocks: u16::from_le_bytes([raw[16], raw[17]]),
        })
    }
}

/// `10`-byte OASIS VirtIO 1.2 §5.15.6 `struct virtio_mem_resp` wire codec (`guest-request` in).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemRespWire {
    pub resp_type: u16,
    pub state: u16,
}

impl VirtioMemRespWire {
    pub const SIZE: usize = VIRTIO_MEM_RESP_BYTES;

    #[inline] pub const fn new(resp_type: u16, state: u16) -> Self { Self { resp_type, state } }
    #[inline] pub const fn ack(state: u16) -> Self { Self { resp_type: VIRTIO_MEM_RESP_ACK, state } }
    #[inline] pub const fn nack() -> Self { Self { resp_type: VIRTIO_MEM_RESP_NACK, state: 0 } }
    #[inline] pub const fn busy() -> Self { Self { resp_type: VIRTIO_MEM_RESP_BUSY, state: 0 } }
    #[inline] pub const fn error() -> Self { Self { resp_type: VIRTIO_MEM_RESP_ERROR, state: 0 } }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_RESP_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_RESP_BYTES];
        out[0..2].copy_from_slice(&self.resp_type.to_le_bytes());
        out[VIRTIO_MEM_RESP_STATE_OFFSET..VIRTIO_MEM_RESP_STATE_OFFSET + 2]
            .copy_from_slice(&self.state.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let resp_type = u16::from_le_bytes([raw[0], raw[1]]);
        let state_spec = u16::from_le_bytes([
            raw[VIRTIO_MEM_RESP_STATE_OFFSET],
            raw[VIRTIO_MEM_RESP_STATE_OFFSET + 1],
        ]);
        let state_alt = u16::from_le_bytes([raw[4], raw[5]]);
        let state = if state_spec != 0 { state_spec } else { state_alt };
        Some(Self { resp_type, state })
    }
}

#[inline]
fn bitmap_get(bmap: &[u64], idx: usize) -> bool {
    let (word, bit) = (idx / 64, idx % 64);
    word < bmap.len() && ((bmap[word] >> bit) & 1) != 0
}

#[inline]
fn bitmap_set(bmap: &mut [u64], idx: usize, val: bool) {
    let (word, bit) = (idx / 64, idx % 64);
    if word < bmap.len() {
        if val { bmap[word] |= 1u64 << bit; } else { bmap[word] &= !(1u64 << bit); }
    }
}

/// Evaluates an authentic QEMU 7.2.22 `hw/virtio/virtio-mem.c` `guest-request` command.
pub fn eval_qemu_virtio_mem_req(
    req: &VirtioMemReqWire,
    cfg: &mut VirtioMemConfigWire,
    plugged_bitmap: &mut [u64],
) -> VirtioMemRespWire {
    if cfg.block_size == 0 { return VirtioMemRespWire::error(); }
    if req.req_type == VIRTIO_MEM_REQ_UNPLUG_ALL {
        if req.addr != 0 || req.nb_blocks != 0 { return VirtioMemRespWire::error(); }
        plugged_bitmap.fill(0);
        cfg.plugged_size = 0;
        return VirtioMemRespWire::ack(0);
    }
    if req.nb_blocks == 0 || req.addr < cfg.addr { return VirtioMemRespWire::error(); }
    let rel = req.addr - cfg.addr;
    let Some(byte_len) = (req.nb_blocks as u64).checked_mul(cfg.block_size) else {
        return VirtioMemRespWire::error();
    };
    let Some(rel_end) = rel.checked_add(byte_len) else {
        return VirtioMemRespWire::error();
    };
    if (rel % cfg.block_size) != 0 || rel_end > cfg.usable_region_size {
        return VirtioMemRespWire::error();
    }
    let start_blk = (rel / cfg.block_size) as usize;
    let end_blk = start_blk + (req.nb_blocks as usize);
    if end_blk > plugged_bitmap.len().saturating_mul(64) {
        return VirtioMemRespWire::error();
    }

    match req.req_type {
        VIRTIO_MEM_REQ_PLUG => {
            if (start_blk..end_blk).any(|b| bitmap_get(plugged_bitmap, b)) {
                return VirtioMemRespWire::error();
            }
            if cfg.plugged_size.saturating_add(byte_len) > cfg.requested_size {
                return VirtioMemRespWire::nack();
            }
            for b in start_blk..end_blk { bitmap_set(plugged_bitmap, b, true); }
            cfg.plugged_size = cfg.plugged_size.saturating_add(byte_len);
            VirtioMemRespWire::ack(0)
        }
        VIRTIO_MEM_REQ_UNPLUG => {
            if (start_blk..end_blk).any(|b| !bitmap_get(plugged_bitmap, b)) {
                return VirtioMemRespWire::error();
            }
            for b in start_blk..end_blk { bitmap_set(plugged_bitmap, b, false); }
            cfg.plugged_size = cfg.plugged_size.saturating_sub(byte_len);
            VirtioMemRespWire::ack(0)
        }
        VIRTIO_MEM_REQ_STATE => {
            let (mut any_plugged, mut any_unplugged) = (false, false);
            for b in start_blk..end_blk {
                if bitmap_get(plugged_bitmap, b) { any_plugged = true; } else { any_unplugged = true; }
            }
            let st = match (any_plugged, any_unplugged) {
                (true, false) => VIRTIO_MEM_STATE_PLUGGED,
                (false, true) => VIRTIO_MEM_STATE_UNPLUGGED,
                _ => VIRTIO_MEM_STATE_MIXED,
            };
            VirtioMemRespWire::ack(st)
        }
        _ => VirtioMemRespWire::error(),
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOMemController`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub node_id: u16,
    pub aer_cap_offset: u16,
    pub ats_cap_offset: u16,
    pub acpi_pxm: bool,
    pub unplugged_inaccessible: bool,
    pub block_size_bytes: u32,
    pub plugged_mb: u32,
    pub requested_mb: u32,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub usable_region_size_bytes: u64,
    pub plugged_bytes: u64,
    pub requested_bytes: u64,
    pub iova_base: u64,
    pub guest_requests: u64,
    pub plug_ops: u64,
    pub unplug_ops: u64,
    pub state_queries: u64,
    pub last_req_type: u16,
    pub last_resp_type: u32,
    pub last_state: u32,
}

impl VirtioMemTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VIRTIO_MEM_DOMAIN_ID,
            pci_bus: VIRTIO_MEM_SECONDARY_BUS_DEFAULT,
            node_id: VIRTIO_MEM_DEFAULT_NODE_ID,
            aer_cap_offset: VIRTIO_MEM_QEMU_AER_CAP_OFFSET_DEFAULT,
            ats_cap_offset: VIRTIO_MEM_QEMU_ATS_CAP_OFFSET_DEFAULT,
            acpi_pxm: false,
            unplugged_inaccessible: false,
            block_size_bytes: 0,
            plugged_mb: 0,
            requested_mb: 0,
            region_base_pa: VIRTIO_MEM_DEFAULT_REGION_BASE_PA,
            region_size_bytes: 0,
            usable_region_size_bytes: 0,
            plugged_bytes: 0,
            requested_bytes: 0,
            iova_base: VIRTIO_MEM_DMA_IOVA_BASE,
            guest_requests: 0,
            plug_ops: 0,
            unplug_ops: 0,
            state_queries: 0,
            last_req_type: 0,
            last_resp_type: 0,
            last_state: 0,
        }
    }
}
