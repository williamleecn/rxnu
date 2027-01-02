#![forbid(unsafe_code)]

//! Stage M164 (`v31.4.0`) — Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port 10GbE OpenFlow
//! Switch Controller (`-global rocker.len-ports=2 -device rocker,id=rocker0,name=sw0,...`,
//! PCI `1b36:0006`, Class `0x0280`), Intel VT-d IOMMU Domain `33` (`IOVA = 0x4A00_0000`),
//! `BAR0` `8 KiB` (`0x2000`) 32-Bit MMIO Register Map (`QEMU hw/net/rocker/rocker_hw.h`),
//! `32B` `RockerDescWire` & `8B` `RockerTlvHdrWire` 64-Bit Bus-Master DMA Ring Wire Codecs,
//! and Lock-Free `RockerTelemetry` Snapshot.

/// Red Hat, Inc. / QEMU PCI Vendor ID (`1b36:0006`).
pub const ROCKER_PCI_VENDOR_ID: u16 = 0x1b36;

/// Red Hat / QEMU `Rocker` OF-DPA OpenFlow Switch PCI Device ID (`1b36:0006`).
pub const ROCKER_PCI_DEVICE_ID: u16 = 0x0006;

/// PCI Base Class Code for Network Controllers (`0x02`).
pub const ROCKER_PCI_CLASS: u8 = 0x02;

/// PCI Subclass Code for Other Network / Multi-Port Switch Controllers (`0x80`).
pub const ROCKER_PCI_SUBCLASS: u8 = 0x80;

/// PCI Programming Interface for QEMU `Rocker` Switch Controllers (`0x00`).
pub const ROCKER_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-rocker` (`Domain 33`).
pub const VTD_ROCKER_DOMAIN_ID: u16 = 33;

/// Base Intel VT-d IOVA (`0x4A00_0000 < 4 GiB`) mapped in Domain `33` for the `16 KiB` (`4`-page)
/// `DmaCoherent` region (`CMD` ring + `EVENT` ring + 4 KiB TLV buffer + `TX`/`RX` ring).
pub const ROCKER_DMA_IOVA_BASE: u64 = 0x0000_0000_4A00_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `33`.
pub const ROCKER_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) mapped in VT-d Domain `33`.
pub const ROCKER_DMA_NUM_PAGES: usize = 4;

/// Total byte size (`16 KiB` = `16384` bytes) of the `drv-pci-rocker` VT-d Domain `33` DMA region.
pub const ROCKER_DMA_REGION_BYTES: usize = ROCKER_DMA_PAGE_BYTES * ROCKER_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) holding the `CMD` `RockerDescWire` descriptor ring (`0x4A00_0000`).
pub const ROCKER_DMA_CMD_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding the `EVENT` `RockerDescWire` descriptor ring (`0x4A00_1000`).
pub const ROCKER_DMA_EVENT_PAGE_IDX: usize = 1;

/// Page index (`2`, `+0x2000`) holding the 4 KiB OF-DPA TLV payload buffer (`0x4A00_2000`).
pub const ROCKER_DMA_TLV_PAGE_IDX: usize = 2;

/// Page index (`3`, `+0x3000`) holding the `TX`/`RX` packet descriptor ring (`0x4A00_3000`).
pub const ROCKER_DMA_TXRX_PAGE_IDX: usize = 3;

/// Number of `32B` `RockerDescWire` slots (`16`) staged in the `CMD` DMA descriptor ring.
pub const ROCKER_CMD_RING_SLOTS: usize = 16;

/// Byte capacity (`256` bytes) per `CMD` slot inside the 4 KiB TLV payload page (`16 * 256 = 4096`).
pub const ROCKER_TLV_SLOT_BYTES: usize = 256;

/// Base VT-d IOVA (`0x4A00_0000`) of the `CMD` `RockerDescWire` ring.
pub const ROCKER_CMD_RING_IOVA_BASE: u64 = ROCKER_DMA_IOVA_BASE;

/// Base VT-d IOVA (`0x4A00_1000`) of the `EVENT` `RockerDescWire` ring.
pub const ROCKER_EVENT_RING_IOVA_BASE: u64 = ROCKER_DMA_IOVA_BASE + 0x1000;

/// Base VT-d IOVA (`0x4A00_2000`) of the 4 KiB OF-DPA TLV payload buffer page.
pub const ROCKER_TLV_BUF_IOVA_BASE: u64 = ROCKER_DMA_IOVA_BASE + 0x2000;

/// Base VT-d IOVA (`0x4A00_3000`) of the `TX`/`RX` descriptor ring page.
pub const ROCKER_TXRX_RING_IOVA_BASE: u64 = ROCKER_DMA_IOVA_BASE + 0x3000;

// ---------------------------------------------------------------------------
// Authentic QEMU `hw/net/rocker/rocker_hw.h` `BAR0` (`8 KiB` `0x2000`) MMIO Map
// ---------------------------------------------------------------------------

/// Primary PCI BAR index (`BAR0`, `8 KiB` 32-bit MMIO) exposing QEMU `Rocker` switch registers.
pub const ROCKER_BAR0_MMIO_INDEX: usize = 0;

/// Full byte size (`8 KiB` = `0x2000`) of the QEMU `Rocker` `BAR0` MMIO register aperture.
pub const ROCKER_BAR0_MMIO_BYTES: usize = 0x2000;

/// Minimum MMIO BAR aperture (`1 KiB` = `0x0400`) covering all `Rocker` control & switch ID regs.
pub const ROCKER_MIN_MMIO_BYTES: usize = 0x0400;

/// BAR0 `+0x0000`: Bogus register 0 (`BOGUS_REG0` — reads `0xDEAD_BABE` on live QEMU hardware).
pub const ROCKER_REG_BOGUS0: usize = 0x0000;

/// BAR0 `+0x0004`: Bogus register 1 (`BOGUS_REG1` — reads `0xDEAD_BABE` on live QEMU hardware).
pub const ROCKER_REG_BOGUS1: usize = 0x0004;

/// BAR0 `+0x0008`: Bogus register 2 (`BOGUS_REG2` — reads `0xDEAD_BABE` on live QEMU hardware).
pub const ROCKER_REG_BOGUS2: usize = 0x0008;

/// BAR0 `+0x000C`: Bogus register 3 (`BOGUS_REG3` — reads `0xDEAD_BABE` on live QEMU hardware).
pub const ROCKER_REG_BOGUS3: usize = 0x000C;

/// BAR0 `+0x0010`: 32-bit RW test register (`TEST_REG` — writing `v` returns `v * 2` on live QEMU).
pub const ROCKER_REG_TEST_REG: usize = 0x0010;

/// BAR0 `+0x0018`: Low 32 bits of 64-bit RW test register (`TEST_REG64` low word).
pub const ROCKER_REG_TEST_REG64_LO: usize = 0x0018;

/// BAR0 `+0x001C`: High 32 bits of 64-bit RW test register (`TEST_REG64` high word).
pub const ROCKER_REG_TEST_REG64_HI: usize = 0x001C;

/// BAR0 `+0x0020`: Test MSI-X interrupt vector trigger (`TEST_IRQ`).
pub const ROCKER_REG_TEST_IRQ: usize = 0x0020;

/// BAR0 `+0x0028`: Low 32 bits of test DMA physical/IOVA address (`TEST_DMA_ADDR` low word).
pub const ROCKER_REG_TEST_DMA_ADDR_LO: usize = 0x0028;

/// BAR0 `+0x002C`: High 32 bits of test DMA physical/IOVA address (`TEST_DMA_ADDR` high word).
pub const ROCKER_REG_TEST_DMA_ADDR_HI: usize = 0x002C;

/// BAR0 `+0x0030`: Byte length of test DMA operation (`TEST_DMA_SIZE`).
pub const ROCKER_REG_TEST_DMA_SIZE: usize = 0x0030;

/// BAR0 `+0x0034`: Test DMA control trigger (`TEST_DMA_CTRL` — MUST NOT be rung during safe init).
pub const ROCKER_REG_TEST_DMA_CTRL: usize = 0x0034;

/// BAR0 `+0x0100`: Base offset of per-ring `32B` DMA descriptor control blocks (`DMA_DESC_BASE`).
pub const ROCKER_REG_DMA_DESC_BASE: usize = 0x0100;

/// Stride (`0x20` = `32` bytes) between consecutive ring control blocks (`CMD=0`, `EVENT=1`, ...).
pub const ROCKER_DMA_DESC_STRIDE: usize = 0x0020;

/// Ring index `0`: Synchronous / OF-DPA management `CMD` ring (`0x0100`).
pub const ROCKER_RING_INDEX_CMD: usize = 0;

/// Ring index `1`: Asynchronous link / packet-in `EVENT` ring (`0x0120`).
pub const ROCKER_RING_INDEX_EVENT: usize = 1;

/// Ring block `+0x00`: Low 32 bits of descriptor ring base IOVA (`DMA_DESC_ADDR` low).
pub const ROCKER_DMA_DESC_ADDR_LO_OFF: usize = 0x00;

/// Ring block `+0x04`: High 32 bits of descriptor ring base IOVA (`DMA_DESC_ADDR` high).
pub const ROCKER_DMA_DESC_ADDR_HI_OFF: usize = 0x04;

/// Ring block `+0x08`: Number of `32B` descriptors in ring (`DMA_DESC_SIZE`, power of 2).
pub const ROCKER_DMA_DESC_SIZE_OFF: usize = 0x08;

/// Ring block `+0x0C`: Producer head index (`DMA_DESC_HEAD` — MUST NOT be rung during safe init).
pub const ROCKER_DMA_DESC_HEAD_OFF: usize = 0x0C;

/// Ring block `+0x10`: Consumer tail index (`DMA_DESC_TAIL`).
pub const ROCKER_DMA_DESC_TAIL_OFF: usize = 0x10;

/// Ring block `+0x14`: Ring control word (`DMA_DESC_CTRL`, bit 0 = reset).
pub const ROCKER_DMA_DESC_CTRL_OFF: usize = 0x14;

/// Ring block `+0x18`: Interrupt completion credit return (`DMA_DESC_CREDITS`).
pub const ROCKER_DMA_DESC_CREDITS_OFF: usize = 0x18;

/// BAR0 `+0x0300`: Switch master control register (`CONTROL`).
pub const ROCKER_REG_CONTROL: usize = 0x0300;

/// `ROCKER_REG_CONTROL` bit `0` (`1 << 0`): Software switch reset (`CONTROL_RESET`).
pub const ROCKER_CONTROL_RESET: u32 = 1 << 0;

/// BAR0 `+0x0304`: Front-panel physical 10GbE port count (`PORT_PHYS_COUNT`).
pub const ROCKER_REG_PORT_PHYS_COUNT: usize = 0x0304;

/// BAR0 `+0x0310`: Front-panel physical port link status bitmap (`PORT_PHYS_LINK_STATUS`, 64-bit).
pub const ROCKER_REG_PORT_PHYS_LINK_STATUS: usize = 0x0310;

/// BAR0 `+0x0318`: Front-panel physical port enable bitmap (`PORT_PHYS_ENABLE`, 64-bit).
pub const ROCKER_REG_PORT_PHYS_ENABLE: usize = 0x0318;

/// BAR0 `+0x0320`: Low 32 bits of 64-bit OpenFlow Datapath / Switch ID (`SWITCH_ID` low word).
pub const ROCKER_REG_SWITCH_ID_LO: usize = 0x0320;

/// BAR0 `+0x0324`: High 32 bits of 64-bit OpenFlow Datapath / Switch ID (`SWITCH_ID` high word).
pub const ROCKER_REG_SWITCH_ID_HI: usize = 0x0324;

/// Authentic QEMU `Rocker` `BOGUS_REG0..3` signature (`0xDEAD_BABE`).
pub const ROCKER_BOGUS_MAGIC: u32 = 0xDEAD_BABE;

/// Default RXNU Stage M164 64-bit OpenFlow Switch ID (`"RXNU\0\0\0\x33"` = `0x5258_4E55_0000_0033`).
pub const ROCKER_DEFAULT_SWITCH_ID: u64 = 0x5258_4E55_0000_0033;

/// Default front-panel physical 10GbE port count (`-global rocker.len-ports=2`).
pub const ROCKER_DEFAULT_PHYS_PORTS: u32 = 2;

// ---------------------------------------------------------------------------
// QEMU `Rocker` OF-DPA Management `CMD` TLV Command Types & Completion Status
// ---------------------------------------------------------------------------

/// Invalid / null OF-DPA TLV command type (`0` — rejected with `KernReturn::InvalidArgument`).
pub const ROCKER_TLV_CMD_TYPE_NONE: u16 = 0;

/// `ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS` (`1`): Query front-panel port speed/duplex/MAC/MTU.
pub const ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS: u16 = 1;

/// `ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS` (`2`): Update front-panel port speed/MAC/learning.
pub const ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS: u16 = 2;

/// `ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD` (`7`): Install an OF-DPA hardware flow table entry.
pub const ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD: u16 = 7;

/// `ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD` (`8`): Modify an existing OF-DPA flow table entry.
pub const ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD: u16 = 8;

/// `ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL` (`9`): Delete an OF-DPA flow table entry.
pub const ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL: u16 = 9;

/// `ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS` (`10`): Query OF-DPA flow hit/byte counters.
pub const ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS: u16 = 10;

/// `ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD` (`11`): Install an OF-DPA L2/L3 group bucket entry.
pub const ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD: u16 = 11;

/// Descriptor completion status `0` (`OK`, host-owned / no error).
pub const ROCKER_COMP_ERR_OK: u16 = 0;

/// Descriptor `comp_err` bit `15` (`0x8000`): Device ownership / generation flip bit.
pub const ROCKER_DESC_COMP_ERR_GEN: u16 = 1 << 15;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleRockerOfDpaSwitch`)
// ---------------------------------------------------------------------------

pub const IOREG_ROCKER_CLASS: &str = "AppleRockerOfDpaSwitch";
pub const IOREG_ROCKER_DRIVER_NAME: &str = "drv-pci-rocker";
pub const IOREG_ROCKER_BUNDLE_ID: &str = "com.rxnu.driver.AppleRockerOfDpaSwitch";
pub const IOREG_ROCKER_TRANSPORT: &str = "PCIe-MMIO-DMA-TLV-OFDPA-10GbE";

// ---------------------------------------------------------------------------
// `32B` `RockerDescWire` & `8B` `RockerTlvHdrWire` Bus-Master DMA Wire Codecs
// ---------------------------------------------------------------------------

/// 32-byte QEMU `Rocker` DMA ring descriptor (`struct rocker_desc` in `rocker_hw.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RockerDescWire {
    pub buf_addr: u64,
    pub cookie: u64,
    pub buf_size: u16,
    pub tlv_size: u16,
    pub rsvd: [u8; 10],
    pub comp_err: u16,
}

impl RockerDescWire {
    pub const SIZE: usize = 32;

    #[inline]
    pub const fn new(buf_addr: u64, cookie: u64, buf_size: u16, tlv_size: u16) -> Self {
        Self {
            buf_addr,
            cookie,
            buf_size,
            tlv_size,
            rsvd: [0u8; 10],
            comp_err: ROCKER_COMP_ERR_OK,
        }
    }

    pub fn encode(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.buf_addr.to_le_bytes());
        out[8..16].copy_from_slice(&self.cookie.to_le_bytes());
        out[16..18].copy_from_slice(&self.buf_size.to_le_bytes());
        out[18..20].copy_from_slice(&self.tlv_size.to_le_bytes());
        out[20..30].copy_from_slice(&self.rsvd);
        out[30..32].copy_from_slice(&self.comp_err.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut rsvd = [0u8; 10];
        rsvd.copy_from_slice(&raw[20..30]);
        Some(Self {
            buf_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            cookie: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            buf_size: u16::from_le_bytes([raw[16], raw[17]]),
            tlv_size: u16::from_le_bytes([raw[18], raw[19]]),
            rsvd,
            comp_err: u16::from_le_bytes([raw[30], raw[31]]),
        })
    }
}

/// 8-byte QEMU `Rocker` TLV attribute header (`struct rocker_tlv` in `rocker_hw.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RockerTlvHdrWire {
    pub tlv_type: u32,
    pub tlv_len: u32,
}

impl RockerTlvHdrWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(tlv_type: u32, tlv_len: u32) -> Self {
        Self { tlv_type, tlv_len }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.tlv_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.tlv_len.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            tlv_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tlv_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleRockerOfDpaSwitch`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RockerTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub bogus_magic: u32,
    pub switch_id: u64,
    pub phys_ports: u32,
    pub ofdpa_cmd_probes: u64,
}

impl RockerTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_ROCKER_DOMAIN_ID,
            iova_base: ROCKER_DMA_IOVA_BASE,
            bogus_magic: 0,
            switch_id: 0,
            phys_ports: 0,
            ofdpa_cmd_probes: 0,
        }
    }
}

#[path = "consts_spec_w29.rs"]
mod consts_spec_w29;
pub use self::consts_spec_w29::*;
