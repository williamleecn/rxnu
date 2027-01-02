#![forbid(unsafe_code)]

//! Stage M134 (`v25.4.0`) — VMware `vmxnet3` `10GbE` Paravirtual PCIe Ethernet Controller
//! (`-netdev user,id=net3,net=10.0.5.0/24 -device vmxnet3,id=vmxnet0,netdev=net3,mac=52:54:00:15:ad:07`,
//! PCI `15ad:07b0`, Class `0x0200`), Intel VT-d IOMMU Domain `27` (`IOVA = 0x4400_0000`),
//! BAR0 `4 KiB` PT Passthrough Doorbell MMIO & BAR1 `4 KiB` VD Virtual Driver Command MMIO
//! Register Map, `16B` `Vmxnet3TxDescWire` & `16B` `Vmxnet3RxDescWire` Bus-Master DMA Ring
//! Codecs, and Lock-Free `Vmxnet3Telemetry` Snapshot.

/// VMware, Inc. PCI Vendor ID (`15ad:07b0`).
pub const VMXNET3_PCI_VENDOR_ID: u16 = 0x15AD;

/// VMware VMXNET3 Paravirtual `10GbE` PCIe Ethernet Controller Device ID (`15ad:07b0`).
pub const VMXNET3_PCI_DEVICE_ID: u16 = 0x07B0;

/// PCI Base Class Code for Network Controllers (`0x02`).
pub const VMXNET3_PCI_CLASS: u8 = 0x02;

/// PCI Subclass Code for Ethernet Controllers (`0x00`).
pub const VMXNET3_PCI_SUBCLASS: u8 = 0x00;

/// PCI Programming Interface for Ethernet Controllers (`0x00`).
pub const VMXNET3_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-vmxnet3` (`Domain 27`).
pub const VTD_VMXNET3_DOMAIN_ID: u16 = 27;

/// Base Intel VT-d IOVA (`0x4400_0000 < 4 GiB`) mapped in Domain `27` for the 16 KiB (`4`-page)
/// `DmaCoherent` region (`DriverShared` + TX/RX/Comp rings + packet buffer).
pub const VMXNET3_DMA_IOVA_BASE: u64 = 0x0000_0000_4400_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `27`.
pub const VMXNET3_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) in Domain `27`.
pub const VMXNET3_DMA_NUM_PAGES: usize = 4;

/// Total byte size (`16 KiB`) of the `drv-pci-vmxnet3` VT-d Domain `27` DMA region.
pub const VMXNET3_DMA_REGION_BYTES: usize = VMXNET3_DMA_PAGE_BYTES * VMXNET3_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) holding `Vmxnet3_DriverShared` (`magic = 0xBABE_EEEF`).
pub const VMXNET3_DMA_SHARED_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding the `Vmxnet3TxDescWire` TX ring (`0x000`) and TX Comp ring (`0x800`).
pub const VMXNET3_DMA_TX_RING_PAGE_IDX: usize = 1;

/// Page index (`2`, `+0x2000`) holding the `Vmxnet3RxDescWire` RX ring (`0x000`) and RX Comp ring (`0x800`).
pub const VMXNET3_DMA_RX_RING_PAGE_IDX: usize = 2;

/// Page index (`3`, `+0x3000`) holding TX (`0x000..0x800`) and RX (`0x800..0x1000`) packet buffers.
pub const VMXNET3_DMA_PKT_BUF_PAGE_IDX: usize = 3;

/// Byte offset (`0x800`) within a ring page where the 16-byte Completion Ring begins.
pub const VMXNET3_DMA_COMP_SUBRING_OFFSET: usize = 0x800;

/// Number of 16-byte descriptors in the TX ring (`32` descriptors = `512` bytes, `32`-aligned).
pub const VMXNET3_TX_RING_LEN: usize = 32;

/// Number of 16-byte descriptors in the RX ring (`32` descriptors = `512` bytes, `32`-aligned).
pub const VMXNET3_RX_RING_LEN: usize = 32;

/// Minimum valid Ethernet II frame payload length (`14`-byte L2 header).
pub const VMXNET3_ETH_MIN_FRAME_BYTES: usize = 14;

/// Maximum untagged IEEE 802.3 Ethernet frame length (`1518` bytes).
pub const VMXNET3_ETH_MAX_FRAME_BYTES: usize = 1518;

/// Default QEMU Stage M134 VMware `vmxnet3` station MAC (`52:54:00:15:ad:07`).
pub const VMXNET3_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07];

/// Default VMware `vmxnet3` paravirtual link speed (`10000` Mbps = `10GbE`).
pub const VMXNET3_DEFAULT_SPEED_MBPS: u32 = 10_000;

// ---------------------------------------------------------------------------
// BAR0 Passthrough (`PT`) MMIO Aperture & Doorbell Registers (`4 KiB`)
// ---------------------------------------------------------------------------

/// PCI BAR index (`BAR0`) exposing the `4 KiB` VMXNET3 Passthrough (`PT`) MMIO registers.
pub const VMXNET3_BAR0_PT_INDEX: usize = 0;

/// Minimum accepted BAR0 MMIO window size (`0x40` bytes for compact test windows; `0x1000` on QEMU).
pub const VMXNET3_BAR0_MIN_BYTES: usize = 0x40;

/// Canonical QEMU `vmxnet3` BAR0 PT MMIO aperture size (`0x1000` = `4 KiB`).
pub const VMXNET3_BAR0_QEMU_BYTES: usize = 0x1000;

/// BAR0 `+0x000` (`RW u32`, stride `8`): `IMR` Interrupt Mask Register (`1` = masked).
pub const VMXNET3_REG_IMR: usize = 0x000;

/// BAR0 `+0x600` (`RW u32`, stride `8`): `TXPROD` TX Queue 0 Producer Index Doorbell.
pub const VMXNET3_REG_TXPROD: usize = 0x600;

/// BAR0 `+0x800` (`RW u32`, stride `8`): `RXPROD` RX Queue 0 Ring 0 Producer Index Doorbell.
pub const VMXNET3_REG_RXPROD: usize = 0x800;

/// BAR0 `+0xA00` (`RW u32`, stride `8`): `RXPROD2` RX Queue 0 Ring 1 Producer Index Doorbell.
pub const VMXNET3_REG_RXPROD2: usize = 0xA00;

// ---------------------------------------------------------------------------
// BAR1 Virtual Driver (`VD`) MMIO Aperture & Control Registers (`4 KiB`)
// ---------------------------------------------------------------------------

/// PCI BAR index (`BAR1`) exposing the `4 KiB` VMXNET3 Virtual Driver (`VD`) MMIO registers.
pub const VMXNET3_BAR1_VD_INDEX: usize = 1;

/// Minimum required BAR1 VD MMIO aperture size (`0x40` bytes; covers `VRRS..ECR`).
pub const VMXNET3_BAR1_MIN_BYTES: usize = 0x40;

/// Canonical QEMU `vmxnet3` BAR1 VD MMIO aperture size (`0x1000` = `4 KiB`).
pub const VMXNET3_BAR1_QEMU_BYTES: usize = 0x1000;

/// BAR1 `+0x000` (`RW u32`): `VRRS` VMXNET3 Revision Report Selection (`ver = 1`).
pub const VMXNET3_REG_VRRS: usize = 0x000;

/// BAR1 `+0x008` (`RW u32`): `UVRS` UPT (Uniform Pass-Through) Version Report Selection (`ver = 1`).
pub const VMXNET3_REG_UVRS: usize = 0x008;

/// BAR1 `+0x010` (`RW u32`): `DSL` Driver Shared Address Low (`bits 31:0` of `DriverShared` IOVA).
pub const VMXNET3_REG_DSL: usize = 0x010;

/// BAR1 `+0x018` (`RW u32`): `DSH` Driver Shared Address High (`bits 63:32` of `DriverShared` IOVA).
pub const VMXNET3_REG_DSH: usize = 0x018;

/// BAR1 `+0x020` (`RW u32`): `CMD` Synchronous Device Command & Status Register.
pub const VMXNET3_REG_CMD: usize = 0x020;

/// BAR1 `+0x028` (`RW u32`): `MACL` Station MAC Address Low (`bytes 0..4` in little-endian).
pub const VMXNET3_REG_MACL: usize = 0x028;

/// BAR1 `+0x030` (`RW u32`): `MACH` Station MAC Address High (`bytes 4..6` in low 16 bits).
pub const VMXNET3_REG_MACH: usize = 0x030;

/// BAR1 `+0x038` (`RO u32`): `ICR` Interrupt Cause Register.
pub const VMXNET3_REG_ICR: usize = 0x038;

/// BAR1 `+0x040` (`RW u32`): `ECR` Event Cause Register.
pub const VMXNET3_REG_ECR: usize = 0x040;

// ---------------------------------------------------------------------------
// VMXNET3 BAR1 `CMD` Opcodes & `DriverShared` Magic (`QEMU hw/net/vmxnet3.h`)
// ---------------------------------------------------------------------------

/// `CMD` `0xCAFE_0000`: Activate VMXNET3 device and latch `DSL`/`DSH` `DriverShared` queues.
pub const VMXNET3_CMD_ACTIVATE_DEV: u32 = 0xCAFE_0000;

/// `CMD` `0xCAFE_0001`: Quiesce active VMXNET3 TX/RX DMA rings.
pub const VMXNET3_CMD_QUIESCE_DEV: u32 = 0xCAFE_0001;

/// `CMD` `0xCAFE_0002`: Soft-reset VMXNET3 virtual device state.
pub const VMXNET3_CMD_RESET_DEV: u32 = 0xCAFE_0002;

/// `CMD` `0xCAFE_0003`: Update RX filter mode (unicast/multicast/broadcast/promiscuous).
pub const VMXNET3_CMD_UPDATE_RX_MODE: u32 = 0xCAFE_0003;

/// `CMD` `0xCAFE_0004`: Reload multicast MAC filter table from `DriverShared`.
pub const VMXNET3_CMD_UPDATE_MAC_FILTERS: u32 = 0xCAFE_0004;

/// `CMD` `0xF00D_0000`: Query last command / activation status word.
pub const VMXNET3_CMD_GET_STATUS: u32 = 0xF00D_0000;

/// `CMD` `0xF00D_0001`: Flush per-queue hardware statistics into `DriverShared`.
pub const VMXNET3_CMD_GET_STATS: u32 = 0xF00D_0001;

/// `CMD` `0xF00D_0002`: Query link state (`bit 0 = link_up`, `bits 31:16 = speed_mbps`, e.g. `10000`).
pub const VMXNET3_CMD_GET_LINK: u32 = 0xF00D_0002;

/// `CMD` `0xF00D_0003`: Query permanent hardware MAC low 32 bits (`bytes 0..4`).
pub const VMXNET3_CMD_GET_PERM_MAC_LO: u32 = 0xF00D_0003;

/// `CMD` `0xF00D_0004`: Query permanent hardware MAC high 16 bits (`bytes 4..6`).
pub const VMXNET3_CMD_GET_PERM_MAC_HI: u32 = 0xF00D_0004;

/// `Vmxnet3_DriverShared` revision 1 magic signature (`0xBABE_EEEF`) at `DriverShared + 0x00`.
pub const VMXNET3_DRIVER_SHARED_MAGIC: u32 = 0xBABE_EEEF;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleVMXNET3Ethernet`)
// ---------------------------------------------------------------------------

pub const IOREG_VMXNET3_CLASS: &str = "AppleVMXNET3Ethernet";
pub const IOREG_VMXNET3_DRIVER_NAME: &str = "drv-pci-vmxnet3";
pub const IOREG_VMXNET3_BUNDLE_ID: &str = "com.rxnu.driver.AppleVMXNET3Ethernet";
pub const IOREG_VMXNET3_TRANSPORT: &str = "PCIe-MMIO-DMA-VMXNET3";

// ---------------------------------------------------------------------------
// VMXNET3 16-Byte Bus-Master DMA Ring Wire Codecs (`TxDesc` & `RxDesc`)
// ---------------------------------------------------------------------------

/// `Vmxnet3TxDescWire.word2` 14-bit payload byte length mask (`bits 13:0`).
pub const VMXNET3_TXD_LEN_MASK: u32 = 0x0000_3FFF;

/// `Vmxnet3TxDescWire.word2` Generation bit (`bit 14`, `1 << 14`).
pub const VMXNET3_TXD_GEN: u32 = 1 << 14;

/// `Vmxnet3TxDescWire.word3` End-Of-Packet bit (`bit 12`, `1 << 12`).
pub const VMXNET3_TXD_EOP: u32 = 1 << 12;

/// `Vmxnet3TxDescWire.word3` Completion-Queue notification request bit (`bit 13`, `1 << 13`).
pub const VMXNET3_TXD_CQ: u32 = 1 << 13;

/// 16-byte VMware `vmxnet3` Transmit Ring Descriptor (`Vmxnet3_TxDesc`, little-endian x86_64).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Vmxnet3TxDescWire {
    pub addr: u64,
    pub word2: u32,
    pub word3: u32,
}

impl Vmxnet3TxDescWire {
    pub const SIZE: usize = 16;

    /// Constructs a 16-byte TX descriptor with `len` (`14-bit`), `gen`, `eop`, and `cq` flags.
    #[inline]
    pub const fn new_frame(addr: u64, len: u16, gen: bool, eop: bool, cq: bool) -> Self {
        let gen_bit = if gen { VMXNET3_TXD_GEN } else { 0 };
        let eop_bit = if eop { VMXNET3_TXD_EOP } else { 0 };
        let cq_bit = if cq { VMXNET3_TXD_CQ } else { 0 };
        Self {
            addr,
            word2: ((len as u32) & VMXNET3_TXD_LEN_MASK) | gen_bit,
            word3: eop_bit | cq_bit,
        }
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.word2 & VMXNET3_TXD_LEN_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn gen(&self) -> bool {
        (self.word2 & VMXNET3_TXD_GEN) != 0
    }

    #[inline]
    pub const fn eop(&self) -> bool {
        (self.word3 & VMXNET3_TXD_EOP) != 0
    }

    #[inline]
    pub const fn cq(&self) -> bool {
        (self.word3 & VMXNET3_TXD_CQ) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.word2.to_le_bytes());
        out[12..16].copy_from_slice(&self.word3.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            word2: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            word3: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// `Vmxnet3RxDescWire.word2` 14-bit RX buffer byte length mask (`bits 13:0`).
pub const VMXNET3_RXD_LEN_MASK: u32 = 0x0000_3FFF;

/// `Vmxnet3RxDescWire.word2` Buffer Type bit (`bit 14`: `0 = HEAD`, `1 = BODY`).
pub const VMXNET3_RXD_BTYPE_BODY: u32 = 1 << 14;

/// `Vmxnet3RxDescWire.word2` Generation bit (`bit 31`, `1 << 31`).
pub const VMXNET3_RXD_GEN: u32 = 1 << 31;

/// 16-byte VMware `vmxnet3` Receive Ring Descriptor (`Vmxnet3_RxDesc`, little-endian x86_64).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Vmxnet3RxDescWire {
    pub addr: u64,
    pub word2: u32,
    pub word3: u32,
}

impl Vmxnet3RxDescWire {
    pub const SIZE: usize = 16;

    /// Constructs a 16-byte RX buffer descriptor with `len` (`14-bit`), `btype_body`, and `gen`.
    #[inline]
    pub const fn new_buffer(addr: u64, len: u16, btype_body: bool, gen: bool) -> Self {
        let btype_bit = if btype_body { VMXNET3_RXD_BTYPE_BODY } else { 0 };
        let gen_bit = if gen { VMXNET3_RXD_GEN } else { 0 };
        Self {
            addr,
            word2: ((len as u32) & VMXNET3_RXD_LEN_MASK) | btype_bit | gen_bit,
            word3: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.word2 & VMXNET3_RXD_LEN_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn btype_body(&self) -> bool {
        (self.word2 & VMXNET3_RXD_BTYPE_BODY) != 0
    }

    #[inline]
    pub const fn gen(&self) -> bool {
        (self.word2 & VMXNET3_RXD_GEN) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.word2.to_le_bytes());
        out[12..16].copy_from_slice(&self.word3.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            word2: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            word3: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVMXNET3Ethernet`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Vmxnet3Telemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub ver_mask: u32,
    pub link_up: bool,
    pub speed_mbps: u32,
    pub mac_addr: [u8; 6],
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

impl Default for Vmxnet3Telemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl Vmxnet3Telemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VMXNET3_DOMAIN_ID,
            iova_base: VMXNET3_DMA_IOVA_BASE,
            ver_mask: 0,
            link_up: false,
            speed_mbps: 0,
            mac_addr: [0u8; 6],
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}

#[path = "consts_spec_w28.rs"]
mod consts_spec_w28;
pub use self::consts_spec_w28::*;
