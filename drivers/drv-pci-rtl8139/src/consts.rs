#![forbid(unsafe_code)]

//! Stage M139 (`v26.4.0`) — Realtek `RTL8139C+` (`rtl8139`) PCIe Fast Ethernet Controller
//! (`-netdev user,id=rtl0,net=10.0.6.0/24 -device rtl8139,id=rtl8139_0,netdev=rtl0,mac=52:54:00:10:ec:39`,
//! PCI `10ec:8139`, Class `0x0200`), Intel VT-d IOMMU Domain `28` (`IOVA = 0x4500_0000`),
//! BAR1 `256B` (`0x100`) 32-bit MMIO Register Map (`QEMU hw/net/rtl8139.c`), `16B`
//! `Rtl8139CpTxDescWire` `C+` 64-bit / Classic 4-Slot Bus-Master DMA Ring Constants, and
//! Lock-Free `Rtl8139Telemetry` Snapshot.

/// Realtek Semiconductor Corp. PCI Vendor ID (`10ec:8139`).
pub const RTL8139_PCI_VENDOR_ID: u16 = 0x10EC;

/// Realtek `RTL8139C+` Fast Ethernet PCIe Controller Device ID (`10ec:8139`).
pub const RTL8139_PCI_DEVICE_ID: u16 = 0x8139;

/// PCI Base Class Code for Network Controllers (`0x02`).
pub const RTL8139_PCI_CLASS: u8 = 0x02;

/// PCI Subclass Code for Ethernet Controllers (`0x00`).
pub const RTL8139_PCI_SUBCLASS: u8 = 0x00;

/// PCI Programming Interface for Ethernet Controllers (`0x00`).
pub const RTL8139_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-rtl8139` (`Domain 28`).
pub const VTD_RTL8139_DOMAIN_ID: u16 = 28;

/// Base Intel VT-d IOVA (`0x4500_0000 < 4 GiB`) mapped in Domain `28` for the 16 KiB (`4`-page)
/// `DmaCoherent` region (`8 KiB` RX ring buffer + `4 x 2 KiB` classic TX slot buffers).
pub const RTL8139_DMA_IOVA_BASE: u64 = 0x0000_0000_4500_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `28`.
pub const RTL8139_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) in Domain `28`.
pub const RTL8139_DMA_NUM_PAGES: usize = 4;

/// Total byte size (`16 KiB`) of the `drv-pci-rtl8139` VT-d Domain `28` DMA region.
pub const RTL8139_DMA_REGION_BYTES: usize = RTL8139_DMA_PAGE_BYTES * RTL8139_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) where the `8 KiB` `RBSTART` RX DMA ring buffer begins.
pub const RTL8139_DMA_RX_BUF_PAGE0_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding the upper half of the `8 KiB` RX DMA ring buffer.
pub const RTL8139_DMA_RX_BUF_PAGE1_IDX: usize = 1;

/// Page index (`2`, `+0x2000`) holding classic TX DMA slot `0` (`+0x000`) and slot `1` (`+0x800`).
pub const RTL8139_DMA_TX_BUF_PAGE0_IDX: usize = 2;

/// Page index (`3`, `+0x3000`) holding classic TX DMA slot `2` (`+0x000`) and slot `3` (`+0x800`).
pub const RTL8139_DMA_TX_BUF_PAGE1_IDX: usize = 3;

/// Byte offset (`0x2000`) from `RTL8139_DMA_IOVA_BASE` to classic TX slot `0` (`0x4500_2000`).
pub const RTL8139_TX_DMA_OFFSET: usize = 0x2000;

/// Base VT-d IOVA (`0x4500_2000`) of the 4 rotating 2 KiB TX DMA slot buffers.
pub const RTL8139_TX_DMA_IOVA_BASE: u64 = RTL8139_DMA_IOVA_BASE + (RTL8139_TX_DMA_OFFSET as u64);

/// Number of classic rotating TX DMA descriptor/address slots (`TSD0..TSD3`, `TSAD0..TSAD3`).
pub const RTL8139_TX_SLOT_COUNT: usize = 4;

/// Byte stride (`0x800` = `2 KiB`) of each rotating TX DMA buffer slot (`0x4500_2000 + slot * 0x800`).
pub const RTL8139_TX_SLOT_STRIDE_BYTES: usize = 0x800;

/// Bounded iteration cap (`64`) when polling `RTL_REG_CMD` (`0x37`) for `RTL_CMD_RST` self-clear.
pub const RTL8139_RST_POLL_LIMIT: usize = 64;

/// Minimum valid Ethernet II frame length accepted by `transmit_probe_frame` (`14`-byte L2 header).
pub const RTL8139_ETH_MIN_FRAME_BYTES: usize = 14;

/// Minimum IEEE 802.3 Ethernet payload length on wire excluding 4-byte FCS (`60` bytes).
pub const RTL8139_ETH_MIN_WIRE_BYTES: usize = 60;

/// Maximum untagged IEEE 802.3 Ethernet frame length (`1518` bytes).
pub const RTL8139_ETH_MAX_FRAME_BYTES: usize = 1518;

/// Default QEMU Stage M139 Realtek `rtl8139` station MAC (`52:54:00:10:ec:39`).
pub const RTL8139_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x10, 0xEC, 0x39];

/// Canonical Realtek `RTL8139C+` 100BASE-TX Fast Ethernet link speed (`100` Mbps).
pub const RTL8139_SPEED_100M_MBPS: u32 = 100;

// ---------------------------------------------------------------------------
// BAR1 `256B` (`0x100`) 32-Bit MMIO Aperture & Register Map (`QEMU hw/net/rtl8139.c`)
// ---------------------------------------------------------------------------

/// PCI BAR index (`BAR1`) exposing the `256B` 32-bit MMIO window (`BAR0` is I/O port on QEMU `rtl8139`).
pub const RTL8139_BAR1_MMIO_INDEX: usize = 1;

/// Fallback PCI BAR index (`BAR0`) checked only if `BAR1` is unmapped in synthetic unit tests.
pub const RTL8139_BAR0_FALLBACK_INDEX: usize = 0;

/// Required minimum byte size (`256B` = `0x100`) of the Realtek `RTL8139C+` BAR1 MMIO aperture.
pub const RTL8139_BAR1_MMIO_BYTES: usize = 0x100;

/// BAR1 `+0x00` (`RW u32`/`u8[6]`): `IDR0..IDR3` Station Hardware MAC Address bytes `0..4`.
pub const RTL_REG_IDR0: usize = 0x00;

/// BAR1 `+0x04` (`RW u16`/`u32`): `IDR4..IDR5` Station Hardware MAC Address bytes `4..6`.
pub const RTL_REG_IDR4: usize = 0x04;

/// BAR1 `+0x10` (`RW u32[4]`, `0x10, 0x14, 0x18, 0x1C`): `TSD0..TSD3` Classic TX Status/Length Descriptors.
pub const RTL_REG_TSD0: usize = 0x10;

/// BAR1 `+0x20` (`RW u32[4]`, `0x20, 0x24, 0x28, 0x2C`): `TSAD0..TSAD3` Classic TX Start Address of Descriptor
/// (also `TNPDS_LO`/`TNPDS_HI` 64-bit `C+` Normal Priority TX Ring base at `0x20`/`0x24`).
pub const RTL_REG_TSAD0: usize = 0x20;

/// BAR1 `+0x30` (`RW u32`): `RBSTART` Receive Buffer Start 32-bit Bus-Master DMA Address.
pub const RTL_REG_RBSTART: usize = 0x30;

/// BAR1 `+0x37` (`RW u8`): `CMD` (`ChipCmd`) Command Register (`RST`, `RE`, `TE`).
pub const RTL_REG_CMD: usize = 0x37;

/// `RTL_REG_CMD` bit `4` (`0x10`): Software Reset (`self-clearing` upon internal reset completion).
pub const RTL_CMD_RST: u8 = 0x10;

/// `RTL_REG_CMD` bit `3` (`0x08`): Receiver Enable (`RE`).
pub const RTL_CMD_RE: u8 = 0x08;

/// `RTL_REG_CMD` bit `2` (`0x04`): Transmitter Enable (`TE`).
pub const RTL_CMD_TE: u8 = 0x04;

/// BAR1 `+0x3C` (`RW u16`): `IMR` (`IntrMask`) Interrupt Mask Register (`0x0000` = all masked).
pub const RTL_REG_IMR: usize = 0x3C;

/// BAR1 `+0x3E` (`RW1C u16`): `ISR` (`IntrStatus`) Interrupt Status Register.
pub const RTL_REG_ISR: usize = 0x3E;

/// BAR1 `+0x40` (`RW u32`): `TCR` (`TxConfig`) Transmit Configuration & Hardware Version ID Register.
pub const RTL_REG_TCR: usize = 0x40;

/// Bit shift (`24`) extracting the 7-bit hardware revision ID (`(TCR >> 24) & 0x7F`) from `RTL_REG_TCR`.
pub const RTL_TCR_HWVER_SHIFT: u32 = 24;

/// Bit mask (`0x7F`) for the 7-bit hardware revision ID extracted from `RTL_REG_TCR`.
pub const RTL_TCR_HWVER_MASK: u32 = 0x7F;

/// Canonical QEMU `RTL8139C+` 7-bit hardware revision ID (`0x74`, from `TCR = 0x7480_0000`).
pub const RTL8139_QEMU_CPLUS_HW_REV: u32 = 0x74;

/// BAR1 `+0x44` (`RW u32`): `RCR` (`RxConfig`) Receive Configuration Register.
pub const RTL_REG_RCR: usize = 0x44;

/// `RTL_REG_RCR` filter & wrap mask (`0x0000_008E` = `APM (0x02) | AM (0x04) | AB (0x08) | WRAP (0x80)`, `8 KiB` ring).
pub const RTL_RCR_AB_AM_APM_WRAP: u32 = 0x0000_008E;

/// BAR1 `+0x52` (`RW u8`): `CONFIG1` Power Management / LWAKE Configuration Register (`0x00` = power on).
pub const RTL_REG_CONFIG1: usize = 0x52;

/// BAR1 `+0x62` (`RW u16`): `BMCR` Internal MII Transceiver Basic Mode Control Register.
pub const RTL_REG_BMCR: usize = 0x62;

/// BAR1 `+0x64` (`RO u16`): `BMSR` Internal MII Transceiver Basic Mode Status Register.
pub const RTL_REG_BMSR: usize = 0x64;

/// `RTL_REG_BMSR` bit `2` (`0x0004`): MII Physical Link Up Status (`1` = valid 100BASE-TX link).
pub const RTL_BMSR_LINK_STATUS: u16 = 0x0004;

/// BAR1 `+0xE0` (`RW u16`): `CPCR` (`CpCmd`) `RTL8139C+` Command Register.
pub const RTL_REG_CPCR: usize = 0xE0;

/// `RTL_REG_CPCR` bit `6` (`0x0040`): `C+` Receive VLAN De-tagging Enable.
pub const RTL_CPCR_RX_VLAN: u16 = 0x0040;

/// `RTL_REG_CPCR` bit `5` (`0x0020`): `C+` Receive IP/TCP/UDP Checksum Offload Enable.
pub const RTL_CPCR_RX_CSUM: u16 = 0x0020;

/// Classic `RTL_REG_TSD0..3` bit mask (`bits 12:0`) encoding the TX frame byte count (`0..=1792`).
pub const RTL_TSD_SIZE_MASK: u32 = 0x0000_1FFF;

/// Classic `RTL_REG_TSD0..3` bit `13` (`1 << 13`): `OWN` (`1` = TX DMA transfer to FIFO completed).
pub const RTL_TSD_OWN: u32 = 1 << 13;

/// Classic `RTL_REG_TSD0..3` bit `15` (`1 << 15`): `TOK` (`1` = frame transmitted without error).
pub const RTL_TSD_TOK: u32 = 1 << 15;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleRTL8139Ethernet`)
// ---------------------------------------------------------------------------

pub const IOREG_RTL8139_CLASS: &str = "AppleRTL8139Ethernet";
pub const IOREG_RTL8139_DRIVER_NAME: &str = "drv-pci-rtl8139";
pub const IOREG_RTL8139_BUNDLE_ID: &str = "com.rxnu.driver.AppleRTL8139Ethernet";
pub const IOREG_RTL8139_TRANSPORT: &str = "PCIe-MMIO-DMA-RTL8139C+";

// ---------------------------------------------------------------------------
// `RTL8139C+` 16-Byte 64-Bit Bus-Master TX Ring Descriptor Codec
// ---------------------------------------------------------------------------

/// `Rtl8139CpTxDescWire.opts1` bit `31` (`1 << 31`): `OWN` (`1` = owned by NIC DMA engine).
pub const RTL_CP_TX_OWN: u32 = 1 << 31;

/// `Rtl8139CpTxDescWire.opts1` bit `30` (`1 << 30`): `EOR` (`1` = End of Descriptor Ring wrap marker).
pub const RTL_CP_TX_EOR: u32 = 1 << 30;

/// `Rtl8139CpTxDescWire.opts1` bit `29` (`1 << 29`): `FS` (`1` = First Segment of Ethernet frame).
pub const RTL_CP_TX_FS: u32 = 1 << 29;

/// `Rtl8139CpTxDescWire.opts1` bit `28` (`1 << 28`): `LS` (`1` = Last Segment of Ethernet frame).
pub const RTL_CP_TX_LS: u32 = 1 << 28;

/// `Rtl8139CpTxDescWire.opts1` low 16-bit frame buffer length mask (`bits 15:0`).
pub const RTL_CP_TX_LEN_MASK: u32 = 0x0000_FFFF;

/// 16-byte Realtek `RTL8139C+` 64-bit Bus-Master Transmit Descriptor (`QEMU hw/net/rtl8139.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Rtl8139CpTxDescWire {
    pub opts1: u32,
    pub opts2: u32,
    pub addr_lo: u32,
    pub addr_hi: u32,
}

impl Rtl8139CpTxDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = RTL_CP_TX_OWN;
    pub const EOR: u32 = RTL_CP_TX_EOR;
    pub const FS: u32 = RTL_CP_TX_FS;
    pub const LS: u32 = RTL_CP_TX_LS;
    pub const LEN_MASK: u32 = RTL_CP_TX_LEN_MASK;

    /// Constructs a 16-byte `RTL8139C+` TX descriptor for a 64-bit VT-d `addr` and `len`.
    #[inline]
    pub const fn new_frame(
        addr: u64,
        len: u16,
        own: bool,
        eor: bool,
        fs: bool,
        ls: bool,
    ) -> Self {
        let own_bit = if own { Self::OWN } else { 0 };
        let eor_bit = if eor { Self::EOR } else { 0 };
        let fs_bit = if fs { Self::FS } else { 0 };
        let ls_bit = if ls { Self::LS } else { 0 };
        Self {
            opts1: (len as u32) | own_bit | eor_bit | fs_bit | ls_bit,
            opts2: 0,
            addr_lo: (addr & 0xFFFF_FFFF) as u32,
            addr_hi: (addr >> 32) as u32,
        }
    }

    #[inline]
    pub const fn addr(&self) -> u64 {
        ((self.addr_hi as u64) << 32) | (self.addr_lo as u64)
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.opts1 & Self::LEN_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.opts1 & Self::OWN) != 0
    }

    #[inline]
    pub const fn eor(&self) -> bool {
        (self.opts1 & Self::EOR) != 0
    }

    #[inline]
    pub const fn fs(&self) -> bool {
        (self.opts1 & Self::FS) != 0
    }

    #[inline]
    pub const fn ls(&self) -> bool {
        (self.opts1 & Self::LS) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.opts1.to_le_bytes());
        out[4..8].copy_from_slice(&self.opts2.to_le_bytes());
        out[8..12].copy_from_slice(&self.addr_lo.to_le_bytes());
        out[12..16].copy_from_slice(&self.addr_hi.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            opts1: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            opts2: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            addr_lo: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            addr_hi: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleRTL8139Ethernet`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Rtl8139Telemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub hw_rev: u32,
    pub link_up: bool,
    pub speed_mbps: u32,
    pub mac_addr: [u8; 6],
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

impl Rtl8139Telemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_RTL8139_DOMAIN_ID,
            iova_base: RTL8139_DMA_IOVA_BASE,
            hw_rev: 0,
            link_up: false,
            speed_mbps: 0,
            mac_addr: [0u8; 6],
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}

#[path = "consts_spec_w29.rs"]
mod consts_spec_w29;
pub use self::consts_spec_w29::*;
