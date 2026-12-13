#![forbid(unsafe_code)]

//! Stage M144 (`v27.4.0`) — DECchip `21143` (`tulip`) PCIe Fast Ethernet Controller
//! (`-netdev user,id=tulip_net0,net=10.0.7.0/24 -device tulip,id=tulip0,netdev=tulip_net0,mac=52:54:00:10:11:19`,
//! PCI `1011:0019`, Class `0x0200`), Intel VT-d IOMMU Domain `29` (`IOVA = 0x4600_0000`),
//! BAR1 `128B` (`0x80`) `CSR0..CSR15` 32-bit MMIO Register Map (`QEMU hw/net/tulip.c`),
//! `16B` `TulipTxDescWire` / `TulipRxDescWire` Dual-Ring Bus-Master DMA Codec, `192B`
//! Perfect-Filter Setup Frame Builder, and Lock-Free `TulipTelemetry` Snapshot.

/// Digital Equipment Corporation (DEC) PCI Vendor ID (`1011:0019`).
pub const TULIP_PCI_VENDOR_ID: u16 = 0x1011;

/// DECchip `21143` (`tulip`) Fast Ethernet PCIe Controller Device ID (`1011:0019`).
pub const TULIP_PCI_DEVICE_ID: u16 = 0x0019;

/// PCI Base Class Code for Network Controllers (`0x02`).
pub const TULIP_PCI_CLASS: u8 = 0x02;

/// PCI Subclass Code for Ethernet Controllers (`0x00`).
pub const TULIP_PCI_SUBCLASS: u8 = 0x00;

/// PCI Programming Interface for Ethernet Controllers (`0x00`).
pub const TULIP_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-tulip` (`Domain 29`).
pub const VTD_TULIP_DOMAIN_ID: u16 = 29;

/// Base Intel VT-d IOVA (`0x4600_0000 < 4 GiB`) mapped in Domain `29` for the 16 KiB (`4`-page)
/// `DmaCoherent` region (RX ring + TX ring + `192B` Setup Frame + RX/TX packet buffers).
pub const TULIP_DMA_IOVA_BASE: u64 = 0x0000_0000_4600_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `29`.
pub const TULIP_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`4` pages = `16 KiB`) in Domain `29`.
pub const TULIP_DMA_NUM_PAGES: usize = 4;

/// Total byte size (`16 KiB`) of the `drv-pci-tulip` VT-d Domain `29` DMA region.
pub const TULIP_DMA_REGION_BYTES: usize = TULIP_DMA_PAGE_BYTES * TULIP_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) holding the RX ring (`+0x000`), TX ring (`+0x100`), and `192B` Setup Frame (`+0x200`).
pub const TULIP_DMA_RING_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding `4 x 1 KiB` RX DMA packet buffers (`0x4600_1000..0x4600_2000`).
pub const TULIP_DMA_RX_BUF_PAGE_IDX: usize = 1;

/// Page index (`2`, `+0x2000`) holding TX DMA buffer slot `0` (`+0x000`) and slot `1` (`+0x800`).
pub const TULIP_DMA_TX_BUF_PAGE0_IDX: usize = 2;

/// Page index (`3`, `+0x3000`) holding TX DMA buffer slot `2` (`+0x000`) and slot `3` (`+0x800`).
pub const TULIP_DMA_TX_BUF_PAGE1_IDX: usize = 3;

/// Byte offset (`0x0000`) within Page `0` of the 4-entry `16B` RX descriptor ring (`CSR3` `RLBA`).
pub const TULIP_RX_RING_OFFSET: usize = 0x0000;

/// Byte offset (`0x0100`) within Page `0` of the 4-entry `16B` TX descriptor ring (`CSR4` `TLBA`).
pub const TULIP_TX_RING_OFFSET: usize = 0x0100;

/// Byte offset (`0x0200`) within Page `0` of the `192B` DEC `21143` Perfect-Filter Setup Frame.
pub const TULIP_SETUP_FRAME_OFFSET: usize = 0x0200;

/// Base VT-d IOVA (`0x4600_0000`) of the RX descriptor ring (`CSR3` `RLBA`).
pub const TULIP_RX_RING_IOVA_BASE: u64 = TULIP_DMA_IOVA_BASE + (TULIP_RX_RING_OFFSET as u64);

/// Base VT-d IOVA (`0x4600_0100`) of the TX descriptor ring (`CSR4` `TLBA`).
pub const TULIP_TX_RING_IOVA_BASE: u64 = TULIP_DMA_IOVA_BASE + (TULIP_TX_RING_OFFSET as u64);

/// Base VT-d IOVA (`0x4600_0200`) of the `192B` Perfect-Filter Setup Frame.
pub const TULIP_SETUP_FRAME_IOVA_BASE: u64 =
    TULIP_DMA_IOVA_BASE + (TULIP_SETUP_FRAME_OFFSET as u64);

/// Byte offset (`0x1000`) from `TULIP_DMA_IOVA_BASE` to RX packet buffer slot `0` (`0x4600_1000`).
pub const TULIP_RX_BUF_OFFSET: usize = 0x1000;

/// Base VT-d IOVA (`0x4600_1000`) of the 4 RX DMA packet buffer slots.
pub const TULIP_RX_BUF_IOVA_BASE: u64 = TULIP_DMA_IOVA_BASE + (TULIP_RX_BUF_OFFSET as u64);

/// Byte offset (`0x2000`) from `TULIP_DMA_IOVA_BASE` to TX packet buffer slot `0` (`0x4600_2000`).
pub const TULIP_TX_DMA_OFFSET: usize = 0x2000;

/// Base VT-d IOVA (`0x4600_2000`) of the 4 rotating 2 KiB TX DMA buffer slots.
pub const TULIP_TX_DMA_IOVA_BASE: u64 = TULIP_DMA_IOVA_BASE + (TULIP_TX_DMA_OFFSET as u64);

/// Number of RX descriptor ring slots (`4 x 16B = 64B`).
pub const TULIP_RX_SLOT_COUNT: usize = 4;

/// Byte stride (`0x400` = `1024B`) of each RX DMA packet buffer in Page `1`.
pub const TULIP_RX_SLOT_STRIDE_BYTES: usize = 0x400;

/// Number of rotating TX descriptor ring slots (`4 x 16B = 64B`).
pub const TULIP_TX_SLOT_COUNT: usize = 4;

/// Byte stride (`0x800` = `2 KiB`) of each rotating TX DMA packet buffer (`0x4600_2000 + slot * 0x800`).
pub const TULIP_TX_SLOT_STRIDE_BYTES: usize = 0x800;

/// Byte size (`192` bytes = `16` MAC filter entries x `12` bytes) of a DEC `21143` Setup Frame.
pub const TULIP_SETUP_FRAME_BYTES: usize = 192;

/// Number of 12-byte MAC filter entries (`16`) inside a `192B` DEC `21143` Perfect Setup Frame.
pub const TULIP_SETUP_FRAME_ENTRIES: usize = 16;

/// Minimum valid Ethernet II frame length accepted by `transmit_probe_frame` (`14`-byte L2 header).
pub const TULIP_ETH_MIN_FRAME_BYTES: usize = 14;

/// Minimum IEEE 802.3 Ethernet payload length on wire excluding 4-byte FCS (`60` bytes).
pub const TULIP_ETH_MIN_WIRE_BYTES: usize = 60;

/// Maximum untagged IEEE 802.3 Ethernet frame length (`1518` bytes).
pub const TULIP_ETH_MAX_FRAME_BYTES: usize = 1518;

/// Default QEMU Stage M144 DECchip `21143` `tulip` station MAC (`52:54:00:10:11:19`).
pub const TULIP_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x10, 0x11, 0x19];

/// Canonical DECchip `21143` 100BASE-TX Fast Ethernet link speed (`100` Mbps).
pub const TULIP_SPEED_100M_MBPS: u32 = 100;

// ---------------------------------------------------------------------------
// BAR1 `128B` (`0x80`) `CSR0..CSR15` 32-Bit MMIO Register Map (`QEMU hw/net/tulip.c`)
// ---------------------------------------------------------------------------

/// PCI BAR index (`BAR1`) exposing the `128B` 32-bit MMIO window (`BAR0` is `128B` I/O port on QEMU `tulip`).
pub const TULIP_BAR1_MMIO_INDEX: usize = 1;

/// Fallback PCI BAR index (`BAR0`) checked only if `BAR1` is unmapped in synthetic unit tests.
pub const TULIP_BAR0_FALLBACK_INDEX: usize = 0;

/// Required minimum byte size (`128B` = `0x80`) of the DECchip `21143` BAR1 MMIO aperture (`CSR0..CSR15`).
pub const TULIP_BAR1_MMIO_BYTES: usize = 0x80;

/// BAR1 `+0x00` (`CSR0`): Bus Mode Register (`SWR`, cache alignment, burst length, descriptor skip).
pub const TULIP_CSR0_BUS_MODE: usize = 0x00;

/// `CSR0` bit `0` (`1 << 0`): Software Reset (`SWR`).
pub const CSR0_SWR: u32 = 1 << 0;

/// BAR1 `+0x08` (`CSR1`): Transmit Poll Demand Doorbell (`TPD` — any write wakes TX DMA ring fetch).
pub const TULIP_CSR1_TX_POLL: usize = 0x08;

/// Canonical value (`1`) written to `TULIP_CSR1_TX_POLL` (`0x08`) to trigger TX poll demand.
pub const TULIP_TX_POLL_DEMAND: u32 = 1;

/// BAR1 `+0x10` (`CSR2`): Receive Poll Demand Doorbell (`RPD`).
pub const TULIP_CSR2_RX_POLL: usize = 0x10;

/// BAR1 `+0x18` (`CSR3`): Receive List Base Address (`RLBA`, 32-bit aligned RX ring IOVA).
pub const TULIP_CSR3_RX_LIST_BASE: usize = 0x18;

/// BAR1 `+0x20` (`CSR4`): Transmit List Base Address (`TLBA`, 32-bit aligned TX ring IOVA).
pub const TULIP_CSR4_TX_LIST_BASE: usize = 0x20;

/// BAR1 `+0x28` (`CSR5`): Status Register (`TI`, `RI`, `NIS`, `AIS`, `RS`, `TS`).
pub const TULIP_CSR5_STATUS: usize = 0x28;

/// `CSR5` bit `0` (`1 << 0`, `RW1C`): Transmit Interrupt (`TI` — frame transmission complete).
pub const CSR5_TI: u32 = 1 << 0;

/// `CSR5` bit `2` (`1 << 2`, `RW1C`): Transmit Buffer Unavailable (`TU`).
pub const CSR5_TU: u32 = 1 << 2;

/// `CSR5` bit `6` (`1 << 6`, `RW1C`): Receive Interrupt (`RI`).
pub const CSR5_RI: u32 = 1 << 6;

/// `CSR5` bit `16` (`1 << 16`, `RW1C`): Normal Interrupt Summary (`NIS`).
pub const CSR5_NIS: u32 = 1 << 16;

/// `CSR5` bits `19:17` (`0x1 << 17`): Receive Process State — Running, Waiting for Packet.
pub const CSR5_RS_WAITING: u32 = 0x1 << 17;

/// `CSR5` bits `22:20` (`0x6 << 20`): Transmit Process State — Suspended (`TDES0_OWN == 0`).
pub const CSR5_TS_SUSPENDED: u32 = 0x6 << 20;

/// BAR1 `+0x30` (`CSR6`): Operation Mode Register (`ST`, `SR`, `FD`, `PS`, `PM`, `PR`).
pub const TULIP_CSR6_OP_MODE: usize = 0x30;

/// `CSR6` bit `1` (`1 << 1`): Start/Stop Receive Command (`SR`).
pub const CSR6_SR: u32 = 1 << 1;

/// `CSR6` bit `9` (`1 << 9`): Full-Duplex Mode (`FD`).
pub const CSR6_FD: u32 = 1 << 9;

/// `CSR6` bit `13` (`1 << 13`): Start/Stop Transmission Command (`ST`).
pub const CSR6_ST: u32 = 1 << 13;

/// BAR1 `+0x38` (`CSR7`): Interrupt Enable Register (`0x0000_0000` = all interrupts masked).
pub const TULIP_CSR7_INT_ENABLE: usize = 0x38;

/// BAR1 `+0x40` (`CSR8`): Missed Frames and Overflow Counter.
pub const TULIP_CSR8_MISSED_FRAMES: usize = 0x40;

/// BAR1 `+0x48` (`CSR9`): Boot ROM, Serial ROM (`93C46`), and MII Management Register.
pub const TULIP_CSR9_SROM_MII: usize = 0x48;

/// BAR1 `+0x50` (`CSR10`): Boot ROM Programming Address Register.
pub const TULIP_CSR10_BOOT_ROM: usize = 0x50;

/// BAR1 `+0x58` (`CSR11`): General-Purpose Timer Register.
pub const TULIP_CSR11_GP_TIMER: usize = 0x58;

/// BAR1 `+0x60` (`CSR12`): SIA Status Register (`LKF_100` bit `1`, `LKF_10` bit `2`).
pub const TULIP_CSR12_SIA_STATUS: usize = 0x60;

/// `CSR12` bit `1` (`1 << 1`): 100BASE-TX Link Fail status (`0` = 100Mbps link pass/active).
pub const CSR12_LKF_100: u32 = 1 << 1;

/// BAR1 `+0x68` (`CSR13`): SIA Connectivity Register.
pub const TULIP_CSR13_SIA_CONN: usize = 0x68;

/// BAR1 `+0x70` (`CSR14`): SIA Transmit and Receive Register.
pub const TULIP_CSR14_SIA_TX_RX: usize = 0x70;

/// BAR1 `+0x78` (`CSR15`): SIA General Register.
pub const TULIP_CSR15_SIA_GEN: usize = 0x78;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleTulipEthernet`)
// ---------------------------------------------------------------------------

pub const IOREG_TULIP_CLASS: &str = "AppleTulipEthernet";
pub const IOREG_TULIP_DRIVER_NAME: &str = "drv-pci-tulip";
pub const IOREG_TULIP_BUNDLE_ID: &str = "com.rxnu.driver.AppleTulipEthernet";
pub const IOREG_TULIP_TRANSPORT: &str = "PCIe-MMIO-DMA-DEC21143";

// ---------------------------------------------------------------------------
// DECchip `21143` 16-Byte Dual-Ring Bus-Master TX / RX Descriptor Codecs
// ---------------------------------------------------------------------------

/// `TDES0` bit `31` (`1 << 31`): `OWN` (`1` = owned by DEC `21143` TX DMA engine, `0` = host).
pub const TDES0_OWN: u32 = 1 << 31;

/// `TDES0` bit `15` (`1 << 15`): Error Summary (`ES`).
pub const TDES0_ES: u32 = 1 << 15;

/// `TDES1` bit `31` (`1 << 31`): Interrupt on Completion (`IC`).
pub const TDES1_IC: u32 = 1 << 31;

/// `TDES1` bit `30` (`1 << 30`): Last Segment (`LS`) of Ethernet frame.
pub const TDES1_LS: u32 = 1 << 30;

/// `TDES1` bit `29` (`1 << 29`): First Segment (`FS`) of Ethernet frame.
pub const TDES1_FS: u32 = 1 << 29;

/// `TDES1` bit `27` (`1 << 27`): Setup Packet (`SET`, `192`-byte Perfect/Hash MAC Filter Frame).
pub const TDES1_SET: u32 = 1 << 27;

/// `TDES1` bit `25` (`1 << 25`): Transmit End of Ring (`TER` — wrap back to `CSR4` `TLBA`).
pub const TDES1_TER: u32 = 1 << 25;

/// `TDES1` bit `24` (`1 << 24`): Second Address Chained (`TCH`).
pub const TDES1_TCH: u32 = 1 << 24;

/// `TDES1` bits `10:0` (`0x0000_07FF`): Buffer 1 Byte Size (`TBS1`, `0..=2047`).
pub const TDES1_TBS1_MASK: u32 = 0x0000_07FF;

/// `RDES0` bit `31` (`1 << 31`): `OWN` (`1` = owned by DEC `21143` RX DMA engine, `0` = host).
pub const RDES0_OWN: u32 = 1 << 31;

/// `RDES0` bit `15` (`1 << 15`): Receive Error Summary (`ES`).
pub const RDES0_ES: u32 = 1 << 15;

/// `RDES0` bit `9` (`1 << 9`): Receive First Descriptor (`FS`).
pub const RDES0_FS: u32 = 1 << 9;

/// `RDES0` bit `8` (`1 << 8`): Receive Last Descriptor (`LS`).
pub const RDES0_LS: u32 = 1 << 8;

/// `RDES0` bit shift (`16`) for received Frame Length (`FL`, bits `29:16`).
pub const RDES0_FL_SHIFT: u32 = 16;

/// `RDES0` bit mask (`0x3FFF_0000`) for received 14-bit Frame Length (`FL`).
pub const RDES0_FL_MASK: u32 = 0x3FFF_0000;

/// `RDES1` bit `25` (`1 << 25`): Receive End of Ring (`RER` — wrap back to `CSR3` `RLBA`).
pub const RDES1_RER: u32 = 1 << 25;

/// `RDES1` bit `24` (`1 << 24`): Second Address Chained (`RCH`).
pub const RDES1_RCH: u32 = 1 << 24;

/// `RDES1` bits `10:0` (`0x0000_07FF`): Receive Buffer 1 Byte Size (`RBS1`, `0..=2047`).
pub const RDES1_RBS1_MASK: u32 = 0x0000_07FF;

/// 16-byte DECchip `21143` (`tulip`) Bus-Master Transmit Descriptor (`QEMU hw/net/tulip.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipTxDescWire {
    pub status: u32,
    pub control: u32,
    pub buf1_iova: u32,
    pub buf2_iova: u32,
}

impl TulipTxDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = TDES0_OWN;
    pub const IC: u32 = TDES1_IC;
    pub const LS: u32 = TDES1_LS;
    pub const FS: u32 = TDES1_FS;
    pub const SET: u32 = TDES1_SET;
    pub const TER: u32 = TDES1_TER;
    pub const TBS1_MASK: u32 = TDES1_TBS1_MASK;

    /// Constructs a 16-byte DEC `21143` TX frame descriptor (`TDES0..TDES3`).
    #[inline]
    pub const fn new_frame(
        buf1_iova: u32,
        len: u16,
        own: bool,
        fs: bool,
        ls: bool,
        ter: bool,
    ) -> Self {
        let status = if own { TDES0_OWN } else { 0 };
        let fs_bit = if fs { TDES1_FS } else { 0 };
        let ls_bit = if ls { TDES1_LS } else { 0 };
        let ter_bit = if ter { TDES1_TER } else { 0 };
        Self {
            status,
            control: ((len as u32) & TDES1_TBS1_MASK) | fs_bit | ls_bit | ter_bit,
            buf1_iova,
            buf2_iova: 0,
        }
    }

    /// Constructs a 16-byte DEC `21143` `192B` Perfect-Filter Setup Frame TX descriptor (`TDES1_SET`).
    #[inline]
    pub const fn new_setup_frame(setup_iova: u32, own: bool, ter: bool) -> Self {
        let status = if own { TDES0_OWN } else { 0 };
        let ter_bit = if ter { TDES1_TER } else { 0 };
        Self {
            status,
            control: (TULIP_SETUP_FRAME_BYTES as u32) | TDES1_SET | ter_bit,
            buf1_iova: setup_iova,
            buf2_iova: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.control & TDES1_TBS1_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.status & TDES0_OWN) != 0
    }

    #[inline]
    pub const fn ic(&self) -> bool {
        (self.control & TDES1_IC) != 0
    }

    #[inline]
    pub const fn fs(&self) -> bool {
        (self.control & TDES1_FS) != 0
    }

    #[inline]
    pub const fn ls(&self) -> bool {
        (self.control & TDES1_LS) != 0
    }

    #[inline]
    pub const fn is_setup(&self) -> bool {
        (self.control & TDES1_SET) != 0
    }

    #[inline]
    pub const fn ter(&self) -> bool {
        (self.control & TDES1_TER) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.control.to_le_bytes());
        out[8..12].copy_from_slice(&self.buf1_iova.to_le_bytes());
        out[12..16].copy_from_slice(&self.buf2_iova.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            control: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buf1_iova: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf2_iova: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte DECchip `21143` (`tulip`) Bus-Master Receive Descriptor (`QEMU hw/net/tulip.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipRxDescWire {
    pub status: u32,
    pub control: u32,
    pub buf1_iova: u32,
    pub buf2_iova: u32,
}

impl TulipRxDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = RDES0_OWN;
    pub const RER: u32 = RDES1_RER;
    pub const RBS1_MASK: u32 = RDES1_RBS1_MASK;

    /// Constructs a 16-byte DEC `21143` RX buffer descriptor (`RDES0..RDES3`).
    #[inline]
    pub const fn new_buffer(buf1_iova: u32, buf1_len: u16, own: bool, rer: bool) -> Self {
        let status = if own { RDES0_OWN } else { 0 };
        let rer_bit = if rer { RDES1_RER } else { 0 };
        Self {
            status,
            control: ((buf1_len as u32) & RDES1_RBS1_MASK) | rer_bit,
            buf1_iova,
            buf2_iova: 0,
        }
    }

    #[inline]
    pub const fn buf1_len(&self) -> u16 {
        (self.control & RDES1_RBS1_MASK) as u16
    }

    #[inline]
    pub const fn frame_len(&self) -> u16 {
        ((self.status & RDES0_FL_MASK) >> RDES0_FL_SHIFT) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.buf1_len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.status & RDES0_OWN) != 0
    }

    #[inline]
    pub const fn rer(&self) -> bool {
        (self.control & RDES1_RER) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.control.to_le_bytes());
        out[8..12].copy_from_slice(&self.buf1_iova.to_le_bytes());
        out[12..16].copy_from_slice(&self.buf2_iova.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            control: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buf1_iova: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf2_iova: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Builds the authentic `192`-byte DECchip `21143` Perfect-Filter Setup Frame (`16` entries x
/// `12` bytes = `48` little-endian `u32` words, `QEMU hw/net/tulip.c` `tulip_filter`), populating
/// entries `0..15` with the station unicast `mac` and entry `15` with Ethernet broadcast
/// `ff:ff:ff:ff:ff:ff`.
pub fn build_tulip_perfect_setup_frame(mac: [u8; 6]) -> [u8; TULIP_SETUP_FRAME_BYTES] {
    let mut frame = [0u8; TULIP_SETUP_FRAME_BYTES];
    let mut idx = 0;
    while idx < TULIP_SETUP_FRAME_ENTRIES {
        let entry_mac = if idx + 1 == TULIP_SETUP_FRAME_ENTRIES {
            [0xFF; 6]
        } else {
            mac
        };
        let base = idx * 12;
        frame[base] = entry_mac[0];
        frame[base + 1] = entry_mac[1];
        frame[base + 4] = entry_mac[2];
        frame[base + 5] = entry_mac[3];
        frame[base + 8] = entry_mac[4];
        frame[base + 9] = entry_mac[5];
        idx += 1;
    }
    frame
}

/// Extracts the 6-byte Ethernet MAC address stored in 12-byte entry `slot` (`0..16`) of a
/// `192`-byte DECchip `21143` Perfect-Filter Setup Frame.
pub fn decode_tulip_setup_frame_entry(
    frame: &[u8; TULIP_SETUP_FRAME_BYTES],
    slot: usize,
) -> Option<[u8; 6]> {
    if slot >= TULIP_SETUP_FRAME_ENTRIES {
        return None;
    }
    let b = slot * 12;
    Some([
        frame[b],
        frame[b + 1],
        frame[b + 4],
        frame[b + 5],
        frame[b + 8],
        frame[b + 9],
    ])
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleTulipEthernet`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub csr5_status: u32,
    pub link_up: bool,
    pub speed_mbps: u32,
    pub mac_addr: [u8; 6],
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

impl TulipTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_TULIP_DOMAIN_ID,
            iova_base: TULIP_DMA_IOVA_BASE,
            csr5_status: 0,
            link_up: false,
            speed_mbps: 0,
            mac_addr: [0u8; 6],
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}
