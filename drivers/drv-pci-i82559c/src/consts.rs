#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — Secondary PCIe `Bus 5` (`05:00.0` behind `00:1e.4`
//! `pcie-root-port` `rp5` `1b36:000c`) Intel `82559C` PRO/100+ Fast Ethernet Controller / Darwin
//! `AppleIntel8255x` (`i82559c` `8086:1229` `en5`, pure MMIO `BAR0` `4 KiB` SCB CSR + `BAR2`
//! `128 KiB` Flash + `PORT_SELFTEST` / `CU` `CBL` / `RU` `RFA` Bus-Master DMA under Intel VT-d
//! Domain `38`, `IOVA = 0x4F00_0000`) Constants, Wire Codecs, and `I82559cTelemetry`.

/// Intel Corporation PCI Vendor ID & `82559C` PRO/100+ Device ID (`8086:1229`).
pub const PCI_VENDOR_ID: u16 = 0x8086;
pub const INTEL_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const I82559C_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const I82559C_PCI_DEVICE_ID: u16 = 0x1229;
pub const I82559C_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x8086;
pub const I82559C_PCI_SUBSYSTEM_ID: u16 = 0x0040;
pub const I82559C_PCI_CLASS: u8 = 0x02;
pub const I82559C_PCI_SUBCLASS: u8 = 0x00;
pub const I82559C_PCI_PROG_IF: u8 = 0x00;
pub const I82559C_PCI_REVISION_ID: u8 = 0x0C;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 5` at `00:1e.4` (`rp5`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP5_FUNC: u8 = 0x04;
pub const I82559C_SECONDARY_BUS_DEFAULT: u8 = 5;

/// Canonical Darwin BSD interface name (`en5`), station MAC (`52:54:00:80:86:29`), and speeds.
pub const I82559C_IFNAME: &str = "en5";
pub const I82559C_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x80, 0x86, 0x29];
pub const I82559C_SPEED_100M_MBPS: u16 = 100;
pub const I82559C_SPEED_10M_MBPS: u16 = 10;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 38`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_I82559C_DOMAIN_ID: u16 = 38;
pub const I82559C_VTD_DOMAIN_ID: u16 = VTD_I82559C_DOMAIN_ID;
pub const I82559C_DMA_IOVA_BASE: u64 = 0x0000_0000_4F00_0000;
pub const I82559C_DMA_PAGE_BYTES: usize = 4096;
pub const I82559C_DMA_PAGES: usize = 4;
pub const I82559C_DMA_NUM_PAGES: usize = I82559C_DMA_PAGES;
pub const I82559C_DMA_REGION_BYTES: usize = I82559C_DMA_PAGE_BYTES * I82559C_DMA_PAGES;

pub const I82559C_DMA_SELFTEST_PAGE_IDX: usize = 0;
pub const I82559C_DMA_CBL_PAGE_IDX: usize = 1;
pub const I82559C_DMA_DUMP_PAGE_IDX: usize = 2;
pub const I82559C_DMA_RFA_TX_PAGE_IDX: usize = 3;

pub const I82559C_SELFTEST_DMA_IOVA: u64 = I82559C_DMA_IOVA_BASE;
pub const I82559C_CBL_DMA_IOVA: u64 = I82559C_DMA_IOVA_BASE + 0x1000;
pub const I82559C_DUMP_DMA_IOVA: u64 = I82559C_DMA_IOVA_BASE + 0x2000;
pub const I82559C_RFA_TX_DMA_IOVA: u64 = I82559C_DMA_IOVA_BASE + 0x3000;

/// Page `0` (`0x4F00_0000`) `PORT_SELFTEST` block (`16B` aligned) + scratch cookie slot.
pub const SELFTEST_BLOCK_OFFSET: usize = 0x0000;
pub const SELFTEST_COOKIE_SCRATCH_OFFSET: usize = 0x0020;
pub const SELFTEST_PENDING_RESULTS: u32 = 0xFFFF_FFFF;
pub const SELFTEST_PASS_RESULTS: u32 = 0x0000_0000;
pub const SELFTEST_QEMU_ROM_SIGNATURE: u32 = 0xFFFF_FFFF;

/// Page `1` (`0x4F00_1000`) Command Unit (`CU`) Command Block List (`CBL`) offsets.
pub const CBL_IA_SETUP_OFFSET: usize = 0x0000;
pub const CBL_CONFIGURE_OFFSET: usize = 0x0040;
pub const CBL_DUMP_OFFSET: usize = 0x0080;
pub const CBL_TXCB_OFFSET: usize = 0x0100;
pub const CBL_TXCB_INLINE_FRAME_OFFSET: usize = 0x0110;

/// Page `2` (`0x4F00_2000`) `CmdDump` / `CU_DUMP_STATS` statistics DMA buffer constants.
pub const I82559C_DUMP_BUFFER_BYTES: usize = 608;
pub const I82559C_DUMP_REG_BYTES: usize = 596;
pub const I82559C_STATS_DUMP_MARKER_OFFSET: usize = 0x0040;
pub const I82559C_CMD_DUMP_MARKER_OFFSET: usize = 0x0254;
pub const I82559C_DUMP_COMPLETE_MARKER: u32 = 0x0000_A005;

/// Page `3` (`0x4F00_3000`) Receive Frame Area (`RFA` `RxFD`) + TX Ethernet frame payload buffer.
pub const RFA_RXFD_OFFSET: usize = 0x0000;
pub const RFA_RXFD_DATA_OFFSET: usize = 0x0010;
pub const RFA_RXFD_BUF_BYTES: usize = 1536;
pub const TX_PAYLOAD_BUF_OFFSET: usize = 0x0800;
pub const TX_PAYLOAD_BUF_MAX_BYTES: usize = 1536;

/// `BAR0` (`4 KiB` SCB CSR MMIO), `BAR1` (`64B` PIO), and `BAR2` (`128 KiB` Flash MMIO).
pub const I82559C_BAR0_MMIO_INDEX: usize = 0;
pub const I82559C_BAR1_PIO_INDEX: usize = 1;
pub const I82559C_BAR2_FLASH_INDEX: usize = 2;
pub const I82559C_BAR0_MMIO_BYTES: usize = 0x1000;
pub const I82559C_BAR1_PIO_BYTES: usize = 0x0040;
pub const I82559C_BAR2_FLASH_BYTES: usize = 0x2_0000;

/// Intel `82559C` System Control Block (`SCB`) CSR register offsets (`BAR0 + 0x00..0x20`).
pub const SCB_STATUS: usize = 0x00;
pub const SCB_ACK: usize = 0x01;
pub const SCB_CMD: usize = 0x02;
pub const SCB_INT_MASK: usize = 0x03;
pub const SCB_POINTER: usize = 0x04;
pub const SCB_PORT: usize = 0x08;
pub const SCB_FLASH_CTRL: usize = 0x0C;
pub const SCB_EEPROM_CTRL: usize = 0x0E;
pub const SCB_MDI_CTRL: usize = 0x10;
pub const SCB_RX_DMA_BYTE_COUNT: usize = 0x14;
pub const SCB_EARLY_RX_INT: usize = 0x18;
pub const SCB_FC_THLD: usize = 0x19;
pub const SCB_FC_CMD: usize = 0x1A;
pub const SCB_PMDR: usize = 0x1B;
pub const SCB_GEN_CTRL: usize = 0x1C;
pub const SCB_GEN_STATUS: usize = 0x1D;

/// `SCB_STATUS` (`+0x00`, `u16`) RU/CU state fields and W1C interrupt status bits.
pub const SCB_RUS_MASK: u16 = 0x003C;
pub const SCB_RUS_IDLE: u16 = 0x0000;
pub const SCB_RUS_SUSPENDED: u16 = 0x0004;
pub const SCB_RUS_NO_RESOURCES: u16 = 0x0008;
pub const SCB_RUS_READY: u16 = 0x0010;
pub const SCB_CUS_MASK: u16 = 0x00C0;
pub const SCB_CUS_IDLE: u16 = 0x0000;
pub const SCB_CUS_SUSPENDED: u16 = 0x0040;
pub const SCB_CUS_LPQ_ACTIVE: u16 = 0x0080;
pub const SCB_CUS_HQP_ACTIVE: u16 = 0x00C0;

pub const SCB_STAT_FCP: u16 = 0x0100;
pub const SCB_STAT_SWI: u16 = 0x0400;
pub const SCB_STAT_MDI: u16 = 0x0800;
pub const SCB_STAT_RNR: u16 = 0x1000;
pub const SCB_STAT_CNA: u16 = 0x2000;
pub const SCB_STAT_FR: u16 = 0x4000;
pub const SCB_STAT_CX: u16 = 0x8000;
pub const SCB_STAT_ACK_MASK: u16 = 0xFF00;

/// `SCB_CMD` (`+0x02`, `u8`) Command Unit (`CU`) and Receive Unit (`RU`) opcodes.
pub const CU_NOP: u8 = 0x00;
pub const CU_START: u8 = 0x10;
pub const CU_RESUME: u8 = 0x20;
pub const CU_LOAD_DUMP_ADDR: u8 = 0x40;
pub const CU_DUMP_STATS: u8 = 0x50;
pub const CU_LOAD_BASE: u8 = 0x60;
pub const CU_DUMP_RESET_STATS: u8 = 0x70;
pub const SCB_CMD_CU_MASK: u8 = 0xF0;

pub const RU_NOP: u8 = 0x00;
pub const RU_START: u8 = 0x01;
pub const RU_RESUME: u8 = 0x02;
pub const RU_DMA_REDIRECT: u8 = 0x03;
pub const RU_ABORT: u8 = 0x04;
pub const RU_LOAD_HDS: u8 = 0x05;
pub const RU_LOAD_BASE: u8 = 0x06;
pub const SCB_CMD_RU_MASK: u8 = 0x07;
pub const SCB_INT_MASK_M: u8 = 0x01;

/// `SCB_PORT` (`+0x08`, `u32`) port selection opcodes & 16-byte address mask.
pub const PORT_SOFTWARE_RESET: u32 = 0;
pub const PORT_SELFTEST: u32 = 1;
pub const PORT_SELECTIVE_RESET: u32 = 2;
pub const PORT_DUMP: u32 = 3;
pub const PORT_DUMP_WAKEUP: u32 = 7;
pub const PORT_OPCODE_MASK: u32 = 0x0000_000F;
pub const PORT_ADDR_MASK: u32 = !PORT_OPCODE_MASK;

/// `SCB_EEPROM_CTRL` (`+0x0E`, `u16`) `93C46` Serial EEPROM microwire bitmasks.
pub const EEPROM_EESK: u16 = 0x0001;
pub const EEPROM_EECS: u16 = 0x0002;
pub const EEPROM_EEDI: u16 = 0x0004;
pub const EEPROM_EEDO: u16 = 0x0008;
pub const EEPROM_READ_OPCODE: u16 = 0b110;
pub const EEPROM_93C46_ADDR_BITS: u32 = 6;
pub const EEPROM_93C46_WORDS: usize = 64;

/// `SCB_MDI_CTRL` (`+0x10`, `u32`) Management Data Interface (`MII` PHY `1`) fields.
pub const MDI_DATA_MASK: u32 = 0x0000_FFFF;
pub const MDI_REG_SHIFT: u32 = 16;
pub const MDI_PHY_SHIFT: u32 = 21;
pub const MDI_OP_WRITE: u32 = 1 << 26;
pub const MDI_OP_READ: u32 = 2 << 26;
pub const MDI_READY: u32 = 1 << 28;
pub const MDI_INT_ENABLE: u32 = 1 << 29;
pub const MDI_PHY_ADDR_DEFAULT: u8 = 1;
pub const MII_REG_BMCR: u8 = 0;
pub const MII_REG_BMSR: u8 = 1;
pub const MII_BMCR_SPEED_100M: u16 = 0x2000;
pub const MII_BMCR_AUTONEG_ENABLE: u16 = 0x1000;
pub const MII_BMCR_FULL_DUPLEX: u16 = 0x0100;
pub const MII_BMCR_QEMU_DEFAULT: u16 =
    MII_BMCR_SPEED_100M | MII_BMCR_AUTONEG_ENABLE | MII_BMCR_FULL_DUPLEX;
pub const MII_BMSR_LINK_STATUS: u16 = 0x0004;
pub const MII_BMSR_AUTONEG_COMPLETE: u16 = 0x0020;
pub const MII_BMSR_100TX_HD: u16 = 0x2000;
pub const MII_BMSR_100TX_FD: u16 = 0x4000;
pub const MII_BMSR_QEMU_DEFAULT: u16 = 0x782D;

pub const I82559C_SCB_POLL_MAX_SPINS: usize = 65_536;
pub const I82559C_DMA_POLL_MAX_SPINS: usize = 65_536;

/// Command Block (`CBL`) & Receive Frame Descriptor (`RxFD`) status/command bits.
pub const CB_STATUS_OK: u16 = 0x2000;
pub const CB_STATUS_C: u16 = 0x8000;
pub const CB_STATUS_DONE_OK: u16 = CB_STATUS_C | CB_STATUS_OK;

pub const CB_CMD_OP_MASK: u16 = 0x0007;
pub const CB_CMD_SF: u16 = 0x0008;
pub const CB_CMD_NC: u16 = 0x0010;
pub const CB_CMD_I: u16 = 0x2000;
pub const CB_CMD_S: u16 = 0x4000;
pub const CB_CMD_EL: u16 = 0x8000;

pub const CB_OP_NOP: u16 = 0x0000;
pub const CB_OP_IA_SETUP: u16 = 0x0001;
pub const CB_OP_CONFIGURE: u16 = 0x0002;
pub const CB_OP_MULTICAST_SETUP: u16 = 0x0003;
pub const CB_OP_TRANSMIT: u16 = 0x0004;
pub const CB_OP_LOAD_MICROCODE: u16 = 0x0005;
pub const CB_OP_DUMP: u16 = 0x0006;
pub const CB_OP_DIAGNOSE: u16 = 0x0007;

pub const CMD_IA_SETUP_SUSPEND: u16 = CB_CMD_S | CB_OP_IA_SETUP;
pub const CMD_IA_SETUP_EL: u16 = CB_CMD_EL | CMD_IA_SETUP_SUSPEND;
pub const CMD_CONFIGURE_EL: u16 = CB_CMD_EL | CB_OP_CONFIGURE;
pub const CMD_TRANSMIT_EL: u16 = CB_CMD_EL | CB_OP_TRANSMIT;
pub const CMD_DUMP_EL: u16 = CB_CMD_EL | CB_OP_DUMP;
pub const CB_NULL_LINK: u32 = 0xFFFF_FFFF;

pub const TXCB_TBD_ARRAY_SIMPLIFIED: u32 = 0xFFFF_FFFF;
pub const TXCB_EOF: u16 = 0x8000;
pub const TXCB_COUNT_MASK: u16 = 0x3FFF;
pub const TXCB_DEFAULT_THRESHOLD: u8 = 0xE0;

pub const RXFD_BUF_ADDR_SIMPLIFIED: u32 = 0xFFFF_FFFF;
pub const RXFD_ACTUAL_EOF: u16 = 0x8000;
pub const RXFD_ACTUAL_F: u16 = 0x4000;
pub const RXFD_ACTUAL_COUNT_MASK: u16 = 0x3FFF;

pub const I82559C_CONFIG_PARAM_BYTES: usize = 22;
pub const DEFAULT_I82559C_CONFIG_22B: [u8; I82559C_CONFIG_PARAM_BYTES] = [
    0x16, 0x08, 0x00, 0x01, 0x00, 0x00, 0x32, 0x07, 0x01, 0x00, 0x2E, 0x00, 0x60, 0x00, 0xF2, 0x48,
    0x00, 0x40, 0xF2, 0x80, 0x3F, 0x05,
];

pub const I82559C_PROBE_OP_SELFTEST_CU: u32 = 1;
pub const I82559C_PROBE_OP_SELFTEST_CU_DUMP: u32 = I82559C_PROBE_OP_SELFTEST_CU;
pub const I82559C_PROBE_OP_TX_FRAME: u32 = 2;
pub const I82559C_PROBE_OP_LOOPBACK_TX: u32 = I82559C_PROBE_OP_TX_FRAME;
pub const I82559C_ETH_MIN_FRAME_BYTES: usize = 14;
pub const I82559C_ETH_MIN_WIRE_BYTES: usize = 60;
pub const I82559C_ETH_DEFAULT_PROBE_BYTES: usize = 64;
pub const I82559C_ETH_MAX_FRAME_BYTES: usize = 1518;
pub const I82559C_PROBE_ETHERTYPE: u16 = 0x88B5;
pub const I82559C_PROBE_MAGIC: [u8; 8] = *b"RXNU8255";
pub const I82559C_PROBE_MAGIC_OFFSET: usize = 14;
pub const I82559C_PROBE_COOKIE_OFFSET: usize = 22;

pub const IOREG_I82559C_CLASS: &str = "AppleIntel8255xEthernet";
pub const IOREG_I82559C_DRIVER_NAME: &str = "drv-pci-i82559c";
pub const IOREG_I82559C_BUNDLE_ID: &str = "com.rxnu.driver.AppleIntel8255xEthernet";
pub const IOREG_I82559C_TRANSPORT: &str = "PCIe-Bus5-MMIO-DMA-Intel82559C";

/// `16`-byte aligned `PORT_SELFTEST` DMA result block (`Page 0`, `0x4F00_0000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SelfTestWire {
    pub signature: u32,
    pub results: u32,
    pub reserved: [u32; 2],
}

impl Default for SelfTestWire {
    fn default() -> Self { Self::pending() }
}

impl SelfTestWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn pending() -> Self {
        Self { signature: 0, results: SELFTEST_PENDING_RESULTS, reserved: [0, 0] }
    }

    #[inline]
    pub const fn passed(signature: u32) -> Self {
        Self { signature, results: SELFTEST_PASS_RESULTS, reserved: [0, 0] }
    }

    #[inline]
    pub const fn is_passed(&self) -> bool {
        self.signature != 0 && self.results == SELFTEST_PASS_RESULTS
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.signature.to_le_bytes());
        out[4..8].copy_from_slice(&self.results.to_le_bytes());
        out[8..12].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved[1].to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        Some(Self {
            signature: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            results: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            reserved: [
                u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
                u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ],
        })
    }
}

/// `16`-byte `CmdIASetup` (`0x4001 | EL = 0xC001`) Individual Address Setup CB (`Page 1 + 0x00`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CmdIASetupWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub mac_addr: [u8; 6],
    pub pad: u16,
}

impl CmdIASetupWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_el(mac_addr: [u8; 6]) -> Self {
        Self { status: 0, command: CMD_IA_SETUP_EL, link: CB_NULL_LINK, mac_addr, pad: 0 }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..14].copy_from_slice(&self.mac_addr);
        out[14..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&raw[8..14]);
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            mac_addr,
            pad: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// `32`-byte `CmdConfigure` (`0x8002`) 22-byte Configuration Command Block (`Page 1 + 0x40`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CmdConfigureWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub params: [u8; I82559C_CONFIG_PARAM_BYTES],
    pub pad: [u8; 2],
}

impl Default for CmdConfigureWire {
    fn default() -> Self { Self::new_default_el() }
}

impl CmdConfigureWire {
    pub const SIZE: usize = 32;

    #[inline]
    pub const fn new_default_el() -> Self {
        Self {
            status: 0,
            command: CMD_CONFIGURE_EL,
            link: CB_NULL_LINK,
            params: DEFAULT_I82559C_CONFIG_22B,
            pad: [0, 0],
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..30].copy_from_slice(&self.params);
        out[30..32].copy_from_slice(&self.pad);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        let mut params = [0u8; I82559C_CONFIG_PARAM_BYTES];
        params.copy_from_slice(&raw[8..30]);
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            params,
            pad: [raw[30], raw[31]],
        })
    }
}

/// `16`-byte `CmdDump` (`0x8006`) Internal Register / Statistics Dump CB (`Page 1 + 0x80`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CmdDumpWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub buffer_addr: u32,
    pub pad: u32,
}

impl CmdDumpWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_el(buffer_addr: u32) -> Self {
        Self { status: 0, command: CMD_DUMP_EL, link: CB_NULL_LINK, buffer_addr, pad: 0 }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buffer_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// `16`-byte Simplified `CmdTransmit` (`0x8004`) Transmit Command Block header (`Page 1 + 0x100`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TxCbWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub tbd_array_addr: u32,
    pub tcb_bytes: u16,
    pub tx_threshold: u8,
    pub tbd_count: u8,
}

impl TxCbWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_simplified_el(wire_len: u16) -> Self {
        Self {
            status: 0,
            command: CMD_TRANSMIT_EL,
            link: CB_NULL_LINK,
            tbd_array_addr: TXCB_TBD_ARRAY_SIMPLIFIED,
            tcb_bytes: TXCB_EOF | (wire_len & TXCB_COUNT_MASK),
            tx_threshold: TXCB_DEFAULT_THRESHOLD,
            tbd_count: 0,
        }
    }

    #[inline] pub const fn inline_byte_len(&self) -> u16 { self.tcb_bytes & TXCB_COUNT_MASK }
    #[inline] pub const fn is_eof(&self) -> bool { (self.tcb_bytes & TXCB_EOF) != 0 }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.tbd_array_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.tcb_bytes.to_le_bytes());
        out[14] = self.tx_threshold;
        out[15] = self.tbd_count;
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            tbd_array_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            tcb_bytes: u16::from_le_bytes([raw[12], raw[13]]),
            tx_threshold: raw[14],
            tbd_count: raw[15],
        })
    }
}

/// `16`-byte Simplified Receive Frame Descriptor (`RxFD`) header (`Page 3 + 0x000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RxFdWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub rx_buf_addr: u32,
    pub actual_count: u16,
    pub size: u16,
}

impl RxFdWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_simplified_el(buf_size: u16) -> Self {
        Self {
            status: 0,
            command: CB_CMD_EL,
            link: CB_NULL_LINK,
            rx_buf_addr: RXFD_BUF_ADDR_SIMPLIFIED,
            actual_count: 0,
            size: buf_size & RXFD_ACTUAL_COUNT_MASK,
        }
    }

    #[inline] pub const fn received_len(&self) -> u16 { self.actual_count & RXFD_ACTUAL_COUNT_MASK }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.rx_buf_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.actual_count.to_le_bytes());
        out[14..16].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE { return None; }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            rx_buf_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            actual_count: u16::from_le_bytes([raw[12], raw[13]]),
            size: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// Builds an IEEE 802.3 Ethernet II DMA probe frame encoding `probe_cookie` at `+22..30`.
pub fn build_i82559c_probe_frame(
    src_mac: [u8; 6],
    requested_len: usize,
    probe_cookie: u64,
    out: &mut [u8; I82559C_ETH_MAX_FRAME_BYTES],
) -> Option<usize> {
    if requested_len > I82559C_ETH_MAX_FRAME_BYTES { return None; }
    let target = if requested_len == 0 {
        I82559C_ETH_DEFAULT_PROBE_BYTES
    } else {
        requested_len.max(I82559C_ETH_MIN_WIRE_BYTES)
    };
    out[..target].fill(0);
    out[0..6].copy_from_slice(&[0xFF; 6]);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&I82559C_PROBE_ETHERTYPE.to_be_bytes());
    out[I82559C_PROBE_MAGIC_OFFSET..I82559C_PROBE_MAGIC_OFFSET + 8].copy_from_slice(&I82559C_PROBE_MAGIC);
    out[I82559C_PROBE_COOKIE_OFFSET..I82559C_PROBE_COOKIE_OFFSET + 8].copy_from_slice(&probe_cookie.to_le_bytes());
    Some(target)
}

/// Extracts `probe_cookie: u64` from an IEEE 802.3 Ethernet II DMA probe frame (`+22..30`).
pub fn extract_i82559c_probe_cookie(frame: &[u8]) -> Option<u64> {
    if frame.len() < I82559C_PROBE_COOKIE_OFFSET + 8 { return None; }
    if frame[I82559C_PROBE_MAGIC_OFFSET..I82559C_PROBE_MAGIC_OFFSET + 8] != I82559C_PROBE_MAGIC {
        return None;
    }
    let c = &frame[I82559C_PROBE_COOKIE_OFFSET..I82559C_PROBE_COOKIE_OFFSET + 8];
    Some(u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
}

/// Lock-free `SeqLock`-published telemetry snapshot for Darwin `AppleIntel8255xEthernet` (`en5`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct I82559cTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub link_up: bool,
    pub link_speed_mbps: u16,
    pub mac_addr: [u8; 6],
    pub bar0_len_bytes: u64,
    pub bar2_flash_len_bytes: u64,
    pub iova_base: u64,
    pub selftest_signature: u32,
    pub selftest_status: u32,
    pub scb_status: u16,
    pub mdi_bmsr: u16,
    pub cu_cmds_completed: u32,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub last_probe_op: u32,
    pub last_echo_cookie: u64,
}

impl I82559cTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_I82559C_DOMAIN_ID,
            pci_bus: I82559C_SECONDARY_BUS_DEFAULT,
            link_up: false,
            link_speed_mbps: 0,
            mac_addr: [0u8; 6],
            bar0_len_bytes: 0,
            bar2_flash_len_bytes: 0,
            iova_base: I82559C_DMA_IOVA_BASE,
            selftest_signature: 0,
            selftest_status: SELFTEST_PENDING_RESULTS,
            scb_status: 0,
            mdi_bmsr: 0,
            cu_cmds_completed: 0,
            tx_packets: 0,
            tx_bytes: 0,
            last_probe_op: 0,
            last_echo_cookie: 0,
        }
    }
}
