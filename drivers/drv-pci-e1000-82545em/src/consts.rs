#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Phase XL) — Secondary PCIe `Bus 7` (`07:00.0` behind `00:1e.6`
//! `pcie-root-port` `rp7` `1b36:000c`, completing the 8-bus `Bus 0..=7` ECAM window) Intel
//! `82545EM` Copper Gigabit Ethernet Controller / Darwin `AppleIntel8254XEthernet`
//! (`e1000-82545em` `8086:100f` `en6`, `128 KiB` `BAR0` 32-bit MMIO CSR + `EERD` `93C46` EEPROM +
//! `MDIC` Marvell `88E1011` MII PHY + 64-bit Tx/Rx Descriptor Rings under Intel VT-d Domain `40`,
//! `SID = 0x0700`, `IOVA = 0x5100_0000`) Constants, Wire Codecs, and `Em82545Telemetry`.

#[path = "consts_p63.rs"]
mod consts_p63;
pub use self::consts_p63::*;

/// Intel Corporation PCI Vendor ID & `82545EM` Copper Gigabit Ethernet Device ID (`8086:100f`).
pub const PCI_VENDOR_ID_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_ID: u16 = PCI_VENDOR_ID_INTEL;
pub const INTEL_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID_INTEL;
pub const EM82545_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID_INTEL;
pub const E1000_82545EM_DEVICE_ID: u16 = 0x100F;
pub const E1000_82545EM_PCI_DEVICE_ID: u16 = E1000_82545EM_DEVICE_ID;
pub const EM82545_PCI_DEVICE_ID: u16 = E1000_82545EM_DEVICE_ID;
pub const EM82545_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x1AF4;
pub const EM82545_PCI_SUBSYSTEM_ID: u16 = 0x1100;
pub const EM82545_PCI_CLASS: u8 = 0x02;
pub const EM82545_PCI_SUBCLASS: u8 = 0x00;
pub const EM82545_PCI_PROG_IF: u8 = 0x00;
pub const EM82545_PCI_REVISION_ID: u8 = 0x03;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 7` at `00:1e.6` (`rp7`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP7_FUNC: u8 = 0x06;
pub const EM82545_SECONDARY_BUS_DEFAULT: u8 = 7;
pub const EM82545_DEFAULT_PCI_SID: u16 = 0x0700;
pub const ECAM_WINDOW_BUS_MIN: u8 = 0;
pub const ECAM_WINDOW_BUS_MAX: u8 = 7;
pub const ECAM_WINDOW_TOTAL_BUSES: usize = 8;

/// Canonical Darwin BSD interface name (`en6`), station MAC (`52:54:00:80:86:0f`), and link speeds.
pub const EM82545_IFNAME: &str = "en6";
pub const EM82545_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x80, 0x86, 0x0F];
pub const E1000_82545EM_DEFAULT_MAC: [u8; 6] = EM82545_DEFAULT_MAC;
pub const EM82545_LINK_SPEED_MBPS: u32 = 1000;
pub const EM82545_SPEED_100M_MBPS: u32 = 100;
pub const EM82545_SPEED_10M_MBPS: u32 = 10;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 40`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_E1000_82545EM_DOMAIN_ID: u16 = 40;
pub const EM82545_VTD_DOMAIN_ID: u16 = VTD_E1000_82545EM_DOMAIN_ID;
pub const EM82545_DMA_IOVA_BASE: u64 = 0x0000_0000_5100_0000;
pub const E1000_82545EM_DMA_IOVA_BASE: u64 = EM82545_DMA_IOVA_BASE;
pub const EM82545_DMA_PAGE_BYTES: usize = 4096;
pub const EM82545_DMA_PAGES: usize = 4;
pub const EM82545_DMA_REGION_BYTES: usize = EM82545_DMA_PAGE_BYTES * EM82545_DMA_PAGES;

pub const EM82545_DMA_TX_RING_PAGE_IDX: usize = 0;
pub const EM82545_DMA_RX_RING_PAGE_IDX: usize = 1;
pub const EM82545_DMA_TX_BUF_PAGE_IDX: usize = 2;
pub const EM82545_DMA_RX_BUF_PAGE_IDX: usize = 3;

pub const EM82545_TX_RING_IOVA: u64 = EM82545_DMA_IOVA_BASE;
pub const EM82545_RX_RING_IOVA: u64 = EM82545_DMA_IOVA_BASE + 0x1000;
pub const EM82545_TX_BUF_IOVA: u64 = EM82545_DMA_IOVA_BASE + 0x2000;
pub const EM82545_RX_BUF_IOVA: u64 = EM82545_DMA_IOVA_BASE + 0x3000;

/// 16-slot `16B` Legacy Tx / Rx Descriptor Ring geometry (`256B` ring, `2048B` frame buffer slots).
pub const EM82545_RING_SLOTS: usize = 16;
pub const EM82545_DESC_BYTES: usize = 16;
pub const EM82545_RING_BYTES: usize = EM82545_RING_SLOTS * EM82545_DESC_BYTES;
pub const EM82545_FRAME_SLOT_BYTES: usize = 2048;
pub const EM82545_BUF_SLOTS_PER_PAGE: usize = EM82545_DMA_PAGE_BYTES / EM82545_FRAME_SLOT_BYTES;

/// `BAR0` (`128 KiB` 32-bit MMIO CSR), `BAR1` (`64B` PIO), and `4096B` Host `IoMem` test threshold.
pub const EM82545_BAR0_MMIO_INDEX: usize = 0;
pub const EM82545_BAR1_PIO_INDEX: usize = 1;
pub const EM82545_BAR0_MMIO_BYTES: usize = 0x2_0000;
pub const EM82545_BAR1_PIO_BYTES: usize = 0x0040;
pub const EM82545_MIN_MMIO_BYTES: usize = 0x1000;
pub const EM82545_RAL0_MIN_BAR_BYTES: usize = 0x5408;

/// Intel `82545EM` (`e1000-82545em`) `BAR0` MMIO CSR register offsets (`0x0000..0x2_0000`).
pub const REG_CTRL: usize = 0x0000;
pub const REG_STATUS: usize = 0x0008;
pub const REG_EECD: usize = 0x0010;
pub const REG_EERD: usize = 0x0014;
pub const REG_CTRL_EXT: usize = 0x0018;
pub const REG_FLA: usize = 0x001C;
pub const REG_MDIC: usize = 0x0020;
pub const REG_FCAL: usize = 0x0028;
pub const REG_FCAH: usize = 0x002C;
pub const REG_FCT: usize = 0x0030;
pub const REG_VET: usize = 0x0038;
pub const REG_ICR: usize = 0x00C0;
pub const REG_ITR: usize = 0x00C4;
pub const REG_ICS: usize = 0x00C8;
pub const REG_IMS: usize = 0x00D0;
pub const REG_IMC: usize = 0x00D8;
pub const REG_RCTL: usize = 0x0100;
pub const REG_FCTTV: usize = 0x0170;
pub const REG_TCTL: usize = 0x0400;
pub const REG_TIPG: usize = 0x0410;
pub const REG_LEDCTL: usize = 0x0E00;
pub const REG_PBA: usize = 0x1000;
pub const REG_RDBAL: usize = 0x2800;
pub const REG_RDBAH: usize = 0x2804;
pub const REG_RDLEN: usize = 0x2808;
pub const REG_RDH: usize = 0x2810;
pub const REG_RDT: usize = 0x2818;
pub const REG_RDTR: usize = 0x2820;
pub const REG_TDBAL: usize = 0x3800;
pub const REG_TDBAH: usize = 0x3804;
pub const REG_TDLEN: usize = 0x3808;
pub const REG_TDH: usize = 0x3810;
pub const REG_TDT: usize = 0x3818;
pub const REG_TIDV: usize = 0x3820;
pub const REG_GPTC: usize = 0x4080;
pub const REG_GOTCL: usize = 0x4090;
pub const REG_GOTCH: usize = 0x4094;
pub const REG_TPR: usize = 0x40D0;
pub const REG_TPT: usize = 0x40D4;
pub const REG_MTA_BASE: usize = 0x5200;
pub const REG_MTA_END: usize = 0x5400;
pub const REG_RAL0: usize = 0x5400;
pub const REG_RAH0: usize = 0x5404;

/// `REG_CTRL` (`+0x0000`) & `REG_STATUS` (`+0x0008`) bitmasks and QEMU 7.2.22 reset defaults.
pub const CTRL_FD: u32 = 1 << 0;
pub const CTRL_LRST: u32 = 1 << 3;
pub const CTRL_ASDE: u32 = 1 << 5;
pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_ILOS: u32 = 1 << 7;
pub const CTRL_SPEED_SHIFT: u32 = 8;
pub const CTRL_SPEED_1000: u32 = 2 << 8;
pub const CTRL_FRCSPD: u32 = 1 << 11;
pub const CTRL_FRCDPX: u32 = 1 << 12;
pub const CTRL_RST: u32 = 1 << 26;
pub const CTRL_VME: u32 = 1 << 30;
pub const CTRL_PHY_RST: u32 = 1 << 31;
pub const CTRL_QEMU_DEFAULT: u32 = 0x0014_0240;

pub const STATUS_FD: u32 = 1 << 0;
pub const STATUS_LU: u32 = 1 << 1;
pub const STATUS_TXOFF: u32 = 1 << 4;
pub const STATUS_TBIMODE: u32 = 1 << 5;
pub const STATUS_SPEED_SHIFT: u32 = 6;
pub const STATUS_SPEED_MASK: u32 = 0x3 << 6;
pub const STATUS_SPEED_10: u32 = 0 << 6;
pub const STATUS_SPEED_100: u32 = 1 << 6;
pub const STATUS_SPEED_1000: u32 = 2 << 6;
pub const STATUS_QEMU_DEFAULT: u32 = 0x8008_0783;

/// `REG_EERD` (`+0x0014`) `82545EM` `93C46` Serial EEPROM Read register fields (`DONE = bit 4`!).
pub const EERD_START: u32 = 1 << 0;
pub const EERD_DONE: u32 = 1 << 4;
pub const EERD_ADDR_SHIFT: u32 = 8;
pub const EERD_ADDR_MASK: u32 = 0x0000_FF00;
pub const EERD_DATA_SHIFT: u32 = 16;
pub const EERD_DATA_MASK: u32 = 0xFFFF_0000;
pub const EEPROM_93C46_WORDS: usize = 64;
pub const EEPROM_CHECKSUM_WORD_IDX: u8 = 63;
pub const EEPROM_CHECKSUM_TARGET: u16 = 0xBABA;

/// `REG_MDIC` (`+0x0020`) Management Data Interface & Marvell `88E1011` Alaska GbE MII PHY (`PHY 1`).
pub const MDIC_DATA_MASK: u32 = 0x0000_FFFF;
pub const MDIC_REG_SHIFT: u32 = 16;
pub const MDIC_PHY_SHIFT: u32 = 21;
pub const MDIC_OP_WRITE: u32 = 1 << 26;
pub const MDIC_OP_READ: u32 = 2 << 26;
pub const MDIC_READY: u32 = 1 << 28;
pub const MDIC_INT_EN: u32 = 1 << 29;
pub const MDIC_ERROR: u32 = 1 << 30;
pub const MDIC_PHY_ADDR_MARVELL: u8 = 1;

pub const MII_REG_BMCR: u8 = 0;
pub const MII_REG_BMSR: u8 = 1;
pub const MII_REG_PHYID1: u8 = 2;
pub const MII_REG_PHYID2: u8 = 3;
pub const MII_REG_AUTONEG_ADV: u8 = 4;
pub const MII_REG_1000BT_CTRL: u8 = 9;
pub const MII_REG_1000BT_STAT: u8 = 10;
pub const MII_REG_PSSR: u8 = 17;

pub const MII_BMSR_LINK_STATUS: u16 = 0x0004;
pub const MII_BMSR_AUTONEG_COMPLETE: u16 = 0x0020;
pub const MII_BMSR_ESTATEN: u16 = 0x0100;
pub const MARVELL_88E1011_BMCR_DEFAULT: u16 = 0x1140;
pub const MARVELL_88E1011_BMSR_DEFAULT: u16 = 0x794D;
pub const MARVELL_88E1011_PHY_ID1: u16 = 0x0141;
pub const MARVELL_88E1011_PHY_ID2: u16 = 0x0C20;
pub const MARVELL_88E1011_PHY_ID2_MODEL_MASK: u16 = 0xFFF0;
pub const MARVELL_88E1011_PSSR_1000FD_UP: u16 = 0xAC00;

/// `REG_ICR` / `IMS` / `IMC` (`+0x00C0..0x00D8`), `REG_RCTL` (`+0x0100`), `REG_TCTL` (`+0x0400`).
pub const ICR_TXDW: u32 = 1 << 0;
pub const ICR_TXQE: u32 = 1 << 1;
pub const ICR_LSC: u32 = 1 << 2;
pub const ICR_RXDMT0: u32 = 1 << 4;
pub const ICR_RXO: u32 = 1 << 6;
pub const ICR_RXT0: u32 = 1 << 7;
pub const IMC_DISABLE_ALL: u32 = 0xFFFF_FFFF;

pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_SBP: u32 = 1 << 2;
pub const RCTL_UPE: u32 = 1 << 3;
pub const RCTL_MPE: u32 = 1 << 4;
pub const RCTL_LBM_NONE: u32 = 0 << 6;
pub const RCTL_LBM_MAC: u32 = 1 << 6;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_BSIZE_2048: u32 = 0 << 16;
pub const RCTL_SECRC: u32 = 1 << 26;
pub const RCTL_DEFAULT_2048: u32 =
    RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_BSIZE_2048 | RCTL_SECRC;

pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;
pub const TCTL_CT_SHIFT: u32 = 4;
pub const TCTL_COLD_SHIFT: u32 = 12;
pub const TCTL_DEFAULT_1000FD: u32 = TCTL_EN | TCTL_PSP | (0x10 << 4) | (0x40 << 12);
pub const TIPG_IEEE_802_3_DEFAULT: u32 = 0x0060_200A;
pub const RAH_AV: u32 = 1 << 31;
pub const PBA_DEFAULT_48K_RX_16K_TX: u32 = 0x0010_0030;
pub const VET_IEEE_802_1Q: u32 = 0x0000_8100;

/// Legacy Tx / Rx Descriptor `cmd` and `status` bitmasks (`16B` wire layout).
pub const TX_CMD_EOP: u8 = 1 << 0;
pub const TX_CMD_IFCS: u8 = 1 << 1;
pub const TX_CMD_IC: u8 = 1 << 2;
pub const TX_CMD_RS: u8 = 1 << 3;
pub const TX_CMD_DEXT: u8 = 1 << 5;
pub const TX_CMD_VLE: u8 = 1 << 6;
pub const TX_CMD_IDE: u8 = 1 << 7;
pub const TX_CMD_LEGACY_EOP_IFCS_RS: u8 = TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS;

pub const TX_STA_DD: u8 = 1 << 0;
pub const TX_STA_EC: u8 = 1 << 1;
pub const TX_STA_LC: u8 = 1 << 2;

pub const RX_STA_DD: u8 = 1 << 0;
pub const RX_STA_EOP: u8 = 1 << 1;
pub const RX_STA_IXSM: u8 = 1 << 2;

pub const EM82545_MMIO_POLL_MAX_SPINS: usize = 65_536;
pub const EM82545_DMA_POLL_MAX_SPINS: usize = 131_072;

/// DMA probe opcodes, Ethernet frame bounds, FNV-1a-64 constants, and `IoRegistry` publication IDs.
pub const EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM: u32 = 1;
pub const EM82545_PROBE_OP_EEPROM_PHY: u32 = EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM;
pub const EM82545_PROBE_OP_TX_DMA_FRAME: u32 = 2;
pub const EM82545_PROBE_OP_TX_FRAME: u32 = EM82545_PROBE_OP_TX_DMA_FRAME;

pub const EM82545_ETH_HDR_MIN_BYTES: usize = 14;
pub const EM82545_ETH_MIN_WIRE_BYTES: usize = 60;
pub const EM82545_ETH_MIN_FRAME_BYTES: usize = 64;
pub const EM82545_ETH_MAX_FRAME_BYTES: usize = 1514;
pub const EM82545_ETH_RAW_MAX_BYTES: usize = 1518;
pub const EM82545_PROBE_ETHERTYPE: u16 = 0x88B5;
pub const EM82545_PROBE_MAGIC: [u8; 8] = *b"RXNU8254";
pub const EM82545_PROBE_MAGIC_OFFSET: usize = 14;
pub const EM82545_PROBE_TAG_OFFSET: usize = 22;

pub const FNV1A64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
pub const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01B3;

pub const IOREG_EM82545_CLASS: &str = "AppleIntel8254XEthernet";
pub const IOREG_EM82545_DRIVER_NAME: &str = "drv-pci-e1000-82545em";
pub const IOREG_EM82545_BUNDLE_ID: &str = "com.rxnu.driver.AppleIntel8254XEthernet";
pub const IOREG_EM82545_TRANSPORT: &str = "PCIe-Bus7-MMIO-DMA-Intel82545EM";

#[path = "consts_spec_w29.rs"]
mod consts_spec_w29;
pub use self::consts_spec_w29::*;
