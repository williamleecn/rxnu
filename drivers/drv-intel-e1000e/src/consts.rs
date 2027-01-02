//! Intel `82574L` / `82540EM` / PCH `I217`/`I218`/`I219-LM/V` Gigabit Ethernet Constants (`DID=5`).

pub const INTEL_VENDOR_ID: u16 = 0x8086;

// Discrete & Emulated PCIe GbE Controllers
pub const E1000E_82574L_DEV_ID: u16 = 0x10D3;
pub const E1000_82540EM_DEV_ID: u16 = 0x100E;

// Mainstream Intel PCH Integrated `I217` / `I218` / `I219-LM/V` Controllers (8/9/100..700-Series)
pub const E1000E_I217_LM_DEV_ID: u16 = 0x153A;
pub const E1000E_I217_V_DEV_ID: u16 = 0x153B;
pub const E1000E_I218_LM_DEV_ID: u16 = 0x15A0;
pub const E1000E_I218_V_DEV_ID: u16 = 0x15A1;
pub const E1000E_I219_LM_SKL_DEV_ID: u16 = 0x15B7;
pub const E1000E_I219_V_SKL_DEV_ID: u16 = 0x15B8;
pub const E1000E_I219_LM_KBL_DEV_ID: u16 = 0x15D7;
pub const E1000E_I219_V_KBL_DEV_ID: u16 = 0x15D8;
pub const E1000E_I219_LM_CNL_DEV_ID: u16 = 0x15BB;
pub const E1000E_I219_V_CNL_DEV_ID: u16 = 0x15BC;
pub const E1000E_I219_LM_CML_DEV_ID: u16 = 0x0D4E;
pub const E1000E_I219_V_CML_DEV_ID: u16 = 0x0D4F;
pub const E1000E_I219_LM_ADL_DEV_ID: u16 = 0x1A1E;
pub const E1000E_I219_V_ADL_DEV_ID: u16 = 0x1A1F;

// Wave 27 (Phase 164): Intel 82574L / ICH10 / PCH `e1000e` PCI Device IDs
pub const E1000E_DEV_82574L: u16 = 0x10D3;
pub const E1000E_DEV_82574IT: u16 = 0x10F6;
pub const E1000E_DEV_82579LM: u16 = 0x1502;
pub const E1000E_DEV_82579V: u16 = 0x1503;
pub const E1000E_DEV_I217_LM: u16 = 0x153A;
pub const E1000E_DEV_I217_V: u16 = 0x153B;
pub const E1000E_DEV_I218_LM: u16 = 0x155A;
pub const E1000E_DEV_I218_V: u16 = 0x1559;
pub const E1000E_DEV_I219_LM: u16 = 0x15B7;
pub const E1000E_DEV_I219_V: u16 = 0x15B8;

pub const E1000E_VTD_DOMAIN_ID: u16 = 5;
pub const E1000E_IOVA_BASE: u64 = 0x0000_0000_D040_0000;
pub const E1000E_MSIX_VECTOR: u8 = 0x34;

pub const IOVA_RX_RING: u64 = E1000E_IOVA_BASE;
pub const IOVA_TX_RING: u64 = E1000E_IOVA_BASE + 0x1000;
/// 64 pages = 128 * 2048B RX buffers (`0xD040_2000..0xD044_2000`).
pub const IOVA_RX_BUFS_BASE: u64 = E1000E_IOVA_BASE + 0x2000;
/// 16 pages = 32 * 2048B pipelined TX buffers (`0xD044_2000..0xD045_2000`).
pub const IOVA_TX_BUFS_BASE: u64 = E1000E_IOVA_BASE + 0x42000;
pub const IOVA_TX_BUF_PAGE: u64 = IOVA_TX_BUFS_BASE;

pub const RING_LEN: usize = 128;
pub const RX_BUF_PAGES: usize = RING_LEN / 2;
pub const TX_BUF_SLOTS: usize = 32;
pub const TX_BUF_PAGES: usize = TX_BUF_SLOTS / 2;

// Intel e1000e MMIO CSR offsets
pub const REG_CTRL: usize = 0x0000;
pub const REG_STATUS: usize = 0x0008;
pub const REG_CTRL_EXT: usize = 0x0018;
pub const REG_ICR: usize = 0x00C0;
pub const REG_IMS: usize = 0x00D0;
pub const REG_IMC: usize = 0x00D8;
pub const REG_IVAR: usize = 0x00E4;
pub const REG_RCTL: usize = 0x0100;
pub const REG_TCTL: usize = 0x0400;
pub const REG_TIPG: usize = 0x0410;
pub const REG_EXTCNF_CTRL: usize = 0x0F00; // PCH I217/I218/I219 MDIO/NVM SWFLAG register
pub const REG_RDBAL: usize = 0x2800;
pub const REG_RDBAH: usize = 0x2804;
pub const REG_RDLEN: usize = 0x2808;
pub const REG_RDH: usize = 0x2810;
pub const REG_RDT: usize = 0x2818;
pub const REG_TDBAL: usize = 0x3800;
pub const REG_TDBAH: usize = 0x3804;
pub const REG_TDLEN: usize = 0x3808;
pub const REG_TDH: usize = 0x3810;
pub const REG_TDT: usize = 0x3818;
pub const REG_RAL0: usize = 0x5400;
pub const REG_RAH0: usize = 0x5404;

// Wave 27 (Phase 164): MAC / EEPROM / MDIO / Interrupt / Filter / Checksum / PTP registers
pub const E1000_EEC: usize = 0x00010;
pub const E1000_EERD: usize = 0x00014;
pub const E1000_CTRL_EXT: usize = 0x00018;
pub const E1000_MDIC: usize = 0x00020;
pub const E1000_ITR: usize = 0x000C4;
pub const E1000_EIAC: usize = 0x000DC;
pub const E1000_IVAR: usize = 0x000E4;
pub const E1000_TIPG: usize = 0x00410;
pub const E1000_RDTR: usize = 0x02820;
pub const E1000_RADV: usize = 0x0282C;
pub const E1000_TIDV: usize = 0x03820;
pub const E1000_TADV: usize = 0x0382C;
pub const E1000_RXCSUM: usize = 0x05000;
pub const E1000_RFCTL: usize = 0x05008;
pub const E1000_MTA_BASE: usize = 0x05200;
pub const E1000_RAL0: usize = 0x05400;
pub const E1000_RAH0: usize = 0x05404;
pub const E1000_RAH_AV: u32 = 1 << 31;
pub const E1000_SYSTIML: usize = 0x0B600;
pub const E1000_SYSTIMH: usize = 0x0B604;

pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_RST: u32 = 1 << 26;
pub const EXTCNF_CTRL_SWFLAG: u32 = 1 << 5;

pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_SBP: u32 = 1 << 2;
pub const RCTL_UPE: u32 = 1 << 3;
pub const RCTL_MPE: u32 = 1 << 4;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_SECRC: u32 = 1 << 26;

pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;

pub const TX_CMD_EOP: u8 = 1 << 0;
pub const TX_CMD_IFCS: u8 = 1 << 1;
pub const TX_CMD_RS: u8 = 1 << 3;

// CTRL / STATUS / RCTL / TCTL / ICR bitmasks
pub const E1000_CTRL_FD: u32 = 1 << 0;
pub const E1000_CTRL_LRST: u32 = 1 << 3;
pub const E1000_CTRL_ASDE: u32 = 1 << 5;
pub const E1000_CTRL_SLU: u32 = 1 << 6;
pub const E1000_CTRL_FRCSPD: u32 = 1 << 11;
pub const E1000_CTRL_FRCDPX: u32 = 1 << 12;
pub const E1000_CTRL_RST: u32 = 1 << 26;
pub const E1000_CTRL_PHY_RST: u32 = 1 << 31;

pub const E1000_STATUS_FD: u32 = 1 << 0;
pub const E1000_STATUS_LU: u32 = 1 << 1;
pub const E1000_STATUS_SPEED_MASK: u32 = 0x0000_00C0;
pub const E1000_STATUS_SPEED_10: u32 = 0x0000_0000;
pub const E1000_STATUS_SPEED_100: u32 = 0x0000_0040;
pub const E1000_STATUS_SPEED_1000: u32 = 0x0000_0080;

pub const E1000_RCTL_EN: u32 = 1 << 1;
pub const E1000_RCTL_SBP: u32 = 1 << 2;
pub const E1000_RCTL_UPE: u32 = 1 << 3;
pub const E1000_RCTL_MPE: u32 = 1 << 4;
pub const E1000_RCTL_LPE: u32 = 1 << 5;
pub const E1000_RCTL_BAM: u32 = 1 << 15;
pub const E1000_RCTL_BSIZE_2048: u32 = 0;
pub const E1000_RCTL_VFE: u32 = 1 << 18;
pub const E1000_RCTL_SECRC: u32 = 1 << 26;

pub const E1000_TCTL_EN: u32 = 1 << 1;
pub const E1000_TCTL_PSP: u32 = 1 << 3;
pub const E1000_TCTL_CT_SHIFT: u32 = 4;
pub const E1000_TCTL_COLD_SHIFT: u32 = 12;

pub const E1000_ICR_TXDW: u32 = 1 << 0;
pub const E1000_ICR_TXQE: u32 = 1 << 1;
pub const E1000_ICR_LSC: u32 = 1 << 2;
pub const E1000_ICR_RXSEQ: u32 = 1 << 3;
pub const E1000_ICR_RXDMT0: u32 = 1 << 4;
pub const E1000_ICR_RXO: u32 = 1 << 6;
pub const E1000_ICR_RXT0: u32 = 1 << 7;
pub const E1000_ICR_INT_ASSERTED: u32 = 1 << 31;

// Legacy & Extended TX/RX Descriptor CMD / STA / ERR bits
pub const E1000_TXD_CMD_EOP: u8 = 0x01;
pub const E1000_TXD_CMD_IFCS: u8 = 0x02;
pub const E1000_TXD_CMD_IC: u8 = 0x04;
pub const E1000_TXD_CMD_RS: u8 = 0x08;
pub const E1000_TXD_CMD_DEXT: u8 = 0x20;
pub const E1000_TXD_CMD_VLE: u8 = 0x40;
pub const E1000_TXD_CMD_IDE: u8 = 0x80;
pub const E1000_TXD_STA_DD: u8 = 0x01;

pub const E1000_RXD_STAT_DD: u8 = 0x01;
pub const E1000_RXD_STAT_EOP: u8 = 0x02;
pub const E1000_RXD_STAT_IXSM: u8 = 0x04;
pub const E1000_RXD_STAT_VP: u8 = 0x08;
pub const E1000_RXD_STAT_UDPCS: u8 = 0x10;
pub const E1000_RXD_STAT_TCPCS: u8 = 0x20;
pub const E1000_RXD_STAT_IPCS: u8 = 0x40;

pub const E1000_RXD_ERR_CE: u8 = 0x01;
pub const E1000_RXD_ERR_SE: u8 = 0x02;
pub const E1000_RXD_ERR_SEQ: u8 = 0x04;
pub const E1000_RXD_ERR_CXE: u8 = 0x10;
pub const E1000_RXD_ERR_TCPE: u8 = 0x20;
pub const E1000_RXD_ERR_IPE: u8 = 0x40;
pub const E1000_RXD_ERR_RXE: u8 = 0x80;

/// Returns `true` if `device_id` is an Intel PCH integrated `I217`/`I218`/`I219` controller
/// requiring `EXTCNF_CTRL.SWFLAG` ownership synchronization.
pub const fn is_intel_pch_lpt_i219(device_id: u16) -> bool {
    matches!(
        device_id,
        E1000E_I217_LM_DEV_ID
            | E1000E_I217_V_DEV_ID
            | E1000E_I218_LM_DEV_ID
            | E1000E_I218_V_DEV_ID
            | E1000E_I219_LM_SKL_DEV_ID
            | E1000E_I219_V_SKL_DEV_ID
            | E1000E_I219_LM_KBL_DEV_ID
            | E1000E_I219_V_KBL_DEV_ID
            | E1000E_I219_LM_CNL_DEV_ID
            | E1000E_I219_V_CNL_DEV_ID
            | E1000E_I219_LM_CML_DEV_ID
            | E1000E_I219_V_CML_DEV_ID
            | E1000E_I219_LM_ADL_DEV_ID
            | E1000E_I219_V_ADL_DEV_ID
    )
}

/// Encodes a 16-byte Intel `e1000e` Legacy TX Descriptor in little-endian wire layout:
/// `[buffer_addr: u64, length: u16, cso: u8, cmd: u8, status: u8, css: u8, special: u16]`.
#[inline]
pub const fn encode_e1000e_legacy_tx_desc_16(
    buffer_addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
) -> [u8; 16] {
    let a = buffer_addr.to_le_bytes();
    let l = length.to_le_bytes();
    let s = special.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
        l[0], l[1], cso, cmd, status, css, s[0], s[1],
    ]
}

/// Decodes link speed in Mbps from `E1000_STATUS`. Returns `None` if `STATUS.LU` is clear.
#[inline]
pub const fn decode_e1000e_link_speed_mbps(status: u32) -> Option<u32> {
    if (status & E1000_STATUS_LU) == 0 {
        return None;
    }
    match (status & E1000_STATUS_SPEED_MASK) >> 6 {
        0 => Some(10),
        1 => Some(100),
        2 | 3 => Some(1000),
        _ => None,
    }
}
