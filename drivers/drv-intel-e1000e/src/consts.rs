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
