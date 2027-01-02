//! Intel Ethernet Controller `I225` / `I226` (`igc`) 2.5GbE SDM Register & VT-d Constants (`DID=6`).

pub const INTEL_VENDOR_ID: u16 = 0x8086;

// Intel I225 / I226 2.5GbE PCI Device IDs (Intel I225/I226 SDM & Linux `drivers/net/ethernet/intel/igc/igc_hw.h`)
pub const IGC_DEV_ID_I225_LM: u16 = 0x15F2;
pub const IGC_DEV_ID_I225_V: u16 = 0x15F3;
pub const IGC_DEV_ID_I225_I: u16 = 0x15F8;
pub const IGC_DEV_ID_I225_K: u16 = 0x3100;
pub const IGC_DEV_ID_I226_LM: u16 = 0x125B;
pub const IGC_DEV_ID_I226_V: u16 = 0x125C;
pub const IGC_DEV_ID_I226_IT: u16 = 0x125D;

// Wave 27 (Phase 164): Foxville I225 / I226 canonical aliases
pub const IGC_DEV_I225_LM: u16 = IGC_DEV_ID_I225_LM;
pub const IGC_DEV_I225_V: u16 = IGC_DEV_ID_I225_V;
pub const IGC_DEV_I225_I: u16 = IGC_DEV_ID_I225_I;
pub const IGC_DEV_I225_K: u16 = IGC_DEV_ID_I225_K;
pub const IGC_DEV_I226_LM: u16 = IGC_DEV_ID_I226_LM;
pub const IGC_DEV_I226_V: u16 = IGC_DEV_ID_I226_V;
pub const IGC_DEV_I226_IT: u16 = IGC_DEV_ID_I226_IT;

pub const IGC_VTD_DOMAIN_ID: u16 = 6;
pub const IGC_IOVA_BASE: u64 = 0x0000_0000_D050_0000;
pub const IGC_MSIX_VECTOR: u8 = 0x35;

pub const IOVA_IGC_RX_RING: u64 = IGC_IOVA_BASE;
pub const IOVA_IGC_TX_RING: u64 = IGC_IOVA_BASE + 0x1000;
pub const IOVA_IGC_RX_BUFS_BASE: u64 = IGC_IOVA_BASE + 0x2000; // 8 pages = 16 * 2048B RX buffers
pub const IOVA_IGC_TX_BUF_PAGE: u64 = IGC_IOVA_BASE + 0xA000;

pub const IGC_RING_LEN: usize = 16;
pub const IGC_QUEUE_STRIDE: usize = 0x40;
pub const IGC_MAX_QUEUES: usize = 4;

// Intel I225/I226 MMIO CSR Offsets (Linux `igc_regs.h`)
pub const IGC_CTRL: usize = 0x00000;
pub const IGC_STATUS: usize = 0x00008;
pub const IGC_CTRL_EXT: usize = 0x00018;
pub const IGC_RCTL: usize = 0x00100;
pub const IGC_TCTL: usize = 0x00400;
pub const IGC_GPIE: usize = 0x01514;
pub const IGC_EICS: usize = 0x01520;
pub const IGC_EIMS: usize = 0x01524;
pub const IGC_EIMC: usize = 0x01528;
pub const IGC_EIAC: usize = 0x0152C;
pub const IGC_EIAM: usize = 0x01530;
pub const IGC_EICR: usize = 0x01580;
pub const IGC_EITR0: usize = 0x01680;
pub const IGC_IVAR0: usize = 0x01700;
pub const IGC_IVAR_MISC: usize = 0x01740;
pub const IGC_RAL0: usize = 0x05400;
pub const IGC_RAH0: usize = 0x05404;

// Queue 0 RX / TX Descriptor Ring CSRs (`0x0C000` / `0x0E000` on I225/I226)
pub const IGC_RDBAL0: usize = 0x0C000;
pub const IGC_RDBAH0: usize = 0x0C004;
pub const IGC_RDLEN0: usize = 0x0C008;
pub const IGC_SRRCTL0: usize = 0x0C00C;
pub const IGC_RDH0: usize = 0x0C010;
pub const IGC_RDT0: usize = 0x0C018;
pub const IGC_RXDCTL0: usize = 0x0C028;

pub const IGC_TDBAL0: usize = 0x0E000;
pub const IGC_TDBAH0: usize = 0x0E004;
pub const IGC_TDLEN0: usize = 0x0E008;
pub const IGC_TDH0: usize = 0x0E010;
pub const IGC_TDT0: usize = 0x0E018;
pub const IGC_TXDCTL0: usize = 0x0E028;

// EEE / 2.5G Link / IEEE 1588 PTP / IEEE 802.1Qbv TSN Registers
pub const IGC_EEER: usize = 0x00E30;
pub const IGC_EEE_SU: usize = 0x00E34;
pub const IGC_IPCNFG: usize = 0x00E38;
pub const IGC_PCS_LSTS: usize = 0x0420C;
pub const IGC_SYSTIML: usize = 0x0B600;
pub const IGC_SYSTIMH: usize = 0x0B604;
pub const IGC_TIMINCA: usize = 0x0B608;
pub const IGC_TSYNCTXCTL: usize = 0x0B614;
pub const IGC_TSYNCRXCTL: usize = 0x0B620;
pub const IGC_TQAVCTRL: usize = 0x03570;
pub const IGC_QBVCYCLET: usize = 0x0331C;

// Control & Status Bits
pub const IGC_CTRL_SLU: u32 = 1 << 6;
pub const IGC_CTRL_RST: u32 = 1 << 26;
pub const IGC_CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
pub const IGC_STATUS_SPEED_MASK: u32 = 0x0000_00C0;
pub const IGC_STATUS_SPEED_2500: u32 = 1 << 22;

pub const IGC_GPIE_NSICR: u32 = 1 << 0;
pub const IGC_GPIE_MULTIPLE_MSIX: u32 = 1 << 4;
pub const IGC_GPIE_EIAME: u32 = 1 << 30;
pub const IGC_GPIE_PBA: u32 = 1 << 31;

pub const IGC_QUEUE_ENABLE: u32 = 1 << 25;
pub const IGC_SRRCTL_BSIZEPKT_2K: u32 = 2; // 2 KiB units
pub const IGC_SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;

pub const IGC_RCTL_EN: u32 = 1 << 1;
pub const IGC_RCTL_SBP: u32 = 1 << 2;
pub const IGC_RCTL_UPE: u32 = 1 << 3;
pub const IGC_RCTL_MPE: u32 = 1 << 4;
pub const IGC_RCTL_BAM: u32 = 1 << 15;
pub const IGC_RCTL_SECRC: u32 = 1 << 26;

pub const IGC_TCTL_EN: u32 = 1 << 1;
pub const IGC_TCTL_PSP: u32 = 1 << 3;

// Advanced TX Descriptor `cmd_type_len` flags (`DTYP = 0x3 << 20`, `DEXT = 1 << 29`, `EOP|IFCS|RS`)
pub const IGC_ADVTXD_DTYP_CTXT: u32 = 0x0020_0000;
pub const IGC_ADVTXD_DTYP_DATA: u32 = 3 << 20;
pub const IGC_ADVTXD_DCMD_EOP: u32 = 1 << 24;
pub const IGC_ADVTXD_DCMD_IFCS: u32 = 1 << 25;
pub const IGC_ADVTXD_DCMD_RS: u32 = 1 << 27;
pub const IGC_ADVTXD_DCMD_DEXT: u32 = 1 << 29;
pub const IGC_ADVTXD_DCMD_TSE: u32 = 0x8000_0000;

/// Computes the MMIO register offset for an `I225`/`I226` RX/TX ring register across queues `0..IGC_MAX_QUEUES`.
#[inline]
pub const fn igc_rx_ring_reg(base_reg: usize, queue: usize) -> Option<usize> {
    if queue >= IGC_MAX_QUEUES {
        return None;
    }
    base_reg.checked_add(queue * IGC_QUEUE_STRIDE)
}

/// Returns `true` if `device_id` is a supported Intel Foxville `I225`/`I226` 2.5GbE PCI device ID.
#[inline]
pub const fn is_supported_igc_25gbe_device(device_id: u16) -> bool {
    matches!(
        device_id,
        IGC_DEV_I225_LM
            | IGC_DEV_I225_V
            | IGC_DEV_I225_I
            | IGC_DEV_I225_K
            | IGC_DEV_I226_LM
            | IGC_DEV_I226_V
            | IGC_DEV_I226_IT
    )
}
