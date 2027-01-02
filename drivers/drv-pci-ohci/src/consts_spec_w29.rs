#![forbid(unsafe_code)]

//! Wave 29 Track 3 (Phase 177): Compaq/Microsoft/National OpenHCI 1.0a complete operational
//! register map, `HcControl` functional states, `HcInterruptStatus`/`Enable` bits, TD/ITD
//! completion codes, and 16-byte `OhciEd32Wire` / `OhciTd32Wire` pure LE wire codecs.

// ---------------------------------------------------------------------------
// OpenHCI 1.0a Complete Operational Register Offsets (BAR0 MMIO)
// ---------------------------------------------------------------------------

pub const OHCI_SPEC_HC_REVISION: usize = 0x00;
pub const OHCI_SPEC_HC_CONTROL: usize = 0x04;
pub const OHCI_SPEC_HC_COMMAND_STATUS: usize = 0x08;
pub const OHCI_SPEC_HC_INTERRUPT_STATUS: usize = 0x0C;
pub const OHCI_SPEC_HC_INTERRUPT_ENABLE: usize = 0x10;
pub const OHCI_SPEC_HC_INTERRUPT_DISABLE: usize = 0x14;
pub const OHCI_SPEC_HC_HCCA: usize = 0x18;
pub const OHCI_SPEC_HC_PERIOD_CURRENT_ED: usize = 0x1C;
pub const OHCI_SPEC_HC_CONTROL_HEAD_ED: usize = 0x20;
pub const OHCI_SPEC_HC_CONTROL_CURRENT_ED: usize = 0x24;
pub const OHCI_SPEC_HC_BULK_HEAD_ED: usize = 0x28;
pub const OHCI_SPEC_HC_BULK_CURRENT_ED: usize = 0x2C;
pub const OHCI_SPEC_HC_DONE_HEAD: usize = 0x30;
pub const OHCI_SPEC_HC_FM_INTERVAL: usize = 0x34;
pub const OHCI_SPEC_HC_FM_REMAINING: usize = 0x38;
pub const OHCI_SPEC_HC_FM_NUMBER: usize = 0x3C;
pub const OHCI_SPEC_HC_PERIODIC_START: usize = 0x40;
pub const OHCI_SPEC_HC_LS_THRESHOLD: usize = 0x44;
pub const OHCI_SPEC_HC_RH_DESCRIPTOR_A: usize = 0x48;
pub const OHCI_SPEC_HC_RH_DESCRIPTOR_B: usize = 0x4C;
pub const OHCI_SPEC_HC_RH_STATUS: usize = 0x50;
pub const OHCI_SPEC_HC_RH_PORT_STATUS: usize = 0x54;

#[inline]
pub const fn ohci_rh_port_status_offset(port_index: usize) -> usize {
    OHCI_SPEC_HC_RH_PORT_STATUS + port_index * 4
}

// ---------------------------------------------------------------------------
// HcControl (0x04) Register Bits & USB Functional States (HCFS)
// ---------------------------------------------------------------------------

pub const OHCI_HCCTRL_CBSR_MASK: u32 = 0x0000_0003;
pub const OHCI_HCCTRL_PLE: u32 = 1 << 2;
pub const OHCI_HCCTRL_IE: u32 = 1 << 3;
pub const OHCI_HCCTRL_CLE: u32 = 1 << 4;
pub const OHCI_HCCTRL_BLE: u32 = 1 << 5;
pub const OHCI_HCCTRL_HCFS_MASK: u32 = 0x0000_00C0;
pub const OHCI_HCCTRL_HCFS_USBRESET: u32 = 0x0000_0000;
pub const OHCI_HCCTRL_HCFS_USBRESUME: u32 = 0x0000_0040;
pub const OHCI_HCCTRL_HCFS_USBOPERATIONAL: u32 = 0x0000_0080;
pub const OHCI_HCCTRL_HCFS_USBSUSPEND: u32 = 0x0000_00C0;
pub const OHCI_HCCTRL_IR: u32 = 1 << 8;
pub const OHCI_HCCTRL_RWC: u32 = 1 << 9;
pub const OHCI_HCCTRL_RWE: u32 = 1 << 10;

#[inline]
pub const fn ohci_hcfs_state(hc_control: u32) -> u32 {
    hc_control & OHCI_HCCTRL_HCFS_MASK
}

// ---------------------------------------------------------------------------
// HcInterruptStatus (0x0C) / HcInterruptEnable (0x10) / Disable (0x14) Bits
// ---------------------------------------------------------------------------

pub const OHCI_INT_SO: u32 = 1 << 0;
pub const OHCI_INT_WDH: u32 = 1 << 1;
pub const OHCI_INT_SF: u32 = 1 << 2;
pub const OHCI_INT_RD: u32 = 1 << 3;
pub const OHCI_INT_UE: u32 = 1 << 4;
pub const OHCI_INT_FNO: u32 = 1 << 5;
pub const OHCI_INT_RHSC: u32 = 1 << 6;
pub const OHCI_INT_OC: u32 = 1 << 30;
pub const OHCI_INT_MIE: u32 = 1 << 31;

// ---------------------------------------------------------------------------
// OpenHCI 1.0a Table 4-7 TD / ITD Completion Codes (4-bit CC)
// ---------------------------------------------------------------------------

pub const OHCI_CC_NOERROR: u8 = 0x0;
pub const OHCI_CC_CRC: u8 = 0x1;
pub const OHCI_CC_BITSTUFFING: u8 = 0x2;
pub const OHCI_CC_DATATOGGLEMISMATCH: u8 = 0x3;
pub const OHCI_CC_STALL: u8 = 0x4;
pub const OHCI_CC_DEVICENOTRESPONDING: u8 = 0x5;
pub const OHCI_CC_PIDCHECKFAILURE: u8 = 0x6;
pub const OHCI_CC_UNEXPECTEDPID: u8 = 0x7;
pub const OHCI_CC_DATAOVERRUN: u8 = 0x8;
pub const OHCI_CC_DATAUNDERRUN: u8 = 0x9;
pub const OHCI_CC_BUFFEROVERRUN: u8 = 0xC;
pub const OHCI_CC_BUFFERUNDERRUN: u8 = 0xD;
pub const OHCI_CC_NOTACCESSED_ALT: u8 = 0xE;
pub const OHCI_CC_NOTACCESSED: u8 = 0xF;

#[inline]
pub const fn ohci_cc_is_error(cc: u8) -> bool {
    let code = cc & 0x0F;
    code != OHCI_CC_NOERROR && code != OHCI_CC_NOTACCESSED_ALT && code != OHCI_CC_NOTACCESSED
}

// ---------------------------------------------------------------------------
// 16-Byte Pure LE Wire Codecs: `OhciEd32Wire` & `OhciTd32Wire`
// ---------------------------------------------------------------------------

pub const OHCI_ED32_FA_MASK: u32 = 0x0000_007F;
pub const OHCI_ED32_EN_SHIFT: u32 = 7;
pub const OHCI_ED32_EN_MASK: u32 = 0x0000_0780;
pub const OHCI_ED32_DIR_SHIFT: u32 = 11;
pub const OHCI_ED32_DIR_MASK: u32 = 0x0000_1800;
pub const OHCI_ED32_SPEED_LOW: u32 = 1 << 13;
pub const OHCI_ED32_SKIP: u32 = 1 << 14;
pub const OHCI_ED32_FORMAT_ISO: u32 = 1 << 15;
pub const OHCI_ED32_MPS_SHIFT: u32 = 16;
pub const OHCI_ED32_MPS_MASK: u32 = 0x07FF_0000;
pub const OHCI_ED32_HEAD_HALTED: u32 = 1 << 0;
pub const OHCI_ED32_HEAD_CARRY: u32 = 1 << 1;
pub const OHCI_ED32_PTR_MASK: u32 = 0xFFFF_FFF0;

/// 16-byte OpenHCI 1.0a Endpoint Descriptor (`ED`) pure little-endian wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct OhciEd32Wire {
    pub ctrl: u32,
    pub tail_p: u32,
    pub head_p: u32,
    pub next_ed: u32,
}

impl OhciEd32Wire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn to_le_bytes(&self) -> [u8; 16] {
        let c = self.ctrl.to_le_bytes();
        let t = self.tail_p.to_le_bytes();
        let h = self.head_p.to_le_bytes();
        let n = self.next_ed.to_le_bytes();
        [
            c[0], c[1], c[2], c[3], t[0], t[1], t[2], t[3], h[0], h[1], h[2], h[3], n[0], n[1],
            n[2], n[3],
        ]
    }

    #[inline]
    pub fn from_le_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            ctrl: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tail_p: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            head_p: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            next_ed: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }

    #[inline]
    pub const fn func_addr(&self) -> u8 {
        (self.ctrl & OHCI_ED32_FA_MASK) as u8
    }

    #[inline]
    pub const fn endpoint_num(&self) -> u8 {
        ((self.ctrl & OHCI_ED32_EN_MASK) >> OHCI_ED32_EN_SHIFT) as u8
    }

    #[inline]
    pub const fn max_packet_size(&self) -> u16 {
        ((self.ctrl & OHCI_ED32_MPS_MASK) >> OHCI_ED32_MPS_SHIFT) as u16
    }

    #[inline]
    pub const fn is_low_speed(&self) -> bool {
        (self.ctrl & OHCI_ED32_SPEED_LOW) != 0
    }

    #[inline]
    pub const fn is_skipped(&self) -> bool {
        (self.ctrl & OHCI_ED32_SKIP) != 0
    }

    #[inline]
    pub const fn is_halted(&self) -> bool {
        (self.head_p & OHCI_ED32_HEAD_HALTED) != 0
    }

    #[inline]
    pub const fn toggle_carry(&self) -> bool {
        (self.head_p & OHCI_ED32_HEAD_CARRY) != 0
    }

    #[inline]
    pub const fn head_ptr_aligned(&self) -> u32 {
        self.head_p & OHCI_ED32_PTR_MASK
    }

    #[inline]
    pub const fn tail_ptr_aligned(&self) -> u32 {
        self.tail_p & OHCI_ED32_PTR_MASK
    }
}

pub const OHCI_TD32_R: u32 = 1 << 18;
pub const OHCI_TD32_DP_SHIFT: u32 = 19;
pub const OHCI_TD32_DP_MASK: u32 = 0x0018_0000;
pub const OHCI_TD32_DI_SHIFT: u32 = 21;
pub const OHCI_TD32_DI_MASK: u32 = 0x00E0_0000;
pub const OHCI_TD32_T_SHIFT: u32 = 24;
pub const OHCI_TD32_T_MASK: u32 = 0x0300_0000;
pub const OHCI_TD32_EC_SHIFT: u32 = 26;
pub const OHCI_TD32_EC_MASK: u32 = 0x0C00_0000;
pub const OHCI_TD32_CC_SHIFT: u32 = 28;
pub const OHCI_TD32_CC_MASK: u32 = 0xF000_0000;

/// 16-byte OpenHCI 1.0a General Transfer Descriptor (`TD`) pure little-endian wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct OhciTd32Wire {
    pub ctrl: u32,
    pub cbp: u32,
    pub next_td: u32,
    pub be: u32,
}

impl OhciTd32Wire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn to_le_bytes(&self) -> [u8; 16] {
        let c = self.ctrl.to_le_bytes();
        let p = self.cbp.to_le_bytes();
        let n = self.next_td.to_le_bytes();
        let b = self.be.to_le_bytes();
        [
            c[0], c[1], c[2], c[3], p[0], p[1], p[2], p[3], n[0], n[1], n[2], n[3], b[0], b[1],
            b[2], b[3],
        ]
    }

    #[inline]
    pub fn from_le_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            ctrl: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            cbp: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            next_td: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            be: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }

    #[inline]
    pub const fn buffer_rounding(&self) -> bool {
        (self.ctrl & OHCI_TD32_R) != 0
    }

    #[inline]
    pub const fn direction_pid(&self) -> u8 {
        ((self.ctrl & OHCI_TD32_DP_MASK) >> OHCI_TD32_DP_SHIFT) as u8
    }

    #[inline]
    pub const fn delay_interrupt(&self) -> u8 {
        ((self.ctrl & OHCI_TD32_DI_MASK) >> OHCI_TD32_DI_SHIFT) as u8
    }

    #[inline]
    pub const fn data_toggle(&self) -> u8 {
        ((self.ctrl & OHCI_TD32_T_MASK) >> OHCI_TD32_T_SHIFT) as u8
    }

    #[inline]
    pub const fn error_count(&self) -> u8 {
        ((self.ctrl & OHCI_TD32_EC_MASK) >> OHCI_TD32_EC_SHIFT) as u8
    }

    #[inline]
    pub const fn condition_code(&self) -> u8 {
        ((self.ctrl & OHCI_TD32_CC_MASK) >> OHCI_TD32_CC_SHIFT) as u8
    }
}
