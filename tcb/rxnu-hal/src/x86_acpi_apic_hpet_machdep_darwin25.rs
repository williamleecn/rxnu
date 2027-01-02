#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal` (Wave 45 Track 2 / Phase 330):
//! - `osfmk/i386/acpi.h` — PM1a/PM1b `SLP_TYP`/`SLP_EN` control word synthesizer,
//!   real-mode wake vector physical alignment check & SCI GPE enable bitmask
//! - `osfmk/i386/apic.h` & `lapic.h` — legacy xAPIC MMIO `0xFEE0_0000` offsets,
//!   IOAPIC `0xFEC0_0000` constants, ICR IPI delivery-mode packer & timer programmer
//! - `osfmk/i386/hpet.h` — HPET `GCAP_ID` femtosecond `CLK_PERIOD` converter, 64-bit main
//!   counter & comparator FSB MSI route encoder
//! - `osfmk/i386/{io_port,machdep_call,rtclock_protos}.h` — Class `0x03`
//!   `machdep_syscall64` dispatch table (`#3`, `#5`, `#6`) & `rtclock` calibrator

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

use crate::HalError;

// 1. osfmk/i386/acpi.h

pub const PROT_MODE_START: u32 = 0x0800;
pub const REAL_MODE_BOOTSTRAP_OFFSET: u32 = 0x2000;
pub const REAL_MODE_PHYS_LIMIT: u64 = 0x0010_0000;

pub const ACPI_PM1_SCI_EN: u16 = 1 << 0;
pub const ACPI_PM1_BM_RLD: u16 = 1 << 1;
pub const ACPI_PM1_GBL_RLS: u16 = 1 << 2;
pub const ACPI_PM1_SLP_TYP_SHIFT: u16 = 10;
pub const ACPI_PM1_SLP_TYP_MASK: u16 = 0x7 << ACPI_PM1_SLP_TYP_SHIFT;
pub const ACPI_PM1_SLP_EN: u16 = 1 << 13;
pub const ACPI_PM1_CNT_PRESERVE_MASK: u16 = !(ACPI_PM1_SLP_TYP_MASK | ACPI_PM1_SLP_EN);

/// Supported ACPI system sleep states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiSleepState { S0, S1, S2, S3, S4, S5 }

/// Synthesized PM1a/PM1b control words for entering an ACPI sleep state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiSleepControlWords {
    pub pm1a_cnt: u16,
    pub pm1b_cnt: Option<u16>,
    pub state: AcpiSleepState,
}

/// Synthesizes PM1a/PM1b `SLP_TYP` + `SLP_EN` control words while preserving `SCI_EN`/other bits.
pub fn synthesize_pm1_sleep_control(
    base_pm1a: u16,
    base_pm1b: Option<u16>,
    slp_typa: u8,
    slp_typb: Option<u8>,
    state: AcpiSleepState,
) -> Result<AcpiSleepControlWords, HalError> {
    if state == AcpiSleepState::S0 || slp_typa > 7 {
        return Err(HalError::InvalidArgument);
    }
    let pm1a_cnt = (base_pm1a & ACPI_PM1_CNT_PRESERVE_MASK)
        | ((slp_typa as u16) << ACPI_PM1_SLP_TYP_SHIFT)
        | ACPI_PM1_SLP_EN;
    let pm1b_cnt = match (base_pm1b, slp_typb) {
        (Some(base), Some(typ)) if typ <= 7 => Some(
            (base & ACPI_PM1_CNT_PRESERVE_MASK)
                | ((typ as u16) << ACPI_PM1_SLP_TYP_SHIFT)
                | ACPI_PM1_SLP_EN,
        ),
        (None, None) => None,
        _ => return Err(HalError::InvalidArgument),
    };
    Ok(AcpiSleepControlWords { pm1a_cnt, pm1b_cnt, state })
}

/// Validates a real-mode ACPI wake vector physical address and returns `(segment, offset)`.
/// Requires paragraph alignment (16 bytes) and addressability below 1 MiB.
pub fn validate_real_mode_wake_vector(phys_addr: u64) -> Result<(u16, u16), HalError> {
    if phys_addr == 0 || phys_addr >= REAL_MODE_PHYS_LIMIT {
        return Err(HalError::OutOfBounds);
    }
    if (phys_addr & 0x0F) != 0 {
        return Err(HalError::MisalignedAccess);
    }
    Ok((((phys_addr >> 4) & 0xF000) as u16, (phys_addr & 0xFFFF) as u16))
}

/// Bitmask tracking ACPI General Purpose Event (GPE) SCI enable bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpiGpeEnableMask {
    bytes: Vec<u8>,
}

impl AcpiGpeEnableMask {
    pub fn new(num_bytes: usize) -> Result<Self, HalError> {
        if num_bytes == 0 || num_bytes > 128 {
            return Err(HalError::InvalidArgument);
        }
        Ok(Self { bytes: vec![0u8; num_bytes] })
    }

    pub fn enable_gpe(&mut self, gpe_num: usize) -> Result<(), HalError> {
        let byte = self.bytes.get_mut(gpe_num / 8).ok_or(HalError::OutOfBounds)?;
        *byte |= 1u8 << (gpe_num % 8);
        Ok(())
    }

    pub fn disable_gpe(&mut self, gpe_num: usize) -> Result<(), HalError> {
        let byte = self.bytes.get_mut(gpe_num / 8).ok_or(HalError::OutOfBounds)?;
        *byte &= !(1u8 << (gpe_num % 8));
        Ok(())
    }

    pub fn is_enabled(&self, gpe_num: usize) -> bool {
        self.bytes.get(gpe_num / 8).map(|b| (b & (1u8 << (gpe_num % 8))) != 0).unwrap_or(false)
    }

    pub fn clear_all(&mut self) { self.bytes.fill(0); }
    pub fn raw_bytes(&self) -> &[u8] { &self.bytes }
    pub fn enabled_count(&self) -> usize { self.bytes.iter().map(|b| b.count_ones() as usize).sum() }
}

// 2. osfmk/i386/apic.h & osfmk/i386/lapic.h

pub const IOAPIC_START: u64 = 0xFEC0_0000;
pub const IOAPIC_SIZE: usize = 0x0000_0020;
pub const IOAPIC_RSELECT: u32 = 0x00;
pub const IOAPIC_RWINDOW: u32 = 0x10;
pub const IOA_R_ID: u32 = 0x00;
pub const IOA_R_VERSION: u32 = 0x01;
pub const IOA_R_REDIRECTION: u32 = 0x10;
pub const IOA_R_R_MASKED: u32 = 0x0001_0000;

pub const LAPIC_START: u64 = 0xFEE0_0000;
pub const LAPIC_SIZE: usize = 0x0000_0400;
pub const LAPIC_MSR_BASE: u32 = 0x0800;

pub const LAPIC_ID: u32 = 0x0020;
pub const LAPIC_VERSION: u32 = 0x0030;
pub const LAPIC_TPR: u32 = 0x0080;
pub const LAPIC_APR: u32 = 0x0090;
pub const LAPIC_PPR: u32 = 0x00A0;
pub const LAPIC_EOI: u32 = 0x00B0;
pub const LAPIC_REMOTE_READ: u32 = 0x00C0;
pub const LAPIC_LDR: u32 = 0x00D0;
pub const LAPIC_DFR: u32 = 0x00E0;
pub const LAPIC_SVR: u32 = 0x00F0;
pub const LAPIC_ISR_BASE: u32 = 0x0100;
pub const LAPIC_TMR_BASE: u32 = 0x0180;
pub const LAPIC_IRR_BASE: u32 = 0x0200;
pub const LAPIC_ERROR_STATUS: u32 = 0x0280;
pub const LAPIC_LVT_CMCI: u32 = 0x02F0;
pub const LAPIC_ICR_LOW: u32 = 0x0300;
pub const LAPIC_ICR_HIGH: u32 = 0x0310;
pub const LAPIC_LVT_TIMER: u32 = 0x0320;
pub const LAPIC_LVT_THERMAL: u32 = 0x0330;
pub const LAPIC_LVT_PERFCNT: u32 = 0x0340;
pub const LAPIC_LVT_LINT0: u32 = 0x0350;
pub const LAPIC_LVT_LINT1: u32 = 0x0360;
pub const LAPIC_LVT_ERROR: u32 = 0x0370;
pub const LAPIC_TIMER_INITIAL_COUNT: u32 = 0x0380;
pub const LAPIC_TIMER_CURRENT_COUNT: u32 = 0x0390;
pub const LAPIC_TIMER_DIVIDE: u32 = 0x03E0;

pub const LAPIC_ICR_VECTOR_MASK: u32 = 0x0000_00FF;
pub const LAPIC_ICR_DM_MASK: u32 = 0x0000_0700;
pub const LAPIC_ICR_DM_LOGICAL: u32 = 0x0000_0800;
pub const LAPIC_ICR_DS_PENDING: u32 = 0x0000_1000;
pub const LAPIC_ICR_LEVEL_ASSERT: u32 = 0x0000_4000;
pub const LAPIC_ICR_TRIGGER_LEVEL: u32 = 0x0000_8000;
pub const LAPIC_ICR_DSS_MASK: u32 = 0x000C_0000;
pub const LAPIC_ICRD_DEST_SHIFT: u32 = 24;

pub const LAPIC_LVT_MASKED: u32 = 0x0001_0000;
pub const LAPIC_LVT_PERIODIC: u32 = 0x0002_0000;
pub const LAPIC_LVT_TSC_DEADLINE: u32 = 0x0004_0000;

/// Converts an x2APIC MSR register index to its legacy xAPIC MMIO byte offset.
#[inline]
pub const fn lapic_mmio_offset(reg_idx: u32) -> u32 { reg_idx << 4 }

/// xAPIC ICR IPI delivery mode (`LAPIC_ICR_DM_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum IpiDeliveryMode { Fixed = 0, LowPri = 1, Smi = 2, RemoteRead = 3, Nmi = 4, Init = 5, Startup = 6 }

impl IpiDeliveryMode {
    pub const fn from_bits(bits: u32) -> Option<Self> {
        match bits & 0x7 {
            0 => Some(Self::Fixed), 1 => Some(Self::LowPri), 2 => Some(Self::Smi),
            3 => Some(Self::RemoteRead), 4 => Some(Self::Nmi), 5 => Some(Self::Init),
            6 => Some(Self::Startup), _ => None,
        }
    }
}

/// xAPIC ICR destination shorthand (`LAPIC_ICR_DSS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum IpiDestShorthand { None = 0, SelfOnly = 1, AllIncludingSelf = 2, AllExcludingSelf = 3 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpiTriggerMode { Edge, Level }

/// Legacy xAPIC 64-bit ICR IPI command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LapicIcrCommand {
    pub vector: u8,
    pub delivery_mode: IpiDeliveryMode,
    pub logical_dest: bool,
    pub level_assert: bool,
    pub trigger_mode: IpiTriggerMode,
    pub shorthand: IpiDestShorthand,
    pub dest_apic_id: u8,
}

impl LapicIcrCommand {
    pub const fn pack(&self) -> (u32, u32) {
        let mut low = (self.vector as u32) & LAPIC_ICR_VECTOR_MASK;
        low |= ((self.delivery_mode as u32) << 8) & LAPIC_ICR_DM_MASK;
        if self.logical_dest { low |= LAPIC_ICR_DM_LOGICAL; }
        if self.level_assert { low |= LAPIC_ICR_LEVEL_ASSERT; }
        if matches!(self.trigger_mode, IpiTriggerMode::Level) { low |= LAPIC_ICR_TRIGGER_LEVEL; }
        low |= ((self.shorthand as u32) << 18) & LAPIC_ICR_DSS_MASK;
        (low, (self.dest_apic_id as u32) << LAPIC_ICRD_DEST_SHIFT)
    }

    pub fn unpack(icr_low: u32, icr_high: u32) -> Result<Self, HalError> {
        let delivery_mode = IpiDeliveryMode::from_bits((icr_low & LAPIC_ICR_DM_MASK) >> 8)
            .ok_or(HalError::InvalidArgument)?;
        let shorthand = match (icr_low & LAPIC_ICR_DSS_MASK) >> 18 {
            0 => IpiDestShorthand::None, 1 => IpiDestShorthand::SelfOnly,
            2 => IpiDestShorthand::AllIncludingSelf, _ => IpiDestShorthand::AllExcludingSelf,
        };
        Ok(Self {
            vector: (icr_low & LAPIC_ICR_VECTOR_MASK) as u8,
            delivery_mode,
            logical_dest: (icr_low & LAPIC_ICR_DM_LOGICAL) != 0,
            level_assert: (icr_low & LAPIC_ICR_LEVEL_ASSERT) != 0,
            trigger_mode: if (icr_low & LAPIC_ICR_TRIGGER_LEVEL) != 0 { IpiTriggerMode::Level } else { IpiTriggerMode::Edge },
            shorthand,
            dest_apic_id: (icr_high >> LAPIC_ICRD_DEST_SHIFT) as u8,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LapicTimerMode { OneShot, Periodic, TscDeadline }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LapicTimerDivider {
    Div2 = 0x00, Div4 = 0x01, Div8 = 0x02, Div16 = 0x03,
    Div32 = 0x08, Div64 = 0x09, Div128 = 0x0A, Div1 = 0x0B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LapicTimerConfig {
    pub lvt_timer: u32,
    pub divide_config: u32,
    pub initial_count: u32,
    pub mode: LapicTimerMode,
    pub divider: LapicTimerDivider,
}

/// Programs LAPIC LVT timer, divide configuration, and initial count registers.
pub const fn program_lapic_timer(
    mode: LapicTimerMode,
    vector: u8,
    masked: bool,
    divider: LapicTimerDivider,
    initial_count: u32,
) -> LapicTimerConfig {
    let mut lvt_timer = vector as u32;
    if masked { lvt_timer |= LAPIC_LVT_MASKED; }
    let count = match mode {
        LapicTimerMode::OneShot => initial_count,
        LapicTimerMode::Periodic => { lvt_timer |= LAPIC_LVT_PERIODIC; initial_count }
        LapicTimerMode::TscDeadline => { lvt_timer |= LAPIC_LVT_TSC_DEADLINE; 0 }
    };
    LapicTimerConfig { lvt_timer, divide_config: (divider as u32) & 0x0F, initial_count: count, mode, divider }
}

// 3. osfmk/i386/hpet.h

pub const HPET_ADDR: u64 = 0xFED0_0000;
pub const HPTC_AE: u32 = 0x80;
pub const HPET_REQFL_64BIT: u32 = 0x0000_0001;
pub const HPET_REG_GCAP_ID: usize = 0x000;
pub const HPET_REG_GEN_CONF: usize = 0x010;
pub const HPET_REG_GINTR_STA: usize = 0x020;
pub const HPET_REG_MAIN_CNT: usize = 0x0F0;
pub const HPET_REG_TIM0_CONF: usize = 0x100;
pub const HPET_REG_TIM0_COMP: usize = 0x108;
pub const HPET_TIM_STRIDE: usize = 0x20;
pub const HPET_TIM_INT_ENB_CNF: u64 = 1 << 2;
pub const HPET_TIM_TYPE_CNF: u64 = 1 << 3;
pub const HPET_TIM_VAL_SET_CNF: u64 = 1 << 6;
pub const HPET_TIM_FSB_EN_CNF: u64 = 1 << 14;
pub const HPET_TIM_FSB_INT_DEL_CAP: u64 = 1 << 15;
pub const FEMTOS_PER_SEC: u128 = 1_000_000_000_000_000;
pub const HPET_MAX_CLK_PERIOD_FS: u32 = 100_000_000;

/// Decoded HPET General Capabilities and ID register (`GCAP_ID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpetCapabilities {
    pub rev_id: u8,
    pub num_timers: u8,
    pub count_size_64: bool,
    pub leg_rt_cap: bool,
    pub vendor_id: u16,
    pub clk_period_fs: u32,
}

impl HpetCapabilities {
    pub const fn from_gcap_id(gcap_id: u64) -> Self {
        Self {
            rev_id: (gcap_id & 0xFF) as u8,
            num_timers: (((gcap_id >> 8) & 0x1F) as u8) + 1,
            count_size_64: (gcap_id & (1 << 13)) != 0,
            leg_rt_cap: (gcap_id & (1 << 15)) != 0,
            vendor_id: ((gcap_id >> 16) & 0xFFFF) as u16,
            clk_period_fs: (gcap_id >> 32) as u32,
        }
    }

    pub fn freq_hz(&self) -> Result<u64, HalError> {
        if self.clk_period_fs == 0 || self.clk_period_fs > HPET_MAX_CLK_PERIOD_FS {
            return Err(HalError::InvalidArgument);
        }
        Ok((FEMTOS_PER_SEC / (self.clk_period_fs as u128)) as u64)
    }

    pub fn ticks_to_ns(&self, ticks: u64) -> Option<u64> {
        if self.clk_period_fs == 0 { return None; }
        u64::try_from(((ticks as u128).checked_mul(self.clk_period_fs as u128)?) / 1_000_000).ok()
    }

    pub fn ns_to_ticks(&self, ns: u64) -> Option<u64> {
        if self.clk_period_fs == 0 { return None; }
        u64::try_from(((ns as u128).checked_mul(1_000_000)?) / (self.clk_period_fs as u128)).ok()
    }
}

/// Encoded HPET comparator FSB MSI delivery route (`Tn_FSB_INT_ROUTE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpetFsbMsiRoute { pub msi_addr: u64, pub msi_data: u32 }

impl HpetFsbMsiRoute {
    pub const fn encode(
        dest_apic_id: u8,
        vector: u8,
        delivery_mode: IpiDeliveryMode,
        logical_dest: bool,
        redir_hint: bool,
        trigger_mode: IpiTriggerMode,
    ) -> Self {
        let mut msi_addr = LAPIC_START | ((dest_apic_id as u64) << 12);
        if redir_hint { msi_addr |= 1 << 3; }
        if logical_dest { msi_addr |= 1 << 2; }
        let mut msi_data = (vector as u32) | (((delivery_mode as u32) & 0x7) << 8);
        if matches!(trigger_mode, IpiTriggerMode::Level) { msi_data |= (1 << 14) | (1 << 15); }
        Self { msi_addr, msi_data }
    }
}

/// Pure 64-bit HPET main counter and comparator register model (`TIM0..=TIM2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpetMainCounter {
    pub caps: HpetCapabilities,
    pub gen_conf: u64,
    pub main_cnt: u64,
    pub tim_conf: [u64; 3],
    pub tim_comp: [u64; 3],
}

impl HpetMainCounter {
    pub const fn new(gcap_id: u64) -> Self {
        Self { caps: HpetCapabilities::from_gcap_id(gcap_id), gen_conf: 0, main_cnt: 0, tim_conf: [0; 3], tim_comp: [0; 3] }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        if enabled { self.gen_conf |= 1; } else { self.gen_conf &= !1; }
    }

    pub fn advance(&mut self, ticks: u64) {
        if (self.gen_conf & 1) != 0 { self.main_cnt = self.main_cnt.wrapping_add(ticks); }
    }

    pub fn configure_comparator(&mut self, timer_idx: usize, compare: u64, periodic: bool, fsb_msi_en: bool) -> Result<(), HalError> {
        if timer_idx >= 3 { return Err(HalError::OutOfBounds); }
        let mut cfg = HPET_TIM_INT_ENB_CNF;
        if periodic { cfg |= HPET_TIM_TYPE_CNF | HPET_TIM_VAL_SET_CNF; }
        if fsb_msi_en { cfg |= HPET_TIM_FSB_EN_CNF; }
        self.tim_conf[timer_idx] = cfg;
        self.tim_comp[timer_idx] = compare;
        Ok(())
    }

    pub fn comparator_fired(&self, timer_idx: usize) -> bool {
        timer_idx < 3 && (self.tim_conf[timer_idx] & HPET_TIM_INT_ENB_CNF) != 0 && self.main_cnt >= self.tim_comp[timer_idx]
    }
}

// 4. osfmk/i386/{io_port,machdep_call,rtclock_protos}.h

pub type IoReg = u16;
pub const IO_REG_NULL: IoReg = 0x00FF;
pub const MACHDEP_SYSCALL_CLASS: u32 = 0x03;
pub const MACHDEP_MAX_ARGS: usize = 4;
pub const MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64: u32 = 3;
pub const MACHDEP_CALL_I386_SET_LDT: u32 = 5;
pub const MACHDEP_CALL_I386_GET_LDT: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachdepCallEntry {
    pub call_num: u32,
    pub name: &'static str,
    pub nargs: u8,
    pub bsd_style: bool,
    pub is_64bit: bool,
}

/// Authoritative Darwin Class `0x03` `machdep_call_table64` subset.
pub const MACHDEP_CALL_TABLE64: &[MachdepCallEntry] = &[
    MachdepCallEntry { call_num: MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64, name: "thread_fast_set_cthread_self64", nargs: 1, bsd_style: false, is_64bit: true },
    MachdepCallEntry { call_num: MACHDEP_CALL_I386_SET_LDT, name: "i386_set_ldt", nargs: 3, bsd_style: true, is_64bit: true },
    MachdepCallEntry { call_num: MACHDEP_CALL_I386_GET_LDT, name: "i386_get_ldt", nargs: 3, bsd_style: true, is_64bit: true },
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachdepState {
    pub cthread_self64: u64,
    pub ldt_descriptors: Vec<u64>,
}

pub fn lookup_machdep_call64(call_num: u32) -> Option<&'static MachdepCallEntry> {
    MACHDEP_CALL_TABLE64.iter().find(|e| e.call_num == call_num)
}

pub fn dispatch_machdep_syscall64(call_num: u32, args: &[u64], state: &mut MachdepState) -> Result<u64, HalError> {
    let entry = lookup_machdep_call64(call_num).ok_or(HalError::InvalidArgument)?;
    if args.len() < entry.nargs as usize || args.len() > MACHDEP_MAX_ARGS {
        return Err(HalError::InvalidArgument);
    }
    match call_num {
        MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64 => { state.cthread_self64 = args[0]; Ok(0) }
        MACHDEP_CALL_I386_SET_LDT => {
            let (start_sel, count) = (args[0] as usize, args[2] as usize);
            let needed = start_sel.checked_add(count).ok_or(HalError::OutOfBounds)?;
            if count > 256 { return Err(HalError::OutOfBounds); }
            if state.ldt_descriptors.len() < needed { state.ldt_descriptors.resize(needed, 0); }
            for i in 0..count { state.ldt_descriptors[start_sel + i] = args[1].wrapping_add(i as u64); }
            Ok(start_sel as u64)
        }
        MACHDEP_CALL_I386_GET_LDT => Ok(state.ldt_descriptors.len() as u64),
        _ => Err(HalError::InvalidArgument),
    }
}

/// `rtclock` fixed-point scale/shift calibrator (`osfmk/i386/rtclock_protos.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtclockCalibrator {
    pub tsc_freq_hz: u64,
    pub scale: u32,
    pub shift: u32,
    pub base_tsc: u64,
    pub base_ns: u64,
    pub tsc_rebase_abs_time: u64,
}

impl RtclockCalibrator {
    pub fn calibrate(tsc_freq_hz: u64, base_tsc: u64, base_ns: u64) -> Result<Self, HalError> {
        if tsc_freq_hz == 0 { return Err(HalError::InvalidArgument); }
        let shift: u32 = 32;
        let scale = u32::try_from((1_000_000_000u128 << shift) / (tsc_freq_hz as u128))
            .map_err(|_| HalError::InvalidArgument)?;
        Ok(Self { tsc_freq_hz, scale, shift, base_tsc, base_ns, tsc_rebase_abs_time: base_ns })
    }

    pub fn absolutetime_to_nanotime(&self, abs_ticks: u64) -> u64 {
        (((abs_ticks as u128) * (self.scale as u128)) >> self.shift) as u64
    }

    pub fn nanotime_to_absolutetime(&self, ns: u64) -> u64 {
        if self.scale == 0 { return 0; }
        (((ns as u128) << self.shift) / (self.scale as u128)) as u64
    }

    pub fn nanotime_read(&self, cur_tsc: u64) -> u64 {
        self.base_ns.saturating_add(self.absolutetime_to_nanotime(cur_tsc.saturating_sub(self.base_tsc)))
    }

    pub fn nanotime_adjust(&mut self, tsc_base_delta: u64) {
        self.base_tsc = self.base_tsc.wrapping_add(tsc_base_delta);
        self.tsc_rebase_abs_time = self.base_ns;
    }
}
