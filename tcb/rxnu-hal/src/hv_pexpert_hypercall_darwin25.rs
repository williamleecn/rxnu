#![forbid(unsafe_code)]

//! Authoritative Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `osfmk/kern/hv_support.h` & `hv_support_kext.h` (HV trap/callback routing)
//! - `osfmk/kern/hv_io_notifier.h` (`hv_ion_message_t` wire codec & range coalescer)
//! - `osfmk/kern/hvg_hypercall.h` (Apple hypercall enums & register ABI dispatch)
//! - `pexpert/pexpert/{pexpert,pe_images,AppleBoot}.h` (`PE_Video` & console state machine)

use crate::HalError;
use alloc::vec::Vec;

// 1. Hypervisor Support (`osfmk/kern/hv_support.h`, `hv_support_kext.h`)
pub const HV_TASK_TRAP: u32 = 0;
pub const HV_THREAD_TRAP: u32 = 1;
pub const HV_CALLBACKS_RESUME_DEFINED: u32 = 1;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvVolatileState {
    DebugState = 0,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvTrapType {
    Task = HV_TASK_TRAP,
    Thread = HV_THREAD_TRAP,
}

/// Indices into `hv_callbacks_t` (`osfmk/kern/hv_support_kext.h:57-67`).
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvCallbackSlot {
    Dispatch = 0,
    Preempt = 1,
    Suspend = 2,
    ThreadDestroy = 3,
    TaskDestroy = 4,
    VolatileState = 5,
    Resume = 6,
    MemoryPressure = 7,
}

pub const HV_CALLBACK_SLOT_COUNT: usize = 8;

/// Safe trap/callback registration state tracking `hv_callbacks_t` & trap counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HvTrapRouter {
    pub task_trap_count: u32,
    pub thread_trap_count: u32,
    pub callbacks_mask: u8,
    pub suspended: bool,
}

impl HvTrapRouter {
    pub const fn new() -> Self {
        Self {
            task_trap_count: 0,
            thread_trap_count: 0,
            callbacks_mask: 0,
            suspended: false,
        }
    }

    pub fn set_traps(&mut self, trap_type: HvTrapType, count: u32) {
        match trap_type {
            HvTrapType::Task => self.task_trap_count = count,
            HvTrapType::Thread => self.thread_trap_count = count,
        }
    }

    pub fn validate_trap(&self, trap_type: HvTrapType, index: u64) -> Result<(), HalError> {
        let count = match trap_type {
            HvTrapType::Task => self.task_trap_count,
            HvTrapType::Thread => self.thread_trap_count,
        };
        if index < count as u64 {
            Ok(())
        } else {
            Err(HalError::OutOfBounds)
        }
    }

    pub fn register_callback(&mut self, slot: HvCallbackSlot) {
        self.callbacks_mask |= 1u8 << (slot as usize);
    }

    pub const fn has_callback(&self, slot: HvCallbackSlot) -> bool {
        (self.callbacks_mask & (1u8 << (slot as usize))) != 0
    }
}

// 2. Hypervisor I/O Notifier (`osfmk/kern/hv_io_notifier.h`)
pub const K_HV_ION_NONE: u32 = 0;
pub const K_HV_ION_ANY_VALUE: u32 = 1 << 1;
pub const K_HV_ION_ANY_SIZE: u32 = 1 << 2;
pub const K_HV_ION_EXIT_FULL: u32 = 1 << 3;

pub const MACH_MSG_HEADER_BYTES: usize = 24;
pub const HV_ION_MESSAGE_BYTES: usize = MACH_MSG_HEADER_BYTES + 24;

/// 48-byte `hv_ion_message_t` wire representation (`mach_msg_header_t` + `addr`/`size`/`value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvIonMessage {
    pub msgh_bits: u32,
    pub msgh_size: u32,
    pub msgh_remote_port: u32,
    pub msgh_local_port: u32,
    pub msgh_voucher_port: u32,
    pub msgh_id: i32,
    pub addr: u64,
    pub size: u64,
    pub value: u64,
}

impl HvIonMessage {
    pub const fn new(remote_port: u32, msgh_id: i32, addr: u64, size: u64, value: u64) -> Self {
        Self {
            msgh_bits: 0,
            msgh_size: HV_ION_MESSAGE_BYTES as u32,
            msgh_remote_port: remote_port,
            msgh_local_port: 0,
            msgh_voucher_port: 0,
            msgh_id,
            addr,
            size,
            value,
        }
    }

    pub fn to_le_bytes(&self) -> [u8; HV_ION_MESSAGE_BYTES] {
        let mut b = [0u8; HV_ION_MESSAGE_BYTES];
        b[0..4].copy_from_slice(&self.msgh_bits.to_le_bytes());
        b[4..8].copy_from_slice(&self.msgh_size.to_le_bytes());
        b[8..12].copy_from_slice(&self.msgh_remote_port.to_le_bytes());
        b[12..16].copy_from_slice(&self.msgh_local_port.to_le_bytes());
        b[16..20].copy_from_slice(&self.msgh_voucher_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.msgh_id.to_le_bytes());
        b[24..32].copy_from_slice(&self.addr.to_le_bytes());
        b[32..40].copy_from_slice(&self.size.to_le_bytes());
        b[40..48].copy_from_slice(&self.value.to_le_bytes());
        b
    }

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, HalError> {
        if b.len() < HV_ION_MESSAGE_BYTES {
            return Err(HalError::OutOfBounds);
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            u64::from_le_bytes([
                b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
            ])
        };
        Ok(Self {
            msgh_bits: u32_at(0),
            msgh_size: u32_at(4),
            msgh_remote_port: u32_at(8),
            msgh_local_port: u32_at(12),
            msgh_voucher_port: u32_at(16),
            msgh_id: u32_at(20) as i32,
            addr: u64_at(24),
            size: u64_at(32),
            value: u64_at(40),
        })
    }
}

/// `hv_ion_t` descriptor registered in an [`HvIonGroup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvIonEntry {
    pub addr: u64,
    pub size: u64,
    pub value: u64,
    pub port_name: u32,
    pub flags: u32,
}

impl HvIonEntry {
    /// Returns `true` when an MMIO/PIO write `(addr, size, value)` matches this notifier.
    pub fn matches(&self, addr: u64, size: u64, value: u64) -> bool {
        let size_ok = (self.flags & K_HV_ION_ANY_SIZE) != 0 || self.size == size;
        let value_ok = (self.flags & K_HV_ION_ANY_VALUE) != 0 || self.value == value;
        if !size_ok || !value_ok {
            return false;
        }
        if (self.flags & K_HV_ION_ANY_SIZE) != 0 && self.size > 0 {
            let end = self.addr.saturating_add(self.size);
            addr >= self.addr && addr < end
        } else {
            self.addr == addr
        }
    }
}

/// Pure-safe `hv_ion_grp_t` registry supporting deduplication and coalesced firing.
#[derive(Clone, Debug, Default)]
pub struct HvIonGroup {
    entries: Vec<HvIonEntry>,
}

impl HvIonGroup {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn add(&mut self, entry: HvIonEntry) -> Result<(), HalError> {
        let known_flags = K_HV_ION_ANY_VALUE | K_HV_ION_ANY_SIZE | K_HV_ION_EXIT_FULL;
        if (entry.flags & !known_flags) != 0 {
            return Err(HalError::InvalidArgument);
        }
        if (entry.flags & K_HV_ION_ANY_SIZE) == 0 && entry.size == 0 {
            return Err(HalError::InvalidArgument);
        }
        if entry.addr.checked_add(entry.size).is_none() {
            return Err(HalError::OutOfBounds);
        }
        if self.entries.contains(&entry) {
            return Ok(());
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn remove(&mut self, entry: &HvIonEntry) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e == entry) {
            self.entries.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Match an I/O event against registered notifiers and coalesce duplicate port messages.
    pub fn fire(&self, addr: u64, size: u64, value: u64) -> Vec<HvIonMessage> {
        let mut out: Vec<HvIonMessage> = Vec::new();
        for e in &self.entries {
            if !e.matches(addr, size, value) {
                continue;
            }
            let msg = HvIonMessage::new(e.port_name, 0, addr, size, value);
            if !out.iter().any(|m| {
                m.msgh_remote_port == msg.msgh_remote_port
                    && m.addr == msg.addr
                    && m.size == msg.size
                    && m.value == msg.value
            }) {
                out.push(msg);
            }
        }
        out
    }
}

// 3. Hypervisor Guest Hypercalls (`osfmk/kern/hvg_hypercall.h`)
pub const HVG_VMCORE_TAG_LEN: usize = 57;
pub const HVG_HCALL_DUMP_OPTION_REG: u32 = 1;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvgHcallReturn {
    Success = 0,
    AccessDenied = 1,
    InvalidCode = 2,
    InvalidParameter = 3,
    IoFailed = 4,
    FeatDisabled = 5,
    Unsupported = 6,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvgHcallCode {
    TriggerDump = 1,
    SetCoredumpData = 2,
    GetMabsOffset = 3,
    GetBootSessionUuid = 4,
    VcpuWfk = 5,
    VcpuKick = 6,
}

impl HvgHcallCode {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::TriggerDump),
            2 => Some(Self::SetCoredumpData),
            3 => Some(Self::GetMabsOffset),
            4 => Some(Self::GetBootSessionUuid),
            5 => Some(Self::VcpuWfk),
            6 => Some(Self::VcpuKick),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HvgHcallArgs {
    pub args: [u64; 6],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HvgHcallOutput {
    pub regs: [u64; 7],
}

/// Pure register-ABI dispatcher for Darwin 25 `hvg_hypercall` codes.
pub fn hvg_dispatch(
    code: u32,
    args: &HvgHcallArgs,
    mabs_offset: u64,
    boot_uuid_regs: [u64; 5],
) -> (HvgHcallReturn, HvgHcallOutput) {
    let mut out = HvgHcallOutput::default();
    let parsed = match HvgHcallCode::from_u32(code) {
        Some(c) => c,
        None => {
            out.regs[0] = HvgHcallReturn::InvalidCode as u64;
            return (HvgHcallReturn::InvalidCode, out);
        }
    };
    let ret = match parsed {
        HvgHcallCode::TriggerDump => {
            if args.args[0] != HVG_HCALL_DUMP_OPTION_REG as u64 {
                HvgHcallReturn::InvalidParameter
            } else {
                HvgHcallReturn::Success
            }
        }
        HvgHcallCode::SetCoredumpData => HvgHcallReturn::Success,
        HvgHcallCode::GetMabsOffset => {
            out.regs[1] = mabs_offset;
            HvgHcallReturn::Success
        }
        HvgHcallCode::GetBootSessionUuid => {
            out.regs[1..6].copy_from_slice(&boot_uuid_regs);
            HvgHcallReturn::Success
        }
        HvgHcallCode::VcpuWfk | HvgHcallCode::VcpuKick => HvgHcallReturn::Success,
    };
    out.regs[0] = ret as u64;
    (ret, out)
}

// 4. Platform Expert (`pexpert/pexpert/{pexpert,pe_images,AppleBoot}.h`)
pub const K_PE_GRAPHICS_MODE: u32 = 1;
pub const K_PE_TEXT_MODE: u32 = 2;
pub const K_PE_TEXT_SCREEN: u32 = 3;
pub const K_PE_ACQUIRE_SCREEN: u32 = 4;
pub const K_PE_RELEASE_SCREEN: u32 = 5;
pub const K_PE_ENABLE_SCREEN: u32 = 6;
pub const K_PE_DISABLE_SCREEN: u32 = 7;
pub const K_PE_BASE_ADDRESS_CHANGE: u32 = 8;
pub const K_PE_REFRESH_BOOT_GRAPHICS: u32 = 9;

pub const K_PE_SCALE_FACTOR_UNKNOWN: u8 = 0;
pub const K_PE_SCALE_FACTOR_1X: u8 = 1;
pub const K_PE_SCALE_FACTOR_2X: u8 = 2;

pub const K_PE_ICAN_HAS_ASSERTIONS: u32 = 0x0000_0001;
pub const K_PE_ICAN_HAS_STATISTICS: u32 = 0x0000_0002;
pub const K_PE_ICAN_HAS_DIAGNOSTIC_API: u32 = 0x0000_0004;

pub const K_PE_OPTION_KEY: u8 = 0x3A;
pub const K_PE_COMMAND_KEY: u8 = 0x37;
pub const K_PE_CONTROL_KEY: u8 = 0x36;
pub const K_PE_SHIFT_KEY: u8 = 0x38;

pub const K_APPLE_BOOT_WIDTH: u32 = 128;
pub const K_APPLE_BOOT_HEIGHT: u32 = 128;
pub const K_APPLE_BOOT_OFFSET: u32 = 0;
pub const K_APPLE_BOOT_FRAMES: u32 = 1;
pub const K_APPLE_BOOT_FPS: u32 = 0;

pub const DEFAULT_NOROOT_WIDTH: u32 = 128;
pub const DEFAULT_NOROOT_HEIGHT: u32 = 128;
pub const DEFAULT_NOROOT_YOFFSET: i32 = -1;

/// Header layout of `struct boot_progress_element` (`pexpert/pexpert/pe_images.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootProgressElementWire {
    pub width: u32,
    pub height: u32,
    pub y_offset: i32,
    pub res: [u32; 5],
}

/// LP64 `struct PE_Video` (`pexpert/pexpert/pexpert.h:289-307`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeVideo {
    pub v_base_addr: u64,
    pub v_row_bytes: u64,
    pub v_width: u64,
    pub v_height: u64,
    pub v_depth: u64,
    pub v_display: u64,
    pub v_pixel_format: [u8; 64],
    pub v_offset: u64,
    pub v_length: u64,
    pub v_rotate: u8,
    pub v_scale: u8,
    pub reserved1: [u8; 2],
    pub reserved2: i64,
}

impl Default for PeVideo {
    fn default() -> Self {
        Self {
            v_base_addr: 0,
            v_row_bytes: 0,
            v_width: 0,
            v_height: 0,
            v_depth: 0,
            v_display: K_PE_TEXT_MODE as u64,
            v_pixel_format: [0u8; 64],
            v_offset: 0,
            v_length: 0,
            v_rotate: 0,
            v_scale: K_PE_SCALE_FACTOR_UNKNOWN,
            reserved1: [0u8; 2],
            reserved2: 0,
        }
    }
}

impl PeVideo {
    pub fn effective_length(&self) -> u64 {
        if self.v_length != 0 {
            self.v_length
        } else {
            self.v_row_bytes.saturating_mul(self.v_height)
        }
    }
}

/// Pure state machine modeling `PE_initialize_console(newInfo, op)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeConsoleState {
    pub video: PeVideo,
    pub acquired: bool,
    pub enabled: bool,
    pub refresh_count: u32,
}

impl PeConsoleState {
    pub const fn new(video: PeVideo) -> Self {
        Self {
            video,
            acquired: true,
            enabled: true,
            refresh_count: 0,
        }
    }

    pub fn apply_op(&mut self, op: u32, new_info: Option<&PeVideo>) -> Result<(), HalError> {
        match op {
            K_PE_GRAPHICS_MODE => {
                if let Some(info) = new_info {
                    self.video = *info;
                }
                self.video.v_display = K_PE_GRAPHICS_MODE as u64;
                Ok(())
            }
            K_PE_TEXT_MODE | K_PE_TEXT_SCREEN => {
                if let Some(info) = new_info {
                    self.video = *info;
                }
                self.video.v_display = K_PE_TEXT_MODE as u64;
                Ok(())
            }
            K_PE_ACQUIRE_SCREEN => {
                self.acquired = true;
                Ok(())
            }
            K_PE_RELEASE_SCREEN => {
                self.acquired = false;
                Ok(())
            }
            K_PE_ENABLE_SCREEN => {
                self.enabled = true;
                Ok(())
            }
            K_PE_DISABLE_SCREEN => {
                self.enabled = false;
                Ok(())
            }
            K_PE_BASE_ADDRESS_CHANGE => {
                let info = new_info.ok_or(HalError::InvalidArgument)?;
                self.video.v_base_addr = info.v_base_addr;
                self.video.v_offset = info.v_offset;
                self.video.v_length = info.v_length;
                Ok(())
            }
            K_PE_REFRESH_BOOT_GRAPHICS => {
                if !self.acquired {
                    return Err(HalError::Revoked);
                }
                self.refresh_count = self.refresh_count.saturating_add(1);
                Ok(())
            }
            _ => Err(HalError::InvalidArgument),
        }
    }
}
