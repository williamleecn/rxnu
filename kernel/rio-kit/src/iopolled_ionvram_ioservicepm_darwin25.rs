#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `iokit/IOKit/{IOPolledInterface,IOPlatformExpert,
//! IONVRAM,IOServicePM,IOUserClient}.h` parity: extent-mapped polled core-dump I/O,
//! platform metadata/halt table, CHRP `0x70` NVRAM variable store, power-tree
//! clamp/idle-timer aggregator, and bounds-checked `IOExternalMethodDispatch` router.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// IOPolledInterface.h: States, Operations & Extent-Mapped Polled File I/O FSM
// ============================================================================

pub const K_IO_POLLED_PREFLIGHT_STATE: u32 = 1;
pub const K_IO_POLLED_BEFORE_SLEEP_STATE: u32 = 2;
pub const K_IO_POLLED_AFTER_SLEEP_STATE: u32 = 3;
pub const K_IO_POLLED_POSTFLIGHT_STATE: u32 = 4;
pub const K_IO_POLLED_PREFLIGHT_CORE_DUMP_STATE: u32 = 5;
pub const K_IO_POLLED_POSTFLIGHT_CORE_DUMP_STATE: u32 = 6;
pub const K_IO_POLLED_BEFORE_SLEEP_STATE_ABORTED: u32 = 7;

pub const K_IO_POLLED_WRITE: u32 = 1;
pub const K_IO_POLLED_READ: u32 = 2;
pub const K_IO_POLLED_FLUSH: u32 = 3;

pub const K_IO_POLLED_DEFAULT_IO_SIZE: usize = 128 * 1024;
pub const K_IO_POLLED_DEFAULT_NUM_BUFFERS: usize = 2;
pub const K_IO_POLLED_SUPPORT_KEY: &str = "IOPolledInterface";
pub const K_IO_POLLED_ACTIVE_KEY: &str = "IOPolledInterfaceActive";
pub const K_IO_POLLED_STACK_KEY: &str = "IOPolledInterfaceStack";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolledFileExtent {
    pub start: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolledError {
    NotOpen,
    InvalidState(u32),
    OutOfSpace,
    OutOfBounds,
    AddressOverflow,
}

/// Extent-mapped polled panic/hibernate core-dump chunk writer/reader FSM.
#[derive(Clone, Debug)]
pub struct IoPolledFileIo {
    pub block_size: u32,
    pub extents: Vec<PolledFileExtent>,
    pub state: u32,
    pub position: u64,
    backing: Vec<u8>,
    extent_total: u64,
}

impl IoPolledFileIo {
    pub fn new(block_size: u32, extents: Vec<PolledFileExtent>) -> Result<Self, PolledError> {
        let mut total = 0u64;
        for ext in &extents {
            total = total.checked_add(ext.length).ok_or(PolledError::AddressOverflow)?;
        }
        Ok(Self {
            block_size: if block_size == 0 { 4096 } else { block_size },
            extents,
            state: 0,
            position: 0,
            backing: vec![0u8; total as usize],
            extent_total: total,
        })
    }

    pub fn open(&mut self, state: u32) -> Result<(), PolledError> {
        if !(K_IO_POLLED_PREFLIGHT_STATE..=K_IO_POLLED_BEFORE_SLEEP_STATE_ABORTED).contains(&state) {
            return Err(PolledError::InvalidState(state));
        }
        self.state = state;
        Ok(())
    }

    pub fn close(&mut self) { self.state = 0; }
    pub fn seek(&mut self, pos: u64) { self.position = pos; }
    pub fn capacity(&self) -> u64 { self.extent_total }

    pub fn write_chunk(&mut self, data: &[u8]) -> Result<usize, PolledError> {
        if self.state == 0 { return Err(PolledError::NotOpen); }
        let end = self.position.checked_add(data.len() as u64).ok_or(PolledError::AddressOverflow)?;
        if end > self.extent_total { return Err(PolledError::OutOfSpace); }
        let start = self.position as usize;
        self.backing[start..end as usize].copy_from_slice(data);
        self.position = end;
        Ok(data.len())
    }

    pub fn read_chunk(&mut self, out: &mut [u8]) -> Result<usize, PolledError> {
        if self.state == 0 { return Err(PolledError::NotOpen); }
        let end = self.position.checked_add(out.len() as u64).ok_or(PolledError::AddressOverflow)?;
        if end > self.extent_total { return Err(PolledError::OutOfBounds); }
        let start = self.position as usize;
        out.copy_from_slice(&self.backing[start..end as usize]);
        self.position = end;
        Ok(out.len())
    }

    /// Maps a logical file offset into `(physical_byte_offset, contiguous_remaining)`.
    pub fn map_extent_offset(&self, logical_offset: u64) -> Option<(u64, u64)> {
        let mut rem = logical_offset;
        for ext in &self.extents {
            if rem < ext.length {
                return Some((ext.start + rem, ext.length - rem));
            }
            rem -= ext.length;
        }
        None
    }
}

// ============================================================================
// IOPlatformExpert.h: Platform Actions, Keys & Registry
// ============================================================================

pub const K_PE_HALT_CPU: u32 = 0;
pub const K_PE_RESTART_CPU: u32 = 1;
pub const K_PE_HANG_CPU: u32 = 2;
pub const K_PE_UPS_DELAY_HALT_CPU: u32 = 3;
pub const K_PE_PANIC_RESTART_CPU: u32 = 4;
pub const K_PE_PANIC_SYNC: u32 = 5;
pub const K_PE_PAGING_OFF: u32 = 6;
pub const K_PE_PANIC_BEGIN: u32 = 7;
pub const K_PE_PANIC_END: u32 = 8;
pub const K_PANIC_DETAILS_FORCE_POWER_OFF: u32 = 0x1;
pub const PANIC_FLUSH_BOUNDARY: usize = 16;

pub const K_COPROCESSOR_VERSION_NONE: u32 = 0x0000_0000;
pub const K_COPROCESSOR_VERSION_1: u32 = 0x0001_0000;
pub const K_COPROCESSOR_VERSION_2: u32 = 0x0002_0000;

pub const K_IO_PLATFORM_UUID_KEY: &str = "IOPlatformUUID";
pub const K_IO_PLATFORM_SERIAL_NUMBER_KEY: &str = "IOPlatformSerialNumber";
pub const K_IO_PLATFORM_MODEL_KEY: &str = "model";
pub const K_IO_PLATFORM_BOARD_ID_KEY: &str = "board-id";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformExpertInfo {
    pub platform_uuid: String,
    pub serial_number: String,
    pub model: String,
    pub board_id: String,
    pub epoch: i32,
    pub utc_secs: u64,
    pub coprocessor_version: u32,
    pub last_action: Option<u32>,
}

impl PlatformExpertInfo {
    pub fn record_halt_restart(&mut self, action: u32) {
        self.last_action = Some(action);
    }
}

// ============================================================================
// IONVRAM.h: CHRP 0x70 Partition Header, Checksum & Variable Store
// ============================================================================

pub const K_IO_NVRAM_PARTITION_TYPE_UNKNOWN: u32 = 0;
pub const K_IO_NVRAM_PARTITION_SYSTEM: u32 = 1;
pub const K_IO_NVRAM_PARTITION_COMMON: u32 = 2;

pub const K_IO_NVRAM_DELETE_PROPERTY_KEY: &str = "IONVRAM-DELETE-PROPERTY";
pub const K_IO_NVRAM_SYNC_NOW_PROPERTY_KEY: &str = "IONVRAM-SYNCNOW-PROPERTY";
pub const K_IO_NVRAM_FORCE_SYNC_NOW_PROPERTY_KEY: &str = "IONVRAM-FORCESYNCNOW-PROPERTY";

pub const CHRP_SIG_COMMON: u8 = 0x70;
pub const CHRP_HEADER_SIZE: usize = 16;

/// CHRP 16-byte NVRAM partition header (`signature`, `checksum`, `length_16b`, `name[12]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChrpNvramHeader {
    pub signature: u8,
    pub checksum: u8,
    pub length_blocks: u16, // in 16-byte blocks
    pub name: [u8; 12],
}

impl ChrpNvramHeader {
    /// Computes the CHRP 8-bit ones'-complement-folding checksum over `sig`, `length`, `name`.
    pub fn compute_checksum(signature: u8, length_blocks: u16, name: &[u8; 12]) -> u8 {
        let len_bytes = length_blocks.to_be_bytes();
        let mut sum: u16 = signature as u16 + len_bytes[0] as u16 + len_bytes[1] as u16;
        for &b in name { sum += b as u16; }
        while sum > 0xFF { sum = (sum & 0xFF) + (sum >> 8); }
        sum as u8
    }

    pub fn new(signature: u8, length_blocks: u16, name_str: &str) -> Self {
        let mut name = [0u8; 12];
        let src = name_str.as_bytes();
        let n = src.len().min(12);
        name[..n].copy_from_slice(&src[..n]);
        let checksum = Self::compute_checksum(signature, length_blocks, &name);
        Self { signature, checksum, length_blocks, name }
    }

    pub fn encode(&self) -> [u8; CHRP_HEADER_SIZE] {
        let mut out = [0u8; CHRP_HEADER_SIZE];
        out[0] = self.signature;
        out[1] = self.checksum;
        out[2..4].copy_from_slice(&self.length_blocks.to_be_bytes());
        out[4..16].copy_from_slice(&self.name);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CHRP_HEADER_SIZE { return None; }
        let mut name = [0u8; 12];
        name.copy_from_slice(&bytes[4..16]);
        Some(Self {
            signature: bytes[0],
            checksum: bytes[1],
            length_blocks: u16::from_be_bytes([bytes[2], bytes[3]]),
            name,
        })
    }

    pub fn is_valid(&self) -> bool {
        self.checksum == Self::compute_checksum(self.signature, self.length_blocks, &self.name)
    }
}

/// System/common NVRAM variable store supporting `DELETE` and `SYNCNOW` special keys.
#[derive(Clone, Debug, Default)]
pub struct IoNvramStore {
    common: BTreeMap<String, Vec<u8>>,
    system: BTreeMap<String, Vec<u8>>,
    sync_count: u64,
    force_sync_count: u64,
}

impl IoNvramStore {
    pub fn new() -> Self { Self::default() }
    pub fn sync_count(&self) -> u64 { self.sync_count }
    pub fn force_sync_count(&self) -> u64 { self.force_sync_count }

    pub fn set(&mut self, partition: u32, key: &str, value: Vec<u8>) {
        if key == K_IO_NVRAM_DELETE_PROPERTY_KEY {
            if let Ok(target) = core::str::from_utf8(&value) {
                self.common.remove(target);
                self.system.remove(target);
            }
            return;
        }
        if key == K_IO_NVRAM_SYNC_NOW_PROPERTY_KEY {
            self.sync_count += 1;
            return;
        }
        if key == K_IO_NVRAM_FORCE_SYNC_NOW_PROPERTY_KEY {
            self.force_sync_count += 1;
            self.sync_count += 1;
            return;
        }
        match partition {
            K_IO_NVRAM_PARTITION_SYSTEM => { self.system.insert(key.to_string(), value); }
            _ => { self.common.insert(key.to_string(), value); }
        }
    }

    pub fn get(&self, partition: u32, key: &str) -> Option<&[u8]> {
        let map = if partition == K_IO_NVRAM_PARTITION_SYSTEM { &self.system } else { &self.common };
        map.get(key).map(|v| v.as_slice())
    }
}

// ============================================================================
// IOServicePM.h: Power States, Clamp Aggregator & Idle Timer
// ============================================================================

pub const K_PM_REPORT_POWER_ON: u32 = 0x01;
pub const K_PM_REPORT_DEVICE_USABLE: u32 = 0x02;
pub const K_PM_REPORT_LOW_POWER: u32 = 0x04;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoPmPowerState {
    pub version: u32,
    pub capability_flags: u32,
    pub output_power_character: u32,
    pub input_power_requirement: u32,
}

#[derive(Clone, Debug)]
pub struct IoServicePmNode {
    pub states: Vec<IoPmPowerState>,
    pub current_state: usize,
    pub desired_state: usize,
    pub parent_max_state: usize,
    pub idle_timeout_ns: u64,
    pub last_activity_ns: u64,
    pub pm_active: bool,
}

impl IoServicePmNode {
    pub fn pm_init(states: Vec<IoPmPowerState>, idle_timeout_ns: u64) -> Self {
        let max_idx = states.len().saturating_sub(1);
        Self {
            states,
            current_state: max_idx,
            desired_state: max_idx,
            parent_max_state: max_idx,
            idle_timeout_ns,
            last_activity_ns: 0,
            pm_active: true,
        }
    }

    pub fn pm_stop(&mut self) { self.pm_active = false; }

    pub fn effective_state(&self) -> usize {
        self.desired_state.min(self.parent_max_state).min(self.states.len().saturating_sub(1))
    }

    pub fn change_power_state_to(&mut self, state: usize) -> usize {
        self.desired_state = state.min(self.states.len().saturating_sub(1));
        self.current_state = self.effective_state();
        self.current_state
    }

    pub fn clamp_by_parent(&mut self, parent_cap: usize) -> usize {
        self.parent_max_state = parent_cap;
        self.current_state = self.effective_state();
        self.current_state
    }

    pub fn activity_tickle(&mut self, now_ns: u64) {
        self.last_activity_ns = now_ns;
        let max_idx = self.states.len().saturating_sub(1);
        self.change_power_state_to(max_idx);
    }

    pub fn poll_idle(&mut self, now_ns: u64) -> bool {
        if !self.pm_active || self.idle_timeout_ns == 0 || self.current_state == 0 {
            return false;
        }
        if now_ns.saturating_sub(self.last_activity_ns) >= self.idle_timeout_ns {
            self.change_power_state_to(0);
            return true;
        }
        false
    }
}

// ============================================================================
// IOUserClient.h: IOExternalMethodArguments & Bounds-Checked Dispatch Router
// ============================================================================

pub const K_IO_UC_VARIABLE_STRUCTURE_SIZE: u32 = 0xFFFF_FFFF;
pub const K_IO_EXTERNAL_METHOD_SCALAR_INPUT_COUNT_MAX: u32 = 16;
pub const K_IO_EXTERNAL_METHOD_SCALAR_OUTPUT_COUNT_MAX: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoExternalMethodDispatch {
    pub check_scalar_input_count: u32,
    pub check_structure_input_size: u32,
    pub check_scalar_output_count: u32,
    pub check_structure_output_size: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoExternalMethodArgs<'a> {
    pub selector: u32,
    pub scalar_input: &'a [u64],
    pub structure_input: &'a [u8],
    pub scalar_output_count: u32,
    pub structure_output_size: u32,
    pub async_wake_port: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalMethodError {
    BadSelector(u32),
    BadScalarInputCount { got: u32, expected: u32 },
    BadStructureInputSize { got: u32, expected: u32 },
    BadScalarOutputCount { got: u32, expected: u32 },
    BadStructureOutputSize { got: u32, expected: u32 },
}

/// Validates selector bounds and exact scalar/structure counts against `table`.
pub fn validate_external_method_dispatch(
    table: &[IoExternalMethodDispatch],
    args: &IoExternalMethodArgs<'_>,
) -> Result<IoExternalMethodDispatch, ExternalMethodError> {
    let &spec = table.get(args.selector as usize).ok_or(ExternalMethodError::BadSelector(args.selector))?;
    let got_si = args.scalar_input.len() as u32;
    let got_bi = args.structure_input.len() as u32;

    if spec.check_scalar_input_count != K_IO_UC_VARIABLE_STRUCTURE_SIZE && got_si != spec.check_scalar_input_count {
        return Err(ExternalMethodError::BadScalarInputCount { got: got_si, expected: spec.check_scalar_input_count });
    }
    if spec.check_structure_input_size != K_IO_UC_VARIABLE_STRUCTURE_SIZE && got_bi != spec.check_structure_input_size {
        return Err(ExternalMethodError::BadStructureInputSize { got: got_bi, expected: spec.check_structure_input_size });
    }
    if spec.check_scalar_output_count != K_IO_UC_VARIABLE_STRUCTURE_SIZE && args.scalar_output_count != spec.check_scalar_output_count {
        return Err(ExternalMethodError::BadScalarOutputCount { got: args.scalar_output_count, expected: spec.check_scalar_output_count });
    }
    if spec.check_structure_output_size != K_IO_UC_VARIABLE_STRUCTURE_SIZE && args.structure_output_size != spec.check_structure_output_size {
        return Err(ExternalMethodError::BadStructureOutputSize { got: args.structure_output_size, expected: spec.check_structure_output_size });
    }
    Ok(spec)
}

/// `IrqRwLock`-guarded dispatch call counter for user-client selector telemetry.
pub struct IoUserClientDispatchStats {
    counts: IrqRwLock<Vec<u64>>,
}

impl IoUserClientDispatchStats {
    pub fn new(selector_count: usize) -> Self {
        Self { counts: IrqRwLock::new(vec![0u64; selector_count]) }
    }

    pub fn record(&self, selector: u32) {
        if let Some(slot) = self.counts.write().get_mut(selector as usize) {
            *slot = slot.saturating_add(1);
        }
    }

    pub fn get(&self, selector: u32) -> u64 {
        self.counts.read().get(selector as usize).copied().unwrap_or(0)
    }
}
