#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `IOBufferMemoryDescriptor`,
//! `IOInterleavedMemoryDescriptor`, `IOCommandPool`,
//! `IOFilterInterruptEventSource`, and `IOKitDebug` parity module.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// 1. IOBufferMemoryDescriptor (iokit/IOKit/IOBufferMemoryDescriptor.h)
// ============================================================================

pub const K_IO_MEMORY_PHYSICALLY_CONTIGUOUS: u32 = 0x0000_0010;
pub const K_IO_MEMORY_PAGEABLE: u32 = 0x0000_0020;
pub const K_IO_MEMORY_PURGEABLE: u32 = 0x0000_0040;
pub const K_IO_MEMORY_HOST_PHYSICALLY_CONTIGUOUS: u32 = 0x0000_0080;
pub const K_IO_MEMORY_SHARING_TYPE_MASK: u32 = 0x000F_0000;
pub const K_IO_MEMORY_UNSHARED: u32 = 0x0000_0000;
pub const K_IO_MEMORY_KERNEL_USER_SHARED: u32 = 0x0001_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoBufferError {
    ZeroCapacity,
    InvalidAlignment,
    InvalidPhysicalMask,
    CapacityOverflow,
    AddressOutsideMask,
    IncompatibleOptions,
    OffsetOutOfBounds,
}

#[derive(Debug, Clone)]
pub struct IoBufferMemoryDescriptor {
    options: u32,
    capacity: usize,
    length: usize,
    alignment: usize,
    physical_mask: u64,
    physical_base: u64,
    backing: Vec<u8>,
}

impl IoBufferMemoryDescriptor {
    /// Mirrors `IOBufferMemoryDescriptor::initWithPhysicalMask`.
    pub fn init_with_physical_mask(
        options: u32,
        capacity: usize,
        alignment: usize,
        physical_mask: u64,
        physical_base: u64,
    ) -> Result<Self, IoBufferError> {
        if capacity == 0 {
            return Err(IoBufferError::ZeroCapacity);
        }
        let eff_align = if alignment == 0 { 1 } else { alignment };
        if !eff_align.is_power_of_two() {
            return Err(IoBufferError::InvalidAlignment);
        }
        if physical_mask == 0 {
            return Err(IoBufferError::InvalidPhysicalMask);
        }
        let is_contig = (options & K_IO_MEMORY_PHYSICALLY_CONTIGUOUS) != 0
            || (options & K_IO_MEMORY_HOST_PHYSICALLY_CONTIGUOUS) != 0;
        let is_pageable = (options & K_IO_MEMORY_PAGEABLE) != 0;
        if is_contig && is_pageable {
            return Err(IoBufferError::IncompatibleOptions);
        }
        if (physical_base & ((eff_align - 1) as u64)) != 0 {
            return Err(IoBufferError::InvalidAlignment);
        }
        let last_byte = physical_base
            .checked_add((capacity - 1) as u64)
            .ok_or(IoBufferError::CapacityOverflow)?;
        if (physical_base & !physical_mask) != 0 || (last_byte & !physical_mask) != 0 {
            return Err(IoBufferError::AddressOutsideMask);
        }
        Ok(Self {
            options,
            capacity,
            length: capacity,
            alignment: eff_align,
            physical_mask,
            physical_base,
            backing: vec![0u8; capacity],
        })
    }

    pub fn options(&self) -> u32 {
        self.options
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn length(&self) -> usize {
        self.length
    }

    pub fn alignment(&self) -> usize {
        self.alignment
    }

    pub fn physical_mask(&self) -> u64 {
        self.physical_mask
    }

    pub fn sharing_type(&self) -> u32 {
        self.options & K_IO_MEMORY_SHARING_TYPE_MASK
    }

    pub fn is_physically_contiguous(&self) -> bool {
        (self.options & K_IO_MEMORY_PHYSICALLY_CONTIGUOUS) != 0
            || (self.options & K_IO_MEMORY_HOST_PHYSICALLY_CONTIGUOUS) != 0
    }

    pub fn set_length(&mut self, len: usize) -> Result<(), IoBufferError> {
        if len > self.capacity {
            return Err(IoBufferError::CapacityOverflow);
        }
        self.length = len;
        Ok(())
    }

    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) -> Result<(), IoBufferError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(IoBufferError::OffsetOutOfBounds)?;
        if end > self.length {
            return Err(IoBufferError::OffsetOutOfBounds);
        }
        self.backing[offset..end].copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, offset: usize, len: usize) -> Result<&[u8], IoBufferError> {
        let end = offset
            .checked_add(len)
            .ok_or(IoBufferError::OffsetOutOfBounds)?;
        if end > self.length {
            return Err(IoBufferError::OffsetOutOfBounds);
        }
        Ok(&self.backing[offset..end])
    }

    pub fn get_physical_segment(&self, offset: usize) -> Option<(u64, usize)> {
        if offset >= self.length {
            return None;
        }
        let addr = self.physical_base.checked_add(offset as u64)?;
        Some((addr, self.length - offset))
    }
}

// ============================================================================
// 2. IOInterleavedMemoryDescriptor (iokit/IOKit/IOInterleavedMemoryDescriptor.h)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterleavedError {
    ZeroLength,
    CapacityExceeded,
    OffsetOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterleavedSlice {
    pub descriptor_id: u32,
    pub offset: u64,
    pub length: u64,
    pub physical_base: u64,
}

#[derive(Debug, Clone)]
pub struct IoInterleavedMemoryDescriptor {
    capacity: u64,
    direction: u32,
    total_length: u64,
    slices: Vec<InterleavedSlice>,
}

impl IoInterleavedMemoryDescriptor {
    pub fn init_with_capacity(capacity: u64, direction: u32) -> Self {
        Self {
            capacity,
            direction,
            total_length: 0,
            slices: Vec::new(),
        }
    }

    pub fn clear_memory_descriptors(&mut self, direction: u32) {
        self.direction = direction;
        self.total_length = 0;
        self.slices.clear();
    }

    pub fn set_memory_descriptor(
        &mut self,
        descriptor_id: u32,
        offset: u64,
        length: u64,
        physical_base: u64,
    ) -> Result<(), InterleavedError> {
        if length == 0 {
            return Err(InterleavedError::ZeroLength);
        }
        let new_total = self
            .total_length
            .checked_add(length)
            .ok_or(InterleavedError::OffsetOverflow)?;
        if new_total > self.capacity {
            return Err(InterleavedError::CapacityExceeded);
        }
        let _ = physical_base
            .checked_add(offset)
            .and_then(|v| v.checked_add(length))
            .ok_or(InterleavedError::OffsetOverflow)?;
        self.slices.push(InterleavedSlice {
            descriptor_id,
            offset,
            length,
            physical_base,
        });
        self.total_length = new_total;
        Ok(())
    }

    pub fn direction(&self) -> u32 {
        self.direction
    }

    pub fn total_length(&self) -> u64 {
        self.total_length
    }

    pub fn slice_count(&self) -> usize {
        self.slices.len()
    }

    /// Returns `(descriptor_id, physical_address, contiguous_remaining_length)`.
    pub fn get_physical_segment(&self, offset: u64) -> Option<(u32, u64, u64)> {
        if offset >= self.total_length {
            return None;
        }
        let mut cursor = 0u64;
        for s in &self.slices {
            let end = cursor + s.length;
            if offset < end {
                let inner = offset - cursor;
                let phys = s.physical_base.checked_add(s.offset)?.checked_add(inner)?;
                return Some((s.descriptor_id, phys, s.length - inner));
            }
            cursor = end;
        }
        None
    }
}

// ============================================================================
// 3. IOCommandPool (iokit/IOKit/IOCommandPool.h)
// ============================================================================

pub const K_IO_COMMAND_POOL_DEFAULT_SIZE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandPoolError {
    WouldBlock,
    InvalidCommandId,
    DoubleReturn,
    CapacityExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoCommand {
    pub id: u64,
    pub tag: u32,
}

#[derive(Debug)]
struct CommandPoolState {
    free: Vec<IoCommand>,
    allocated_count: usize,
    max_size: usize,
    next_id: u64,
    in_use: BTreeMap<u64, ()>,
    blocked_requests: u64,
    high_water_in_use: usize,
}

/// `IrqRwLock`-backed pre-allocated `IOCommand` pool.
pub struct IoCommandPool {
    state: IrqRwLock<CommandPoolState>,
}

impl IoCommandPool {
    pub fn with_default_size(max_size: usize) -> Self {
        let initial = K_IO_COMMAND_POOL_DEFAULT_SIZE.min(max_size);
        Self::new(initial, max_size)
    }

    pub fn new(initial_size: usize, max_size: usize) -> Self {
        let cap = initial_size.min(max_size);
        let mut free = Vec::with_capacity(cap);
        for i in 0..cap {
            free.push(IoCommand {
                id: (i as u64) + 1,
                tag: 0,
            });
        }
        Self {
            state: IrqRwLock::new(CommandPoolState {
                free,
                allocated_count: cap,
                max_size,
                next_id: (cap as u64) + 1,
                in_use: BTreeMap::new(),
                blocked_requests: 0,
                high_water_in_use: 0,
            }),
        }
    }

    pub fn get_command(&self, block_for_command: bool) -> Result<IoCommand, CommandPoolError> {
        let mut st = self.state.write();
        let cmd = if let Some(c) = st.free.pop() {
            c
        } else if st.allocated_count < st.max_size {
            let id = st.next_id;
            st.next_id += 1;
            st.allocated_count += 1;
            IoCommand { id, tag: 0 }
        } else {
            if block_for_command {
                st.blocked_requests += 1;
            }
            return Err(CommandPoolError::WouldBlock);
        };
        st.in_use.insert(cmd.id, ());
        let current = st.in_use.len();
        if current > st.high_water_in_use {
            st.high_water_in_use = current;
        }
        Ok(cmd)
    }

    pub fn return_command(&self, mut cmd: IoCommand) -> Result<(), CommandPoolError> {
        let mut st = self.state.write();
        if cmd.id == 0 || cmd.id >= st.next_id {
            return Err(CommandPoolError::InvalidCommandId);
        }
        if st.in_use.remove(&cmd.id).is_none() {
            return Err(CommandPoolError::DoubleReturn);
        }
        cmd.tag = 0;
        st.free.push(cmd);
        Ok(())
    }

    pub fn free_count(&self) -> usize {
        self.state.read().free.len()
    }

    pub fn in_use_count(&self) -> usize {
        self.state.read().in_use.len()
    }

    pub fn blocked_requests(&self) -> u64 {
        self.state.read().blocked_requests
    }

    pub fn high_water_in_use(&self) -> usize {
        self.state.read().high_water_in_use
    }
}

// ============================================================================
// 4. IOFilterInterruptEventSource (iokit/IOKit/IOFilterInterruptEventSource.h)
// ============================================================================

pub type InterruptFilterFn = fn(ctx: u64, irq_vector: u32) -> bool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterInterruptStats {
    pub primary_hits: u64,
    pub filtered_suppressed: u64,
    pub secondary_dispatched: u64,
    pub pending_signals: u64,
}

#[derive(Debug)]
struct FilterInterruptState {
    enabled: bool,
    stats: FilterInterruptStats,
}

pub struct IoFilterInterruptEventSource {
    irq_vector: u32,
    filter_fn: InterruptFilterFn,
    state: IrqRwLock<FilterInterruptState>,
}

impl IoFilterInterruptEventSource {
    pub fn new(irq_vector: u32, filter_fn: InterruptFilterFn, enabled: bool) -> Self {
        Self {
            irq_vector,
            filter_fn,
            state: IrqRwLock::new(FilterInterruptState {
                enabled,
                stats: FilterInterruptStats::default(),
            }),
        }
    }

    pub fn irq_vector(&self) -> u32 {
        self.irq_vector
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.state.write().enabled = enabled;
    }

    /// Runs the primary hardware filter. Returns `true` when secondary
    /// workloop action is signaled, `false` when suppressed or disabled.
    pub fn primary_interrupt_occurred(&self, ctx: u64) -> bool {
        if !self.state.read().enabled {
            return false;
        }
        let signal_secondary = (self.filter_fn)(ctx, self.irq_vector);
        let mut st = self.state.write();
        st.stats.primary_hits += 1;
        if signal_secondary {
            st.stats.secondary_dispatched += 1;
            st.stats.pending_signals += 1;
        } else {
            st.stats.filtered_suppressed += 1;
        }
        signal_secondary
    }

    pub fn drain_secondary_actions(&self) -> u64 {
        let mut st = self.state.write();
        let pending = st.stats.pending_signals;
        st.stats.pending_signals = 0;
        pending
    }

    pub fn stats(&self) -> FilterInterruptStats {
        self.state.read().stats
    }
}

// ============================================================================
// 5. IOKitDebug (iokit/IOKit/IOKitDebug.h)
// ============================================================================

pub const K_IO_LOG_ATTACH: u64 = 0x0000_0001;
pub const K_IO_LOG_PROBE: u64 = 0x0000_0002;
pub const K_IO_LOG_START: u64 = 0x0000_0004;
pub const K_IO_LOG_REGISTER: u64 = 0x0000_0008;
pub const K_IO_LOG_MATCH: u64 = 0x0000_0010;
pub const K_IO_LOG_CONFIG: u64 = 0x0000_0020;
pub const K_IO_LOG_YIELD: u64 = 0x0000_0040;
pub const K_IO_LOG_POWER: u64 = 0x0000_0080;
pub const K_IO_LOG_MAPPING: u64 = 0x0000_0100;
pub const K_IO_LOG_CATALOGUE: u64 = 0x0000_0200;
pub const K_IO_LOG_TRACE_POWER: u64 = 0x0000_0400;
pub const K_IO_LOG_DEBUG_POWER: u64 = 0x0000_0800;
pub const K_IO_LOG_SERVICE_TREE: u64 = 0x0000_1000;
pub const K_IO_LOG_DTREE: u64 = 0x0000_2000;
pub const K_IO_LOG_MEMORY: u64 = 0x0000_4000;
pub const K_IO_LOG_KEXT_MEMORY: u64 = 0x0000_8000;
pub const K_OS_LOG_REGISTRY_MODS: u64 = 0x0001_0000;
pub const K_IO_LOG_PM_ROOT_DOMAIN: u64 = 0x0002_0000;
pub const K_OS_REGISTRY_MODS_MODE: u64 = 0x0004_0000;
pub const K_IO_LOG_HIBERNATE: u64 = 0x0010_0000;
pub const K_IO_NO_FREE_OBJECTS: u64 = 0x0010_0000;
pub const K_IO_TRACKING: u64 = 0x0040_0000;
pub const K_IO_WAIT_QUIET_PANICS: u64 = 0x0080_0000;
pub const K_IO_WAIT_QUIET_BEFORE_ROOT: u64 = 0x0100_0000;
pub const K_IO_TRACKING_BOOT: u64 = 0x0200_0000;
pub const K_IO_STATISTICS: u64 = 0x0400_0000;
pub const K_IO_SLEEP_WAKE_WDOG_OFF: u64 = 0x4000_0000;
pub const K_IO_KEXT_SPIN_DUMP: u64 = 0x8000_0000;
pub const K_IO_LOG_EXCLAVES: u64 = 0x1_0000_0000;

pub const K_IO_TRACE_INTERRUPTS: u64 = 0x01;
pub const K_IO_TRACE_WORK_LOOPS: u64 = 0x02;
pub const K_IO_TRACE_EVENT_SOURCES: u64 = 0x04;
pub const K_IO_TRACE_INT_EVENT_SOURCE: u64 = 0x08;
pub const K_IO_TRACE_COMMAND_GATES: u64 = 0x10;
pub const K_IO_TRACE_TIMERS: u64 = 0x20;
pub const K_IO_TRACE_POWER_MGMT: u64 = 0x400;
pub const K_IO_TRACE_IO_SERVICE: u64 = 0x8_0000;

pub const K_IO_DK_ENABLE: u32 = 0x01;
pub const K_IO_DK_LOG_SETUP: u32 = 0x02;
pub const K_IO_DK_LOG_IPC: u32 = 0x04;
pub const K_IO_DK_LOG_PM: u32 = 0x08;
pub const K_IO_DK_LOG_MESSAGES: u32 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDebugFlags {
    pub io_log: u64,
    pub io_trace: u64,
    pub driverkit_flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoDebugParseError {
    InvalidInteger,
}

fn parse_u64_auto(raw: &str) -> Result<u64, IoDebugParseError> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| IoDebugParseError::InvalidInteger)
    } else {
        s.parse::<u64>().map_err(|_| IoDebugParseError::InvalidInteger)
    }
}

/// Parses `io=`, `iotrace=`, and `dk=` boot-arg masks from a Darwin boot-args string.
pub fn parse_io_boot_arg(boot_args: &str) -> Result<IoDebugFlags, IoDebugParseError> {
    let mut flags = IoDebugFlags::default();
    for token in boot_args.split_whitespace() {
        if let Some(val) = token.strip_prefix("io=") {
            flags.io_log = parse_u64_auto(val)?;
        } else if let Some(val) = token.strip_prefix("iotrace=") {
            flags.io_trace = parse_u64_auto(val)?;
        } else if let Some(val) = token.strip_prefix("dk=") {
            let parsed = parse_u64_auto(val)?;
            flags.driverkit_flags = u32::try_from(parsed).map_err(|_| IoDebugParseError::InvalidInteger)?;
        }
    }
    Ok(flags)
}

/// `IrqRwLock`-guarded object allocation/free leak tracker for `kIOTracking`.
pub struct IoObjectLeakTracker {
    counts: IrqRwLock<BTreeMap<String, i64>>,
}

impl Default for IoObjectLeakTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl IoObjectLeakTracker {
    pub fn new() -> Self {
        Self {
            counts: IrqRwLock::new(BTreeMap::new()),
        }
    }

    pub fn record_alloc(&self, class_name: &str) {
        let mut map = self.counts.write();
        let entry = map.entry(class_name.to_string()).or_insert(0);
        *entry += 1;
    }

    pub fn record_free(&self, class_name: &str) {
        let mut map = self.counts.write();
        let entry = map.entry(class_name.to_string()).or_insert(0);
        *entry -= 1;
    }

    pub fn live_count(&self, class_name: &str) -> i64 {
        self.counts.read().get(class_name).copied().unwrap_or(0)
    }

    pub fn total_live(&self) -> i64 {
        self.counts.read().values().copied().sum()
    }

    pub fn leaked_classes(&self) -> Vec<(String, i64)> {
        self.counts
            .read()
            .iter()
            .filter(|(_, &count)| count > 0)
            .map(|(k, &v)| (k.clone(), v))
            .collect()
    }
}
