#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for `IOCPU`, `IOInterruptController`,
//! `IODeviceMemory`, `IOSharedDataQueue`, `IOProviderPropertyMerger`, and `OSKextLibPrivate`.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// 1. IOCPU & IOCPUInterruptController (iokit/IOKit/IOCPU.h)
pub const K_IO_CPU_STATE_UNREGISTERED: u32 = 0;
/// Matches exact XNU spelling `kIOCPUStateUninitalized`.
pub const K_IO_CPU_STATE_UNINITALIZED: u32 = 1;
pub const K_IO_CPU_STATE_STOPPED: u32 = 2;
pub const K_IO_CPU_STATE_RUNNING: u32 = 3;
pub const K_IO_CPU_STATE_COUNT: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum IoCpuState {
    Unregistered = K_IO_CPU_STATE_UNREGISTERED,
    Uninitalized = K_IO_CPU_STATE_UNINITALIZED,
    Stopped = K_IO_CPU_STATE_STOPPED,
    Running = K_IO_CPU_STATE_RUNNING,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoCpuError {
    AlreadyRegistered(u32),
    NotFound(u32),
    InvalidTransition { from: IoCpuState, to: IoCpuState },
    InterruptOutOfRange(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoCpuRecord {
    pub cpu_number: u32,
    pub name: String,
    pub state: IoCpuState,
    pub timebase_enabled: bool,
    pub start_paddr: u64,
    pub arg_paddr: u64,
    pub pending_ipi: u32,
    pub pending_deferred_ipi: bool,
    pub quiesce_count: u32,
    pub interrupt_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IoCpuIrqSource { handler_tag: u64, enabled: bool, interrupt_type: i32, pending_count: u32 }

struct IoCpuManagerState {
    cpus: BTreeMap<u32, IoCpuRecord>,
    cpu_group: Vec<u32>,
    root_registered: bool,
    num_sources: i32,
    max_cpus: i32,
    enabled_cpus: i32,
    sources: BTreeMap<i32, IoCpuIrqSource>,
    dispatch_log: Vec<(i32, u32)>,
}

/// Pure-Rust `IOCPU` + `IOCPUInterruptController` state machine & root dispatcher.
pub struct IoCpuInterruptController { state: IrqRwLock<IoCpuManagerState> }

impl Default for IoCpuInterruptController { fn default() -> Self { Self::new(64, 16) } }

impl IoCpuInterruptController {
    pub fn new(num_sources: i32, max_cpus: i32) -> Self {
        Self {
            state: IrqRwLock::new(IoCpuManagerState {
                cpus: BTreeMap::new(), cpu_group: Vec::new(), root_registered: false,
                num_sources: num_sources.max(0), max_cpus: max_cpus.max(0), enabled_cpus: 0,
                sources: BTreeMap::new(), dispatch_log: Vec::new(),
            }),
        }
    }
    pub fn init_cpu_interrupt_controller(&self, sources: i32, cpus: i32) {
        let mut st = self.state.write(); st.num_sources = sources.max(0); st.max_cpus = cpus.max(0);
    }
    pub fn register_cpu_interrupt_controller(&self) { self.state.write().root_registered = true; }
    pub fn is_root_registered(&self) -> bool { self.state.read().root_registered }

    pub fn register_cpu(&self, cpu_number: u32, name: &str) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        if st.cpus.contains_key(&cpu_number) { return Err(IoCpuError::AlreadyRegistered(cpu_number)); }
        st.cpus.insert(cpu_number, IoCpuRecord {
            cpu_number, name: name.to_string(), state: IoCpuState::Uninitalized,
            timebase_enabled: false, start_paddr: 0, arg_paddr: 0, pending_ipi: 0,
            pending_deferred_ipi: false, quiesce_count: 0, interrupt_enabled: false,
        });
        st.cpu_group.push(cpu_number);
        Ok(())
    }

    pub fn init_cpu(&self, cpu_number: u32, boot: bool) -> Result<IoCpuState, IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        let to = if boot { IoCpuState::Running } else { IoCpuState::Stopped };
        if !matches!(cpu.state, IoCpuState::Uninitalized | IoCpuState::Stopped) {
            return Err(IoCpuError::InvalidTransition { from: cpu.state, to });
        }
        cpu.state = to;
        Ok(cpu.state)
    }

    pub fn start_cpu(&self, cpu_number: u32, start_paddr: u64, arg_paddr: u64) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        if !matches!(cpu.state, IoCpuState::Uninitalized | IoCpuState::Stopped) {
            return Err(IoCpuError::InvalidTransition { from: cpu.state, to: IoCpuState::Running });
        }
        cpu.start_paddr = start_paddr; cpu.arg_paddr = arg_paddr; cpu.state = IoCpuState::Running;
        Ok(())
    }

    pub fn quiesce_cpu(&self, cpu_number: u32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        if cpu.state != IoCpuState::Running {
            return Err(IoCpuError::InvalidTransition { from: cpu.state, to: IoCpuState::Stopped });
        }
        cpu.state = IoCpuState::Stopped; cpu.quiesce_count = cpu.quiesce_count.saturating_add(1);
        cpu.timebase_enabled = false;
        Ok(())
    }

    pub fn halt_cpu(&self, cpu_number: u32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        if cpu.state == IoCpuState::Unregistered {
            return Err(IoCpuError::InvalidTransition { from: cpu.state, to: IoCpuState::Stopped });
        }
        cpu.state = IoCpuState::Stopped; cpu.pending_deferred_ipi = false;
        Ok(())
    }

    pub fn detach_cpu(&self, cpu_number: u32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        cpu.state = IoCpuState::Unregistered;
        let was_enabled = cpu.interrupt_enabled; cpu.interrupt_enabled = false;
        if was_enabled { st.enabled_cpus = (st.enabled_cpus - 1).max(0); }
        st.cpu_group.retain(|&id| id != cpu_number);
        Ok(())
    }

    pub fn enable_cpu_interrupt(&self, cpu_number: u32) -> Result<i32, IoCpuError> {
        let mut st = self.state.write();
        let cpu = st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?;
        if !cpu.interrupt_enabled { cpu.interrupt_enabled = true; st.enabled_cpus = st.enabled_cpus.saturating_add(1); }
        Ok(st.enabled_cpus)
    }

    pub fn enable_cpu_time_base(&self, cpu_number: u32, enable: bool) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        st.cpus.get_mut(&cpu_number).ok_or(IoCpuError::NotFound(cpu_number))?.timebase_enabled = enable;
        Ok(())
    }
    pub fn signal_cpu(&self, target: u32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let c = st.cpus.get_mut(&target).ok_or(IoCpuError::NotFound(target))?;
        c.pending_ipi = c.pending_ipi.saturating_add(1);
        Ok(())
    }
    pub fn signal_cpu_deferred(&self, target: u32) -> Result<(), IoCpuError> {
        self.state.write().cpus.get_mut(&target).ok_or(IoCpuError::NotFound(target))?.pending_deferred_ipi = true;
        Ok(())
    }
    pub fn signal_cpu_cancel(&self, target: u32) -> Result<(), IoCpuError> {
        self.state.write().cpus.get_mut(&target).ok_or(IoCpuError::NotFound(target))?.pending_deferred_ipi = false;
        Ok(())
    }
    pub fn get_cpu(&self, cpu_number: u32) -> Option<IoCpuRecord> { self.state.read().cpus.get(&cpu_number).cloned() }
    pub fn cpu_group_size(&self) -> usize { self.state.read().cpu_group.len() }
    pub fn enabled_cpu_count(&self) -> i32 { self.state.read().enabled_cpus }

    pub fn register_interrupt(&self, source: i32, handler_tag: u64, interrupt_type: i32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        if source < 0 || source >= st.num_sources { return Err(IoCpuError::InterruptOutOfRange(source)); }
        st.sources.insert(source, IoCpuIrqSource { handler_tag, enabled: false, interrupt_type, pending_count: 0 });
        Ok(())
    }
    pub fn enable_interrupt(&self, source: i32) -> Result<(), IoCpuError> {
        self.state.write().sources.get_mut(&source).ok_or(IoCpuError::InterruptOutOfRange(source))?.enabled = true;
        Ok(())
    }
    pub fn disable_interrupt(&self, source: i32) -> Result<(), IoCpuError> {
        self.state.write().sources.get_mut(&source).ok_or(IoCpuError::InterruptOutOfRange(source))?.enabled = false;
        Ok(())
    }
    pub fn get_interrupt_type(&self, source: i32) -> Result<i32, IoCpuError> {
        Ok(self.state.read().sources.get(&source).ok_or(IoCpuError::InterruptOutOfRange(source))?.interrupt_type)
    }
    pub fn cause_interrupt(&self, source: i32) -> Result<(), IoCpuError> {
        let mut st = self.state.write();
        let src = st.sources.get_mut(&source).ok_or(IoCpuError::InterruptOutOfRange(source))?;
        src.pending_count = src.pending_count.saturating_add(1);
        Ok(())
    }
    pub fn handle_interrupt(&self, source: i32, cpu_number: u32) -> Result<Option<u64>, IoCpuError> {
        let mut st = self.state.write();
        let src = st.sources.get_mut(&source).ok_or(IoCpuError::InterruptOutOfRange(source))?;
        if !src.enabled { return Ok(None); }
        src.pending_count = src.pending_count.saturating_sub(1);
        let tag = src.handler_tag;
        st.dispatch_log.push((source, cpu_number));
        Ok(Some(tag))
    }
    pub fn dispatch_log(&self) -> Vec<(i32, u32)> { self.state.read().dispatch_log.clone() }
}

// 2. IOInterruptController & IOSharedInterruptController
pub const K_IO_INTERRUPT_TYPE_EDGE: i32 = 0;
pub const K_IO_INTERRUPT_TYPE_LEVEL: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrqCtrlError { VectorOutOfRange(i32), AlreadyRegistered(i32), NotRegistered(i32), NotShareable(i32) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoInterruptVector {
    pub vector_number: i32, pub interrupt_active: bool, pub interrupt_disabled_soft: bool,
    pub interrupt_disabled_hard: bool, pub interrupt_registered: bool, pub interrupt_type: i32,
    pub shareable: bool, pub handler_tag: u64, pub ref_con: u64, pub invoke_count: u64, pub eoi_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrqEoiEvent { pub vector: i32, pub handler_tag: u64, pub step: &'static str }

struct IrqCtrlState { vectors: Vec<IoInterruptVector>, spurious_count: u64, eoi_trace: Vec<IrqEoiEvent> }

/// Pure-Rust `IOInterruptController` with edge/level masking and EOI sequencing.
pub struct IoInterruptController { state: IrqRwLock<IrqCtrlState> }

impl IoInterruptController {
    pub fn new(num_vectors: i32) -> Self {
        let vectors = (0..num_vectors.max(0) as usize).map(|i| IoInterruptVector {
            vector_number: i as i32, interrupt_active: false, interrupt_disabled_soft: true,
            interrupt_disabled_hard: true, interrupt_registered: false, interrupt_type: K_IO_INTERRUPT_TYPE_EDGE,
            shareable: false, handler_tag: 0, ref_con: 0, invoke_count: 0, eoi_count: 0,
        }).collect();
        Self { state: IrqRwLock::new(IrqCtrlState { vectors, spurious_count: 0, eoi_trace: Vec::new() }) }
    }
    pub fn register_vector(&self, vec_num: i32, irq_type: i32, shareable: bool, handler_tag: u64, ref_con: u64) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        let v = st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?;
        if v.interrupt_registered && !v.shareable { return Err(IrqCtrlError::AlreadyRegistered(vec_num)); }
        v.interrupt_registered = true; v.interrupt_disabled_soft = true; v.interrupt_disabled_hard = true;
        v.interrupt_type = irq_type; v.shareable = shareable; v.handler_tag = handler_tag; v.ref_con = ref_con;
        Ok(())
    }
    pub fn unregister_vector(&self, vec_num: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        let v = st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?;
        if !v.interrupt_registered { return Err(IrqCtrlError::NotRegistered(vec_num)); }
        v.interrupt_registered = false; v.interrupt_disabled_soft = true; v.interrupt_disabled_hard = true;
        v.interrupt_active = false; v.handler_tag = 0;
        Ok(())
    }
    pub fn enable_vector(&self, vec_num: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        let v = st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?;
        if !v.interrupt_registered { return Err(IrqCtrlError::NotRegistered(vec_num)); }
        v.interrupt_disabled_soft = false; v.interrupt_disabled_hard = false;
        Ok(())
    }
    pub fn disable_vector_soft(&self, vec_num: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?.interrupt_disabled_soft = true;
        Ok(())
    }
    pub fn disable_vector_hard(&self, vec_num: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?.interrupt_disabled_hard = true;
        Ok(())
    }
    pub fn vector_info(&self, vec_num: i32) -> Result<IoInterruptVector, IrqCtrlError> {
        let st = self.state.read();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        st.vectors.get(idx).cloned().ok_or(IrqCtrlError::VectorOutOfRange(vec_num))
    }
    pub fn handle_interrupt(&self, vec_num: i32) -> Result<Option<u64>, IrqCtrlError> {
        let mut st = self.state.write();
        let idx = usize::try_from(vec_num).map_err(|_| IrqCtrlError::VectorOutOfRange(vec_num))?;
        let (is_level, tag) = {
            let v = st.vectors.get_mut(idx).ok_or(IrqCtrlError::VectorOutOfRange(vec_num))?;
            if !v.interrupt_registered || v.interrupt_disabled_soft || v.interrupt_disabled_hard {
                st.spurious_count = st.spurious_count.saturating_add(1);
                return Ok(None);
            }
            let is_level = v.interrupt_type == K_IO_INTERRUPT_TYPE_LEVEL;
            if is_level { v.interrupt_disabled_hard = true; }
            v.interrupt_active = true; v.invoke_count = v.invoke_count.saturating_add(1); v.eoi_count = v.eoi_count.saturating_add(1);
            (is_level, v.handler_tag)
        };
        let steps: &[&str] = if is_level { &["mask_hard", "dispatch", "eoi", "unmask_hard"] } else { &["eoi", "dispatch"] };
        for &step in steps { st.eoi_trace.push(IrqEoiEvent { vector: vec_num, handler_tag: tag, step }); }
        let v = &mut st.vectors[idx]; v.interrupt_active = false;
        if is_level && !v.interrupt_disabled_soft { v.interrupt_disabled_hard = false; }
        Ok(Some(tag))
    }
    pub fn spurious_count(&self) -> u64 { self.state.read().spurious_count }
    pub fn eoi_trace(&self) -> Vec<IrqEoiEvent> { self.state.read().eoi_trace.clone() }
}

struct SharedIrqState { parent_source: i32, source_is_level: bool, children: BTreeMap<i32, (u64, bool, u64)>, vectors_enabled: usize, controller_disabled: bool }

/// Cascaded `IOSharedInterruptController` demuxing one parent vector across child sources.
pub struct IoSharedInterruptController { state: IrqRwLock<SharedIrqState> }

impl IoSharedInterruptController {
    pub fn init_interrupt_controller(parent: &IoInterruptController, parent_source: i32, source_is_level: bool) -> Result<Self, IrqCtrlError> {
        let irq_type = if source_is_level { K_IO_INTERRUPT_TYPE_LEVEL } else { K_IO_INTERRUPT_TYPE_EDGE };
        parent.register_vector(parent_source, irq_type, true, 0x5A00_0000 | (parent_source as u64), 0)?;
        Ok(Self { state: IrqRwLock::new(SharedIrqState { parent_source, source_is_level, children: BTreeMap::new(), vectors_enabled: 0, controller_disabled: true }) })
    }
    pub fn parent_source(&self) -> i32 { self.state.read().parent_source }
    pub fn source_is_level(&self) -> bool { self.state.read().source_is_level }
    pub fn register_child(&self, child_source: i32, handler_tag: u64) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        if st.children.contains_key(&child_source) { return Err(IrqCtrlError::AlreadyRegistered(child_source)); }
        st.children.insert(child_source, (handler_tag, false, 0)); Ok(())
    }
    pub fn enable_child(&self, parent: &IoInterruptController, child_source: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let entry = st.children.get_mut(&child_source).ok_or(IrqCtrlError::NotRegistered(child_source))?;
        if !entry.1 {
            entry.1 = true; st.vectors_enabled += 1;
            if st.vectors_enabled == 1 { st.controller_disabled = false; parent.enable_vector(st.parent_source)?; }
        }
        Ok(())
    }
    pub fn disable_child(&self, parent: &IoInterruptController, child_source: i32) -> Result<(), IrqCtrlError> {
        let mut st = self.state.write();
        let entry = st.children.get_mut(&child_source).ok_or(IrqCtrlError::NotRegistered(child_source))?;
        if entry.1 {
            entry.1 = false; st.vectors_enabled = st.vectors_enabled.saturating_sub(1);
            if st.vectors_enabled == 0 { st.controller_disabled = true; parent.disable_vector_soft(st.parent_source)?; }
        }
        Ok(())
    }
    pub fn demux_from_parent(&self, parent: &IoInterruptController) -> Result<Vec<u64>, IrqCtrlError> {
        let parent_src = self.state.read().parent_source;
        if parent.handle_interrupt(parent_src)?.is_none() { return Ok(Vec::new()); }
        let mut st = self.state.write();
        if st.controller_disabled { return Ok(Vec::new()); }
        let mut out = Vec::new();
        for (_, (tag, enabled, invokes)) in st.children.iter_mut() {
            if *enabled { *invokes = invokes.saturating_add(1); out.push(*tag); }
        }
        Ok(out)
    }
}

// 3. IODeviceMemory (iokit/IOKit/IODeviceMemory.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitElement { pub start: u64, pub length: u64, pub tag: u32 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMemoryError { ZeroLength, AddressOverflow, SubRangeOutOfBounds { offset: u64, length: u64, parent_length: u64 } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoDeviceMemory { pub start: u64, pub length: u64, pub tag: u32, pub parent_start: Option<u64>, pub offset_in_parent: u64 }

impl IoDeviceMemory {
    pub fn with_range(start: u64, length: u64) -> Result<Self, DeviceMemoryError> {
        if length == 0 { return Err(DeviceMemoryError::ZeroLength); }
        start.checked_add(length).ok_or(DeviceMemoryError::AddressOverflow)?;
        Ok(Self { start, length, tag: 0, parent_start: None, offset_in_parent: 0 })
    }
    pub fn array_from_list(list: &[InitElement]) -> Result<Vec<Self>, DeviceMemoryError> {
        list.iter().map(|e| { let mut dm = Self::with_range(e.start, e.length)?; dm.tag = e.tag; Ok(dm) }).collect()
    }
    pub fn with_sub_range(&self, offset: u64, length: u64) -> Result<Self, DeviceMemoryError> {
        if length == 0 { return Err(DeviceMemoryError::ZeroLength); }
        let end = offset.checked_add(length).ok_or(DeviceMemoryError::AddressOverflow)?;
        if end > self.length { return Err(DeviceMemoryError::SubRangeOutOfBounds { offset, length, parent_length: self.length }); }
        let start = self.start.checked_add(offset).ok_or(DeviceMemoryError::AddressOverflow)?;
        Ok(Self { start, length, tag: self.tag, parent_start: Some(self.start), offset_in_parent: offset })
    }
    pub fn end_exclusive(&self) -> Option<u64> { self.start.checked_add(self.length) }
}

// 4. IOSharedDataQueue (iokit/IOKit/IOSharedDataQueue.h + IODataQueueShared.h)
pub const DATA_QUEUE_ENTRY_HEADER_SIZE: usize = 4;
pub const DATA_QUEUE_MEMORY_HEADER_SIZE: usize = 12;
pub const DATA_QUEUE_WRAP_SENTINEL: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataQueueError { InvalidCapacity, EntryTooLarge { size: usize, capacity: usize }, QueueFull, QueueEmpty, BufferTooSmall { required: usize, provided: usize } }

struct SharedDataQueueState { capacity: usize, buf: Vec<u8>, head: usize, tail: usize, entry_count: usize, notifications_sent: u64 }

/// Variable-sized ring buffer with wrap-around sentinel and empty->non-empty notification trigger.
pub struct IoSharedDataQueue { state: IrqRwLock<SharedDataQueueState> }

impl IoSharedDataQueue {
    pub fn with_capacity(size: usize) -> Result<Self, DataQueueError> {
        if size <= DATA_QUEUE_ENTRY_HEADER_SIZE { return Err(DataQueueError::InvalidCapacity); }
        Ok(Self { state: IrqRwLock::new(SharedDataQueueState { capacity: size, buf: vec![0u8; size], head: 0, tail: 0, entry_count: 0, notifications_sent: 0 }) })
    }
    pub fn with_entries(num_entries: usize, entry_size: usize) -> Result<Self, DataQueueError> {
        let per = entry_size.checked_add(DATA_QUEUE_ENTRY_HEADER_SIZE).ok_or(DataQueueError::InvalidCapacity)?;
        Self::with_capacity(num_entries.checked_mul(per).ok_or(DataQueueError::InvalidCapacity)?)
    }
    pub fn get_queue_size(&self) -> usize { self.state.read().capacity }
    pub fn is_empty(&self) -> bool { self.state.read().entry_count == 0 }
    pub fn notification_count(&self) -> u64 { self.state.read().notifications_sent }

    pub fn enqueue(&self, data: &[u8]) -> Result<bool, DataQueueError> {
        let mut st = self.state.write();
        let total = data.len().checked_add(DATA_QUEUE_ENTRY_HEADER_SIZE).ok_or(DataQueueError::EntryTooLarge { size: data.len(), capacity: st.capacity })?;
        if total > st.capacity { return Err(DataQueueError::EntryTooLarge { size: total, capacity: st.capacity }); }
        let (was_empty, head, tail, cap) = (st.entry_count == 0, st.head, st.tail, st.capacity);
        let write_pos = if was_empty { st.head = 0; st.tail = 0; 0 } else if tail >= head {
            if cap - tail >= total { tail } else if head >= total {
                if cap - tail >= DATA_QUEUE_ENTRY_HEADER_SIZE { st.buf[tail..tail + 4].copy_from_slice(&DATA_QUEUE_WRAP_SENTINEL.to_le_bytes()); }
                0
            } else { return Err(DataQueueError::QueueFull); }
        } else if head - tail >= total { tail } else { return Err(DataQueueError::QueueFull); };
        let len_u32 = u32::try_from(data.len()).map_err(|_| DataQueueError::EntryTooLarge { size: total, capacity: cap })?;
        st.buf[write_pos..write_pos + 4].copy_from_slice(&len_u32.to_le_bytes());
        st.buf[write_pos + 4..write_pos + 4 + data.len()].copy_from_slice(data);
        st.tail = write_pos + total; st.entry_count += 1;
        if was_empty { st.notifications_sent = st.notifications_sent.saturating_add(1); }
        Ok(was_empty)
    }

    fn head_offset(st: &SharedDataQueueState) -> Option<(usize, usize)> {
        if st.entry_count == 0 { return None; }
        let h = if st.capacity - st.head < DATA_QUEUE_ENTRY_HEADER_SIZE { 0 } else { st.head };
        let raw = u32::from_le_bytes([st.buf[h], st.buf[h + 1], st.buf[h + 2], st.buf[h + 3]]);
        if raw == DATA_QUEUE_WRAP_SENTINEL {
            return Some((0, u32::from_le_bytes([st.buf[0], st.buf[1], st.buf[2], st.buf[3]]) as usize));
        }
        Some((h, raw as usize))
    }
    pub fn peek(&self) -> Option<Vec<u8>> {
        let st = self.state.read(); let (h, len) = Self::head_offset(&st)?;
        Some(st.buf[h + 4..h + 4 + len].to_vec())
    }
    pub fn dequeue(&self, out: Option<&mut [u8]>) -> Result<usize, DataQueueError> {
        let mut st = self.state.write();
        let (h, len) = Self::head_offset(&st).ok_or(DataQueueError::QueueEmpty)?;
        if let Some(buf) = out {
            if buf.len() < len { return Err(DataQueueError::BufferTooSmall { required: len, provided: buf.len() }); }
            buf[..len].copy_from_slice(&st.buf[h + 4..h + 4 + len]);
        }
        st.head = h + DATA_QUEUE_ENTRY_HEADER_SIZE + len; st.entry_count -= 1;
        if st.entry_count == 0 { st.head = 0; st.tail = 0; }
        Ok(len)
    }
}

// 5. IOProviderPropertyMerger (iokit/IOKit/IOProviderPropertyMerger.h)
pub const K_IO_PROVIDER_MERGE_PROPERTIES_KEY: &str = "IOProviderMergeProperties";
pub const K_IO_PROVIDER_PARENT_MERGE_PROPERTIES_KEY: &str = "IOProviderParentMergeProperties";
pub const PROTECTED_PROVIDER_MERGE_KEYS: &[&str] = &[
    "IOClass", "IORegistryEntryID", "CFBundleIdentifier", "CFBundleIdentifierKernel",
    "IOProviderMergeProperties", "IOProviderParentMergeProperties", "OSBundleMachOHeaders",
    "AppleSecurityExtension", "_InfoPlistDigest",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyMergeError { ProtectedKeyDenied(String), TooManyKeys { count: usize, max: usize } }

pub fn merge_provider_properties(target: &mut BTreeMap<String, String>, incoming: &BTreeMap<String, String>, allow_overwrite: bool, max_keys: usize) -> Result<usize, PropertyMergeError> {
    let total = target.len().saturating_add(incoming.len());
    if total > max_keys { return Err(PropertyMergeError::TooManyKeys { count: total, max: max_keys }); }
    for k in incoming.keys() {
        if PROTECTED_PROVIDER_MERGE_KEYS.contains(&k.as_str()) { return Err(PropertyMergeError::ProtectedKeyDenied(k.clone())); }
    }
    let mut merged = 0usize;
    for (k, v) in incoming {
        if allow_overwrite || !target.contains_key(k) { target.insert(k.clone(), v.clone()); merged += 1; }
    }
    Ok(merged)
}

// 6. OSKextLibPrivate (libkern/libkern/OSKextLibPrivate.h)
pub const K_OS_KEXT_EXCLUDE_NONE: u8 = 0;
pub const K_OS_KEXT_EXCLUDE_KEXT: u8 = 1;
pub const K_OS_KEXT_EXCLUDE_ALL: u8 = 2;
pub const K_OS_KEXT_CODELESS_KEXT_LOAD_ADDR: u64 = 0x7FFF_FFFF_FFFF_FFFF;
pub const K_OS_KEXT_LOADED_KEXT_SUMMARY_VERSION: u32 = 2;
pub const K_OS_KEXT_VERSION_MAX_LENGTH: usize = 20;
pub const K_OS_KEXT_VERSION_UNDEFINED: i64 = 0;
pub const K_OS_BUNDLE_MACH_O_HEADERS_KEY: &str = "OSBundleMachOHeaders";
pub const K_OS_BUNDLE_LOAD_TAG_KEY: &str = "OSBundleLoadTag";
pub const K_OS_BUNDLE_LOAD_ADDRESS_KEY: &str = "OSBundleLoadAddress";
pub const K_OS_BUNDLE_LOAD_SIZE_KEY: &str = "OSBundleLoadSize";
pub const K_OS_BUNDLE_EXEC_LOAD_ADDRESS_KEY: &str = "OSBundleExecLoadAddress";
pub const K_OS_BUNDLE_EXEC_LOAD_SIZE_KEY: &str = "OSBundleExecLoadSize";
pub const K_OS_BUNDLE_WIRED_SIZE_KEY: &str = "OSBundleWiredSize";
pub const K_OS_BUNDLE_DEPENDENCIES_KEY: &str = "OSBundleDependencies";
pub const K_OS_BUNDLE_RETAIN_COUNT_KEY: &str = "OSBundleRetainCount";
pub const K_OS_BUNDLE_STARTED_KEY: &str = "OSBundleStarted";
pub const K_OS_BUNDLE_PRELINKED_KEY: &str = "OSBundlePrelinked";
pub const K_OS_BUNDLE_UUID_KEY: &str = "OSBundleUUID";
pub const K_OS_BUNDLE_TEXT_UUID_KEY: &str = "OSBundleTextUUID";
pub const K_OS_BUNDLE_CLASSES_KEY: &str = "OSBundleClasses";
pub const K_OS_KEXT_INFO_PLIST_DIGEST_KEY: &str = "_InfoPlistDigest";
pub const K_OS_KEXT_BUNDLE_COLLECTION_TYPE_KEY: &str = "_BundleCollectionType";
pub const K_OS_KEXT_AUX_KC_AVAILABILITY_KEY: &str = "_AuxKCAvailability";
pub const K_KC_TYPE_PRIMARY: &str = "Primary";
pub const K_KC_TYPE_SYSTEM: &str = "System";
pub const K_KC_TYPE_AUXILIARY: &str = "Auxiliary";
pub const K_KC_TYPE_CODELESS: &str = "Codeless";
pub const K_KC_TYPE_ANY: &str = "Any";
pub const K_OS_KEXT_LOG_LEVEL_MASK: u32 = 0x0000_0007;
pub const K_OS_KEXT_LOG_KEXT_OR_GLOBAL_MASK: u32 = 0x0000_0008;
pub const K_OS_KEXT_LOG_FLAGS_MASK: u32 = 0x0FFF_FFF0;
pub const K_OS_KEXT_LOG_SHOW_ALL_FILTER: u32 = 0x0FFF_FFF7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsKextLoadedKextSummary {
    pub name: String, pub uuid: [u8; 16], pub address: u64, pub size: u64, pub version: u64,
    pub load_tag: u32, pub flags: u32, pub reference_list: u64, pub text_exec_address: u64, pub text_exec_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsKextLoadedKextSummaryHeader { pub version: u32, pub entry_size: u32, pub summaries: Vec<OsKextLoadedKextSummary> }

impl OsKextLoadedKextSummaryHeader {
    pub fn new(entry_size: u32) -> Self { Self { version: K_OS_KEXT_LOADED_KEXT_SUMMARY_VERSION, entry_size, summaries: Vec::new() } }
    pub fn num_summaries(&self) -> u32 { self.summaries.len() as u32 }
    pub fn find_for_address(&self, addr: u64) -> Option<&OsKextLoadedKextSummary> {
        self.summaries.iter().find(|s| addr >= s.address && s.address.checked_add(s.size).is_some_and(|end| addr < end))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KextGraphError { MissingDependency { kext: String, dependency: String }, CycleDetected(Vec<String>) }

/// Topologically orders kexts so every dependency precedes its dependents (Kahn's algorithm).
pub fn resolve_kext_dependency_order(deps: &BTreeMap<String, Vec<String>>) -> Result<Vec<String>, KextGraphError> {
    let (mut in_deg, mut adj): (BTreeMap<String, usize>, BTreeMap<String, Vec<String>>) = (BTreeMap::new(), BTreeMap::new());
    for (kext, reqs) in deps {
        in_deg.entry(kext.clone()).or_insert(0);
        let mut seen = BTreeSet::new();
        for dep in reqs {
            if !deps.contains_key(dep) { return Err(KextGraphError::MissingDependency { kext: kext.clone(), dependency: dep.clone() }); }
            if seen.insert(dep.clone()) {
                *in_deg.entry(kext.clone()).or_insert(0) += 1;
                adj.entry(dep.clone()).or_default().push(kext.clone());
            }
        }
    }
    let mut ready: VecDeque<String> = in_deg.iter().filter_map(|(k, &d)| (d == 0).then(|| k.clone())).collect();
    let mut order = Vec::with_capacity(in_deg.len());
    while let Some(node) = ready.pop_front() {
        order.push(node.clone());
        if let Some(list) = adj.get(&node) {
            for next in list {
                if let Some(d) = in_deg.get_mut(next) { *d -= 1; if *d == 0 { ready.push_back(next.clone()); } }
            }
        }
    }
    if order.len() != in_deg.len() {
        return Err(KextGraphError::CycleDetected(in_deg.into_iter().filter_map(|(k, d)| (d > 0).then_some(k)).collect()));
    }
    Ok(order)
}
