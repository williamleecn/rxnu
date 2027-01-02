#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for `AppleKeyStoreInterface`, `IOCommandQueue`,
//! `IOConditionLock`, `IODMAController`, `IODMAEventSource`, and `PassthruInterruptController`.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// 1. iokit/IOKit/AppleKeyStoreInterface.h
pub const AKS_MAX_KEY_SIZE: usize = 128;
pub const AKS_PLATFORM_FUNCTION_GETKEY: &str = "getKey";
pub const PLATFORM_FUNCTION_GET_MEDIA_ENCRYPTION_KEY_UUID: &str = "CSFDETargetVEKID";
pub const AKS_SERVICE_PATH: &str = "/IOResources/AppleFDEKeyStore";

/// `struct aks_raw_key_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AksRawKey { pub keybytecount: u32, pub keybytes: [u8; AKS_MAX_KEY_SIZE] }

impl AksRawKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AksKeyStoreError> {
        if bytes.len() > AKS_MAX_KEY_SIZE {
            return Err(AksKeyStoreError::KeyTooLarge { len: bytes.len(), max: AKS_MAX_KEY_SIZE });
        }
        let mut keybytes = [0u8; AKS_MAX_KEY_SIZE];
        keybytes[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { keybytecount: bytes.len() as u32, keybytes })
    }
    pub fn as_slice(&self) -> &[u8] { &self.keybytes[..(self.keybytecount as usize).min(AKS_MAX_KEY_SIZE)] }
}

/// `struct aks_volume_key_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AksVolumeKey { pub algorithm: u32, pub key: AksRawKey }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AksKeyStoreError {
    KeyTooLarge { len: usize, max: usize },
    ServiceNotFound,
    UnsupportedFunction,
    KeyNotFound,
    WrappedKeyEmpty,
    AlgorithmMismatch { expected: u32, got: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AksUnwrapRequest {
    pub service_path: String,
    pub function: String,
    pub volume_uuid: [u8; 16],
    pub algorithm: u32,
    pub wrapped_key: Vec<u8>,
    pub file_key_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AksUnwrapResponse {
    pub volume_uuid: [u8; 16],
    pub volume_key: AksVolumeKey,
    pub file_key_id: Option<u64>,
}

struct AksInterfaceState {
    services: BTreeSet<String>,
    volume_keys: BTreeMap<[u8; 16], AksVolumeKey>,
    file_keys: BTreeMap<([u8; 16], u64), AksVolumeKey>,
}

/// `IrqRwLock`-guarded `AppleKeyStoreInterface` service matcher & volume/file key unwrapper.
pub struct AppleKeyStoreInterface { state: IrqRwLock<AksInterfaceState> }

impl Default for AppleKeyStoreInterface { fn default() -> Self { Self::new() } }

impl AppleKeyStoreInterface {
    pub fn new() -> Self {
        let mut services = BTreeSet::new();
        services.insert(AKS_SERVICE_PATH.to_string());
        Self { state: IrqRwLock::new(AksInterfaceState { services, volume_keys: BTreeMap::new(), file_keys: BTreeMap::new() }) }
    }
    pub fn register_service(&self, path: &str) { self.state.write().services.insert(path.to_string()); }
    pub fn matches_service(&self, path: &str) -> bool { self.state.read().services.contains(path) }
    pub fn install_volume_key(&self, volume_uuid: [u8; 16], key: AksVolumeKey) { self.state.write().volume_keys.insert(volume_uuid, key); }
    pub fn install_file_key(&self, volume_uuid: [u8; 16], file_key_id: u64, key: AksVolumeKey) {
        self.state.write().file_keys.insert((volume_uuid, file_key_id), key);
    }
    pub fn get_media_encryption_key_uuid(&self, function: &str, volume_uuid: [u8; 16]) -> Result<[u8; 16], AksKeyStoreError> {
        if function != PLATFORM_FUNCTION_GET_MEDIA_ENCRYPTION_KEY_UUID { return Err(AksKeyStoreError::UnsupportedFunction); }
        if self.state.read().volume_keys.contains_key(&volume_uuid) { Ok(volume_uuid) } else { Err(AksKeyStoreError::KeyNotFound) }
    }
    pub fn unwrap_key(&self, req: &AksUnwrapRequest) -> Result<AksUnwrapResponse, AksKeyStoreError> {
        if req.function != AKS_PLATFORM_FUNCTION_GETKEY { return Err(AksKeyStoreError::UnsupportedFunction); }
        if req.wrapped_key.is_empty() { return Err(AksKeyStoreError::WrappedKeyEmpty); }
        let st = self.state.read();
        if !st.services.contains(&req.service_path) { return Err(AksKeyStoreError::ServiceNotFound); }
        let key = match req.file_key_id {
            Some(fid) => st.file_keys.get(&(req.volume_uuid, fid)).copied(),
            None => st.volume_keys.get(&req.volume_uuid).copied(),
        }.ok_or(AksKeyStoreError::KeyNotFound)?;
        if key.algorithm != req.algorithm {
            return Err(AksKeyStoreError::AlgorithmMismatch { expected: key.algorithm, got: req.algorithm });
        }
        Ok(AksUnwrapResponse { volume_uuid: req.volume_uuid, volume_key: key, file_key_id: req.file_key_id })
    }
}

// 2. iokit/IOKit/IOCommandQueue.h
pub const K_IOCQ_DEFAULT_SIZE: usize = 128;

/// 4-argument typed entry matching `IOCommandQueueAction(owner, f0, f1, f2, f3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandQueueEntry { pub field0: u64, pub field1: u64, pub field2: u64, pub field3: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandQueueError { Full, ZeroCapacity }

struct IoCommandQueueState {
    queue: VecDeque<CommandQueueEntry>,
    capacity: usize,
    owner_tag: u64,
    producer_index: u64,
    consumer_index: u64,
    sleep_waiters: u64,
}

/// Safe pure-Rust `IOCommandQueue` 4-argument FIFO command queue.
pub struct IoCommandQueue { state: IrqRwLock<IoCommandQueueState> }

impl IoCommandQueue {
    pub fn new(owner_tag: u64, size: usize) -> Result<Self, CommandQueueError> {
        if size == 0 { return Err(CommandQueueError::ZeroCapacity); }
        Ok(Self {
            state: IrqRwLock::new(IoCommandQueueState {
                queue: VecDeque::with_capacity(size), capacity: size, owner_tag,
                producer_index: 0, consumer_index: 0, sleep_waiters: 0,
            }),
        })
    }
    pub fn with_default_size(owner_tag: u64) -> Self { Self::new(owner_tag, K_IOCQ_DEFAULT_SIZE).expect("non-zero") }
    pub fn enqueue_command(&self, goto_sleep: bool, field0: u64, field1: u64, field2: u64, field3: u64) -> Result<usize, CommandQueueError> {
        let mut st = self.state.write();
        if st.queue.len() >= st.capacity {
            if goto_sleep { st.sleep_waiters = st.sleep_waiters.saturating_add(1); }
            return Err(CommandQueueError::Full);
        }
        st.queue.push_back(CommandQueueEntry { field0, field1, field2, field3 });
        st.producer_index = st.producer_index.wrapping_add(1);
        Ok(st.queue.len())
    }
    pub fn check_for_work<F: FnMut(u64, CommandQueueEntry)>(&self, mut action: F) -> bool {
        let (owner, batch) = {
            let mut st = self.state.write();
            if st.queue.is_empty() { return false; }
            let items: Vec<CommandQueueEntry> = st.queue.drain(..).collect();
            st.consumer_index = st.consumer_index.wrapping_add(items.len() as u64);
            (st.owner_tag, items)
        };
        for entry in batch { action(owner, entry); }
        true
    }
    pub fn perform_and_flush<F: FnMut(u64, CommandQueueEntry)>(&self, target_override: Option<u64>, mut action: F) -> usize {
        let (target, batch) = {
            let mut st = self.state.write();
            let items: Vec<CommandQueueEntry> = st.queue.drain(..).collect();
            st.consumer_index = st.consumer_index.wrapping_add(items.len() as u64);
            (target_override.unwrap_or(st.owner_tag), items)
        };
        let count = batch.len();
        for entry in batch { action(target, entry); }
        count
    }
    pub fn len(&self) -> usize { self.state.read().queue.len() }
    pub fn is_empty(&self) -> bool { self.state.read().queue.is_empty() }
    pub fn capacity(&self) -> usize { self.state.read().capacity }
    pub fn producer_index(&self) -> u64 { self.state.read().producer_index }
    pub fn consumer_index(&self) -> u64 { self.state.read().consumer_index }
    pub fn sleep_waiters(&self) -> u64 { self.state.read().sleep_waiters }
}

// 3. iokit/IOKit/IOConditionLock.h
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionLockError { AlreadyLocked, NotLocked, ConditionMismatch { expected: i32, actual: i32 } }

struct IoConditionLockState {
    condition: i32, interruptible: bool, locked: bool, want_lock: bool, waiting: bool, wait_count: u64,
}

/// Pure-Rust `IOConditionLock` integer-condition predicate lock state machine.
pub struct IoConditionLock { state: IrqRwLock<IoConditionLockState> }

impl IoConditionLock {
    pub fn with_condition(condition: i32, interruptible: bool) -> Self {
        Self { state: IrqRwLock::new(IoConditionLockState { condition, interruptible, locked: false, want_lock: false, waiting: false, wait_count: 0 }) }
    }
    pub fn get_interruptible(&self) -> bool { self.state.read().interruptible }
    pub fn get_condition(&self) -> i32 { self.state.read().condition }
    pub fn is_locked(&self) -> bool { self.state.read().locked }
    pub fn is_waiting(&self) -> bool { self.state.read().waiting }
    pub fn wait_count(&self) -> u64 { self.state.read().wait_count }
    pub fn set_condition(&self, condition: i32) -> i32 {
        let mut st = self.state.write(); let prev = st.condition; st.condition = condition; prev
    }
    pub fn try_lock(&self) -> bool {
        let mut st = self.state.write();
        if st.locked { return false; }
        st.locked = true; st.want_lock = false; true
    }
    pub fn lock(&self) -> Result<i32, ConditionLockError> {
        let mut st = self.state.write();
        if st.locked { st.want_lock = true; return Err(ConditionLockError::AlreadyLocked); }
        st.locked = true; st.want_lock = false; Ok(st.condition)
    }
    pub fn unlock(&self) -> Result<(), ConditionLockError> {
        let mut st = self.state.write();
        if !st.locked { return Err(ConditionLockError::NotLocked); }
        st.locked = false; st.want_lock = false; Ok(())
    }
    pub fn lock_when(&self, condition: i32) -> Result<i32, ConditionLockError> {
        let mut st = self.state.write();
        if st.locked { st.want_lock = true; return Err(ConditionLockError::AlreadyLocked); }
        if st.condition != condition {
            st.waiting = true; st.wait_count = st.wait_count.saturating_add(1);
            return Err(ConditionLockError::ConditionMismatch { expected: condition, actual: st.condition });
        }
        st.locked = true; st.waiting = false; st.want_lock = false; Ok(st.condition)
    }
    pub fn unlock_with(&self, new_condition: i32) -> Result<(), ConditionLockError> {
        let mut st = self.state.write();
        if !st.locked { return Err(ConditionLockError::NotLocked); }
        st.condition = new_condition; st.locked = false; st.want_lock = false; st.waiting = false; Ok(())
    }
}

// 4. iokit/IOKit/IODMAController.h & 5. iokit/IOKit/IODMAEventSource.h
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DmaDirection { None = 0, In = 1, Out = 2, InOut = 3 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSgSegment { pub phys_addr: u64, pub length: u64 }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmaCommandDesc { pub command_id: u64, pub segments: Vec<DmaSgSegment>, pub direction: DmaDirection }
impl DmaCommandDesc {
    pub fn total_bytes(&self) -> u64 { self.segments.iter().fold(0u64, |acc, s| acc.saturating_add(s.length)) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaCompletionEntry {
    pub dma_index: u32, pub command_id: u64, pub status: i32, pub actual_byte_count: u64, pub timestamp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaControllerError {
    InvalidChannel(u32), ChannelBusy(u32), ChannelIdle(u32), InvalidFifoDepth(u64),
    InvalidFrameSize(u8), InvalidConfig { dma_index: u32, req_index: u32 }, EmptyScatterGather,
}

struct DmaChannelState {
    req_index: u32, fifo_depth: u64, frame_size: u8, active_command: Option<DmaCommandDesc>,
    byte_count: u64, byte_offset: u64, transferred_bytes: u64, flush_count: u64,
}

struct DmaControllerState {
    name: String, registered: bool, options: u32, max_fifo_depth: u64, channels: Vec<DmaChannelState>,
}

/// Multi-channel scatter-gather `IODMAController`.
pub struct IoDmaController { state: IrqRwLock<DmaControllerState> }

impl IoDmaController {
    pub fn new(name: &str, channel_count: u32, max_fifo_depth: u64) -> Self {
        let channels = (0..channel_count).map(|req_index| DmaChannelState {
            req_index, fifo_depth: max_fifo_depth.min(64), frame_size: 4, active_command: None,
            byte_count: 0, byte_offset: 0, transferred_bytes: 0, flush_count: 0,
        }).collect();
        Self { state: IrqRwLock::new(DmaControllerState { name: name.to_string(), registered: false, options: 0, max_fifo_depth, channels }) }
    }
    pub fn create_controller_name(phandle: u32) -> String { format!("IODMAController-{phandle:#010x}") }
    pub fn name(&self) -> String { self.state.read().name.clone() }
    pub fn register_dma_controller(&self, options: u32) { let mut st = self.state.write(); st.registered = true; st.options = options; }
    pub fn is_registered(&self) -> bool { self.state.read().registered }
    pub fn init_dma_channel(&self, dma_index: u32, req_index: u32) -> Result<u32, DmaControllerError> {
        let mut st = self.state.write();
        let ch = st.channels.get_mut(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?;
        ch.req_index = req_index; ch.active_command = None; ch.byte_count = 0; ch.byte_offset = 0; ch.transferred_bytes = 0;
        Ok(dma_index)
    }
    pub fn start_dma_command(&self, dma_index: u32, command: DmaCommandDesc, byte_count: u64, byte_offset: u64) -> Result<(), DmaControllerError> {
        if command.segments.is_empty() { return Err(DmaControllerError::EmptyScatterGather); }
        let mut st = self.state.write();
        let ch = st.channels.get_mut(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?;
        if ch.active_command.is_some() { return Err(DmaControllerError::ChannelBusy(dma_index)); }
        let total = command.total_bytes();
        ch.byte_count = if byte_count == 0 { total.saturating_sub(byte_offset) } else { byte_count };
        ch.byte_offset = byte_offset; ch.transferred_bytes = 0; ch.active_command = Some(command);
        Ok(())
    }
    pub fn stop_dma_command(&self, dma_index: u32, flush: bool, _timeout: u64) -> Result<Option<DmaCommandDesc>, DmaControllerError> {
        let mut st = self.state.write();
        let ch = st.channels.get_mut(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?;
        let stopped = ch.active_command.take();
        if flush && stopped.is_some() { ch.transferred_bytes = ch.byte_count; ch.flush_count = ch.flush_count.saturating_add(1); }
        Ok(stopped)
    }
    pub fn query_dma_command(&self, dma_index: u32, _wait_for_idle: bool) -> Result<(Option<u64>, u64), DmaControllerError> {
        let st = self.state.read();
        let ch = st.channels.get(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?;
        Ok((ch.active_command.as_ref().map(|c| c.command_id), ch.transferred_bytes))
    }
    pub fn get_fifo_depth(&self, dma_index: u32, _dir: DmaDirection) -> Result<u64, DmaControllerError> {
        Ok(self.state.read().channels.get(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?.fifo_depth)
    }
    pub fn set_fifo_depth(&self, dma_index: u32, depth: u64) -> Result<(), DmaControllerError> {
        let mut st = self.state.write();
        let max_depth = st.max_fifo_depth;
        let ch = st.channels.get_mut(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?;
        if depth == 0 || depth > max_depth { return Err(DmaControllerError::InvalidFifoDepth(depth)); }
        ch.fifo_depth = depth; Ok(())
    }
    pub fn valid_fifo_depth(&self, dma_index: u32, depth: u64, _dir: DmaDirection) -> Result<u64, DmaControllerError> {
        let st = self.state.read();
        if (dma_index as usize) >= st.channels.len() { return Err(DmaControllerError::InvalidChannel(dma_index)); }
        Ok(depth.clamp(1, st.max_fifo_depth.max(1)))
    }
    pub fn set_frame_size(&self, dma_index: u32, byte_count: u8) -> Result<(), DmaControllerError> {
        if !byte_count.is_power_of_two() || byte_count == 0 { return Err(DmaControllerError::InvalidFrameSize(byte_count)); }
        let mut st = self.state.write();
        st.channels.get_mut(dma_index as usize).ok_or(DmaControllerError::InvalidChannel(dma_index))?.frame_size = byte_count;
        Ok(())
    }
    pub fn valid_dma_config(&self, dma_index: u32, req_index: u32) -> bool {
        let st = self.state.read();
        (dma_index as usize) < st.channels.len() && req_index < (st.channels.len() as u32 * 4)
    }
    pub fn set_dma_config(&self, dma_index: u32, req_index: u32) -> Result<(), DmaControllerError> {
        if !self.valid_dma_config(dma_index, req_index) { return Err(DmaControllerError::InvalidConfig { dma_index, req_index }); }
        self.state.write().channels[dma_index as usize].req_index = req_index; Ok(())
    }
}

/// `IODMAEventSource` completion queue draining on workloop `checkForWork`.
pub struct IoDmaEventSource {
    owner_tag: u64, controller: Arc<IoDmaController>, dma_index: u32, completed: IrqRwLock<VecDeque<DmaCompletionEntry>>,
}

impl IoDmaEventSource {
    pub fn new(owner_tag: u64, controller: Arc<IoDmaController>, dma_index: u32) -> Self {
        Self { owner_tag, controller, dma_index, completed: IrqRwLock::new(VecDeque::new()) }
    }
    pub fn start_dma_command(&self, command: DmaCommandDesc, byte_count: u64, byte_offset: u64) -> Result<(), DmaControllerError> {
        self.controller.start_dma_command(self.dma_index, command, byte_count, byte_offset)
    }
    pub fn stop_dma_command(&self, flush: bool, timeout: u64) -> Result<Option<DmaCommandDesc>, DmaControllerError> {
        self.controller.stop_dma_command(self.dma_index, flush, timeout)
    }
    pub fn query_dma_command(&self, wait_for_idle: bool) -> Result<(Option<u64>, u64), DmaControllerError> {
        self.controller.query_dma_command(self.dma_index, wait_for_idle)
    }
    pub fn notify_dma_completion(&self, command_id: u64, status: i32, actual_byte_count: u64, timestamp: u64) {
        self.completed.write().push_back(DmaCompletionEntry { dma_index: self.dma_index, command_id, status, actual_byte_count, timestamp });
    }
    pub fn complete_active_command(&self, status: i32, timestamp: u64) -> Result<u64, DmaControllerError> {
        let cmd = self.controller.stop_dma_command(self.dma_index, true, u64::MAX)?.ok_or(DmaControllerError::ChannelIdle(self.dma_index))?;
        let (_, actual_bytes) = self.controller.query_dma_command(self.dma_index, false)?;
        self.notify_dma_completion(cmd.command_id, status, actual_bytes, timestamp);
        Ok(cmd.command_id)
    }
    pub fn check_for_work<F: FnMut(u64, DmaCompletionEntry)>(&self, mut action: F) -> bool {
        let batch: Vec<DmaCompletionEntry> = {
            let mut q = self.completed.write();
            if q.is_empty() { return false; }
            q.drain(..).collect()
        };
        for item in batch { action(self.owner_tag, item); }
        true
    }
    pub fn pending_completions(&self) -> usize { self.completed.read().len() }
}

// 6. iokit/IOKit/PassthruInterruptController.h
pub const K_IO_INTERRUPT_TYPE_LEVEL: i32 = 0;
pub const K_IO_INTERRUPT_TYPE_EDGE: i32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassthruIrqError { NoChildRegistered, SourceOutOfRange(i32), SourceNotRegistered(i32), SourceDisabled(i32) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassthruDispatchOutcome {
    Forwarded { source: i32, target: u64, ref_con: u64 },
    InterceptedPanic { source: i32 },
    InterceptedQuiesce { source: i32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChildHandler { child_nub: u64, target: u64, ref_con: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IrqVectorState { interrupt_type: i32, enabled: bool, dispatch_count: u64 }

struct PassthruState {
    num_sources: i32, child: Option<ChildHandler>, cpu_service_id: Option<u64>,
    vectors: BTreeMap<i32, IrqVectorState>, panic_vectors: BTreeSet<i32>,
    quiesce_vectors: BTreeSet<i32>, quiesced: bool, external_irq_count: u64,
}

/// Transparent pass-through `PassthruInterruptController` with panic/quiesce interception.
pub struct PassthruInterruptController { state: IrqRwLock<PassthruState> }

impl PassthruInterruptController {
    pub fn new(num_sources: i32) -> Self {
        Self {
            state: IrqRwLock::new(PassthruState {
                num_sources: num_sources.max(0), child: None, cpu_service_id: None,
                vectors: BTreeMap::new(), panic_vectors: BTreeSet::new(),
                quiesce_vectors: BTreeSet::new(), quiesced: false, external_irq_count: 0,
            }),
        }
    }
    pub fn register_child_controller(&self, child_nub: u64, target: u64, ref_con: u64) {
        self.state.write().child = Some(ChildHandler { child_nub, target, ref_con });
    }
    pub fn wait_for_child_controller(&self) -> Option<u64> { self.state.read().child.map(|c| c.child_nub) }
    pub fn set_cpu_interrupt_properties(&self, service_id: u64) { self.state.write().cpu_service_id = Some(service_id); }
    pub fn cpu_interrupt_service_id(&self) -> Option<u64> { self.state.read().cpu_service_id }
    pub fn register_interrupt(&self, source: i32, interrupt_type: i32) -> Result<(), PassthruIrqError> {
        let mut st = self.state.write();
        if source < 0 || source >= st.num_sources { return Err(PassthruIrqError::SourceOutOfRange(source)); }
        st.vectors.insert(source, IrqVectorState { interrupt_type, enabled: false, dispatch_count: 0 }); Ok(())
    }
    pub fn get_interrupt_type(&self, source: i32) -> Result<i32, PassthruIrqError> {
        Ok(self.state.read().vectors.get(&source).ok_or(PassthruIrqError::SourceNotRegistered(source))?.interrupt_type)
    }
    pub fn enable_interrupt(&self, source: i32) -> Result<(), PassthruIrqError> {
        self.state.write().vectors.get_mut(&source).ok_or(PassthruIrqError::SourceNotRegistered(source))?.enabled = true; Ok(())
    }
    pub fn disable_interrupt(&self, source: i32) -> Result<(), PassthruIrqError> {
        self.state.write().vectors.get_mut(&source).ok_or(PassthruIrqError::SourceNotRegistered(source))?.enabled = false; Ok(())
    }
    pub fn set_panic_vector(&self, source: i32, active: bool) {
        let mut st = self.state.write();
        if active { st.panic_vectors.insert(source); } else { st.panic_vectors.remove(&source); }
    }
    pub fn set_quiesce_vector(&self, source: i32, active: bool) {
        let mut st = self.state.write();
        if active { st.quiesce_vectors.insert(source); } else { st.quiesce_vectors.remove(&source); }
    }
    pub fn set_quiesced(&self, quiesced: bool) { self.state.write().quiesced = quiesced; }
    pub fn cause_interrupt(&self, source: i32) -> Result<PassthruDispatchOutcome, PassthruIrqError> { self.handle_interrupt(source) }
    pub fn handle_interrupt(&self, source: i32) -> Result<PassthruDispatchOutcome, PassthruIrqError> {
        let mut st = self.state.write();
        if source < 0 || source >= st.num_sources { return Err(PassthruIrqError::SourceOutOfRange(source)); }
        if st.panic_vectors.contains(&source) { return Ok(PassthruDispatchOutcome::InterceptedPanic { source }); }
        if st.quiesced || st.quiesce_vectors.contains(&source) { return Ok(PassthruDispatchOutcome::InterceptedQuiesce { source }); }
        let child = st.child.ok_or(PassthruIrqError::NoChildRegistered)?;
        let vec = st.vectors.get_mut(&source).ok_or(PassthruIrqError::SourceNotRegistered(source))?;
        if !vec.enabled { return Err(PassthruIrqError::SourceDisabled(source)); }
        vec.dispatch_count = vec.dispatch_count.saturating_add(1);
        Ok(PassthruDispatchOutcome::Forwarded { source, target: child.target, ref_con: child.ref_con })
    }
    pub fn external_interrupt(&self) -> u64 {
        let mut st = self.state.write(); st.external_irq_count = st.external_irq_count.saturating_add(1); st.external_irq_count
    }
    pub fn dispatch_count(&self, source: i32) -> Option<u64> {
        self.state.read().vectors.get(&source).map(|v| v.dispatch_count)
    }
}
