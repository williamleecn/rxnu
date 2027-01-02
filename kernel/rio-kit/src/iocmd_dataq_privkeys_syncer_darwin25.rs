#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for `IOCommand`, `IODataQueue`, `IOInterrupts`,
//! `IOKitKeysPrivate`, `IOSharedLock`, `IOSyncer`, and `IOTimeStamp`.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU8, Ordering};
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// 1. iokit/IOKit/IOCommand.h — intrusive command-chain state machine
// ============================================================================

/// Lifecycle state of an `IOCommand` moving through `fCommandChain`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoCommandState { Free, CheckedOut, InFlight, Completed }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoCommandError {
    InvalidTransition { from: IoCommandState, to: IoCommandState },
    DoubleReturn,
    PrematureModification { state: IoCommandState },
    CommandNotFound(u64),
    DuplicateCommandId(u64),
    EmptyPool,
}

/// Safe Rust representation of `IOCommand` with explicit ownership/chain tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoCommand {
    pub id: u64,
    pub state: IoCommandState,
    pub chain_owner: Option<u64>,
    pub payload: Vec<u8>,
    pub result_code: Option<i32>,
    pub generation: u64,
}

impl IoCommand {
    pub fn new(id: u64) -> Self {
        Self { id, state: IoCommandState::Free, chain_owner: None, payload: Vec::new(), result_code: None, generation: 0 }
    }

    pub fn init(&mut self) -> Result<(), IoCommandError> {
        if self.state != IoCommandState::Free { return Err(IoCommandError::PrematureModification { state: self.state }); }
        self.payload.clear();
        self.result_code = None;
        self.chain_owner = None;
        Ok(())
    }

    pub fn checkout(&mut self) -> Result<(), IoCommandError> {
        if self.state != IoCommandState::Free {
            return Err(IoCommandError::InvalidTransition { from: self.state, to: IoCommandState::CheckedOut });
        }
        self.state = IoCommandState::CheckedOut;
        self.chain_owner = None;
        self.result_code = None;
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    pub fn set_payload(&mut self, data: &[u8]) -> Result<(), IoCommandError> {
        if self.state != IoCommandState::CheckedOut {
            return Err(IoCommandError::PrematureModification { state: self.state });
        }
        self.payload.clear();
        self.payload.extend_from_slice(data);
        Ok(())
    }

    pub fn submit(&mut self, queue_tag: u64) -> Result<(), IoCommandError> {
        if self.state != IoCommandState::CheckedOut {
            return Err(IoCommandError::InvalidTransition { from: self.state, to: IoCommandState::InFlight });
        }
        self.state = IoCommandState::InFlight;
        self.chain_owner = Some(queue_tag);
        Ok(())
    }

    pub fn complete(&mut self, result_code: i32) -> Result<(), IoCommandError> {
        if self.state != IoCommandState::InFlight {
            return Err(IoCommandError::InvalidTransition { from: self.state, to: IoCommandState::Completed });
        }
        self.state = IoCommandState::Completed;
        self.chain_owner = None;
        self.result_code = Some(result_code);
        Ok(())
    }

    pub fn return_to_free(&mut self) -> Result<(), IoCommandError> {
        match self.state {
            IoCommandState::Free => Err(IoCommandError::DoubleReturn),
            IoCommandState::InFlight => Err(IoCommandError::InvalidTransition { from: IoCommandState::InFlight, to: IoCommandState::Free }),
            IoCommandState::CheckedOut | IoCommandState::Completed => {
                self.state = IoCommandState::Free;
                self.chain_owner = None;
                self.payload.clear();
                self.result_code = None;
                Ok(())
            }
        }
    }
}

struct CommandChainInner { commands: BTreeMap<u64, IoCommand>, free_list: VecDeque<u64>, in_flight: BTreeSet<u64> }

/// Intrusive-style command-chain manager guarded by `IrqRwLock`.
pub struct IoCommandChain { inner: IrqRwLock<CommandChainInner> }

impl Default for IoCommandChain { fn default() -> Self { Self::new() } }

impl IoCommandChain {
    pub fn new() -> Self {
        Self { inner: IrqRwLock::new(CommandChainInner { commands: BTreeMap::new(), free_list: VecDeque::new(), in_flight: BTreeSet::new() }) }
    }

    pub fn insert_free(&self, cmd: IoCommand) -> Result<(), IoCommandError> {
        let mut g = self.inner.write();
        if cmd.state != IoCommandState::Free {
            return Err(IoCommandError::InvalidTransition { from: cmd.state, to: IoCommandState::Free });
        }
        let id = cmd.id;
        if g.commands.contains_key(&id) { return Err(IoCommandError::DuplicateCommandId(id)); }
        g.commands.insert(id, cmd);
        g.free_list.push_back(id);
        Ok(())
    }

    pub fn checkout(&self) -> Result<u64, IoCommandError> {
        let mut g = self.inner.write();
        let id = g.free_list.pop_front().ok_or(IoCommandError::EmptyPool)?;
        g.commands.get_mut(&id).ok_or(IoCommandError::CommandNotFound(id))?.checkout()?;
        Ok(id)
    }

    pub fn set_payload(&self, id: u64, data: &[u8]) -> Result<(), IoCommandError> {
        self.inner.write().commands.get_mut(&id).ok_or(IoCommandError::CommandNotFound(id))?.set_payload(data)
    }

    pub fn submit(&self, id: u64, queue_tag: u64) -> Result<(), IoCommandError> {
        let mut g = self.inner.write();
        g.commands.get_mut(&id).ok_or(IoCommandError::CommandNotFound(id))?.submit(queue_tag)?;
        g.in_flight.insert(id);
        Ok(())
    }

    pub fn complete(&self, id: u64, result_code: i32) -> Result<(), IoCommandError> {
        let mut g = self.inner.write();
        g.commands.get_mut(&id).ok_or(IoCommandError::CommandNotFound(id))?.complete(result_code)?;
        g.in_flight.remove(&id);
        Ok(())
    }

    pub fn return_command(&self, id: u64) -> Result<(), IoCommandError> {
        let mut g = self.inner.write();
        g.commands.get_mut(&id).ok_or(IoCommandError::CommandNotFound(id))?.return_to_free()?;
        g.in_flight.remove(&id);
        g.free_list.push_back(id);
        Ok(())
    }

    pub fn state_of(&self, id: u64) -> Option<IoCommandState> { self.inner.read().commands.get(&id).map(|c| c.state) }
    pub fn snapshot(&self, id: u64) -> Option<IoCommand> { self.inner.read().commands.get(&id).cloned() }
    pub fn counts(&self) -> (usize, usize, usize) {
        let g = self.inner.read();
        let completed = g.commands.values().filter(|c| c.state == IoCommandState::Completed).count();
        (g.free_list.len(), g.in_flight.len(), completed)
    }
}

// ============================================================================
// 2. iokit/IOKit/IODataQueue.h — Mach notification header + circular ring
// ============================================================================

pub const DATA_QUEUE_ENTRY_HEADER_SIZE: usize = 4;
pub const DATA_QUEUE_MEMORY_HEADER_SIZE: usize = 16;
pub const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
pub const MACH_NOTIFY_DATA_AVAILABLE_ID: i32 = 0x1000_0001;

/// Mach `mach_msg_header_t` notification message matching `struct _notifyMsg` in `IODataQueue.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachNotifyMsgHeader {
    pub msgh_bits: u32,
    pub msgh_size: u32,
    pub msgh_remote_port: u32,
    pub msgh_local_port: u32,
    pub msgh_voucher_port: u32,
    pub msgh_id: i32,
}

impl MachNotifyMsgHeader {
    pub const HEADER_SIZE: u32 = 24;
    pub fn build_data_available(remote_port: u32) -> Self {
        Self { msgh_bits: MACH_MSG_TYPE_COPY_SEND, msgh_size: Self::HEADER_SIZE, msgh_remote_port: remote_port, msgh_local_port: 0, msgh_voucher_port: 0, msgh_id: MACH_NOTIFY_DATA_AVAILABLE_ID }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoDataQueueError { ZeroCapacity, CapacityOverflow, EntryTooLarge { size: usize, capacity: usize }, QueueFull }

struct DataQueueInner {
    buf: Vec<u8>,
    capacity: usize,
    head: usize,
    tail: usize,
    used_bytes: usize,
    pending_entries: usize,
    notify_port: Option<u32>,
    notifications: VecDeque<MachNotifyMsgHeader>,
    total_notifications_sent: u64,
}

/// Bounded circular `IODataQueue` ring with Mach data-available notifications.
pub struct IoDataQueue { inner: IrqRwLock<DataQueueInner> }

impl IoDataQueue {
    pub fn with_capacity(size: u32) -> Result<Self, IoDataQueueError> {
        let capacity = size as usize;
        if capacity <= DATA_QUEUE_ENTRY_HEADER_SIZE { return Err(IoDataQueueError::ZeroCapacity); }
        Ok(Self { inner: IrqRwLock::new(DataQueueInner {
            buf: alloc::vec![0u8; capacity], capacity, head: 0, tail: 0, used_bytes: 0,
            pending_entries: 0, notify_port: None, notifications: VecDeque::new(), total_notifications_sent: 0,
        }) })
    }

    pub fn with_entries(num_entries: u32, entry_size: u32) -> Result<Self, IoDataQueueError> {
        let per_entry = (entry_size as usize).checked_add(DATA_QUEUE_ENTRY_HEADER_SIZE).ok_or(IoDataQueueError::CapacityOverflow)?;
        let total = (num_entries as usize).checked_mul(per_entry).ok_or(IoDataQueueError::CapacityOverflow)?;
        Self::with_capacity(u32::try_from(total).map_err(|_| IoDataQueueError::CapacityOverflow)?)
    }

    pub fn set_notification_port(&self, port: u32) {
        self.inner.write().notify_port = if port == 0 { None } else { Some(port) };
    }

    fn write_ring(inner: &mut DataQueueInner, bytes: &[u8]) {
        for &b in bytes {
            let idx = inner.tail;
            inner.buf[idx] = b;
            inner.tail = (idx + 1) % inner.capacity;
        }
        inner.used_bytes += bytes.len();
    }

    fn read_ring(inner: &mut DataQueueInner, out: &mut [u8]) {
        for slot in out.iter_mut() {
            let idx = inner.head;
            *slot = inner.buf[idx];
            inner.head = (idx + 1) % inner.capacity;
        }
        inner.used_bytes -= out.len();
    }

    /// Enqueues a variable-sized entry; emits a Mach notification if queue was empty.
    pub fn enqueue(&self, data: &[u8]) -> Result<Option<MachNotifyMsgHeader>, IoDataQueueError> {
        let mut g = self.inner.write();
        let entry_len = data.len().checked_add(DATA_QUEUE_ENTRY_HEADER_SIZE).ok_or(IoDataQueueError::CapacityOverflow)?;
        if entry_len > g.capacity { return Err(IoDataQueueError::EntryTooLarge { size: entry_len, capacity: g.capacity }); }
        if g.capacity - g.used_bytes < entry_len { return Err(IoDataQueueError::QueueFull); }
        let was_empty = g.pending_entries == 0;
        Self::write_ring(&mut g, &(data.len() as u32).to_le_bytes());
        Self::write_ring(&mut g, data);
        g.pending_entries += 1;
        if was_empty {
            if let Some(port) = g.notify_port {
                let msg = MachNotifyMsgHeader::build_data_available(port);
                g.notifications.push_back(msg);
                g.total_notifications_sent = g.total_notifications_sent.wrapping_add(1);
                return Ok(Some(msg));
            }
        }
        Ok(None)
    }

    pub fn dequeue(&self) -> Option<Vec<u8>> {
        let mut g = self.inner.write();
        if g.pending_entries == 0 { return None; }
        let mut len_buf = [0u8; DATA_QUEUE_ENTRY_HEADER_SIZE];
        Self::read_ring(&mut g, &mut len_buf);
        let mut out = alloc::vec![0u8; u32::from_le_bytes(len_buf) as usize];
        Self::read_ring(&mut g, &mut out);
        g.pending_entries -= 1;
        Some(out)
    }

    pub fn pending_count(&self) -> usize { self.inner.read().pending_entries }
    pub fn used_bytes(&self) -> usize { self.inner.read().used_bytes }
    pub fn capacity(&self) -> usize { self.inner.read().capacity }
    pub fn drain_notifications(&self) -> Vec<MachNotifyMsgHeader> { self.inner.write().notifications.drain(..).collect() }
    pub fn total_notifications_sent(&self) -> u64 { self.inner.read().total_notifications_sent }
}

// ============================================================================
// 3. iokit/IOKit/IOInterrupts.h — interrupt types & provider/index resolver
// ============================================================================

pub const K_IO_INTERRUPT_TYPE_EDGE: u32 = 0;
pub const K_IO_INTERRUPT_TYPE_LEVEL: u32 = 1;
pub const K_IO_INTERRUPT_TYPE_FAST: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoInterruptType { Edge, Level, Fast }

impl IoInterruptType {
    pub fn as_raw(self) -> u32 { match self { Self::Edge => K_IO_INTERRUPT_TYPE_EDGE, Self::Level => K_IO_INTERRUPT_TYPE_LEVEL, Self::Fast => K_IO_INTERRUPT_TYPE_FAST } }
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw { K_IO_INTERRUPT_TYPE_EDGE => Some(Self::Edge), K_IO_INTERRUPT_TYPE_LEVEL => Some(Self::Level), K_IO_INTERRUPT_TYPE_FAST => Some(Self::Fast), _ => None }
    }
}

/// Safe representation of `struct IOInterruptSource`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoInterruptSource { pub controller: String, pub vector_data: Vec<u8>, pub source_index: u32, pub interrupt_type: IoInterruptType }

/// Provider/index tuple resolver for `IOInterruptSource`.
pub struct IoInterruptSourceResolver { sources: IrqRwLock<BTreeMap<(String, u32), IoInterruptSource>> }

impl Default for IoInterruptSourceResolver { fn default() -> Self { Self::new() } }

impl IoInterruptSourceResolver {
    pub fn new() -> Self { Self { sources: IrqRwLock::new(BTreeMap::new()) } }
    pub fn register(&self, provider: &str, index: u32, source: IoInterruptSource) { self.sources.write().insert((provider.to_string(), index), source); }
    pub fn resolve(&self, provider: &str, index: u32) -> Option<IoInterruptSource> { self.sources.read().get(&(provider.to_string(), index)).cloned() }
    pub fn remove(&self, provider: &str, index: u32) -> Option<IoInterruptSource> { self.sources.write().remove(&(provider.to_string(), index)) }
    pub fn count_for_provider(&self, provider: &str) -> usize { self.sources.read().keys().filter(|(p, _)| p == provider).count() }
}

// ============================================================================
// 4. iokit/IOKit/IOKitKeysPrivate.h — private keys & DriverKit policy
// ============================================================================

pub const K_IO_CONSOLE_LOCKED_KEY: &str = "IOConsoleLocked";
pub const K_IO_CONSOLE_USERS_KEY: &str = "IOConsoleUsers";
pub const K_IO_MAXIMUM_MAPPED_IO_BYTE_COUNT_KEY: &str = "IOMaximumMappedIOByteCount";
pub const K_IO_CLIENT_PRIVILEGE_CONSOLE_USER: &str = "console";
pub const K_IO_CLIENT_PRIVILEGE_SECURE_CONSOLE_PROCESS: &str = "secureprocess";
pub const K_IO_CLIENT_PRIVILEGE_CONSOLE_SESSION: &str = "consolesession";
pub const K_IO_NVRAM_FORCE_SYNC_NOW_PROPERTY_KEY: &str = "IONVRAM-FORCESYNCNOW-PROPERTY";
pub const K_IO_KIT_SYSTEM_GUID: &str = "40A0DDD2-77F8-4392-B4A3-1E7304206516";
pub const K_IO_NVRAM_SYSTEM_INTERNAL_ALLOW_KEY: &str = "com.apple.private.iokit.system-nvram-internal-allow";
pub const K_IO_NVRAM_SYSTEM_HIDDEN_ALLOW_KEY: &str = "com.apple.private.iokit.system-nvram-hidden-allow";

pub const K_IO_PLATFORM_SLEEP_ACTION_KEY: &str = "IOPlatformSleepAction";
pub const K_IO_PLATFORM_WAKE_ACTION_KEY: &str = "IOPlatformWakeAction";
pub const K_IO_PLATFORM_QUIESCE_ACTION_KEY: &str = "IOPlatformQuiesceAction";
pub const K_IO_PLATFORM_ACTIVE_ACTION_KEY: &str = "IOPlatformActiveAction";
pub const K_IO_PLATFORM_HALT_RESTART_ACTION_KEY: &str = "IOPlatformHaltRestartAction";
pub const K_IO_PLATFORM_PANIC_ACTION_KEY: &str = "IOPlatformPanicAction";

pub const K_IO_DIRECTION_PREPARE_NO_ZERO_FILL: u32 = 0x0000_0010;
pub const K_IO_SERVICE_TERMINATE_NEED_WILL_TERMINATE: u32 = 0x0000_0100;
pub const K_IO_CLASS_NAME_OVERRIDE_KEY: &str = "IOClassNameOverride";
pub const K_IO_CLASS_NAME_OVERRIDE_NONE: u32 = 0x0000_0001;
pub const K_IO_WAIT_QUIET_PANIC_ON_FAILURE: u32 = 0x0000_0001;

pub const K_IO_WAIT_QUIET_PANICS_ENTITLEMENT: &str = "com.apple.private.security.waitquiet-panics";
pub const K_IO_SYSTEM_STATE_ENTITLEMENT: &str = "com.apple.private.iokit.systemstate";
pub const K_IO_MAP_SHARED_MEMORY_WRITABLE_ENTITLEMENT: &str = "com.apple.private.iokit.sharedmemory.writable";
pub const K_IO_DRIVERKIT_ALLOWS_PUBLISH_ENTITLEMENTS_KEY: &str = "com.apple.private.driverkit.allows-publish";
pub const K_IO_DRIVERKIT_PUBLISH_ENTITLEMENTS_KEY: &str = "IODriverKitPublishEntitlementsKey";
pub const K_IO_USER_CLIENT_ENTITLEMENTS_KEY: &str = "IOUserClientEntitlements";
pub const K_IO_SERVICE_DEXT_ENTITLEMENTS_KEY: &str = "IOServiceDEXTEntitlements";
pub const K_IO_DRIVERKIT_ENTITLEMENT_KEY: &str = "com.apple.developer.driverkit";
pub const K_IO_DRIVERKIT_USER_CLIENT_ENTITLEMENTS_KEY: &str = "com.apple.developer.driverkit.userclient-access";
pub const K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY: &str = "com.apple.developer.driverkit.allow-any-userclient-access";
pub const K_IO_DRIVERKIT_ADMINISTRATOR_KEY: &str = "com.apple.developer.driverkit.administrator";
pub const K_IO_MATCH_ALL_DRIVERKIT_KEY: &str = "IOMatchAllDriverKit";
pub const K_IO_EXCLAVE_ASSIGNED_KEY: &str = "exclave-assigned";
pub const K_IO_EXCLAVE_PROXY_KEY: &str = "IOExclaveProxy";
pub const K_IO_UNIFORM_TYPE_IDENTIFIERS_KEY: &str = "UniformTypeIdentifiers";

pub const IO_NVRAM_SYSTEM_VARIABLE_LIST: &[&str] = &[
    "allow-root-hash-mismatch", "auto-boot", "auto-boot-halt-stage", "base-system-path",
    "boot-args", "boot-command", "boot-image", "bootdelay", "com.apple.System.boot-nonce",
    "darkboot", "emu", "one-time-boot-command", "policy-nonce-digests", "prevent-restores",
    "prev-lang:kbd", "root-live-fs", "sep-debug-args", "StartupMute", "SystemAudioVolume",
    "SystemAudioVolumeExtension", "SystemAudioVolumeSaved",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntitlementDecision { Allow(&'static str), Deny(&'static str) }

/// Evaluates DriverKit & `IOUserClient` entitlement policies from `IOKitKeysPrivate.h`.
pub fn evaluate_driverkit_user_client_policy(
    client_entitlements: &BTreeSet<String>,
    required_service_entitlements: &[&str],
    requests_writable_shared_mem: bool,
    is_driverkit_service: bool,
) -> EntitlementDecision {
    if requests_writable_shared_mem && !client_entitlements.contains(K_IO_MAP_SHARED_MEMORY_WRITABLE_ENTITLEMENT) {
        return EntitlementDecision::Deny(K_IO_MAP_SHARED_MEMORY_WRITABLE_ENTITLEMENT);
    }
    if client_entitlements.contains(K_IO_DRIVERKIT_ADMINISTRATOR_KEY) {
        return EntitlementDecision::Allow(K_IO_DRIVERKIT_ADMINISTRATOR_KEY);
    }
    if is_driverkit_service && client_entitlements.contains(K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY) {
        return EntitlementDecision::Allow(K_IO_DRIVERKIT_ALLOW_ANY_USERCLIENT_KEY);
    }
    if required_service_entitlements.is_empty() { return EntitlementDecision::Allow("no-required-entitlement"); }
    for req in required_service_entitlements {
        if client_entitlements.contains(*req) { return EntitlementDecision::Allow(K_IO_USER_CLIENT_ENTITLEMENTS_KEY); }
    }
    EntitlementDecision::Deny(K_IO_USER_CLIENT_ENTITLEMENTS_KEY)
}

/// Checks whether a publisher dext may expose a service to a subscribing dext.
pub fn evaluate_driverkit_publish_policy(
    publisher_entitlements: &BTreeSet<String>,
    subscriber_entitlements: &BTreeSet<String>,
    required_publish_entitlements: &[&str],
) -> EntitlementDecision {
    if !publisher_entitlements.contains(K_IO_DRIVERKIT_ALLOWS_PUBLISH_ENTITLEMENTS_KEY) {
        return EntitlementDecision::Deny(K_IO_DRIVERKIT_ALLOWS_PUBLISH_ENTITLEMENTS_KEY);
    }
    for req in required_publish_entitlements {
        if subscriber_entitlements.contains(*req) { return EntitlementDecision::Allow(K_IO_DRIVERKIT_PUBLISH_ENTITLEMENTS_KEY); }
    }
    EntitlementDecision::Deny(K_IO_DRIVERKIT_PUBLISH_ENTITLEMENTS_KEY)
}

// ============================================================================
// 5. IOSharedLock.h, IOSyncer.h & IOTimeStamp.h
// ============================================================================

/// Atomic spin/try-lock matching `IOSharedLock.h` (`ev_try_lock` / `ev_unlock`).
pub struct IoSharedLock { locked: AtomicBool }

impl Default for IoSharedLock { fn default() -> Self { Self::new() } }

impl IoSharedLock {
    pub const fn new() -> Self { Self { locked: AtomicBool::new(false) } }
    pub fn ev_try_lock(&self) -> bool { self.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() }
    pub fn ev_unlock(&self) { self.locked.store(false, Ordering::Release); }
    pub fn is_locked(&self) -> bool { self.locked.load(Ordering::Acquire) }
}

const SYNCER_PENDING: u8 = 0;
const SYNCER_SIGNALED: u8 = 1;

/// One-shot completion latch matching `IOSyncer.h`.
pub struct IoSyncer { state: AtomicU8, result: AtomicI32, retain_count: AtomicU32 }

impl IoSyncer {
    pub const fn create(two_retains: bool) -> Self {
        Self { state: AtomicU8::new(SYNCER_PENDING), result: AtomicI32::new(0), retain_count: AtomicU32::new(if two_retains { 2 } else { 1 }) }
    }

    pub fn reinit(&self) {
        self.result.store(0, Ordering::Release);
        self.state.store(SYNCER_PENDING, Ordering::Release);
    }

    pub fn signal(&self, res: i32, auto_release: bool) -> bool {
        let won = self.state.compare_exchange(SYNCER_PENDING, SYNCER_SIGNALED, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if won { self.result.store(res, Ordering::Release); }
        if auto_release { let _ = self.release_one(); }
        won
    }

    pub fn wait(&self, auto_release: bool) -> Option<i32> {
        if self.state.load(Ordering::Acquire) == SYNCER_SIGNALED {
            let res = self.result.load(Ordering::Acquire);
            if auto_release { let _ = self.release_one(); }
            Some(res)
        } else { None }
    }

    pub fn retain_count(&self) -> u32 { self.retain_count.load(Ordering::Acquire) }

    fn release_one(&self) -> u32 {
        let prev = self.retain_count.load(Ordering::Acquire);
        if prev == 0 { return 0; }
        let next = prev - 1;
        let _ = self.retain_count.compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire);
        next
    }
}

// IOTimeStamp.h / sys/kdebug.h trace code constants and encoders.
pub const DBG_IOKIT: u8 = 5;
pub const DBG_FUNC_NONE: u32 = 0;
pub const DBG_FUNC_START: u32 = 1;
pub const DBG_FUNC_END: u32 = 2;

pub const DBG_IOINTC: u8 = 0;
pub const DBG_IOWORKLOOP: u8 = 1;
pub const DBG_IOINTES: u8 = 2;
pub const DBG_IOCLKES: u8 = 3;
pub const DBG_IOCMDQ: u8 = 4;
pub const DBG_IOMCURS: u8 = 5;
pub const DBG_IOMDESC: u8 = 6;
pub const DBG_IOPOWER: u8 = 7;
pub const DBG_IOSERVICE: u8 = 8;
pub const DBG_IOREGISTRY: u8 = 9;
pub const DBG_IOSTORAGE: u8 = 32;
pub const DBG_IONETWORK: u8 = 33;
pub const DBG_IOHID: u8 = 35;
pub const DBG_IOAUDIO: u8 = 36;
pub const DBG_IOGRAPHICS: u8 = 50;
pub const DBG_IOMDPA: u8 = 65;

#[inline]
pub const fn kdbg_eventid(class: u8, subclass: u8, code: u16) -> u32 {
    ((class as u32) << 24) | ((subclass as u32) << 16) | (((code as u32) & 0x3fff) << 2)
}

#[inline] pub const fn iodbg_storage(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOSTORAGE, code) }
#[inline] pub const fn iodbg_network(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IONETWORK, code) }
#[inline] pub const fn iodbg_graphics(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOGRAPHICS, code) }
#[inline] pub const fn iodbg_hid(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOHID, code) }
#[inline] pub const fn iodbg_audio(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOAUDIO, code) }
#[inline] pub const fn iodbg_power(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOPOWER, code) }
#[inline] pub const fn iodbg_intc(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOINTC, code) }
#[inline] pub const fn iodbg_workloop(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOWORKLOOP, code) }
#[inline] pub const fn iodbg_cmdq(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOCMDQ, code) }
#[inline] pub const fn iodbg_mdesc(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOMDESC, code) }
#[inline] pub const fn iodbg_ioservice(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOSERVICE, code) }
#[inline] pub const fn iodbg_ioregistry(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOREGISTRY, code) }
#[inline] pub const fn iodbg_iomdpa(code: u16) -> u32 { kdbg_eventid(DBG_IOKIT, DBG_IOMDPA, code) }
#[inline] pub const fn io_timestamp_start(csc: u32) -> u32 { csc | DBG_FUNC_START }
#[inline] pub const fn io_timestamp_end(csc: u32) -> u32 { csc | DBG_FUNC_END }
#[inline] pub const fn io_timestamp_none(csc: u32) -> u32 { csc | DBG_FUNC_NONE }
#[inline] pub const fn kdbg_extract_class(debugid: u32) -> u8 { ((debugid >> 24) & 0xff) as u8 }
#[inline] pub const fn kdbg_extract_subclass(debugid: u32) -> u8 { ((debugid >> 16) & 0xff) as u8 }
#[inline] pub const fn kdbg_extract_code(debugid: u32) -> u16 { ((debugid >> 2) & 0x3fff) as u16 }
#[inline] pub const fn kdbg_extract_func(debugid: u32) -> u32 { debugid & 0x3 }
