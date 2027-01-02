#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `iokit/IOKit/{IORPC,IOUserServer,IOWorkLoop,
//! IOCommandGate,IOEventSource,IOTimerEventSource,IOInterruptEventSource}.h`
//! parity: DriverKit `IORPC` wire codec, `IOUserServer` object-ID table, and
//! `IrqRwLock`-backed workloop / command-gate / timer / interrupt event sources.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// IORPC.h: Versions, Message Flags & Wire Codec
// ============================================================================

pub const K_IO_RPC_VERSION_190615: i32 = 0x4DA2_B68C;
pub const K_IO_RPC_VERSION_190615_REPLY: i32 = 0x4DA2_B68D;
pub const K_IO_RPC_VERSION_190501: i32 = 0xFE31_6A7Au32 as i32;
pub const K_IO_RPC_VERSION_190501_REPLY: i32 = 0xFE31_6A7Bu32 as i32;
pub const K_IO_RPC_VERSION_CURRENT: i32 = K_IO_RPC_VERSION_190615;
pub const K_IO_RPC_VERSION_CURRENT_REPLY: i32 = K_IO_RPC_VERSION_190615_REPLY;

pub const K_IO_RPC_MESSAGE_REMOTE: u64 = 0x0000_0001;
pub const K_IO_RPC_MESSAGE_LOCAL_HOST: u64 = 0x0000_0002;
pub const K_IO_RPC_MESSAGE_KERNEL: u64 = 0x0000_0004;
pub const K_IO_RPC_MESSAGE_ONEWAY: u64 = 0x0000_0008;
pub const K_IO_RPC_MESSAGE_OBJECT_REFS: u64 = 0x0000_0010;
pub const K_IO_RPC_MESSAGE_ONQUEUE: u64 = 0x0000_0020;
pub const K_IO_RPC_MESSAGE_ERROR: u64 = 0x0000_0040;
pub const K_IO_RPC_MESSAGE_SIMPLE_REPLY: u64 = 0x0000_0080;
pub const K_IO_RPC_MESSAGE_ID_KERNEL: u64 = 1u64 << 63;

pub const K_IO_RPC_MESSAGE_HEADER_SIZE: usize = 24;
pub const K_IO_RPC_MACH_PREFIX_SIZE: usize = 28; // mach_msg_header_t(24) + mach_msg_body_t(4)
pub const K_IO_RPC_MAX_OBJECT_REFS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoRpcError {
    BufferTooShort,
    InvalidVersion(i32),
    TooManyObjectRefs(u64),
    ObjectRefsOverflow,
    PayloadLengthMismatch,
}

/// Wire representation of `struct IORPCMessage` + trailing `OSObjectRef objects[]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoRpcMessage {
    pub msgid: u64,
    pub flags: u64,
    pub objects: Vec<u64>,
    pub payload: Vec<u8>,
}

impl IoRpcMessage {
    pub fn is_kernel(&self) -> bool {
        (self.flags & K_IO_RPC_MESSAGE_KERNEL) != 0 || (self.msgid & K_IO_RPC_MESSAGE_ID_KERNEL) != 0
    }

    pub fn is_oneway(&self) -> bool { (self.flags & K_IO_RPC_MESSAGE_ONEWAY) != 0 }
    pub fn is_error(&self) -> bool { (self.flags & K_IO_RPC_MESSAGE_ERROR) != 0 }

    pub fn encode(&self) -> Result<Vec<u8>, IoRpcError> {
        let count = self.objects.len();
        if count > K_IO_RPC_MAX_OBJECT_REFS {
            return Err(IoRpcError::TooManyObjectRefs(count as u64));
        }
        let mut out = Vec::with_capacity(K_IO_RPC_MESSAGE_HEADER_SIZE + count * 8 + self.payload.len());
        out.extend_from_slice(&self.msgid.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(count as u64).to_le_bytes());
        for &obj in &self.objects {
            out.extend_from_slice(&obj.to_le_bytes());
        }
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IoRpcError> {
        if bytes.len() < K_IO_RPC_MESSAGE_HEADER_SIZE {
            return Err(IoRpcError::BufferTooShort);
        }
        let msgid = read_u64_le(bytes, 0);
        let flags = read_u64_le(bytes, 8);
        let obj_count = read_u64_le(bytes, 16);
        if obj_count > K_IO_RPC_MAX_OBJECT_REFS as u64 {
            return Err(IoRpcError::TooManyObjectRefs(obj_count));
        }
        let obj_bytes = (obj_count as usize)
            .checked_mul(8)
            .ok_or(IoRpcError::ObjectRefsOverflow)?;
        let header_end = K_IO_RPC_MESSAGE_HEADER_SIZE
            .checked_add(obj_bytes)
            .ok_or(IoRpcError::ObjectRefsOverflow)?;
        if bytes.len() < header_end {
            return Err(IoRpcError::BufferTooShort);
        }
        let mut objects = Vec::with_capacity(obj_count as usize);
        for i in 0..(obj_count as usize) {
            objects.push(read_u64_le(bytes, K_IO_RPC_MESSAGE_HEADER_SIZE + i * 8));
        }
        let payload = bytes[header_end..].to_vec();
        Ok(Self { msgid, flags, objects, payload })
    }
}

/// Framed Mach header + `IORPCMessage` envelope matching `IORPCMessageMach`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoRpcMessageMach {
    pub msgh_bits: u32,
    pub msgh_remote_port: u32,
    pub msgh_local_port: u32,
    pub msgh_voucher_port: u32,
    pub msgh_id: i32,
    pub descriptor_count: u32,
    pub message: IoRpcMessage,
}

impl IoRpcMessageMach {
    pub fn encode(&self) -> Result<Vec<u8>, IoRpcError> {
        let body = self.message.encode()?;
        let total_size = K_IO_RPC_MACH_PREFIX_SIZE
            .checked_add(body.len())
            .ok_or(IoRpcError::PayloadLengthMismatch)?;
        let mut out = Vec::with_capacity(total_size);
        out.extend_from_slice(&self.msgh_bits.to_le_bytes());
        out.extend_from_slice(&(total_size as u32).to_le_bytes());
        out.extend_from_slice(&self.msgh_remote_port.to_le_bytes());
        out.extend_from_slice(&self.msgh_local_port.to_le_bytes());
        out.extend_from_slice(&self.msgh_voucher_port.to_le_bytes());
        out.extend_from_slice(&self.msgh_id.to_le_bytes());
        out.extend_from_slice(&self.descriptor_count.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IoRpcError> {
        if bytes.len() < K_IO_RPC_MACH_PREFIX_SIZE + K_IO_RPC_MESSAGE_HEADER_SIZE {
            return Err(IoRpcError::BufferTooShort);
        }
        let msgh_bits = read_u32_le(bytes, 0);
        let msgh_size = read_u32_le(bytes, 4) as usize;
        if msgh_size != bytes.len() {
            return Err(IoRpcError::PayloadLengthMismatch);
        }
        let msgh_remote_port = read_u32_le(bytes, 8);
        let msgh_local_port = read_u32_le(bytes, 12);
        let msgh_voucher_port = read_u32_le(bytes, 16);
        let msgh_id = read_u32_le(bytes, 20) as i32;
        if msgh_id != K_IO_RPC_VERSION_190615 && msgh_id != K_IO_RPC_VERSION_190615_REPLY {
            return Err(IoRpcError::InvalidVersion(msgh_id));
        }
        let descriptor_count = read_u32_le(bytes, 24);
        let message = IoRpcMessage::decode(&bytes[K_IO_RPC_MACH_PREFIX_SIZE..])?;
        Ok(Self {
            msgh_bits,
            msgh_remote_port,
            msgh_local_port,
            msgh_voucher_port,
            msgh_id,
            descriptor_count,
            message,
        })
    }
}

#[inline]
fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

// ============================================================================
// IOUserServer.h: DriverKit uext Server Checkin & Object-ID Table
// ============================================================================

pub const K_IO_USER_SERVER_CLASS_KEY: &str = "IOUserServer";
pub const K_IO_USER_SERVER_NAME_KEY: &str = "IOUserServerName";
pub const K_IO_USER_SERVER_TAG_KEY: &str = "IOUserServerTag";
pub const K_IO_USER_SERVER_CDHASH_KEY: &str = "IOUserServerCDHash";
pub const K_IO_KIT_USER_SERVER_CLIENT_TYPE: u32 = 0x9900_0003;
pub const K_IO_USER_SERVER_METHOD_REGISTER_CLASS: u32 = 0x0001_000;
pub const K_IO_USER_SERVER_METHOD_START: u32 = 0x0001_001;
pub const K_IO_USER_SERVER_METHOD_REGISTER: u32 = 0x0001_002;
pub const OS_OBJECT_INSTANTIATE_ID: u64 = 0x0000_0001_0000_0001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserServerObjectEntry {
    pub object_id: u64,
    pub class_name: String,
    pub server_tag: u64,
    pub started: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserServerError {
    NotCheckedIn,
    UnknownObject(u64),
    AlreadyRegistered(u64),
}

/// Pure-Rust DriverKit `IOUserServer` checkin & `OSObjectRef` dispatch registry.
pub struct IoUserServer {
    name: String,
    server_tag: u64,
    checked_in: AtomicBool,
    next_obj_id: AtomicU64,
    objects: IrqRwLock<BTreeMap<u64, UserServerObjectEntry>>,
}

impl IoUserServer {
    pub fn new(name: &str, server_tag: u64) -> Self {
        Self {
            name: name.to_string(),
            server_tag,
            checked_in: AtomicBool::new(false),
            next_obj_id: AtomicU64::new(1),
            objects: IrqRwLock::new(BTreeMap::new()),
        }
    }

    pub fn name(&self) -> &str { &self.name }
    pub fn server_tag(&self) -> u64 { self.server_tag }
    pub fn is_checked_in(&self) -> bool { self.checked_in.load(Ordering::Acquire) }
    pub fn checkin(&self) { self.checked_in.store(true, Ordering::Release); }

    pub fn instantiate_object(&self, class_name: &str) -> Result<u64, UserServerError> {
        if !self.is_checked_in() {
            return Err(UserServerError::NotCheckedIn);
        }
        let id = self.next_obj_id.fetch_add(1, Ordering::Relaxed);
        self.objects.write().insert(
            id,
            UserServerObjectEntry {
                object_id: id,
                class_name: class_name.to_string(),
                server_tag: self.server_tag,
                started: false,
            },
        );
        Ok(id)
    }

    pub fn start_object(&self, object_id: u64) -> Result<(), UserServerError> {
        let mut map = self.objects.write();
        let entry = map.get_mut(&object_id).ok_or(UserServerError::UnknownObject(object_id))?;
        entry.started = true;
        Ok(())
    }

    pub fn lookup(&self, object_id: u64) -> Option<UserServerObjectEntry> {
        self.objects.read().get(&object_id).cloned()
    }

    pub fn dispatch_rpc(&self, rpc: &IoRpcMessage) -> Result<UserServerObjectEntry, UserServerError> {
        if !self.is_checked_in() {
            return Err(UserServerError::NotCheckedIn);
        }
        let Some(&target_id) = rpc.objects.first() else {
            return Err(UserServerError::UnknownObject(0));
        };
        self.lookup(target_id).ok_or(UserServerError::UnknownObject(target_id))
    }
}

// ============================================================================
// IOWorkLoop / IOCommandGate / IOTimerEventSource / IOInterruptEventSource
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkLoopError {
    Disabled,
    GateBusy,
    AlreadyAttached,
}

/// Abstract `IOEventSource` checked by [`IoWorkLoop::run_event_sources`].
pub trait EventSourceOps: Send + Sync {
    fn is_enabled(&self) -> bool;
    fn check_for_work(&self, now_ns: u64) -> bool;
}

/// `IOCommandGate`: enable/disable gated closure runner serialized via `IrqRwLock`.
pub struct IoCommandGate {
    enabled: AtomicBool,
    action_count: AtomicU64,
    gate_lock: IrqRwLock<()>,
}

impl Default for IoCommandGate {
    fn default() -> Self { Self::new() }
}

impl IoCommandGate {
    pub fn new() -> Self {
        Self { enabled: AtomicBool::new(true), action_count: AtomicU64::new(0), gate_lock: IrqRwLock::new(()) }
    }

    pub fn set_enabled(&self, on: bool) { self.enabled.store(on, Ordering::Release); }
    pub fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }
    pub fn action_count(&self) -> u64 { self.action_count.load(Ordering::Relaxed) }

    pub fn run_action<R, F: FnOnce() -> R>(&self, f: F) -> Result<R, WorkLoopError> {
        if !self.is_enabled() {
            return Err(WorkLoopError::Disabled);
        }
        let _guard = self.gate_lock.write();
        if !self.is_enabled() {
            return Err(WorkLoopError::Disabled);
        }
        self.action_count.fetch_add(1, Ordering::Relaxed);
        Ok(f())
    }
}

/// `IOTimerEventSource` deadline state machine (arm / cancel / fire-expired).
pub const K_IO_TIMER_OPTIONS_PRIORITY_MASK: u32 = 0x0000_00FF;
pub const K_IO_TIMER_OPTIONS_PRIORITY_WORK_LOOP: u32 = 0x0000_00FF;
pub const K_IO_TIMER_OPTIONS_ALLOW_REENTER: u32 = 0x0000_0100;
pub const K_IO_TIME_OPTIONS_WITH_LEEWAY: u32 = 0x0000_0020;
pub const K_IO_TIME_OPTIONS_CONTINUOUS: u32 = 0x0000_0100;

pub struct IoTimerEventSource {
    enabled: AtomicBool,
    deadline_ns: IrqRwLock<Option<u64>>,
    fire_count: AtomicU64,
}

impl Default for IoTimerEventSource {
    fn default() -> Self { Self::new() }
}

impl IoTimerEventSource {
    pub fn new() -> Self {
        Self { enabled: AtomicBool::new(true), deadline_ns: IrqRwLock::new(None), fire_count: AtomicU64::new(0) }
    }

    pub fn set_enabled(&self, on: bool) { self.enabled.store(on, Ordering::Release); }
    pub fn arm_at(&self, deadline_ns: u64) { *self.deadline_ns.write() = Some(deadline_ns); }
    pub fn cancel(&self) { *self.deadline_ns.write() = None; }
    pub fn pending_deadline(&self) -> Option<u64> { *self.deadline_ns.read() }
    pub fn fire_count(&self) -> u64 { self.fire_count.load(Ordering::Relaxed) }
}

impl EventSourceOps for IoTimerEventSource {
    fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }

    fn check_for_work(&self, now_ns: u64) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let mut dl = self.deadline_ns.write();
        if let Some(target) = *dl {
            if now_ns >= target {
                *dl = None;
                self.fire_count.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }
}

/// `IOInterruptEventSource`: coalescing producer/consumer interrupt source.
/// Starts disabled per XNU specification.
pub struct IoInterruptEventSource {
    enabled: AtomicBool,
    producer_count: AtomicU32,
    consumer_count: AtomicU32,
    filter_count: AtomicU64,
    delivered_count: AtomicU64,
}

impl Default for IoInterruptEventSource {
    fn default() -> Self { Self::new() }
}

impl IoInterruptEventSource {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            producer_count: AtomicU32::new(0),
            consumer_count: AtomicU32::new(0),
            filter_count: AtomicU64::new(0),
            delivered_count: AtomicU64::new(0),
        }
    }

    pub fn enable(&self) { self.enabled.store(true, Ordering::Release); }
    pub fn disable(&self) { self.enabled.store(false, Ordering::Release); }

    pub fn signal_interrupt(&self, filtered: bool) {
        if filtered {
            self.filter_count.fetch_add(1, Ordering::Relaxed);
        }
        self.producer_count.fetch_add(1, Ordering::Release);
    }

    pub fn pending_count(&self) -> u32 {
        self.producer_count.load(Ordering::Acquire).wrapping_sub(self.consumer_count.load(Ordering::Relaxed))
    }

    pub fn filter_count(&self) -> u64 { self.filter_count.load(Ordering::Relaxed) }
    pub fn delivered_count(&self) -> u64 { self.delivered_count.load(Ordering::Relaxed) }

    pub fn drain_coalesced(&self) -> u32 {
        if !self.is_enabled() {
            return 0;
        }
        let prod = self.producer_count.load(Ordering::Acquire);
        let cons = self.consumer_count.load(Ordering::Relaxed);
        let delta = prod.wrapping_sub(cons);
        if delta > 0 {
            self.consumer_count.store(prod, Ordering::Release);
            self.delivered_count.fetch_add(delta as u64, Ordering::Relaxed);
        }
        delta
    }
}

impl EventSourceOps for IoInterruptEventSource {
    fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }
    fn check_for_work(&self, _now_ns: u64) -> bool { self.drain_coalesced() > 0 }
}

/// `IOWorkLoop`: `IrqRwLock`-guarded event-source chain runner.
pub struct IoWorkLoop {
    sources: IrqRwLock<Vec<Arc<dyn EventSourceOps>>>,
}

impl Default for IoWorkLoop {
    fn default() -> Self { Self::new() }
}

impl IoWorkLoop {
    pub fn new() -> Self { Self { sources: IrqRwLock::new(Vec::new()) } }

    pub fn add_event_source(&self, src: Arc<dyn EventSourceOps>) {
        self.sources.write().push(src);
    }

    pub fn source_count(&self) -> usize { self.sources.read().len() }

    /// Polls every attached enabled event source once and returns how many performed work.
    pub fn run_event_sources(&self, now_ns: u64) -> usize {
        let snapshot: Vec<Arc<dyn EventSourceOps>> = self.sources.read().clone();
        let mut fired = 0usize;
        for src in snapshot {
            if src.check_for_work(now_ns) {
                fired += 1;
            }
        }
        fired
    }
}
