#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `IOCatalogue`, `IONotifier`,
//! `IOServiceStateNotificationEventSource`, `OSMessageNotification`,
//! and `IOPlatformActions` parity module.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// 1. IOCatalogue (iokit/IOKit/IOCatalogue.h)
// ============================================================================

pub const K_IO_MODULE_IDENTIFIER_KEY: &str = "CFBundleIdentifier";
pub const K_IO_MODULE_IDENTIFIER_KERNEL_KEY: &str = "CFBundleIdentifierKernel";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverPersonality {
    pub id: u64,
    pub module_id: String,
    pub provider_class: String,
    pub class_name: String,
    pub probe_score: i32,
    pub properties: BTreeMap<String, String>,
}

impl DriverPersonality {
    pub fn matches_dict(&self, matching: &BTreeMap<String, String>) -> bool {
        for (k, v) in matching {
            let actual = match k.as_str() {
                "IOProviderClass" => Some(self.provider_class.as_str()),
                "IOClass" => Some(self.class_name.as_str()),
                K_IO_MODULE_IDENTIFIER_KEY | K_IO_MODULE_IDENTIFIER_KERNEL_KEY => {
                    Some(self.module_id.as_str())
                }
                _ => self.properties.get(k).map(String::as_str),
            };
            if actual != Some(v.as_str()) {
                return false;
            }
        }
        true
    }
}

struct IoCatalogueState {
    generation: i32,
    next_id: u64,
    personalities: Vec<DriverPersonality>,
    unloaded_modules: BTreeSet<String>,
}

/// `IrqRwLock`-backed in-kernel driver personality database (`IOCatalogue`).
pub struct IoCatalogue {
    state: IrqRwLock<IoCatalogueState>,
}

impl Default for IoCatalogue {
    fn default() -> Self { Self::new() }
}

impl IoCatalogue {
    pub fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoCatalogueState {
                generation: 0,
                next_id: 1,
                personalities: Vec::new(),
                unloaded_modules: BTreeSet::new(),
            }),
        }
    }

    pub fn generation_count(&self) -> i32 { self.state.read().generation }
    pub fn personality_count(&self) -> usize { self.state.read().personalities.len() }

    pub fn add_drivers(&self, mut items: Vec<DriverPersonality>, do_nub_matching: bool) -> usize {
        let mut st = self.state.write();
        let added = items.len();
        for mut p in items.drain(..) {
            if p.id == 0 {
                p.id = st.next_id;
                st.next_id += 1;
            } else if p.id >= st.next_id {
                st.next_id = p.id + 1;
            }
            st.unloaded_modules.remove(&p.module_id);
            st.personalities.push(p);
        }
        if added > 0 && do_nub_matching {
            st.generation = st.generation.wrapping_add(1);
        }
        added
    }

    pub fn remove_drivers(
        &self,
        matching: &BTreeMap<String, String>,
        do_nub_matching: bool,
    ) -> usize {
        let mut st = self.state.write();
        let before = st.personalities.len();
        st.personalities.retain(|p| !p.matches_dict(matching));
        let removed = before - st.personalities.len();
        if removed > 0 && do_nub_matching {
            st.generation = st.generation.wrapping_add(1);
        }
        removed
    }

    /// Returns matching driver personalities ranked by descending `IOProbeScore`
    /// along with the current catalogue generation count.
    pub fn find_drivers(&self, matching: &BTreeMap<String, String>) -> (Vec<DriverPersonality>, i32) {
        let st = self.state.read();
        let mut matches: Vec<DriverPersonality> = st
            .personalities
            .iter()
            .filter(|p| p.matches_dict(matching))
            .cloned()
            .collect();
        matches.sort_by(|a, b| b.probe_score.cmp(&a.probe_score).then_with(|| a.id.cmp(&b.id)));
        (matches, st.generation)
    }

    pub fn start_matching(&self, identifier: &str) -> i32 {
        let mut st = self.state.write();
        if st.personalities.iter().any(|p| p.module_id == identifier) {
            st.generation = st.generation.wrapping_add(1);
        }
        st.generation
    }

    pub fn terminate_drivers_for_module(&self, module_name: &str, unload: bool) -> usize {
        let mut st = self.state.write();
        let before = st.personalities.len();
        st.personalities.retain(|p| p.module_id != module_name);
        let removed = before - st.personalities.len();
        if unload {
            st.unloaded_modules.insert(module_name.to_string());
        }
        if removed > 0 {
            st.generation = st.generation.wrapping_add(1);
        }
        removed
    }

    pub fn is_module_unloaded(&self, module_name: &str) -> bool {
        self.state.read().unloaded_modules.contains(module_name)
    }

    pub fn reset(&self) {
        let mut st = self.state.write();
        st.personalities.clear();
        st.unloaded_modules.clear();
        st.generation = st.generation.wrapping_add(1);
    }
}

// ============================================================================
// 2. IONotifier (iokit/IOKit/IONotifier.h)
// ============================================================================

pub const K_IO_PUBLISH_NOTIFICATION: &str = "IOPublish";
pub const K_IO_FIRST_PUBLISH_NOTIFICATION: &str = "IOFirstPublish";
pub const K_IO_MATCHING_NOTIFICATION: &str = "IOMatched";
pub const K_IO_FIRST_MATCH_NOTIFICATION: &str = "IOFirstMatch";
pub const K_IO_TERMINATED_NOTIFICATION: &str = "IOTerminated";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotificationKind {
    Publish,
    FirstPublish,
    Matching,
    FirstMatch,
    Terminated,
}

impl NotificationKind {
    pub fn symbol_name(self) -> &'static str {
        match self {
            Self::Publish => K_IO_PUBLISH_NOTIFICATION,
            Self::FirstPublish => K_IO_FIRST_PUBLISH_NOTIFICATION,
            Self::Matching => K_IO_MATCHING_NOTIFICATION,
            Self::FirstMatch => K_IO_FIRST_MATCH_NOTIFICATION,
            Self::Terminated => K_IO_TERMINATED_NOTIFICATION,
        }
    }

    fn is_once_per_service(self) -> bool {
        matches!(self, Self::FirstPublish | Self::FirstMatch)
    }
}

struct NotifierEntry {
    id: u64,
    kind: NotificationKind,
    provider_class: String,
    priority: i32,
    enabled: bool,
    seen_services: BTreeSet<u64>,
}

struct IoNotifierState {
    next_id: u64,
    entries: BTreeMap<u64, NotifierEntry>,
}

/// `IrqRwLock`-backed `IONotifier` subscription table.
pub struct IoNotifierTable {
    state: IrqRwLock<IoNotifierState>,
}

impl Default for IoNotifierTable {
    fn default() -> Self { Self::new() }
}

impl IoNotifierTable {
    pub fn new() -> Self {
        Self { state: IrqRwLock::new(IoNotifierState { next_id: 1, entries: BTreeMap::new() }) }
    }

    pub fn add_matching_notification(
        &self,
        kind: NotificationKind,
        provider_class: &str,
        priority: i32,
    ) -> u64 {
        let mut st = self.state.write();
        let id = st.next_id;
        st.next_id += 1;
        st.entries.insert(
            id,
            NotifierEntry {
                id,
                kind,
                provider_class: provider_class.to_string(),
                priority,
                enabled: true,
                seen_services: BTreeSet::new(),
            },
        );
        id
    }

    pub fn disable(&self, id: u64) -> Option<bool> {
        let mut st = self.state.write();
        let entry = st.entries.get_mut(&id)?;
        let prev = entry.enabled;
        entry.enabled = false;
        Some(prev)
    }

    pub fn enable(&self, id: u64, was: bool) -> bool {
        let mut st = self.state.write();
        if let Some(entry) = st.entries.get_mut(&id) {
            entry.enabled = was;
            true
        } else {
            false
        }
    }

    pub fn remove(&self, id: u64) -> bool {
        self.state.write().entries.remove(&id).is_some()
    }

    pub fn dispatch(&self, kind: NotificationKind, service_id: u64, provider_class: &str) -> Vec<u64> {
        let mut st = self.state.write();
        let mut matched: Vec<(i32, u64)> = Vec::new();
        for entry in st.entries.values_mut() {
            if !entry.enabled || entry.kind != kind || entry.provider_class != provider_class {
                continue;
            }
            if kind.is_once_per_service() && !entry.seen_services.insert(service_id) {
                continue;
            }
            matched.push((entry.priority, entry.id));
        }
        matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        matched.into_iter().map(|(_, id)| id).collect()
    }
}

// ============================================================================
// 3. IOServiceStateNotificationEventSource
//    (iokit/IOKit/IOServiceStateNotificationEventSource.h)
// ============================================================================

struct ServiceStateNotifyState {
    enabled: bool,
    armed: bool,
    pending_mask: u64,
    coalesced_events: u64,
}

pub struct IoServiceStateNotificationEventSource {
    interest_mask: u64,
    state: IrqRwLock<ServiceStateNotifyState>,
}

impl IoServiceStateNotificationEventSource {
    pub fn new(interest_mask: u64, enabled: bool) -> Self {
        Self {
            interest_mask,
            state: IrqRwLock::new(ServiceStateNotifyState {
                enabled,
                armed: false,
                pending_mask: 0,
                coalesced_events: 0,
            }),
        }
    }

    pub fn enable(&self) {
        self.state.write().enabled = true;
    }

    pub fn disable(&self) {
        self.state.write().enabled = false;
    }

    pub fn signal_state_change(&self, changed_bits: u64) -> bool {
        let relevant = changed_bits & self.interest_mask;
        if relevant == 0 {
            return false;
        }
        let mut st = self.state.write();
        if st.pending_mask != 0 {
            st.coalesced_events += 1;
        }
        st.pending_mask |= relevant;
        st.armed = true;
        st.enabled
    }

    pub fn check_for_work(&self) -> Option<u64> {
        let mut st = self.state.write();
        if !st.enabled || !st.armed {
            return None;
        }
        let mask = st.pending_mask;
        st.pending_mask = 0;
        st.armed = false;
        Some(mask)
    }

    pub fn coalesced_events(&self) -> u64 {
        self.state.read().coalesced_events
    }
}

// ============================================================================
// 4. OSMessageNotification (iokit/IOKit/OSMessageNotification.h)
// ============================================================================

pub const K_FIRST_IOKIT_NOTIFICATION_TYPE: u32 = 100;
pub const K_IO_SERVICE_PUBLISH_NOTIFICATION_TYPE: u32 = 100;
pub const K_IO_SERVICE_MATCHED_NOTIFICATION_TYPE: u32 = 101;
pub const K_IO_SERVICE_TERMINATED_NOTIFICATION_TYPE: u32 = 102;
pub const K_IO_ASYNC_COMPLETION_NOTIFICATION_TYPE: u32 = 150;
pub const K_IO_SERVICE_MESSAGE_NOTIFICATION_TYPE: u32 = 160;
pub const K_LAST_IOKIT_NOTIFICATION_TYPE: u32 = 199;

pub const K_IOKIT_NOTIFICATION_TYPE_MASK: u32 = 0x0000_0FFF;
pub const K_IOKIT_NOTIFICATION_TYPE_SIZE_ADJ_SHIFT: u32 = 30;
pub const K_IOKIT_NOTIFICATION_MSG_SIZE_MASK: u32 = 3;

pub const K_OS_NOTIFICATION_MESSAGE_ID: u32 = 53;
pub const K_OS_ASYNC_COMPLETE_MESSAGE_ID: u32 = 57;
pub const K_MAX_ASYNC_ARGS: usize = 16;

pub const K_OS_ASYNC_REF64_COUNT: usize = 8;
pub const K_OS_ASYNC_REF64_SIZE: usize = 64;
pub const K_OS_NOTIFICATION_HEADER64_SIZE: usize = 4 + 4 + K_OS_ASYNC_REF64_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationCodecError {
    BufferTooShort,
    LengthMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OsAsyncReference64 {
    pub refs: [u64; K_OS_ASYNC_REF64_COUNT],
}

impl OsAsyncReference64 {
    pub fn encode_le(&self) -> [u8; K_OS_ASYNC_REF64_SIZE] {
        let mut out = [0u8; K_OS_ASYNC_REF64_SIZE];
        for (i, val) in self.refs.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    pub fn decode_le(bytes: &[u8]) -> Result<Self, NotificationCodecError> {
        if bytes.len() < K_OS_ASYNC_REF64_SIZE {
            return Err(NotificationCodecError::BufferTooShort);
        }
        let mut refs = [0u64; K_OS_ASYNC_REF64_COUNT];
        for (i, slot) in refs.iter_mut().enumerate() {
            let chunk: [u8; 8] = bytes[i * 8..(i + 1) * 8]
                .try_into()
                .map_err(|_| NotificationCodecError::BufferTooShort)?;
            *slot = u64::from_le_bytes(chunk);
        }
        Ok(Self { refs })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsNotificationHeader64 {
    pub size: u32,
    pub notify_type: u32,
    pub reference: OsAsyncReference64,
    pub content: Vec<u8>,
}

impl OsNotificationHeader64 {
    pub fn encode_le(&self) -> Result<Vec<u8>, NotificationCodecError> {
        if self.size as usize != self.content.len() {
            return Err(NotificationCodecError::LengthMismatch);
        }
        let mut buf = Vec::with_capacity(K_OS_NOTIFICATION_HEADER64_SIZE + self.content.len());
        buf.extend_from_slice(&self.size.to_le_bytes());
        buf.extend_from_slice(&self.notify_type.to_le_bytes());
        buf.extend_from_slice(&self.reference.encode_le());
        buf.extend_from_slice(&self.content);
        Ok(buf)
    }

    pub fn decode_le(bytes: &[u8]) -> Result<Self, NotificationCodecError> {
        if bytes.len() < K_OS_NOTIFICATION_HEADER64_SIZE {
            return Err(NotificationCodecError::BufferTooShort);
        }
        let size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let notify_type = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let reference = OsAsyncReference64::decode_le(&bytes[8..72])?;
        let end = K_OS_NOTIFICATION_HEADER64_SIZE
            .checked_add(size as usize)
            .ok_or(NotificationCodecError::BufferTooShort)?;
        if bytes.len() < end {
            return Err(NotificationCodecError::BufferTooShort);
        }
        Ok(Self {
            size,
            notify_type,
            reference,
            content: bytes[K_OS_NOTIFICATION_HEADER64_SIZE..end].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoServiceInterestContent64 {
    pub message_type: u32,
    pub message_arguments: Vec<u64>,
}

impl IoServiceInterestContent64 {
    pub fn encode_le(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + self.message_arguments.len() * 8);
        buf.extend_from_slice(&self.message_type.to_le_bytes());
        for arg in &self.message_arguments {
            buf.extend_from_slice(&arg.to_le_bytes());
        }
        buf
    }

    pub fn decode_le(bytes: &[u8]) -> Result<Self, NotificationCodecError> {
        if bytes.len() < 4 {
            return Err(NotificationCodecError::BufferTooShort);
        }
        let rem = bytes.len() - 4;
        if rem % 8 != 0 {
            return Err(NotificationCodecError::LengthMismatch);
        }
        let message_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut args = Vec::with_capacity(rem / 8);
        let mut off = 4;
        while off < bytes.len() {
            let chunk: [u8; 8] = bytes[off..off + 8]
                .try_into()
                .map_err(|_| NotificationCodecError::BufferTooShort)?;
            args.push(u64::from_le_bytes(chunk));
            off += 8;
        }
        Ok(Self {
            message_type,
            message_arguments: args,
        })
    }
}

// ============================================================================
// 5. IOPlatformActions (iokit/IOKit/IOPlatformActions.h & IOPlatformExpert.h)
// ============================================================================

pub const K_IO_PLATFORM_SLEEP_ACTION_KEY: &str = "IOPlatformSleepAction";
pub const K_IO_PLATFORM_WAKE_ACTION_KEY: &str = "IOPlatformWakeAction";
pub const K_IO_PLATFORM_QUIESCE_ACTION_KEY: &str = "IOPlatformQuiesceAction";
pub const K_IO_PLATFORM_ACTIVE_ACTION_KEY: &str = "IOPlatformActiveAction";
pub const K_IO_PLATFORM_HALT_RESTART_ACTION_KEY: &str = "IOPlatformHaltRestartAction";
pub const K_IO_PLATFORM_PANIC_ACTION_KEY: &str = "IOPlatformPanicAction";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlatformActionKind {
    Sleep,
    Wake,
    Quiesce,
    Active,
    HaltRestart,
    Panic,
}

impl PlatformActionKind {
    pub fn key_name(self) -> &'static str {
        match self {
            Self::Sleep => K_IO_PLATFORM_SLEEP_ACTION_KEY,
            Self::Wake => K_IO_PLATFORM_WAKE_ACTION_KEY,
            Self::Quiesce => K_IO_PLATFORM_QUIESCE_ACTION_KEY,
            Self::Active => K_IO_PLATFORM_ACTIVE_ACTION_KEY,
            Self::HaltRestart => K_IO_PLATFORM_HALT_RESTART_ACTION_KEY,
            Self::Panic => K_IO_PLATFORM_PANIC_ACTION_KEY,
        }
    }

    pub fn is_reverse_priority(self) -> bool {
        matches!(self, Self::Wake | Self::Active)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformActionEntry {
    pub kind: PlatformActionKind,
    pub name: String,
    pub priority: i32,
    pub callback_id: u64,
}

/// `IrqRwLock`-backed priority-ordered platform callout queue.
pub struct IoPlatformActionQueue {
    entries: IrqRwLock<Vec<PlatformActionEntry>>,
}

impl Default for IoPlatformActionQueue {
    fn default() -> Self { Self::new() }
}

impl IoPlatformActionQueue {
    pub fn new() -> Self { Self { entries: IrqRwLock::new(Vec::new()) } }

    pub fn register(&self, kind: PlatformActionKind, name: &str, priority: i32, callback_id: u64) {
        self.entries.write().push(PlatformActionEntry { kind, name: name.to_string(), priority, callback_id });
    }

    /// Ascending priority for Sleep/Quiesce/HaltRestart/Panic;
    /// descending (reverse) priority for Wake/Active.
    pub fn order_for(&self, kind: PlatformActionKind) -> Vec<PlatformActionEntry> {
        let mut list: Vec<PlatformActionEntry> =
            self.entries.read().iter().filter(|e| e.kind == kind).cloned().collect();
        if kind.is_reverse_priority() {
            list.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| b.callback_id.cmp(&a.callback_id)));
        } else {
            list.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.callback_id.cmp(&b.callback_id)));
        }
        list
    }
}
