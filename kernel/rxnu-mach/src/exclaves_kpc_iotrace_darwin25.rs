#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `exclaves_{boot,memory,resource,shared_memory,storage,upcalls}.h`,
//! `kpc.h`, `iotrace.h`, and `ext_paniclog.h`.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

// 1. Exclaves (`osfmk/kern/exclaves_*.h`)
pub const EXCLAVES_BOOT_RANK_FIRST: u32 = 0;
pub const EXCLAVES_BOOT_RANK_SECOND: u32 = 1;
pub const EXCLAVES_BOOT_RANK_THIRD: u32 = 2;
pub const EXCLAVES_BOOT_RANK_FOURTH: u32 = 3;
pub const EXCLAVES_BOOT_RANK_ANY: u32 = 0x7fff_ffff;
pub const EXCLAVES_BOOT_RANK_LAST: u32 = 0xffff_ffff;

pub const EXCLAVES_MEMORY_MAX_REQUEST: usize = 64;
pub const EXCLAVES_MEMORY_PAGEKIND_ROOTDOMAIN: u32 = 1;
pub const EXCLAVES_MEMORY_PAGEKIND_CONCLAVE: u32 = 2;
pub const EXCLAVES_MEMORY_PAGE_FLAGS_NONE: u32 = 0;
pub const EXCLAVES_MEMORY_PAGE_FLAGS_MTE_TAGGED: u32 = 1 << 0;

pub const EXCLAVES_DOMAIN_KERNEL: &str = "com.apple.kernel";
pub const EXCLAVES_DOMAIN_DARWIN: &str = "com.apple.darwin";
pub const EXCLAVES_FORWARDING_RESOURCE_ID_BASE: u64 = 1u64 << 48;
pub const EXCLAVES_INVALID_ID: u64 = u64::MAX;
pub const EXCLAVES_RESOURCE_NAME_MAX: usize = 128;
pub const CONCLAVE_SERVICE_MAX: usize = 768;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConclaveState {
    None = 0,
    Attached = 0x1,
    Running = 0x2,
    Stopped = 0x3,
    Suspended = 0x4,
}

pub const CONCLAVE_R_NONE: u32 = 0;
pub const CONCLAVE_R_LAUNCH_REQUESTED: u32 = 0x1;
pub const CONCLAVE_R_SUSPEND_REQUESTED: u32 = 0x2;
pub const CONCLAVE_R_STOP_REQUESTED: u32 = 0x4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExclaveSharedMemSegment {
    pub segment_id: u64,
    pub page_kind: u32,
    pub page_flags: u32,
    pub base_pfn: u64,
    pub page_count: u32,
    pub prot_read: bool,
    pub prot_write: bool,
}

impl ExclaveSharedMemSegment {
    pub const fn is_valid(&self) -> bool {
        self.page_count > 0
            && self.page_count <= EXCLAVES_MEMORY_MAX_REQUEST as u32
            && (self.page_kind == EXCLAVES_MEMORY_PAGEKIND_ROOTDOMAIN
                || self.page_kind == EXCLAVES_MEMORY_PAGEKIND_CONCLAVE)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclaveResourceEntry {
    pub id: u64,
    pub domain: String,
    pub name: String,
}

#[derive(Debug, Default)]
pub struct ExclavesController {
    boot_rank: u32,
    conclave_state: Option<ConclaveState>,
    next_resource_id: u64,
    resources: BTreeMap<(String, String), u64>,
    segments: BTreeMap<u64, ExclaveSharedMemSegment>,
    upcalls: BTreeMap<String, u32>,
}

impl ExclavesController {
    pub fn new() -> Self {
        Self {
            boot_rank: EXCLAVES_BOOT_RANK_FIRST,
            conclave_state: Some(ConclaveState::None),
            next_resource_id: 1,
            resources: BTreeMap::new(),
            segments: BTreeMap::new(),
            upcalls: BTreeMap::new(),
        }
    }

    pub const fn boot_rank(&self) -> u32 { self.boot_rank }

    pub fn advance_boot_rank(&mut self, next_rank: u32) -> bool {
        if next_rank < self.boot_rank {
            return false;
        }
        self.boot_rank = next_rank;
        true
    }

    pub fn conclave_state(&self) -> ConclaveState {
        self.conclave_state.unwrap_or(ConclaveState::None)
    }

    pub fn transition_conclave(&mut self, next: ConclaveState) -> bool {
        let cur = self.conclave_state();
        let ok = matches!(
            (cur, next),
            (ConclaveState::None, ConclaveState::Attached)
                | (ConclaveState::Attached, ConclaveState::Running)
                | (ConclaveState::Running, ConclaveState::Suspended)
                | (ConclaveState::Suspended, ConclaveState::Running)
                | (ConclaveState::Running, ConclaveState::Stopped)
                | (ConclaveState::Suspended, ConclaveState::Stopped)
        );
        if ok {
            self.conclave_state = Some(next);
        }
        ok
    }

    pub fn register_resource(&mut self, domain: &str, name: &str) -> u64 {
        let bounded: String = name.chars().take(EXCLAVES_RESOURCE_NAME_MAX).collect();
        let key = (String::from(domain), bounded);
        if let Some(&id) = self.resources.get(&key) {
            return id;
        }
        let id = self.next_resource_id;
        self.next_resource_id = self.next_resource_id.wrapping_add(1);
        self.resources.insert(key, id);
        id
    }

    pub fn lookup_resource(&self, domain: &str, name: &str) -> u64 {
        let key = (String::from(domain), String::from(name));
        self.resources.get(&key).copied().unwrap_or(EXCLAVES_INVALID_ID)
    }

    pub fn map_shared_segment(&mut self, seg: ExclaveSharedMemSegment) -> bool {
        if !seg.is_valid() {
            return false;
        }
        self.segments.insert(seg.segment_id, seg);
        true
    }

    pub fn unmap_shared_segment(&mut self, segment_id: u64) -> Option<ExclaveSharedMemSegment> {
        self.segments.remove(&segment_id)
    }

    pub fn register_upcall(&mut self, name: &str) {
        self.upcalls.entry(String::from(name)).or_insert(0);
    }

    pub fn invoke_upcall(&mut self, name: &str) -> bool {
        let Some(cnt) = self.upcalls.get_mut(name) else { return false; };
        *cnt = cnt.saturating_add(1);
        true
    }

    pub fn upcall_count(&self, name: &str) -> Option<u32> {
        self.upcalls.get(name).copied()
    }
}

// 2. Kernel Performance Counters (`osfmk/kern/kpc.h`)
pub const KPC_CLASS_FIXED: u32 = 0;
pub const KPC_CLASS_CONFIGURABLE: u32 = 1;
pub const KPC_CLASS_POWER: u32 = 2;
pub const KPC_CLASS_RAWPMU: u32 = 3;

pub const KPC_CLASS_FIXED_MASK: u32 = 1u32 << KPC_CLASS_FIXED;
pub const KPC_CLASS_CONFIGURABLE_MASK: u32 = 1u32 << KPC_CLASS_CONFIGURABLE;
pub const KPC_CLASS_POWER_MASK: u32 = 1u32 << KPC_CLASS_POWER;
pub const KPC_CLASS_RAWPMU_MASK: u32 = 1u32 << KPC_CLASS_RAWPMU;
pub const KPC_ALL_CLASSES: u32 =
    KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK | KPC_CLASS_POWER_MASK | KPC_CLASS_RAWPMU_MASK;
pub const KPC_ALL_CPUS: u32 = 1u32 << 31;
pub const KPC_MAX_COUNTERS: usize = 8;

pub const KPC_PMU_ERROR: u32 = 0;
pub const KPC_PMU_INTEL_V3: u32 = 1;
pub const KPC_PMU_ARM_APPLE: u32 = 2;
pub const KPC_PMU_INTEL_V2: u32 = 3;
pub const KPC_PMU_ARM_V2: u32 = 4;

/// Shadow snapshot and period-reload multiplexor for KPC counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KpcShadowState {
    pub counting_mask: u32,
    pub counters: [u64; KPC_MAX_COUNTERS],
    pub periods: [u64; KPC_MAX_COUNTERS],
    pub reloads: [u64; KPC_MAX_COUNTERS],
}

impl Default for KpcShadowState {
    fn default() -> Self {
        Self::new()
    }
}

impl KpcShadowState {
    pub const fn new() -> Self {
        Self {
            counting_mask: 0,
            counters: [0; KPC_MAX_COUNTERS],
            periods: [0; KPC_MAX_COUNTERS],
            reloads: [0; KPC_MAX_COUNTERS],
        }
    }

    pub fn set_counting(&mut self, class_mask: u32) -> bool {
        if (class_mask & !KPC_ALL_CLASSES) != 0 {
            return false;
        }
        self.counting_mask = class_mask;
        true
    }

    pub fn set_period(&mut self, idx: usize, period: u64) -> bool {
        if idx >= KPC_MAX_COUNTERS {
            return false;
        }
        self.periods[idx] = period;
        true
    }

    /// Accumulates `delta` into counter `idx`; returns `true` if a period reload fired.
    pub fn record_delta(&mut self, idx: usize, delta: u64) -> bool {
        if idx >= KPC_MAX_COUNTERS || self.counting_mask == 0 {
            return false;
        }
        self.counters[idx] = self.counters[idx].saturating_add(delta);
        let period = self.periods[idx];
        if period > 0 && self.counters[idx] >= period {
            self.counters[idx] %= period;
            self.reloads[idx] = self.reloads[idx].saturating_add(1);
            return true;
        }
        false
    }
}

// 3. IOTrace Ring (`osfmk/kern/iotrace.h`)
pub const MAX_IOTRACE_BTFRAMES: usize = 16;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoTraceType {
    PhysRead = 1,
    PhysWrite = 2,
    IoRead = 3,
    IoWrite = 4,
    PortIoRead = 5,
    PortIoWrite = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoTraceEntry {
    pub iotype: IoTraceType,
    pub size: u32,
    pub vaddr: u64,
    pub paddr: u64,
    pub val: u64,
    pub start_time_abs: u64,
    pub duration: u64,
}

#[derive(Debug)]
pub struct IoTraceRing {
    enabled: bool,
    capacity: usize,
    entries: Vec<Option<IoTraceEntry>>,
    next: usize,
    count: usize,
}

impl IoTraceRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            enabled: true,
            capacity: cap,
            entries: vec![None; cap],
            next: 0,
            count: 0,
        }
    }

    pub fn disable(&mut self) { self.enabled = false; }
    pub const fn is_enabled(&self) -> bool { self.enabled }
    pub const fn len(&self) -> usize { self.count }
    pub const fn is_empty(&self) -> bool { self.count == 0 }

    pub fn record(&mut self, entry: IoTraceEntry) -> bool {
        if !self.enabled {
            return false;
        }
        self.entries[self.next] = Some(entry);
        self.next = (self.next + 1) % self.capacity;
        if self.count < self.capacity {
            self.count += 1;
        }
        true
    }

    /// Chronological view of retained entries (oldest first).
    pub fn iter_entries(&self) -> Vec<IoTraceEntry> {
        let mut out = Vec::with_capacity(self.count);
        let start = if self.count < self.capacity { 0 } else { self.next };
        for i in 0..self.count {
            if let Some(e) = self.entries[(start + i) % self.capacity] {
                out.push(e);
            }
        }
        out
    }
}

// 4. Extensible Paniclog (`osfmk/kern/ext_paniclog.h`)
pub const EXT_PANICLOG_ENABLE: u32 = 1;
pub const EXT_PANICLOG_VERSION: u32 = 2;
pub const MAX_DATA_ID_SIZE: usize = 32;
pub const MAX_EXT_PANICLOG_SIZE: usize = 32 * 1024;
pub const MAX_EXT_PANICLOG_LOGS: usize = 100;
pub const PANIC_WITH_DATA_MAX_LEN: usize = 2048;

pub const EXT_PANICLOG_FLAGS_NONE: u32 = 0x0;
pub const EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY: u32 = 0x1;

pub const EXT_PANICLOG_OPTIONS_NONE: u32 = 0x0;
pub const EXT_PANICLOG_OPTIONS_WITH_BUFFER: u32 = 0x1;
pub const EXT_PANICLOG_OPTIONS_ADD_SEPARATE_KEY: u32 = 0x2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtPaniclogHandle {
    pub uuid: [u8; 16],
    pub data_id: String,
    pub max_len: usize,
    pub data: Vec<u8>,
    pub options: u32,
    pub flags: u32,
    pub active: bool,
}

impl ExtPaniclogHandle {
    pub fn new(uuid: [u8; 16], data_id: &str, max_len: usize, options: u32) -> Self {
        let bounded: String = data_id.chars().take(MAX_DATA_ID_SIZE).collect();
        let flags = if (options & EXT_PANICLOG_OPTIONS_ADD_SEPARATE_KEY) != 0 {
            EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY
        } else {
            EXT_PANICLOG_FLAGS_NONE
        };
        Self {
            uuid,
            data_id: bounded,
            max_len: max_len.min(MAX_EXT_PANICLOG_SIZE),
            data: Vec::new(),
            options,
            flags,
            active: true,
        }
    }

    pub fn write(&mut self, bytes: &[u8]) -> usize {
        if !self.active {
            return 0;
        }
        let n = bytes.len().min(self.max_len);
        self.data.clear();
        self.data.extend_from_slice(&bytes[..n]);
        n
    }

    /// Encodes `[uuid(16) | used_len_le(4) | flags_le(4) | payload]` wire frame.
    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.data.len());
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

#[derive(Debug, Default)]
pub struct ExtPaniclogRegistry {
    handles: BTreeMap<[u8; 16], ExtPaniclogHandle>,
}

impl ExtPaniclogRegistry {
    pub fn new() -> Self { Self::default() }

    pub fn register(&mut self, handle: ExtPaniclogHandle) -> bool {
        if self.handles.len() >= MAX_EXT_PANICLOG_LOGS && !self.handles.contains_key(&handle.uuid) {
            return false;
        }
        self.handles.insert(handle.uuid, handle);
        true
    }

    pub fn get(&self, uuid: &[u8; 16]) -> Option<&ExtPaniclogHandle> {
        self.handles.get(uuid)
    }

    pub fn get_mut(&mut self, uuid: &[u8; 16]) -> Option<&mut ExtPaniclogHandle> {
        self.handles.get_mut(uuid)
    }

    pub fn len(&self) -> usize { self.handles.len() }
    pub fn is_empty(&self) -> bool { self.handles.is_empty() }
}
