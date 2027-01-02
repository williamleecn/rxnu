#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/sys/kern_memorystatus_notify.h` & `bsd/sys/kern_memorystatus.h`
//! - `bsd/sys/memory_maintenance.h`
//! - `bsd/sys/mman_private.h` & `bsd/sys/mman.h`
//! - `bsd/sys/proc_uuid_policy.h`
//! - `bsd/sys/resource_private.h` & `bsd/sys/resource.h`
//! - `bsd/sys/trust_caches.h` & `bsd/sys/trusted_execution_monitor.h`

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

// 1. Memorystatus Pressure Notification (`kern_memorystatus_notify.h`, `event.h`)
pub const NOTE_VM_PRESSURE: u32 = 0x8000_0000;
pub const NOTE_VM_PRESSURE_TERMINATE: u32 = 0x4000_0000;
pub const NOTE_VM_PRESSURE_SUDDEN_TERMINATE: u32 = 0x2000_0000;

pub const MEMORYSTATUS_NOTE_PRESSURE_NORMAL: u32 = 1 << 0;
pub const MEMORYSTATUS_NOTE_PRESSURE_WARN: u32 = 1 << 1;
pub const MEMORYSTATUS_NOTE_PRESSURE_CRITICAL: u32 = 1 << 2;
pub const MEMORYSTATUS_NOTE_LOW_SWAP: u32 = 1 << 3;
pub const MEMORYSTATUS_NOTE_FREEZE: u32 = 1 << 4;
pub const MEMORYSTATUS_NOTE_JETSAM_SNAPSHOT: u32 = 1 << 5;
pub const MEMORYSTATUS_NOTE_KILL_HIWAT: u32 = 1 << 6;
pub const MEMORYSTATUS_NOTE_KILL_AGGRESSIVE: u32 = 1 << 7;

pub const MEMORYSTATUS_CMD_GET_PRIORITY_LIST: u32 = 1;
pub const MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES: u32 = 2;
pub const MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT: u32 = 3;
pub const MEMORYSTATUS_CMD_GET_PRESSURE_STATUS: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VmPressureLevel {
    Normal = 0,
    Warning = 1,
    Critical = 2,
}

impl VmPressureLevel {
    pub const fn to_note_mask(self) -> u32 {
        match self {
            Self::Normal => MEMORYSTATUS_NOTE_PRESSURE_NORMAL,
            Self::Warning => MEMORYSTATUS_NOTE_PRESSURE_WARN,
            Self::Critical => MEMORYSTATUS_NOTE_PRESSURE_CRITICAL,
        }
    }
}

/// Edge-triggered coalescer for `memorystatus_broadcast_jetsam_pressure`.
#[derive(Debug)]
pub struct MemorystatusNotifier {
    current_level: VmPressureLevel,
    subscribed_mask: u32,
    pending_events: Vec<(u32, VmPressureLevel)>,
}

impl Default for MemorystatusNotifier {
    fn default() -> Self {
        Self::new(MEMORYSTATUS_NOTE_PRESSURE_NORMAL | MEMORYSTATUS_NOTE_PRESSURE_WARN | MEMORYSTATUS_NOTE_PRESSURE_CRITICAL)
    }
}

impl MemorystatusNotifier {
    pub fn new(subscribed_mask: u32) -> Self {
        Self { current_level: VmPressureLevel::Normal, subscribed_mask, pending_events: Vec::new() }
    }

    pub fn current_level(&self) -> VmPressureLevel { self.current_level }

    /// Emits a notification only on level transition (edge-triggered) when matched by `subscribed_mask`.
    pub fn update_level(&mut self, next: VmPressureLevel) -> Option<u32> {
        if next == self.current_level {
            return None;
        }
        self.current_level = next;
        let note = next.to_note_mask();
        if (self.subscribed_mask & note) != 0 {
            self.pending_events.push((note, next));
            Some(note)
        } else {
            None
        }
    }

    pub fn emit_event(&mut self, note_bit: u32) -> bool {
        if (self.subscribed_mask & note_bit) != 0 {
            self.pending_events.push((note_bit, self.current_level));
            true
        } else {
            false
        }
    }

    pub fn drain_events(&mut self) -> Vec<(u32, VmPressureLevel)> {
        core::mem::take(&mut self.pending_events)
    }
}

// 2. Memory Maintenance & Retired-PFN Quarantine (`memory_maintenance.h`)
pub const MEMORY_MAINTENANCE_DARK_BOOT_UNSET: u32 = 0;
pub const MEMORY_MAINTENANCE_DARK_BOOT_SET: u32 = 1;
pub const MEMORY_MAINTENANCE_DARK_BOOT_SET_PERSISTENT: u32 = 2;
pub const MEMORY_MAINTENANCE_DARK_BOOT_NVRAM_NAME: &str = "darkboot";

#[derive(Debug, Default)]
pub struct MemoryMaintenanceState {
    darkboot_mode: u32,
    nvram_darkboot_persisted: bool,
    retired_pfns: BTreeSet<u64>,
}

impl MemoryMaintenanceState {
    pub fn new() -> Self { Self::default() }

    pub fn set_darkboot(&mut self, mode: u32) -> Result<(), &'static str> {
        match mode {
            MEMORY_MAINTENANCE_DARK_BOOT_UNSET => {
                self.darkboot_mode = mode;
                self.nvram_darkboot_persisted = false;
                Ok(())
            }
            MEMORY_MAINTENANCE_DARK_BOOT_SET => {
                self.darkboot_mode = mode;
                Ok(())
            }
            MEMORY_MAINTENANCE_DARK_BOOT_SET_PERSISTENT => {
                self.darkboot_mode = mode;
                self.nvram_darkboot_persisted = true;
                Ok(())
            }
            _ => Err("invalid darkboot mode"),
        }
    }

    pub fn darkboot_mode(&self) -> u32 { self.darkboot_mode }
    pub fn is_nvram_persisted(&self) -> bool { self.nvram_darkboot_persisted }

    /// Quarantines a physical page frame number (PFN). Returns `true` if newly retired, `false` if duplicate.
    pub fn retire_pfn(&mut self, pfn: u64) -> bool { self.retired_pfns.insert(pfn) }
    pub fn is_pfn_retired(&self, pfn: u64) -> bool { self.retired_pfns.contains(&pfn) }
    pub fn retired_count(&self) -> usize { self.retired_pfns.len() }
}

// 3. Private `mmap` / `madvise` Flags (`mman_private.h`, `mman.h`)
pub const PROT_NONE: u32 = 0x00;
pub const PROT_READ: u32 = 0x01;
pub const PROT_WRITE: u32 = 0x02;
pub const PROT_EXEC: u32 = 0x04;
pub const PROT_VALID_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

pub const MAP_RESILIENT_CODESIGN: u32 = 0x2000;
pub const MAP_RESILIENT_MEDIA: u32 = 0x4000;
pub const MAP_32BIT: u32 = 0x8000;
pub const MAP_TRANSLATED_ALLOW_EXECUTE: u32 = 0x20000;
pub const MAP_UNIX03: u32 = 0x40000;
pub const MAP_TPRO: u32 = 0x80000;
pub const MAP_DARWIN_PRIVATE_VALID_MASK: u32 = MAP_RESILIENT_CODESIGN
    | MAP_RESILIENT_MEDIA
    | MAP_32BIT
    | MAP_TRANSLATED_ALLOW_EXECUTE
    | MAP_UNIX03
    | MAP_TPRO;

pub const MADV_ZERO_WIRED_PAGES: u32 = 6;
pub const MADV_PAGEOUT: u32 = 10;
pub const MADV_ZERO: u32 = 11;

pub const CRYPTID_NO_ENCRYPTION: u32 = 0;
pub const CRYPTID_APP_ENCRYPTION: u32 = 1;
pub const CRYPTID_MODEL_ENCRYPTION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmanError {
    InvalidProtection,
    InvalidFlags,
    ResilientCodesignExecConflict,
    TproExecForbidden,
}

/// Validates Darwin 25 private `mmap` protection and flag combinations.
pub fn validate_private_mmap(prot: u32, flags: u32) -> Result<(), MmanError> {
    if (prot & !PROT_VALID_MASK) != 0 {
        return Err(MmanError::InvalidProtection);
    }
    if (flags & !MAP_DARWIN_PRIVATE_VALID_MASK) != 0 {
        return Err(MmanError::InvalidFlags);
    }
    if (flags & MAP_RESILIENT_CODESIGN) != 0 && (prot & PROT_EXEC) != 0 {
        return Err(MmanError::ResilientCodesignExecConflict);
    }
    if (flags & MAP_TPRO) != 0 && (prot & PROT_EXEC) != 0 {
        return Err(MmanError::TproExecForbidden);
    }
    Ok(())
}

// 4. Process UUID Policy Table (`proc_uuid_policy.h`)
pub const PROC_UUID_POLICY_OPERATION_CLEAR: u32 = 0x0000_0000;
pub const PROC_UUID_POLICY_OPERATION_ADD: u32 = 0x0000_0001;
pub const PROC_UUID_POLICY_OPERATION_REMOVE: u32 = 0x0000_0002;

pub const PROC_UUID_POLICY_FLAGS_NONE: u32 = 0x0000_0000;
pub const PROC_UUID_NO_CELLULAR: u32 = 0x0000_0001;
pub const PROC_UUID_NECP_APP_POLICY: u32 = 0x0000_0002;
pub const PROC_UUID_ALT_DYLD_POLICY: u32 = 0x0000_0004;
pub const PROC_UUID_ALT_ROSETTA_POLICY: u32 = 0x0000_0008;
pub const PROC_UUID_FLOW_DIVERT: u32 = PROC_UUID_NECP_APP_POLICY;
pub const PROC_UUID_POLICY_VALID_FLAGS: u32 =
    PROC_UUID_NO_CELLULAR | PROC_UUID_NECP_APP_POLICY | PROC_UUID_ALT_DYLD_POLICY | PROC_UUID_ALT_ROSETTA_POLICY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UuidPolicyError {
    ZeroUuid,
    NotFound,
    InvalidOperation,
    InvalidFlags,
}

#[derive(Debug, Default)]
pub struct ProcUuidPolicyTable {
    entries: BTreeMap<[u8; 16], u32>,
    gencount: i32,
}

impl ProcUuidPolicyTable {
    pub fn new() -> Self { Self::default() }
    pub fn gencount(&self) -> i32 { self.gencount }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    pub fn lookup(&self, uuid: &[u8; 16]) -> Result<u32, UuidPolicyError> {
        if *uuid == [0u8; 16] {
            return Err(UuidPolicyError::ZeroUuid);
        }
        self.entries.get(uuid).copied().ok_or(UuidPolicyError::NotFound)
    }

    pub fn apply(&mut self, operation: u32, uuid: [u8; 16], flags: u32) -> Result<(), UuidPolicyError> {
        if (flags & !PROC_UUID_POLICY_VALID_FLAGS) != 0 {
            return Err(UuidPolicyError::InvalidFlags);
        }
        match operation {
            PROC_UUID_POLICY_OPERATION_CLEAR => {
                if flags == 0 {
                    self.entries.clear();
                } else {
                    self.entries.retain(|_, v| {
                        *v &= !flags;
                        *v != 0
                    });
                }
                self.gencount = self.gencount.wrapping_add(1);
                Ok(())
            }
            PROC_UUID_POLICY_OPERATION_ADD => {
                if uuid == [0u8; 16] {
                    return Err(UuidPolicyError::ZeroUuid);
                }
                let slot = self.entries.entry(uuid).or_insert(0);
                *slot |= flags;
                if *slot == 0 {
                    self.entries.remove(&uuid);
                }
                self.gencount = self.gencount.wrapping_add(1);
                Ok(())
            }
            PROC_UUID_POLICY_OPERATION_REMOVE => {
                if uuid == [0u8; 16] {
                    return Err(UuidPolicyError::ZeroUuid);
                }
                let slot = self.entries.get_mut(&uuid).ok_or(UuidPolicyError::NotFound)?;
                *slot &= !flags;
                if *slot == 0 {
                    self.entries.remove(&uuid);
                }
                self.gencount = self.gencount.wrapping_add(1);
                Ok(())
            }
            _ => Err(UuidPolicyError::InvalidOperation),
        }
    }
}

// 5. Resource Accounting & I/O Policy (`resource_private.h`, `resource.h`)
pub const RLIMIT_WAKEUPS_MONITOR: u32 = 0x1;
pub const RLIMIT_CPU_USAGE_MONITOR: u32 = 0x2;
pub const RLIMIT_THREAD_CPULIMITS: u32 = 0x3;
pub const RLIMIT_FOOTPRINT_INTERVAL: u32 = 0x4;

pub const IOPOL_TYPE_DISK: u32 = 0;
pub const IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY: u32 = 1;
pub const IOPOL_TYPE_VFS_ATIME_UPDATES: u32 = 2;
pub const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: u32 = 3;
pub const IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME: u32 = 4;
pub const IOPOL_TYPE_VFS_TRIGGER_RESOLVE: u32 = 5;
pub const IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION: u32 = 6;
pub const IOPOL_TYPE_VFS_IGNORE_PERMISSIONS: u32 = 7;
pub const IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE: u32 = 8;
pub const IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES: u32 = 9;
pub const IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY: u32 = 10;
pub const IOPOL_TYPE_VFS_ALTLINK: u32 = 11;
pub const IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE: u32 = 12;
pub const IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS: u32 = 13;
pub const IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS: u32 = 14;

pub const IOPOL_SCOPE_PROCESS: u32 = 0;
pub const IOPOL_SCOPE_THREAD: u32 = 1;
pub const IOPOL_SCOPE_DARWIN_BG: u32 = 2;

pub const IOPOL_CMD_GET: u32 = 0x0000_0001;
pub const IOPOL_CMD_SET: u32 = 0x0000_0002;

pub const fn validate_iopol_scope(scope: u32, iotype: u32) -> bool {
    if iotype > IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS {
        return false;
    }
    match scope {
        IOPOL_SCOPE_PROCESS => true,
        IOPOL_SCOPE_THREAD => iotype == IOPOL_TYPE_DISK || iotype == IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        IOPOL_SCOPE_DARWIN_BG => iotype == IOPOL_TYPE_DISK,
        _ => false,
    }
}

// 6. TrustCache Runtime & TXM Monitor (`trust_caches.h`, `trusted_execution_monitor.h`)
pub const TRUST_CACHE_UUID_SIZE: usize = 16;
pub const TRUST_CACHE_CDHASH_SIZE: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustCacheType {
    Static,
    Engineering,
    Loadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustCacheModule {
    pub uuid: [u8; TRUST_CACHE_UUID_SIZE],
    pub cache_type: TrustCacheType,
    pub tombstoned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxmVerdict {
    AllowPlatformBinary,
    AllowTrustCache,
    AllowJitEntitled,
    DenyUntrusted,
}

#[derive(Debug, Default)]
pub struct TrustCacheTxmRuntime {
    modules: BTreeMap<[u8; TRUST_CACHE_UUID_SIZE], TrustCacheModule>,
    entries: BTreeMap<[u8; TRUST_CACHE_CDHASH_SIZE], [u8; TRUST_CACHE_UUID_SIZE]>,
    locked_regions: BTreeMap<u64, u64>, // start_va -> size
}

impl TrustCacheTxmRuntime {
    pub fn new() -> Self { Self::default() }

    pub fn load_module(
        &mut self,
        uuid: [u8; TRUST_CACHE_UUID_SIZE],
        cache_type: TrustCacheType,
        cdhashes: &[[u8; TRUST_CACHE_CDHASH_SIZE]],
    ) -> bool {
        if self.modules.contains_key(&uuid) {
            return false;
        }
        self.modules.insert(uuid, TrustCacheModule { uuid, cache_type, tombstoned: false });
        for h in cdhashes {
            self.entries.insert(*h, uuid);
        }
        true
    }

    pub fn unload_module(&mut self, uuid: &[u8; TRUST_CACHE_UUID_SIZE]) -> bool {
        match self.modules.get_mut(uuid) {
            Some(m) if m.cache_type == TrustCacheType::Loadable && !m.tombstoned => {
                m.tombstoned = true;
                true
            }
            _ => false,
        }
    }

    pub fn query_cdhash(&self, cdhash: &[u8; TRUST_CACHE_CDHASH_SIZE]) -> Option<TrustCacheType> {
        let uuid = self.entries.get(cdhash)?;
        let module = self.modules.get(uuid)?;
        if module.tombstoned {
            None
        } else {
            Some(module.cache_type)
        }
    }

    pub fn txm_transfer_region(&mut self, addr: u64, size: u64) -> bool {
        if size == 0 || (addr & 0xfff) != 0 || self.locked_regions.contains_key(&addr) {
            return false;
        }
        self.locked_regions.insert(addr, size);
        true
    }

    pub fn txm_reclaim_region(&mut self, addr: u64) -> bool {
        self.locked_regions.remove(&addr).is_some()
    }

    pub fn evaluate_exec(
        &self,
        cdhash: &[u8; TRUST_CACHE_CDHASH_SIZE],
        jit_entitled: bool,
    ) -> TxmVerdict {
        match self.query_cdhash(cdhash) {
            Some(TrustCacheType::Static) => TxmVerdict::AllowPlatformBinary,
            Some(TrustCacheType::Engineering | TrustCacheType::Loadable) => TxmVerdict::AllowTrustCache,
            None if jit_entitled => TxmVerdict::AllowJitEntitled,
            None => TxmVerdict::DenyUntrusted,
        }
    }
}
