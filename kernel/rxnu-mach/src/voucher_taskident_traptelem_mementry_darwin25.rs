#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `ipc_voucher.h`, `exception_policy.h`,
//! `task_ident.h`, `trap_telemetry.h`, `resource_monitors.h`, `vm_memory_entry_xnu.h`.
extern crate alloc;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;
pub use crate::voucher_consts::{
    MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX, MACH_VOUCHER_ATTR_COPY, MACH_VOUCHER_ATTR_KEY_ALL,
    MACH_VOUCHER_ATTR_KEY_ATM, MACH_VOUCHER_ATTR_KEY_BANK, MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
    MACH_VOUCHER_ATTR_KEY_NONE, MACH_VOUCHER_ATTR_KEY_PTHPRIORITY, MACH_VOUCHER_ATTR_KEY_TEST,
    MACH_VOUCHER_ATTR_KEY_USER_DATA, MACH_VOUCHER_ATTR_NOOP, MACH_VOUCHER_ATTR_REDEEM,
    MACH_VOUCHER_ATTR_REMOVE, MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
};
// 1. IPC Voucher Recipe Engine & Content-Addressed Dedup Table (`ipc_voucher.h`)
pub const IV_UNUSED_VALINDEX: u32 = 0;
pub const IV_UNUSED_KEYINDEX: u32 = u32::MAX;
pub const IVACE_REFS_MAX: u32 = (1u32 << 28) - 1;
pub const IVAC_ENTRIES_MIN: usize = 512;
pub const IVAC_ENTRIES_MAX: usize = 524_288;
pub const MACH_VOUCHER_ATTR_KEY_NUM_MODERN: u32 = MACH_VOUCHER_ATTR_KEY_BANK;
pub const MACH_VOUCHER_ATTR_KEY_NUM_DEPRECATED: u32 = MACH_VOUCHER_ATTR_KEY_TEST;
pub const IVAM_FLAGS_NONE: u32 = 0;
pub const IVAM_FLAGS_SUPPORT_SEND_PREPROCESS: u32 = 0x1;
pub const IVAM_FLAGS_SUPPORT_RECEIVE_POSTPROCESS: u32 = 0x2;
pub type IpcVoucherIndex = u32;
pub type IpcVoucherValueHandle = u64;
/// Mirrors `struct ivac_entry_s` reference/lifecycle tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvaceEntry {
    pub value_handle: IpcVoucherValueHandle,
    pub layered: bool,
    pub releasing: bool,
    pub free: bool,
    pub persist: bool,
    pub refs: u32,
    pub made_or_layer: u32,
    pub index: IpcVoucherIndex,
}
impl IvaceEntry {
    pub const fn new(index: IpcVoucherIndex, value_handle: IpcVoucherValueHandle) -> Self {
        Self {
            value_handle,
            layered: false,
            releasing: false,
            free: false,
            persist: false,
            refs: 1,
            made_or_layer: 1,
            index,
        }
    }
}
/// Mirrors `ipc_voucher_attr_recipe_data_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcVoucherAttrRecipeData {
    pub key: u32,
    pub command: u32,
    pub previous_voucher: Option<u32>,
    pub content: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcVoucherRecord {
    pub id: u32,
    pub refs: u32,
    pub attrs: BTreeMap<u32, IpcVoucherValueHandle>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoucherDedupError {
    InvalidKey,
    UnsupportedCommand,
    MissingPreviousVoucher,
    VoucherNotFound,
    ContentTooLarge,
    RefCountOverflow,
}
struct IpcVoucherTableInner {
    next_id: u32,
    by_id: BTreeMap<u32, IpcVoucherRecord>,
    by_content: BTreeMap<Vec<(u32, IpcVoucherValueHandle)>, u32>,
}
/// Content-addressed Mach voucher deduplication table protected by `IrqRwLock`.
pub struct IpcVoucherTable {
    inner: IrqRwLock<IpcVoucherTableInner>,
}
impl Default for IpcVoucherTable {
    fn default() -> Self { Self::new() }
}
impl IpcVoucherTable {
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(IpcVoucherTableInner {
                next_id: 1,
                by_id: BTreeMap::new(),
                by_content: BTreeMap::new(),
            }),
        }
    }
    pub fn fnv1a_handle(key: u32, content: &[u8]) -> IpcVoucherValueHandle {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.to_le_bytes().into_iter().chain(content.iter().copied()) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }
    fn decode_handle(key: u32, content: &[u8]) -> IpcVoucherValueHandle {
        if content.len() == 8 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(content);
            u64::from_le_bytes(buf)
        } else {
            Self::fnv1a_handle(key, content)
        }
    }
    fn is_valid_key(key: u32) -> bool {
        key == MACH_VOUCHER_ATTR_KEY_ALL
            || (key >= MACH_VOUCHER_ATTR_KEY_ATM && key <= MACH_VOUCHER_ATTR_KEY_TEST)
    }
    /// Executes an ordered list of voucher recipes and deduplicates identical attribute maps.
    pub fn execute_recipes(&self, recipes: &[IpcVoucherAttrRecipeData]) -> Result<u32, VoucherDedupError> {
        let mut guard = self.inner.write();
        let mut staged: BTreeMap<u32, IpcVoucherValueHandle> = BTreeMap::new();
        for recipe in recipes {
            if !Self::is_valid_key(recipe.key) { return Err(VoucherDedupError::InvalidKey); }
            if recipe.content.len() > MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX {
                return Err(VoucherDedupError::ContentTooLarge);
            }
            match recipe.command {
                MACH_VOUCHER_ATTR_NOOP => {}
                MACH_VOUCHER_ATTR_COPY => {
                    let prev_id = recipe.previous_voucher.ok_or(VoucherDedupError::MissingPreviousVoucher)?;
                    let prev = guard.by_id.get(&prev_id).ok_or(VoucherDedupError::VoucherNotFound)?;
                    if recipe.key == MACH_VOUCHER_ATTR_KEY_ALL {
                        for (&k, &v) in &prev.attrs { staged.insert(k, v); }
                    } else if let Some(&v) = prev.attrs.get(&recipe.key) {
                        staged.insert(recipe.key, v);
                    }
                }
                MACH_VOUCHER_ATTR_REMOVE => {
                    if recipe.key == MACH_VOUCHER_ATTR_KEY_ALL { staged.clear(); }
                    else { staged.remove(&recipe.key); }
                }
                MACH_VOUCHER_ATTR_SET_VALUE_HANDLE => {
                    if recipe.key == MACH_VOUCHER_ATTR_KEY_ALL { return Err(VoucherDedupError::InvalidKey); }
                    staged.insert(recipe.key, Self::decode_handle(recipe.key, &recipe.content));
                }
                MACH_VOUCHER_ATTR_REDEEM => {
                    let base = if let Some(prev_id) = recipe.previous_voucher {
                        let prev = guard.by_id.get(&prev_id).ok_or(VoucherDedupError::VoucherNotFound)?;
                        if recipe.key == MACH_VOUCHER_ATTR_KEY_ALL {
                            for (&k, &v) in &prev.attrs { staged.insert(k, v); }
                            continue;
                        }
                        prev.attrs.get(&recipe.key).copied()
                    } else {
                        if recipe.key == MACH_VOUCHER_ATTR_KEY_ALL {
                            return Err(VoucherDedupError::MissingPreviousVoucher);
                        }
                        None
                    };
                    let handle = match (base, recipe.content.is_empty()) {
                        (Some(v), true) => v,
                        (Some(v), false) => v.rotate_left(13) ^ Self::fnv1a_handle(recipe.key, &recipe.content),
                        (None, _) => Self::decode_handle(recipe.key, &recipe.content),
                    };
                    staged.insert(recipe.key, handle);
                }
                _ => return Err(VoucherDedupError::UnsupportedCommand),
            }
        }
        let canonical: Vec<(u32, IpcVoucherValueHandle)> = staged.iter().map(|(&k, &v)| (k, v)).collect();
        if let Some(&existing_id) = guard.by_content.get(&canonical) {
            let rec = guard.by_id.get_mut(&existing_id).ok_or(VoucherDedupError::VoucherNotFound)?;
            if rec.refs >= IVACE_REFS_MAX { return Err(VoucherDedupError::RefCountOverflow); }
            rec.refs += 1;
            return Ok(existing_id);
        }
        let id = guard.next_id;
        guard.next_id = guard.next_id.checked_add(1).ok_or(VoucherDedupError::RefCountOverflow)?;
        guard.by_content.insert(canonical, id);
        guard.by_id.insert(id, IpcVoucherRecord { id, refs: 1, attrs: staged });
        Ok(id)
    }
    pub fn lookup(&self, voucher_id: u32) -> Option<IpcVoucherRecord> {
        self.inner.read().by_id.get(&voucher_id).cloned()
    }
    pub fn retain(&self, voucher_id: u32) -> Result<u32, VoucherDedupError> {
        let mut guard = self.inner.write();
        let rec = guard.by_id.get_mut(&voucher_id).ok_or(VoucherDedupError::VoucherNotFound)?;
        if rec.refs >= IVACE_REFS_MAX { return Err(VoucherDedupError::RefCountOverflow); }
        rec.refs += 1;
        Ok(rec.refs)
    }
    pub fn release(&self, voucher_id: u32) -> Option<u32> {
        let mut guard = self.inner.write();
        let remaining = {
            let rec = guard.by_id.get_mut(&voucher_id)?;
            rec.refs = rec.refs.saturating_sub(1);
            rec.refs
        };
        if remaining == 0 {
            if let Some(removed) = guard.by_id.remove(&voucher_id) {
                let canonical: Vec<(u32, IpcVoucherValueHandle)> = removed.attrs.into_iter().collect();
                guard.by_content.remove(&canonical);
            }
        }
        Some(remaining)
    }
    pub fn len(&self) -> usize { self.inner.read().by_id.len() }
    pub fn is_empty(&self) -> bool { self.inner.read().by_id.is_empty() }
}
// 2. Exception Delivery Policy Filter (`osfmk/kern/exception_policy.h`)
pub const SET_EXCEPTION_ENTITLEMENT: &str = "com.apple.private.set-exception-port";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskTrustClass { Platform, HardenedThirdParty, StandardThirdParty, Contained }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionPortTargetKind { KernelCorpse, SystemCrashReporter, TaskOwned, InheritedExternal }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionPolicyInput {
    pub trust_class: TaskTrustClass,
    pub has_set_exception_entitlement: bool,
    pub is_contained: bool,
    pub is_fatal_exception: bool,
    pub target_kind: ExceptionPortTargetKind,
    pub corpse_requested: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionDeliveryDecision {
    Allow,
    AllowCorpseOnly,
    DenyForceCorpse,
    DenyForceFatal,
    DenyRejected,
}
/// Mirrors `ipc_is_valid_exception_port(task, port)` policy gate.
pub const fn ipc_is_valid_exception_port(
    trust_class: TaskTrustClass,
    has_set_exception_entitlement: bool,
    target_kind: ExceptionPortTargetKind,
) -> bool {
    match target_kind {
        ExceptionPortTargetKind::KernelCorpse | ExceptionPortTargetKind::SystemCrashReporter => true,
        ExceptionPortTargetKind::TaskOwned => match trust_class {
            TaskTrustClass::Platform | TaskTrustClass::HardenedThirdParty => has_set_exception_entitlement,
            TaskTrustClass::StandardThirdParty | TaskTrustClass::Contained => true,
        },
        ExceptionPortTargetKind::InheritedExternal => match trust_class {
            TaskTrustClass::Contained => false,
            _ => has_set_exception_entitlement,
        },
    }
}
/// Mirrors `ipc_exception_send_allowed(target_port)` for contained processes.
pub const fn ipc_exception_send_allowed(
    is_contained: bool,
    target_kind: ExceptionPortTargetKind,
    has_set_exception_entitlement: bool,
) -> bool {
    match target_kind {
        ExceptionPortTargetKind::KernelCorpse
        | ExceptionPortTargetKind::SystemCrashReporter
        | ExceptionPortTargetKind::TaskOwned => true,
        ExceptionPortTargetKind::InheritedExternal if is_contained => false,
        ExceptionPortTargetKind::InheritedExternal => has_set_exception_entitlement,
    }
}
/// Evaluates delivery vs corpse-vs-fatal disposition under Darwin 25 hardened policy.
pub const fn evaluate_exception_policy(input: ExceptionPolicyInput) -> ExceptionDeliveryDecision {
    let valid = ipc_is_valid_exception_port(
        input.trust_class,
        input.has_set_exception_entitlement,
        input.target_kind,
    );
    let send_ok = ipc_exception_send_allowed(
        input.is_contained || matches!(input.trust_class, TaskTrustClass::Contained),
        input.target_kind,
        input.has_set_exception_entitlement,
    );
    if !valid || !send_ok {
        if input.is_fatal_exception {
            if input.corpse_requested { ExceptionDeliveryDecision::DenyForceCorpse }
            else { ExceptionDeliveryDecision::DenyForceFatal }
        } else {
            ExceptionDeliveryDecision::DenyRejected
        }
    } else if matches!(input.target_kind, ExceptionPortTargetKind::KernelCorpse) {
        ExceptionDeliveryDecision::AllowCorpseOnly
    } else {
        ExceptionDeliveryDecision::Allow
    }
}
// 3. Task Identity Token & PID-Reuse Guard (`osfmk/kern/task_ident.h`)
pub const TASK_IDENTITY_TOKEN_KPI_VERSION: u32 = 1;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcIdent { pub p_uniqueid: u64, pub p_pid: i32, pub p_idversion: i32 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskIdToken {
    pub ident: ProcIdent,
    pub port_name: u32,
    pub task_uniqueid: u64,
    pub tidt_refs: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskIdentError { InvalidArgument, NotFound, PidReused, VersionMismatch, CorpseMismatch }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegisteredTaskIdent { ident: ProcIdent, task_uniqueid: u64, is_corpse: bool }
/// Monotonic task identity registry preventing PID-reuse races.
pub struct TaskIdentRegistry {
    inner: IrqRwLock<BTreeMap<u64, RegisteredTaskIdent>>,
}
impl Default for TaskIdentRegistry {
    fn default() -> Self { Self::new() }
}
impl TaskIdentRegistry {
    pub const fn new() -> Self { Self { inner: IrqRwLock::new(BTreeMap::new()) } }
    pub fn register(&self, ident: ProcIdent, task_uniqueid: u64, is_corpse: bool) {
        self.inner.write().insert(ident.p_uniqueid, RegisteredTaskIdent { ident, task_uniqueid, is_corpse });
    }
    pub fn unregister(&self, p_uniqueid: u64) -> bool { self.inner.write().remove(&p_uniqueid).is_some() }
    pub fn verify_token(&self, token: &TaskIdToken) -> Result<u64, TaskIdentError> {
        if token.port_name == 0 || token.ident.p_uniqueid == 0 {
            return Err(TaskIdentError::InvalidArgument);
        }
        let guard = self.inner.read();
        let entry = match guard.get(&token.ident.p_uniqueid) {
            Some(e) => e,
            None => {
                return if guard.values().any(|e| e.ident.p_pid == token.ident.p_pid) {
                    Err(TaskIdentError::PidReused)
                } else {
                    Err(TaskIdentError::NotFound)
                };
            }
        };
        if entry.ident.p_pid != token.ident.p_pid { return Err(TaskIdentError::PidReused); }
        if entry.ident.p_idversion != token.ident.p_idversion { return Err(TaskIdentError::VersionMismatch); }
        if (entry.is_corpse || token.task_uniqueid != 0) && entry.task_uniqueid != token.task_uniqueid {
            return Err(TaskIdentError::CorpseMismatch);
        }
        Ok(entry.task_uniqueid)
    }
}
// 4. Structured Kernel Trap Telemetry Ring Buffer (`osfmk/kern/trap_telemetry.h`)
pub const TRAP_TELEMETRY_BT_FRAMES: usize = 16;
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapTelemetryCaEvent { None = 0, KernelBrk = 1, Internal = 2, Latency = 3, Count = 4 }
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapTelemetryType {
    KernelBrkKasan = 0,
    KernelBrkPtrauth = 1,
    KernelBrkClang = 2,
    KernelBrkLibcxx = 3,
    KernelBrkTelemetry = 4,
    KernelBrkXnu = 5,
    KernelSoftError = 6,
    SptmSoftError = 7,
    PreemptionTimeout = 8,
    InterruptTimeout = 9,
    MmioTimeout = 10,
    MmioOverride = 11,
    LockTimeout = 12,
    KernelBrkTest = u32::MAX,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapTelemetryOptions { pub telemetry_ca_event: TrapTelemetryCaEvent, pub report_once_per_site: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapTelemetryLatency {
    pub violation_cpi: u64,
    pub violation_freq: u64,
    pub violation_duration: u64,
    pub violation_threshold: u64,
    pub violation_payload: u64,
    pub violation_cpu_type: u8,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapTelemetryRecord {
    pub trap_type: TrapTelemetryType,
    pub trap_code: u64,
    pub options: TrapTelemetryOptions,
    pub fault_pc: u64,
    pub frames: Vec<u64>,
    pub latency: Option<TrapTelemetryLatency>,
}
/// Bounded ring buffer with per-site deduplication and latency threshold filtering.
#[derive(Debug, Clone)]
pub struct TrapTelemetryRingBuffer {
    capacity: usize,
    min_latency_threshold: u64,
    seen_sites: BTreeSet<u64>,
    entries: VecDeque<TrapTelemetryRecord>,
    pub dropped_overwritten: u64,
    pub deduped_count: u64,
    pub filtered_count: u64,
}
impl TrapTelemetryRingBuffer {
    pub fn new(capacity: usize, min_latency_threshold: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            min_latency_threshold,
            seen_sites: BTreeSet::new(),
            entries: VecDeque::new(),
            dropped_overwritten: 0,
            deduped_count: 0,
            filtered_count: 0,
        }
    }
    pub fn report(
        &mut self,
        trap_type: TrapTelemetryType,
        trap_code: u64,
        options: TrapTelemetryOptions,
        fault_pc: u64,
        frames: &[u64],
        latency: Option<TrapTelemetryLatency>,
    ) -> bool {
        if let Some(lat) = latency {
            if lat.violation_duration < lat.violation_threshold.max(self.min_latency_threshold) {
                self.filtered_count += 1;
                return false;
            }
        }
        if options.report_once_per_site && !self.seen_sites.insert(fault_pc) {
            self.deduped_count += 1;
            return false;
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
            self.dropped_overwritten += 1;
        }
        let bt_len = frames.len().min(TRAP_TELEMETRY_BT_FRAMES);
        self.entries.push_back(TrapTelemetryRecord {
            trap_type, trap_code, options, fault_pc,
            frames: frames[..bt_len].to_vec(), latency,
        });
        true
    }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    pub fn iter(&self) -> impl Iterator<Item = &TrapTelemetryRecord> { self.entries.iter() }
}
// 5. Resource Monitors & Named Memory Entry Validator
//    (`osfmk/mach/resource_monitors.h`, `osfmk/vm/vm_memory_entry_xnu.h`)
pub const K_RN_FLAGS_NONE: u64 = 0;
pub const K_RN_FATAL_LIMIT_FLAG: u64 = 1u64 << 32;
/// Intended bit flag (`xnu-12377.121.6` header literally writes `(1ULL < 1)` typo).
pub const K_RN_PHYSICAL_WRITES_FLAG: u64 = 1u64 << 1;
pub const K_RN_SOFT_LIMIT_FLAG: u64 = 1u64 << 2;
pub const K_RN_HARD_LIMIT_FLAG: u64 = 1u64 << 3;
pub const K_CPU_TRIGGER_FATAL_FLAG: u64 = K_RN_FATAL_LIMIT_FLAG;
pub const MAXCOMLEN: usize = 16;
pub const MONITORS_CPU_USAGE: u32 = 1 << 0;
pub const MONITORS_MEM_USAGE: u32 = 1 << 1;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceMonitorOutcome { WithinBudget, SoftLimitNotify, HardLimitNotify, FatalTerminate }
pub const fn evaluate_resource_monitor(
    monitor_mask: u32,
    usage: u64,
    soft_limit: u64,
    hard_limit: u64,
    flags: u64,
) -> ResourceMonitorOutcome {
    if (monitor_mask & (MONITORS_CPU_USAGE | MONITORS_MEM_USAGE)) == 0 {
        return ResourceMonitorOutcome::WithinBudget;
    }
    if hard_limit > 0 && usage >= hard_limit {
        return if (flags & K_RN_FATAL_LIMIT_FLAG) != 0 {
            ResourceMonitorOutcome::FatalTerminate
        } else {
            ResourceMonitorOutcome::HardLimitNotify
        };
    }
    if soft_limit > 0 && usage >= soft_limit { ResourceMonitorOutcome::SoftLimitNotify }
    else { ResourceMonitorOutcome::WithinBudget }
}
pub const VM_PROT_NONE: u32 = 0;
pub const VM_PROT_READ: u32 = 1;
pub const VM_PROT_WRITE: u32 = 2;
pub const VM_PROT_EXECUTE: u32 = 4;
pub const VM_PROT_ALL: u32 = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedEntryKind { Copy, Share, Submap }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmNamedEntry {
    pub kind: NamedEntryKind,
    pub offset: u64,
    pub size: u64,
    pub parent_size: u64,
    pub protection: u32,
    pub max_protection: u32,
    pub is_copy_map_backed: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmNamedEntryError {
    ZeroSize, Overflow, OutOfBounds, InvalidProtection, ProtectionEscalation, InvalidSubmapBacking,
}
/// Validates named entry parent-offset bounds, backing kind, and protection intersection.
pub const fn validate_named_entry(
    entry: &VmNamedEntry,
    req_offset: u64,
    req_size: u64,
    req_prot: u32,
) -> Result<u32, VmNamedEntryError> {
    if entry.size == 0 || req_size == 0 { return Err(VmNamedEntryError::ZeroSize); }
    if matches!(entry.kind, NamedEntryKind::Submap) && entry.is_copy_map_backed {
        return Err(VmNamedEntryError::InvalidSubmapBacking);
    }
    let parent_end = match entry.offset.checked_add(entry.size) {
        Some(v) => v,
        None => return Err(VmNamedEntryError::Overflow),
    };
    if parent_end > entry.parent_size { return Err(VmNamedEntryError::OutOfBounds); }
    let req_end = match req_offset.checked_add(req_size) {
        Some(v) => v,
        None => return Err(VmNamedEntryError::Overflow),
    };
    if req_end > entry.size { return Err(VmNamedEntryError::OutOfBounds); }
    if (entry.protection & !VM_PROT_ALL) != 0
        || (entry.max_protection & !VM_PROT_ALL) != 0
        || (req_prot & !VM_PROT_ALL) != 0
    {
        return Err(VmNamedEntryError::InvalidProtection);
    }
    let effective_max = entry.protection & entry.max_protection;
    if (req_prot & !effective_max) != 0 { return Err(VmNamedEntryError::ProtectionEscalation); }
    Ok(req_prot & effective_max)
}
