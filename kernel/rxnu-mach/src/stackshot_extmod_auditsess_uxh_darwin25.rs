#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for
//! `osfmk/kern/{audit_sessionport,extmod_statistics,host_statistics,kern_stackshot,stackshot_kpi,ux_handler}.h`.

use crate::IpcPort;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

// ===========================================================================
// 1. osfmk/kern/audit_sessionport.h
// ===========================================================================

/// BSM audit session info payload modeled after `struct auditinfo_addr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditInfoAddr {
    pub asid: u32,
    pub ai_auid: u32,
    pub ai_flags: u64,
    pub refcount: u32,
}

impl AuditInfoAddr {
    pub const fn new(asid: u32, ai_auid: u32, ai_flags: u64) -> Self {
        Self { asid, ai_auid, ai_flags, refcount: 1 }
    }
}

#[derive(Clone)]
struct AuditSessionEntry {
    port: Arc<IpcPort>,
    aia: AuditInfoAddr,
}

/// `IrqRwLock`-backed BSM audit session send-right port binder/lookup table
/// keyed by `asid` with automatic eviction of dead `IpcPort` entries.
pub struct AuditSessionPortRegistry {
    by_asid: IrqRwLock<BTreeMap<u32, AuditSessionEntry>>,
    by_port_kuid: IrqRwLock<BTreeMap<u64, u32>>,
}

impl AuditSessionPortRegistry {
    pub const fn new() -> Self {
        Self { by_asid: IrqRwLock::new(BTreeMap::new()), by_port_kuid: IrqRwLock::new(BTreeMap::new()) }
    }

    /// Mirrors `audit_session_mksend`: binds or returns the send-right port for `aia.asid`.
    pub fn audit_session_mksend(&self, aia: AuditInfoAddr, port: Arc<IpcPort>) -> Option<Arc<IpcPort>> {
        if !port.is_active() { return None; }
        let kuid = port.kuid();
        let mut asid_map = self.by_asid.write();
        let mut port_map = self.by_port_kuid.write();
        if let Some(existing) = asid_map.get(&aia.asid) {
            if existing.port.is_active() { return Some(Arc::clone(&existing.port)); }
            port_map.remove(&existing.port.kuid());
        }
        let mut stored_aia = aia;
        stored_aia.refcount = stored_aia.refcount.max(1);
        asid_map.insert(aia.asid, AuditSessionEntry { port: Arc::clone(&port), aia: stored_aia });
        port_map.insert(kuid, aia.asid);
        Some(port)
    }

    /// Mirrors `audit_session_porttoaia`, auto-evicting dead ports.
    pub fn audit_session_porttoaia(&self, port: &Arc<IpcPort>) -> Option<AuditInfoAddr> {
        let kuid = port.kuid();
        if !port.is_active() { self.evict_by_port_kuid(kuid); return None; }
        let asid = { *self.by_port_kuid.read().get(&kuid)? };
        let aia_opt = { self.by_asid.read().get(&asid).map(|e| (e.port.is_active(), e.aia)) };
        match aia_opt {
            Some((true, aia)) => Some(aia),
            Some((false, _)) => { self.evict_by_asid(asid); None }
            None => None,
        }
    }

    /// Looks up the active audit session port & metadata by `asid`, auto-evicting dead entries.
    pub fn lookup_by_asid(&self, asid: u32) -> Option<(Arc<IpcPort>, AuditInfoAddr)> {
        let found = { self.by_asid.read().get(&asid).map(|e| (Arc::clone(&e.port), e.aia)) }?;
        if found.0.is_active() { Some(found) } else { self.evict_by_asid(asid); None }
    }

    /// Mirrors `audit_session_portdestroy`.
    pub fn audit_session_portdestroy(&self, asid: u32) -> bool { self.evict_by_asid(asid) }

    /// Mirrors `audit_session_aiaref`.
    pub fn audit_session_aiaref(&self, asid: u32) -> Option<u32> {
        let mut map = self.by_asid.write();
        let entry = map.get_mut(&asid)?;
        entry.aia.refcount = entry.aia.refcount.saturating_add(1);
        Some(entry.aia.refcount)
    }

    /// Mirrors `audit_session_aiaunref`; returns `true` if entry was removed at refcount 0.
    pub fn audit_session_aiaunref(&self, asid: u32) -> bool {
        let mut asid_map = self.by_asid.write();
        let remove_kuid = match asid_map.get_mut(&asid) {
            Some(entry) if entry.aia.refcount > 1 => { entry.aia.refcount -= 1; None }
            Some(entry) => Some(entry.port.kuid()),
            None => return false,
        };
        if let Some(kuid) = remove_kuid {
            asid_map.remove(&asid);
            self.by_port_kuid.write().remove(&kuid);
            true
        } else { false }
    }

    /// Explicitly evicts all dead-port entries and returns how many were pruned.
    pub fn prune_dead_ports(&self) -> usize {
        let mut asid_map = self.by_asid.write();
        let mut port_map = self.by_port_kuid.write();
        let dead: Vec<(u32, u64)> = asid_map.iter()
            .filter(|(_, e)| !e.port.is_active())
            .map(|(&asid, e)| (asid, e.port.kuid()))
            .collect();
        for (asid, kuid) in &dead { asid_map.remove(asid); port_map.remove(kuid); }
        dead.len()
    }

    pub fn active_count(&self) -> usize { self.by_asid.read().len() }

    fn evict_by_asid(&self, asid: u32) -> bool {
        let mut asid_map = self.by_asid.write();
        if let Some(entry) = asid_map.remove(&asid) {
            self.by_port_kuid.write().remove(&entry.port.kuid());
            true
        } else { false }
    }

    fn evict_by_port_kuid(&self, kuid: u64) {
        let mut port_map = self.by_port_kuid.write();
        if let Some(asid) = port_map.remove(&kuid) { self.by_asid.write().remove(&asid); }
    }
}

impl Default for AuditSessionPortRegistry {
    fn default() -> Self { Self::new() }
}

// ===========================================================================
// 2. osfmk/kern/extmod_statistics.h
// ===========================================================================

/// External modification telemetry counters mirroring `vm_extmod_statistics_data_t`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmExtmodStatisticsData {
    pub task_for_pid_count: u64,
    pub task_for_pid_caller_count: u64,
    pub thread_creation_count: u64,
    pub thread_creation_caller_count: u64,
    pub thread_set_state_count: u64,
    pub thread_set_state_caller_count: u64,
}

/// Host-wide and per-task cross-task external modification telemetry tracker.
pub struct ExtmodStatisticsTracker {
    per_task: IrqRwLock<BTreeMap<u64, VmExtmodStatisticsData>>,
    host_task_for_pid: AtomicU64,
    host_thread_creation: AtomicU64,
    host_thread_set_state: AtomicU64,
}

impl ExtmodStatisticsTracker {
    pub const fn new() -> Self {
        Self {
            per_task: IrqRwLock::new(BTreeMap::new()),
            host_task_for_pid: AtomicU64::new(0),
            host_thread_creation: AtomicU64::new(0),
            host_thread_set_state: AtomicU64::new(0),
        }
    }

    /// Mirrors `extmod_statistics_incr_task_for_pid`.
    pub fn extmod_statistics_incr_task_for_pid(&self, caller_task: u64, target_task: u64, is_kernel_caller: bool) -> bool {
        if is_kernel_caller || target_task == 0 || caller_task == target_task { return false; }
        let mut map = self.per_task.write();
        map.entry(caller_task).or_default().task_for_pid_caller_count += 1;
        map.entry(target_task).or_default().task_for_pid_count += 1;
        self.host_task_for_pid.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Mirrors `extmod_statistics_incr_thread_create`.
    pub fn extmod_statistics_incr_thread_create(&self, caller_task: u64, target_task: u64, is_kernel_caller: bool) -> bool {
        if is_kernel_caller || target_task == 0 || caller_task == target_task { return false; }
        let mut map = self.per_task.write();
        map.entry(caller_task).or_default().thread_creation_caller_count += 1;
        map.entry(target_task).or_default().thread_creation_count += 1;
        self.host_thread_creation.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Mirrors `extmod_statistics_incr_thread_set_state`.
    pub fn extmod_statistics_incr_thread_set_state(&self, caller_task: u64, target_task: u64, is_kernel_caller: bool) -> bool {
        if is_kernel_caller || target_task == 0 || caller_task == target_task { return false; }
        let mut map = self.per_task.write();
        map.entry(caller_task).or_default().thread_set_state_caller_count += 1;
        map.entry(target_task).or_default().thread_set_state_count += 1;
        self.host_thread_set_state.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn task_stats(&self, task_id: u64) -> VmExtmodStatisticsData {
        self.per_task.read().get(&task_id).copied().unwrap_or_default()
    }

    pub fn host_stats(&self) -> VmExtmodStatisticsData {
        VmExtmodStatisticsData {
            task_for_pid_count: self.host_task_for_pid.load(Ordering::Acquire),
            task_for_pid_caller_count: 0,
            thread_creation_count: self.host_thread_creation.load(Ordering::Acquire),
            thread_creation_caller_count: 0,
            thread_set_state_count: self.host_thread_set_state.load(Ordering::Acquire),
            thread_set_state_caller_count: 0,
        }
    }
}

impl Default for ExtmodStatisticsTracker {
    fn default() -> Self { Self::new() }
}

// ===========================================================================
// 3. osfmk/kern/host_statistics.h
// ===========================================================================

/// Fixed-point load scaling factor from `osfmk/mach/processor_info.h`.
pub const LOAD_SCALE: i32 = 1000;

/// Host load averages (`5s`, `30s`, `60s` EWMA) scaled by `LOAD_SCALE = 1000`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostLoadInfo {
    pub avenrun: [i32; 3],
    pub mach_factor: [i32; 3],
}

/// Host VM statistics mirroring `osfmk/kern/host_statistics.h` scalable counters
/// and `struct vm_statistics64`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmStatistics64 {
    pub free_count: u32, pub active_count: u32, pub inactive_count: u32, pub wire_count: u32,
    pub zero_fill_count: u64, pub reactivations: u64, pub pageins: u64, pub pageins_aborted: u64,
    pub pageins_requested: u64, pub pageouts: u64, pub faults: u64, pub cow_faults: u64,
    pub lookups: u64, pub hits: u64, pub purges: u64, pub purgeable_count: u32,
    pub speculative_count: u32, pub decompressions: u64, pub compressions: u64,
    pub swapins: u64, pub swapouts: u64, pub compressor_page_count: u32, pub throttled_count: u32,
    pub external_page_count: u32, pub internal_page_count: u32,
    pub total_uncompressed_pages_in_compressor: u64, pub swapped_count: u64,
    pub page_grab_count: u64, pub page_grab_count_kern: u64,
    pub page_grab_count_iopl: u64, pub page_grab_count_upl: u64,
}

impl VmStatistics64 {
    pub fn accumulate(&mut self, o: &Self) {
        self.free_count = self.free_count.saturating_add(o.free_count);
        self.active_count = self.active_count.saturating_add(o.active_count);
        self.inactive_count = self.inactive_count.saturating_add(o.inactive_count);
        self.wire_count = self.wire_count.saturating_add(o.wire_count);
        self.zero_fill_count = self.zero_fill_count.saturating_add(o.zero_fill_count);
        self.reactivations = self.reactivations.saturating_add(o.reactivations);
        self.pageins = self.pageins.saturating_add(o.pageins);
        self.pageins_aborted = self.pageins_aborted.saturating_add(o.pageins_aborted);
        self.pageins_requested = self.pageins_requested.saturating_add(o.pageins_requested);
        self.pageouts = self.pageouts.saturating_add(o.pageouts);
        self.faults = self.faults.saturating_add(o.faults);
        self.cow_faults = self.cow_faults.saturating_add(o.cow_faults);
        self.lookups = self.lookups.saturating_add(o.lookups);
        self.hits = self.hits.saturating_add(o.hits);
        self.purges = self.purges.saturating_add(o.purges);
        self.purgeable_count = self.purgeable_count.saturating_add(o.purgeable_count);
        self.speculative_count = self.speculative_count.saturating_add(o.speculative_count);
        self.decompressions = self.decompressions.saturating_add(o.decompressions);
        self.compressions = self.compressions.saturating_add(o.compressions);
        self.swapins = self.swapins.saturating_add(o.swapins);
        self.swapouts = self.swapouts.saturating_add(o.swapouts);
        self.compressor_page_count = self.compressor_page_count.saturating_add(o.compressor_page_count);
        self.throttled_count = self.throttled_count.saturating_add(o.throttled_count);
        self.external_page_count = self.external_page_count.saturating_add(o.external_page_count);
        self.internal_page_count = self.internal_page_count.saturating_add(o.internal_page_count);
        self.total_uncompressed_pages_in_compressor = self
            .total_uncompressed_pages_in_compressor.saturating_add(o.total_uncompressed_pages_in_compressor);
        self.swapped_count = self.swapped_count.saturating_add(o.swapped_count);
        self.page_grab_count = self.page_grab_count.saturating_add(o.page_grab_count);
        self.page_grab_count_kern = self.page_grab_count_kern.saturating_add(o.page_grab_count_kern);
        self.page_grab_count_iopl = self.page_grab_count_iopl.saturating_add(o.page_grab_count_iopl);
        self.page_grab_count_upl = self.page_grab_count_upl.saturating_add(o.page_grab_count_upl);
    }
}

/// 5s-tick EWMA decay coefficients scaled by `LOAD_SCALE = 1000`:
/// `exp(-5/5) ≈ 0.368`, `exp(-5/30) ≈ 0.846`, `exp(-5/60) ≈ 0.920`.
const EWMA_DECAY_5S_30S_60S: [i64; 3] = [368, 846, 920];

/// Aggregates per-CPU `vm_statistics64` counters and synthesizes 5s/30s/60s EWMA
/// `host_load_info` averages using fixed-point `LOAD_SCALE = 1000`.
pub struct HostStatisticsAggregator {
    per_cpu: IrqRwLock<Vec<VmStatistics64>>,
    load_info: IrqRwLock<HostLoadInfo>,
}

impl HostStatisticsAggregator {
    pub fn new(cpu_count: usize) -> Self {
        let count = cpu_count.max(1);
        let mut per_cpu = Vec::with_capacity(count);
        for _ in 0..count { per_cpu.push(VmStatistics64::default()); }
        Self { per_cpu: IrqRwLock::new(per_cpu), load_info: IrqRwLock::new(HostLoadInfo::default()) }
    }

    pub fn update_cpu(&self, cpu_index: usize, f: impl FnOnce(&mut VmStatistics64)) -> bool {
        let mut cpus = self.per_cpu.write();
        if let Some(slot) = cpus.get_mut(cpu_index) { f(slot); true } else { false }
    }

    pub fn host_vm_statistics64(&self) -> VmStatistics64 {
        let cpus = self.per_cpu.read();
        let mut total = VmStatistics64::default();
        for c in cpus.iter() { total.accumulate(c); }
        total
    }

    /// Updates 5s/30s/60s EWMA `avenrun` and `mach_factor` (`LOAD_SCALE = 1000`).
    /// Instantaneous `mach_factor` uses Mach convention: `(ncpus - runnable)` when `runnable < ncpus`, else `0`.
    pub fn sample_load_5s(&self, runnable_threads: u32, ncpus: u32) -> HostLoadInfo {
        let scale = LOAD_SCALE as i64;
        let inst_load = (runnable_threads as i64) * scale;
        let inst_factor = if ncpus > runnable_threads { ((ncpus - runnable_threads) as i64) * scale } else { 0 };
        let mut info = self.load_info.write();
        for (i, &decay) in EWMA_DECAY_5S_30S_60S.iter().enumerate() {
            let weight = scale - decay;
            info.avenrun[i] = ((decay * (info.avenrun[i] as i64) + weight * inst_load) / scale) as i32;
            info.mach_factor[i] = ((decay * (info.mach_factor[i] as i64) + weight * inst_factor) / scale) as i32;
        }
        *info
    }

    pub fn host_load_info(&self) -> HostLoadInfo { *self.load_info.read() }
}

// ===========================================================================
// 4. osfmk/kern/kern_stackshot.h & osfmk/kern/stackshot_kpi.h
// ===========================================================================

pub const STACKSHOT_GET_DQ: u64 = 0x01; pub const STACKSHOT_SAVE_LOADINFO: u64 = 0x02;
pub const STACKSHOT_GET_GLOBAL_MEM_STATS: u64 = 0x04; pub const STACKSHOT_SAVE_KEXT_LOADINFO: u64 = 0x08;
pub const STACKSHOT_ACTIVE_KERNEL_THREADS_ONLY: u64 = 0x100; pub const STACKSHOT_GET_BOOT_PROFILE: u64 = 0x200;
pub const STACKSHOT_DO_COMPRESS: u64 = 0x400; pub const STACKSHOT_SAVE_IMP_DONATION_PIDS: u64 = 0x2000;
pub const STACKSHOT_SAVE_IN_KERNEL_BUFFER: u64 = 0x4000; pub const STACKSHOT_RETRIEVE_EXISTING_BUFFER: u64 = 0x8000;
pub const STACKSHOT_KCDATA_FORMAT: u64 = 0x1_0000; pub const STACKSHOT_ENABLE_BT_FAULTING: u64 = 0x2_0000;
pub const STACKSHOT_COLLECT_DELTA_SNAPSHOT: u64 = 0x4_0000; pub const STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT: u64 = 0x8_0000;
pub const STACKSHOT_TRYLOCK: u64 = 0x10_0000; pub const STACKSHOT_ENABLE_UUID_FAULTING: u64 = 0x20_0000;
pub const STACKSHOT_FROM_PANIC: u64 = 0x40_0000; pub const STACKSHOT_NO_IO_STATS: u64 = 0x80_0000;
pub const STACKSHOT_THREAD_WAITINFO: u64 = 0x100_0000; pub const STACKSHOT_THREAD_GROUP: u64 = 0x200_0000;
pub const STACKSHOT_SAVE_JETSAM_COALITIONS: u64 = 0x400_0000; pub const STACKSHOT_INSTRS_CYCLES: u64 = 0x800_0000;
pub const STACKSHOT_ASID: u64 = 0x1000_0000; pub const STACKSHOT_PAGE_TABLES: u64 = 0x2000_0000;
pub const STACKSHOT_DISABLE_LATENCY_INFO: u64 = 0x4000_0000; pub const STACKSHOT_SAVE_DYLD_COMPACTINFO: u64 = 0x8000_0000;
pub const STACKSHOT_INCLUDE_DRIVER_THREADS_IN_KERNEL: u64 = 0x1_0000_0000; pub const STACKSHOT_EXCLAVES: u64 = 0x2_0000_0000;
pub const STACKSHOT_SKIP_EXCLAVES: u64 = 0x4_0000_0000; pub const STACKSHOT_MTEINFO: u64 = 0x8_0000_0000;

pub const STACKSHOT_KNOWN_FLAGS_MASK: u64 = STACKSHOT_GET_DQ | STACKSHOT_SAVE_LOADINFO
    | STACKSHOT_GET_GLOBAL_MEM_STATS | STACKSHOT_SAVE_KEXT_LOADINFO
    | STACKSHOT_ACTIVE_KERNEL_THREADS_ONLY | STACKSHOT_GET_BOOT_PROFILE | STACKSHOT_DO_COMPRESS
    | STACKSHOT_SAVE_IMP_DONATION_PIDS | STACKSHOT_SAVE_IN_KERNEL_BUFFER
    | STACKSHOT_RETRIEVE_EXISTING_BUFFER | STACKSHOT_KCDATA_FORMAT | STACKSHOT_ENABLE_BT_FAULTING
    | STACKSHOT_COLLECT_DELTA_SNAPSHOT | STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT | STACKSHOT_TRYLOCK
    | STACKSHOT_ENABLE_UUID_FAULTING | STACKSHOT_FROM_PANIC | STACKSHOT_NO_IO_STATS
    | STACKSHOT_THREAD_WAITINFO | STACKSHOT_THREAD_GROUP | STACKSHOT_SAVE_JETSAM_COALITIONS
    | STACKSHOT_INSTRS_CYCLES | STACKSHOT_ASID | STACKSHOT_PAGE_TABLES
    | STACKSHOT_DISABLE_LATENCY_INFO | STACKSHOT_SAVE_DYLD_COMPACTINFO
    | STACKSHOT_INCLUDE_DRIVER_THREADS_IN_KERNEL | STACKSHOT_EXCLAVES
    | STACKSHOT_SKIP_EXCLAVES | STACKSHOT_MTEINFO;

pub const STACKSHOT_THREAD_SNAPSHOT_MAGIC: u32 = 0xfeed_face;
pub const STACKSHOT_TASK_SNAPSHOT_MAGIC: u32 = 0xdeca_fbad;
pub const STACKSHOT_MEM_AND_IO_SNAPSHOT_MAGIC: u32 = 0xbfca_bcde;
pub const STACKSHOT_MICRO_SNAPSHOT_MAGIC: u32 = 0x31c5_4011;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackshotDeviceLockFlags { AfterFirstUnlock = 1 }

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackshotPasscodeStatus { Unset = 0, Set = 1, Unknown = 2 }

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackshotDeviceLockState { DeviceUnlocked = 0, DeviceLocked = 1, Unknown = 2 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackshotConfigError {
    UnknownFlags(u64), ConflictingExclavesFlags, ConflictingBufferFlags,
    DeltaRequiresKcdata, AlreadyActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackshotConfig {
    pub pid: i32,
    pub flags: u64,
    pub since_timestamp: u64,
    pub pagetable_mask: u32,
    pub from_panic: bool,
}

impl StackshotConfig {
    pub const fn validate(&self) -> Result<u64, StackshotConfigError> {
        let unknown = self.flags & !STACKSHOT_KNOWN_FLAGS_MASK;
        if unknown != 0 { return Err(StackshotConfigError::UnknownFlags(unknown)); }
        if (self.flags & STACKSHOT_EXCLAVES) != 0 && (self.flags & STACKSHOT_SKIP_EXCLAVES) != 0 {
            return Err(StackshotConfigError::ConflictingExclavesFlags);
        }
        if (self.flags & STACKSHOT_SAVE_IN_KERNEL_BUFFER) != 0
            && (self.flags & STACKSHOT_RETRIEVE_EXISTING_BUFFER) != 0 {
            return Err(StackshotConfigError::ConflictingBufferFlags);
        }
        if (self.flags & STACKSHOT_COLLECT_DELTA_SNAPSHOT) != 0
            && (self.flags & STACKSHOT_KCDATA_FORMAT) == 0 {
            return Err(StackshotConfigError::DeltaRequiresKcdata);
        }
        Ok(if self.from_panic { self.flags | STACKSHOT_FROM_PANIC } else { self.flags })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackshotTaskRecord {
    pub magic: u32, pub pid: i32, pub uniqueid: u64, pub ss_flags: u64,
    pub threads: Vec<StackshotThreadRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackshotThreadRecord {
    pub magic: u32, pub thread_id: u64, pub state: i32, pub priority: i32,
    pub nkern_frames: u32, pub nuser_frames: u32,
}

impl StackshotTaskRecord {
    pub fn new(pid: i32, uniqueid: u64, ss_flags: u64) -> Self {
        Self { magic: STACKSHOT_TASK_SNAPSHOT_MAGIC, pid, uniqueid, ss_flags, threads: Vec::new() }
    }

    pub fn push_thread(&mut self, thread_id: u64, state: i32, priority: i32, nkern_frames: u32, nuser_frames: u32) {
        self.threads.push(StackshotThreadRecord {
            magic: STACKSHOT_THREAD_SNAPSHOT_MAGIC, thread_id, state, priority, nkern_frames, nuser_frames,
        });
    }
}

/// Manages stackshot execution state, `stackshot_kpi.h` lock/passcode state, and traced byte counters.
pub struct StackshotEngine {
    active: AtomicBool,
    panic_active: AtomicBool,
    lock_state: IrqRwLock<StackshotDeviceLockState>,
    passcode_status: IrqRwLock<StackshotPasscodeStatus>,
    bytes_traced: AtomicU32,
    bytes_uncompressed: AtomicU32,
}

impl StackshotEngine {
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false), panic_active: AtomicBool::new(false),
            lock_state: IrqRwLock::new(StackshotDeviceLockState::Unknown),
            passcode_status: IrqRwLock::new(StackshotPasscodeStatus::Unknown),
            bytes_traced: AtomicU32::new(0), bytes_uncompressed: AtomicU32::new(0),
        }
    }

    pub fn stackshot_update_lock_state(&self, state: StackshotDeviceLockState) { *self.lock_state.write() = state; }
    pub fn stackshot_update_passcode_status(&self, status: StackshotPasscodeStatus) { *self.passcode_status.write() = status; }
    pub fn lock_state(&self) -> StackshotDeviceLockState { *self.lock_state.read() }
    pub fn passcode_status(&self) -> StackshotPasscodeStatus { *self.passcode_status.read() }
    pub fn stackshot_active(&self) -> bool { self.active.load(Ordering::Acquire) }
    pub fn panic_stackshot_active(&self) -> bool { self.panic_active.load(Ordering::Acquire) }
    pub fn kdp_stack_snapshot_bytes_traced(&self) -> u32 { self.bytes_traced.load(Ordering::Acquire) }
    pub fn kdp_stack_snapshot_bytes_uncompressed(&self) -> u32 { self.bytes_uncompressed.load(Ordering::Acquire) }

    pub fn run_snapshot(&self, cfg: &StackshotConfig, records: &[StackshotTaskRecord]) -> Result<(u64, u32), StackshotConfigError> {
        let effective_flags = cfg.validate()?;
        if self.active.swap(true, Ordering::AcqRel) { return Err(StackshotConfigError::AlreadyActive); }
        if cfg.from_panic { self.panic_active.store(true, Ordering::Release); }
        let thread_count: u32 = records.iter().map(|t| t.threads.len() as u32).sum();
        let uncompressed = (records.len() as u32) * 64 + thread_count * 48;
        let traced = if (effective_flags & STACKSHOT_DO_COMPRESS) != 0 { (uncompressed / 2).max(1) } else { uncompressed };
        self.bytes_uncompressed.store(uncompressed, Ordering::Release);
        self.bytes_traced.store(traced, Ordering::Release);
        self.panic_active.store(false, Ordering::Release);
        self.active.store(false, Ordering::Release);
        Ok((effective_flags, traced))
    }
}

impl Default for StackshotEngine {
    fn default() -> Self { Self::new() }
}

// ===========================================================================
// 5. osfmk/kern/ux_handler.h
// ===========================================================================

pub const EXC_BAD_ACCESS: u32 = 1; pub const EXC_BAD_INSTRUCTION: u32 = 2;
pub const EXC_ARITHMETIC: u32 = 3; pub const EXC_EMULATION: u32 = 4;
pub const EXC_SOFTWARE: u32 = 5; pub const EXC_BREAKPOINT: u32 = 6;
pub const EXC_SYSCALL: u32 = 7; pub const EXC_MACH_SYSCALL: u32 = 8;
pub const EXC_RPC_ALERT: u32 = 9; pub const EXC_CRASH: u32 = 10;
pub const EXC_RESOURCE: u32 = 11; pub const EXC_GUARD: u32 = 12;
pub const EXC_CORPSE_NOTIFY: u32 = 13;

pub const EXC_MASK_RPC_ALERT: u32 = 1 << EXC_RPC_ALERT;
pub const EXC_MASK_GUARD: u32 = 1 << EXC_GUARD;
pub const EXC_MASK_ALL: u32 = (1 << 14) - 2;
/// Host exception mask installed by `ux_handler_setup` (`ux_handler.c:105`).
pub const UX_HANDLER_HOST_EXC_MASK: u32 = EXC_MASK_ALL & !(EXC_MASK_RPC_ALERT | EXC_MASK_GUARD);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UxExceptionClass {
    SignalMapped { unix_signal: u32 }, GuardExcluded, RpcAlertExcluded, CorpseNotify, Unhandled,
}

/// Kernel Mach-exception -> BSD `ux_handler` port registration & classification router.
pub struct UxHandlerRouter {
    port: IrqRwLock<Option<Arc<IpcPort>>>,
    installed_mask: AtomicU32,
}

impl UxHandlerRouter {
    pub const fn new() -> Self { Self { port: IrqRwLock::new(None), installed_mask: AtomicU32::new(0) } }

    /// Mirrors `ux_handler_init`.
    pub fn ux_handler_init(&self, port: Arc<IpcPort>) { *self.port.write() = Some(port); }

    /// Mirrors `ux_handler_setup`; returns `UX_HANDLER_HOST_EXC_MASK` once bound.
    pub fn ux_handler_setup(&self) -> Option<u32> {
        let guard = self.port.read();
        if !guard.as_ref()?.is_active() { return None; }
        self.installed_mask.store(UX_HANDLER_HOST_EXC_MASK, Ordering::Release);
        Some(UX_HANDLER_HOST_EXC_MASK)
    }

    /// Mirrors `is_ux_handler_port`.
    pub fn is_ux_handler_port(&self, port: &Arc<IpcPort>) -> bool {
        self.port.read().as_ref().is_some_and(|ux| ux.kuid() == port.kuid() && ux.is_active())
    }

    pub fn installed_mask(&self) -> u32 { self.installed_mask.load(Ordering::Acquire) }

    /// Classifies a Mach exception into its BSD `ux_handler` disposition.
    pub const fn classify_exception(&self, exc_type: u32) -> UxExceptionClass {
        match exc_type {
            EXC_BAD_ACCESS => UxExceptionClass::SignalMapped { unix_signal: 11 }, // SIGSEGV
            EXC_BAD_INSTRUCTION => UxExceptionClass::SignalMapped { unix_signal: 4 }, // SIGILL
            EXC_ARITHMETIC => UxExceptionClass::SignalMapped { unix_signal: 8 }, // SIGFPE
            EXC_BREAKPOINT => UxExceptionClass::SignalMapped { unix_signal: 5 }, // SIGTRAP
            EXC_EMULATION | EXC_SOFTWARE => UxExceptionClass::SignalMapped { unix_signal: 12 }, // SIGSYS
            EXC_RPC_ALERT => UxExceptionClass::RpcAlertExcluded,
            EXC_GUARD => UxExceptionClass::GuardExcluded,
            EXC_CORPSE_NOTIFY => UxExceptionClass::CorpseNotify,
            _ => UxExceptionClass::Unhandled,
        }
    }
}

impl Default for UxHandlerRouter {
    fn default() -> Self { Self::new() }
}
