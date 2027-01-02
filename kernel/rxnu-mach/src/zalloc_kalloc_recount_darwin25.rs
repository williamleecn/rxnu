#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `zalloc.h`, `kalloc.h`, `recount.h`,
//! `lock_group.h`, `lock_stat.h`, and `startup.h`.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

// 1. Zalloc & Kalloc (`osfmk/kern/zalloc.h`, `osfmk/kern/kalloc.h`, `vm_param.h`)
pub const Z_WAITOK: u32 = 0x0000;
pub const Z_NOWAIT: u32 = 0x0001;
pub const Z_NOPAGEWAIT: u32 = 0x0002;
pub const Z_ZERO: u32 = 0x0004;
pub const Z_KALLOC_ARRAY: u32 = 0x0100;
pub const Z_FULLSIZE: u32 = 0x0200;
pub const Z_VM_TAG_BT_BIT: u32 = 0x1000;
pub const Z_PCPU: u32 = 0x2000;
pub const Z_NOFAIL: u32 = 0x8000;
pub const Z_NOWAIT_ZERO: u32 = Z_NOWAIT | Z_ZERO;
pub const Z_WAITOK_ZERO: u32 = Z_WAITOK | Z_ZERO;
pub const Z_WAITOK_ZERO_NOFAIL: u32 = Z_WAITOK | Z_ZERO | Z_NOFAIL;
pub const Z_KPI_MASK: u32 = Z_WAITOK | Z_NOWAIT | Z_NOPAGEWAIT | Z_ZERO;
pub const Z_ZERO_VM_TAG_BT_BIT: u32 = Z_ZERO | Z_VM_TAG_BT_BIT;
pub const Z_VM_TAG_MASK: u32 = 0xffff_0000;
pub const Z_VM_TAG_SHIFT: u32 = 16;

pub const fn z_vm_tag(flags: u32, tag: u16) -> u32 {
    flags | ((tag as u32) << Z_VM_TAG_SHIFT)
}

pub const fn z_vm_tag_extract(flags: u32) -> u16 {
    (flags >> Z_VM_TAG_SHIFT) as u16
}

/// Verbatim `zone_reserved_id_t` values (`osfmk/kern/zalloc.h`, assuming `!CONFIG_MBUF_MCACHE`).
pub const ZONE_ID_ANY: u16 = u16::MAX;
pub const ZONE_ID_ZERO: u16 = 0;
pub const ZONE_ID_PERMANENT: u16 = 1;
pub const ZONE_ID_PERCPU_PERMANENT: u16 = 2;
pub const ZONE_ID_THREAD_RO: u16 = 3;
pub const ZONE_ID_MAC_LABEL: u16 = 4;
pub const ZONE_ID_PROC_RO: u16 = 5;
pub const ZONE_ID_PROC_SIGACTS_RO: u16 = 6;
pub const ZONE_ID_KAUTH_CRED: u16 = 7;
pub const ZONE_ID_CS_BLOB: u16 = 8;
pub const ZONE_ID_SANDBOX_RO: u16 = 9;
pub const ZONE_ID_PROFILE_RO: u16 = 10;
pub const ZONE_ID_PROTOBOX: u16 = 11;
pub const ZONE_ID_SB_FILTER: u16 = 12;
pub const ZONE_ID_AMFI_OSENTITLEMENTS: u16 = 13;
pub const ZONE_ID_FIRST_RO: u16 = ZONE_ID_THREAD_RO;
pub const ZONE_ID_FIRST_RO_EXT: u16 = ZONE_ID_SANDBOX_RO;
pub const ZONE_ID_LAST_RO_EXT: u16 = ZONE_ID_AMFI_OSENTITLEMENTS;
pub const ZONE_ID_LAST_RO: u16 = ZONE_ID_LAST_RO_EXT;
pub const ZONE_ID_PMAP: u16 = 14;
pub const ZONE_ID_VM_MAP: u16 = 15;
pub const ZONE_ID_VM_MAP_ENTRY: u16 = 16;
pub const ZONE_ID_VM_MAP_NODES: u16 = 17;
pub const ZONE_ID_VM_MAP_COPY: u16 = 18;
pub const ZONE_ID_VM_GO_CHUNKS: u16 = 19;
pub const ZONE_ID_VM_PAGES: u16 = 20;
pub const ZONE_ID_IPC_PORT: u16 = 21;
pub const ZONE_ID_IPC_PORT_SET: u16 = 22;
pub const ZONE_ID_IPC_KMSG: u16 = 23;
pub const ZONE_ID_IPC_VOUCHERS: u16 = 24;
pub const ZONE_ID_PROC_TASK: u16 = 25;
pub const ZONE_ID_THREAD: u16 = 26;
pub const ZONE_ID_TURNSTILE: u16 = 27;
pub const ZONE_ID_SEMAPHORE: u16 = 28;
pub const ZONE_ID_SELECT_SET: u16 = 29;
pub const ZONE_ID_FILEPROC: u16 = 30;

pub const fn zone_id_is_ro(zid: u16) -> bool {
    zid >= ZONE_ID_FIRST_RO && zid <= ZONE_ID_LAST_RO
}

/// Verbatim `kalloc_type_flags_t` (`osfmk/kern/kalloc.h`).
pub const KT_DEFAULT: u32 = 0x0001;
pub const KT_PRIV_ACCT: u32 = 0x0002;
pub const KT_SHARED_ACCT: u32 = 0x0004;
pub const KT_DATA_ONLY: u32 = 0x0008;
pub const KT_VM: u32 = 0x0010;
pub const KT_CHANGED: u32 = 0x0020;
pub const KT_CHANGED2: u32 = 0x0040;
pub const KT_PTR_ARRAY: u32 = 0x0080;
pub const KT_NOEARLY: u32 = 0x2000;
pub const KT_SLID: u32 = 0x4000;
pub const KT_PROCESSED: u32 = 0x8000;
pub const KT_HASH: u32 = 0xffff_0000;

/// From `osfmk/mach/{arm,i386}/vm_param.h` and `osfmk/kern/zalloc_internal.h`.
pub const KALLOC_LOG2_MINALIGN: u32 = 4;
pub const KALLOC_MINALIGN: usize = 1usize << KALLOC_LOG2_MINALIGN;

/// `kalloc_type_granule` values (`osfmk/kern/kalloc.h`).
pub const KT_GRANULE_PADDING: u32 = 0;
pub const KT_GRANULE_POINTER: u32 = 1;
pub const KT_GRANULE_DATA: u32 = 2;
pub const KT_GRANULE_DUAL: u32 = 4;
pub const KT_GRANULE_PAC: u32 = 8;

/// Tracks element occupancy, peak usage, page footprint, and internal fragmentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneStatsLedger {
    pub zone_id: u16,
    pub elem_size: usize,
    pub page_size: usize,
    pub curr_elems: usize,
    pub high_watermark: usize,
    pub page_count: usize,
}

impl ZoneStatsLedger {
    pub fn new(zone_id: u16, elem_size: usize, page_size: usize) -> Self {
        Self {
            zone_id,
            elem_size: elem_size.max(KALLOC_MINALIGN),
            page_size: page_size.max(4096),
            curr_elems: 0,
            high_watermark: 0,
            page_count: 0,
        }
    }

    pub fn elems_per_page(&self) -> usize {
        (self.page_size / self.elem_size).max(1)
    }

    pub fn alloc_elems(&mut self, count: usize) {
        self.curr_elems = self.curr_elems.saturating_add(count);
        if self.curr_elems > self.high_watermark {
            self.high_watermark = self.curr_elems;
        }
        let needed = (self.curr_elems + self.elems_per_page() - 1) / self.elems_per_page();
        if needed > self.page_count {
            self.page_count = needed;
        }
    }

    pub fn free_elems(&mut self, count: usize) {
        self.curr_elems = self.curr_elems.saturating_sub(count);
    }

    pub fn allocated_bytes(&self) -> usize {
        self.page_count.saturating_mul(self.page_size)
    }

    pub fn live_bytes(&self) -> usize {
        self.curr_elems.saturating_mul(self.elem_size)
    }

    /// Internal fragmentation ratio in basis points (`0..=10_000`).
    /// Returns `0` when no pages are allocated.
    pub fn fragmentation_bps(&self) -> u32 {
        let total = self.allocated_bytes();
        if total == 0 {
            return 0;
        }
        let wasted = total.saturating_sub(self.live_bytes());
        ((wasted as u128 * 10_000) / total as u128) as u32
    }

    /// Floating-point internal fragmentation ratio in `[0.0, 1.0]`.
    pub fn fragmentation_ratio(&self) -> f64 {
        let total = self.allocated_bytes();
        if total == 0 {
            return 0.0;
        }
        (total.saturating_sub(self.live_bytes()) as f64) / (total as f64)
    }
}

// 2. Recount Telemetry (`osfmk/kern/recount.h`)
/// `recount_topo_t`
pub const RCT_TOPO_SYSTEM: u32 = 0;
pub const RCT_TOPO_CPU: u32 = 1;
pub const RCT_TOPO_CPU_KIND: u32 = 2;
pub const RCT_TOPO_COUNT: u32 = 3;

/// `recount_cpu_kind_t`
pub const RCT_CPU_PERFORMANCE: u32 = 0;
pub const RCT_CPU_MP_EFFICIENT: u32 = 1;
pub const RCT_CPU_EFFICIENCY_2KIND: u32 = 1;
pub const RCT_CPU_EFFICIENCY_3KIND: u32 = 2;

/// `recount_level_t`
pub const RCT_LVL_KERNEL: u32 = 0;
pub const RCT_LVL_USER: u32 = 1;
pub const RCT_LVL_SECURE: u32 = 2;
pub const RCT_LVL_COUNT: u32 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecountUsage {
    pub user_time_mach: u64,
    pub system_time_mach: u64,
    pub cycles: u64,
    pub instructions: u64,
    pub energy_nj: u64,
}

impl RecountUsage {
    pub const fn new() -> Self {
        Self { user_time_mach: 0, system_time_mach: 0, cycles: 0, instructions: 0, energy_nj: 0 }
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.user_time_mach = self.user_time_mach.saturating_add(other.user_time_mach);
        self.system_time_mach = self.system_time_mach.saturating_add(other.system_time_mach);
        self.cycles = self.cycles.saturating_add(other.cycles);
        self.instructions = self.instructions.saturating_add(other.instructions);
        self.energy_nj = self.energy_nj.saturating_add(other.energy_nj);
    }

    pub const fn total_time_mach(&self) -> u64 {
        self.user_time_mach.saturating_add(self.system_time_mach)
    }

    /// Computes IPC (`instructions / cycles`), returning `0.0` when `cycles == 0`.
    pub fn ipc(&self) -> f64 {
        if self.cycles == 0 {
            0.0
        } else {
            (self.instructions as f64) / (self.cycles as f64)
        }
    }
}

/// Aggregates `RecountUsage` by CPU kind (e.g. P-core vs E-core).
#[derive(Debug, Default)]
pub struct RecountPlanAccumulator {
    by_kind: BTreeMap<u32, RecountUsage>,
}

impl RecountPlanAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, cpu_kind: u32, delta: RecountUsage) {
        self.by_kind.entry(cpu_kind).or_default().add_assign(&delta);
    }

    pub fn usage_for_kind(&self, cpu_kind: u32) -> RecountUsage {
        self.by_kind.get(&cpu_kind).copied().unwrap_or_default()
    }

    pub fn total_usage(&self) -> RecountUsage {
        let mut sum = RecountUsage::new();
        for u in self.by_kind.values() {
            sum.add_assign(u);
        }
        sum
    }

    pub fn ipc_for_kind(&self, cpu_kind: u32) -> f64 {
        self.usage_for_kind(cpu_kind).ipc()
    }

    pub fn total_ipc(&self) -> f64 {
        self.total_usage().ipc()
    }
}

// 3. Lock Group & Stats (`osfmk/kern/lock_group.h`, `osfmk/kern/lock_stat.h`)
pub const LCK_GRP_ATTR_NONE: u32 = 0x0000_0000;
pub const LCK_GRP_ATTR_ID_MASK: u32 = 0x0000_ffff;
pub const LCK_GRP_ATTR_STAT: u32 = 0x0001_0000;
pub const LCK_GRP_ATTR_TIME_STAT: u32 = 0x0002_0000;
pub const LCK_GRP_ATTR_DEBUG: u32 = 0x0004_0000;
pub const LCK_GRP_ATTR_ALLOCATED: u32 = 0x8000_0000;
pub const LCK_GRP_MAX_NAME: usize = 64;

/// Selected `lockstat` probe IDs from `osfmk/kern/lock_stat.h`.
pub const LS_NO_PROBE: u32 = 0;
pub const LS_LCK_SPIN_LOCK_ACQUIRE: u32 = 1;
pub const LS_LCK_SPIN_LOCK_SPIN: u32 = 2;
pub const LS_LCK_SPIN_UNLOCK_RELEASE: u32 = 3;
pub const LS_LCK_MTX_LOCK_ACQUIRE: u32 = 4;
pub const LS_LCK_MTX_LOCK_BLOCK: u32 = 9;
pub const LS_LCK_MTX_LOCK_ADAPTIVE_SPIN: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockGroupStatRecord {
    pub grp_name: String,
    pub attr_flags: u32,
    pub mtx_cnt: u32,
    pub rw_cnt: u32,
    pub spin_cnt: u32,
    pub util_cnt: u64,
    pub miss_cnt: u64,
    pub wait_cnt: u64,
}

impl LockGroupStatRecord {
    pub fn new(name: &str, attr_flags: u32) -> Self {
        let mut truncated = String::new();
        for ch in name.chars().take(LCK_GRP_MAX_NAME - 1) {
            truncated.push(ch);
        }
        Self {
            grp_name: truncated,
            attr_flags,
            mtx_cnt: 0,
            rw_cnt: 0,
            spin_cnt: 0,
            util_cnt: 0,
            miss_cnt: 0,
            wait_cnt: 0,
        }
    }

    pub const fn stats_enabled(&self) -> bool {
        (self.attr_flags & (LCK_GRP_ATTR_STAT | LCK_GRP_ATTR_TIME_STAT)) != 0
    }

    pub fn contention_ratio(&self) -> f64 {
        if self.util_cnt == 0 {
            0.0
        } else {
            (self.miss_cnt as f64) / (self.util_cnt as f64)
        }
    }
}

// 4. Kernel Startup Phase DAG (`osfmk/kern/startup.h`)
/// Verbatim `startup_subsystem_id_t` values (`osfmk/kern/startup.h`).
pub const STARTUP_SUB_NONE: u32 = 0;
pub const STARTUP_SUB_TUNABLES: u32 = 1;
pub const STARTUP_SUB_TIMEOUTS: u32 = 2;
pub const STARTUP_SUB_LOCKS: u32 = 3;
pub const STARTUP_SUB_KPRINTF: u32 = 4;
pub const STARTUP_SUB_PMAP_STEAL: u32 = 5;
pub const STARTUP_SUB_KMEM: u32 = 6;
pub const STARTUP_SUB_ZALLOC: u32 = 7;
pub const STARTUP_SUB_KTRACE: u32 = 8;
pub const STARTUP_SUB_PERCPU: u32 = 9;
pub const STARTUP_SUB_SCHED: u32 = 10;
pub const STARTUP_SUB_EVENT: u32 = 11;
pub const STARTUP_SUB_CODESIGNING: u32 = 12;
pub const STARTUP_SUB_OSLOG: u32 = 13;
pub const STARTUP_SUB_MACH_IPC: u32 = 14;
pub const STARTUP_SUB_THREAD_CALL: u32 = 15;
pub const STARTUP_SUB_SYSCTL: u32 = 16;
pub const STARTUP_SUB_EXCLAVES: u32 = 17;
pub const STARTUP_SUB_EARLY_BOOT: u32 = 18;
pub const STARTUP_SUB_LOCKDOWN: u32 = u32::MAX;

/// Verbatim `startup_rank_t` values (`osfmk/kern/startup.h`).
pub const STARTUP_RANK_FIRST: u32 = 0;
pub const STARTUP_RANK_SECOND: u32 = 1;
pub const STARTUP_RANK_THIRD: u32 = 2;
pub const STARTUP_RANK_FOURTH: u32 = 3;
pub const STARTUP_RANK_MIDDLE: u32 = 0x7fff_ffff;
pub const STARTUP_RANK_LAST: u32 = 0xffff_ffff;

pub const fn startup_rank_nth(n: u32) -> u32 {
    n.saturating_sub(1)
}

pub const fn startup_rank_late_nth(n: u32) -> u32 {
    STARTUP_RANK_MIDDLE.saturating_add(1).saturating_add(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupError {
    AlreadyLockedDown,
    OutOfOrderSubsystem { current: u32, requested: u32 },
    OutOfOrderRank { current: u32, requested: u32 },
}

/// Monotonic boot-phase tracker rejecting registrations after rank/subsystem freeze.
#[derive(Debug)]
pub struct StartupPhaseTracker {
    current_sub: u32,
    current_rank: u32,
    registered: Vec<(u32, u32, String)>,
}

impl Default for StartupPhaseTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupPhaseTracker {
    pub const fn new() -> Self {
        Self {
            current_sub: STARTUP_SUB_NONE,
            current_rank: STARTUP_RANK_FIRST,
            registered: Vec::new(),
        }
    }

    pub const fn current_phase(&self) -> (u32, u32) {
        (self.current_sub, self.current_rank)
    }

    pub fn is_locked_down(&self) -> bool {
        self.current_sub == STARTUP_SUB_LOCKDOWN
    }

    pub fn register(&mut self, sub: u32, rank: u32, label: &str) -> Result<(), StartupError> {
        if self.current_sub == STARTUP_SUB_LOCKDOWN {
            return Err(StartupError::AlreadyLockedDown);
        }
        if sub < self.current_sub {
            return Err(StartupError::OutOfOrderSubsystem {
                current: self.current_sub,
                requested: sub,
            });
        }
        if sub == self.current_sub && rank < self.current_rank {
            return Err(StartupError::OutOfOrderRank {
                current: self.current_rank,
                requested: rank,
            });
        }
        self.registered.push((sub, rank, String::from(label)));
        Ok(())
    }

    pub fn advance_to(&mut self, sub: u32, rank: u32) -> Result<(), StartupError> {
        if self.current_sub == STARTUP_SUB_LOCKDOWN {
            return Err(StartupError::AlreadyLockedDown);
        }
        if sub < self.current_sub {
            return Err(StartupError::OutOfOrderSubsystem {
                current: self.current_sub,
                requested: sub,
            });
        }
        if sub == self.current_sub && rank < self.current_rank {
            return Err(StartupError::OutOfOrderRank {
                current: self.current_rank,
                requested: rank,
            });
        }
        self.current_sub = sub;
        self.current_rank = rank;
        Ok(())
    }

    pub fn lockdown(&mut self) {
        self.current_sub = STARTUP_SUB_LOCKDOWN;
        self.current_rank = STARTUP_RANK_LAST;
    }

    pub fn registered_count(&self) -> usize {
        self.registered.len()
    }
}
