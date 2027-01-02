#![forbid(unsafe_code)]

//! Authentic Darwin 25 (`xnu-12377.121.6`) constants, LP64 wire codecs, and pure
//! validators for `osfmk/kern/{ledger,coalition,turnstile,thread_group}.h`,
//! `osfmk/mach/{coalition,sfi_class,task_ledger}.h`, `osfmk/corpses/task_corpse.h`,
//! and `osfmk/vm/vm_compressor_xnu.h`.

#[inline] fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes([b[o], b[o+1], b[o+2], b[o+3], b[o+4], b[o+5], b[o+6], b[o+7]]) }
#[inline] fn rd_i64(b: &[u8], o: usize) -> i64 { rd_u64(b, o) as i64 }
#[inline] fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o+1], b[o+2], b[o+3]]) }

// --- osfmk/kern/ledger.h & osfmk/mach/task_ledger.h ---
pub const LEDGER_INFO: i32 = 0;
pub const LEDGER_ENTRY_INFO: i32 = 1;
pub const LEDGER_TEMPLATE_INFO: i32 = 2;
pub const LEDGER_LIMIT: i32 = 3;
pub const LEDGER_ENTRY_INFO_V2: i32 = 4;
pub const LEDGER_MAX_CMD: i32 = LEDGER_ENTRY_INFO_V2;
pub const LEDGER_NAME_MAX: usize = 32;
pub const LEDGER_HEADER_SIZE: usize = 32;
pub const LEDGER_ENTRY_SMALL_SIZE: usize = 16;
pub const LEDGER_ENTRY_SIZE: usize = 48;
pub const LEDGER_SCALABLE_MAX: usize = 64;

pub const LFEAT_NONE: u32 = 0x0000_0000;
pub const LFEAT_SCALABLE: u32 = 0x0040_0000;
pub const LFEAT_ASSERT_POSITIVE: u32 = 0x0080_0000;
pub const LFEAT_DEBIT: u32 = 0x0800_0000;
pub const LFEAT_MAXIMUM: u32 = 0x1000_0000;
pub const LFEAT_REFILL: u32 = 0x2000_0000;
pub const LFEAT_CALLBACK: u32 = 0x4000_0000;
pub const LFEAT_DIAG: u32 = 0x8000_0000;
pub const LFEAT_LIMIT_MASK: u32 = LFEAT_REFILL | LFEAT_CALLBACK | LFEAT_DIAG;
pub const LFEAT_LARGE_MASK: u32 = LFEAT_DEBIT | LFEAT_MAXIMUM | LFEAT_LIMIT_MASK;

pub const LEDGER_WARNING_LEVEL_CRITICAL: u16 = 0;
pub const LEDGER_WARNING_LEVEL_WARNING: u16 = 1;
pub const LEDGER_WARNING_LEVEL_DIAG: u16 = 2;
pub const LEDGER_TPL_NONE: u32 = 0x00;
pub const LEDGER_TPL_SCALABLE: u32 = 0x01;
pub const LEDGER_TPL_SECURE_ALLOC: u32 = 0x02;

pub const ITEM_THREADS: i32 = 0;
pub const ITEM_TASKS: i32 = 1;
pub const ITEM_VM: i32 = 2;
pub const LEDGER_N_ITEMS: i32 = 3;
pub const LEDGER_UNLIMITED: u64 = 0;

#[inline] pub const fn is_valid_ledger_cmd(cmd: i32) -> bool { cmd >= LEDGER_INFO && cmd <= LEDGER_MAX_CMD }
#[inline] pub const fn is_valid_ledger_features(feat: u32) -> bool {
    let known = LFEAT_SCALABLE | LFEAT_ASSERT_POSITIVE | LFEAT_LARGE_MASK;
    (feat & !known) == 0 && !((feat & LFEAT_SCALABLE) != 0 && (feat & LFEAT_REFILL) != 0) && !((feat & LFEAT_MAXIMUM) != 0 && (feat & LFEAT_REFILL) != 0)
}

/// LP64 wire layout for `struct ledger_entry_info` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerEntryInfoWire {
    pub lei_balance: i64, pub lei_credit: i64, pub lei_debit: i64,
    pub lei_limit: u64, pub lei_refill_period: u64, pub lei_last_refill: u64,
}
impl LedgerEntryInfoWire {
    pub const WIRE_SIZE: usize = 48;
    pub fn to_le_bytes(self) -> [u8; Self::WIRE_SIZE] {
        let mut o = [0u8; Self::WIRE_SIZE];
        o[0..8].copy_from_slice(&self.lei_balance.to_le_bytes());
        o[8..16].copy_from_slice(&self.lei_credit.to_le_bytes());
        o[16..24].copy_from_slice(&self.lei_debit.to_le_bytes());
        o[24..32].copy_from_slice(&self.lei_limit.to_le_bytes());
        o[32..40].copy_from_slice(&self.lei_refill_period.to_le_bytes());
        o[40..48].copy_from_slice(&self.lei_last_refill.to_le_bytes());
        o
    }
    pub fn from_le_bytes(b: [u8; Self::WIRE_SIZE]) -> Self {
        Self { lei_balance: rd_i64(&b, 0), lei_credit: rd_i64(&b, 8), lei_debit: rd_i64(&b, 16), lei_limit: rd_u64(&b, 24), lei_refill_period: rd_u64(&b, 32), lei_last_refill: rd_u64(&b, 40) }
    }
}

/// LP64 wire layout for `struct ledger_entry_info_v2` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerEntryInfoV2Wire {
    pub lei_balance: i64, pub lei_credit: i64, pub lei_debit: i64,
    pub lei_limit: u64, pub lei_refill_period: u64, pub lei_last_refill: u64,
    pub lei_lifetime_max: i64, pub lei_reserved: [u64; 4],
}
impl LedgerEntryInfoV2Wire {
    pub const WIRE_SIZE: usize = 88;
    pub fn to_le_bytes(self) -> [u8; Self::WIRE_SIZE] {
        let mut o = [0u8; Self::WIRE_SIZE];
        let base = LedgerEntryInfoWire { lei_balance: self.lei_balance, lei_credit: self.lei_credit, lei_debit: self.lei_debit, lei_limit: self.lei_limit, lei_refill_period: self.lei_refill_period, lei_last_refill: self.lei_last_refill };
        o[0..48].copy_from_slice(&base.to_le_bytes());
        o[48..56].copy_from_slice(&self.lei_lifetime_max.to_le_bytes());
        for i in 0..4 { o[56 + i * 8..64 + i * 8].copy_from_slice(&self.lei_reserved[i].to_le_bytes()); }
        o
    }
    pub fn from_le_bytes(b: [u8; Self::WIRE_SIZE]) -> Self {
        Self { lei_balance: rd_i64(&b, 0), lei_credit: rd_i64(&b, 8), lei_debit: rd_i64(&b, 16), lei_limit: rd_u64(&b, 24), lei_refill_period: rd_u64(&b, 32), lei_last_refill: rd_u64(&b, 40), lei_lifetime_max: rd_i64(&b, 48), lei_reserved: [rd_u64(&b, 56), rd_u64(&b, 64), rd_u64(&b, 72), rd_u64(&b, 80)] }
    }
}

// --- osfmk/mach/coalition.h & osfmk/kern/coalition.h ---
pub const COALITION_CREATE_FLAGS_MASK: u32 = 0xFF3;
pub const COALITION_CREATE_FLAGS_PRIVILEGED: u32 = 0x01;
pub const COALITION_CREATE_FLAGS_EFFICIENT: u32 = 0x02;
pub const COALITION_CREATE_FLAGS_TYPE_MASK: u32 = 0xF0;
pub const COALITION_CREATE_FLAGS_TYPE_SHIFT: u32 = 4;
pub const COALITION_CREATE_FLAGS_ROLE_MASK: u32 = 0xF00;
pub const COALITION_CREATE_FLAGS_ROLE_SHIFT: u32 = 8;

pub const COALITION_ROLE_UNDEF: i32 = 0;
pub const COALITION_ROLE_SYSTEM: i32 = 1;
pub const COALITION_ROLE_BACKGROUND: i32 = 2;
pub const COALITION_ROLE_ADAPTIVE: i32 = 3;
pub const COALITION_ROLE_INTERACTIVE: i32 = 4;
pub const COALITION_NUM_ROLES: i32 = 5;

pub const COALITION_TYPE_RESOURCE: i32 = 0;
pub const COALITION_TYPE_JETSAM: i32 = 1;
pub const COALITION_TYPE_MAX: i32 = 1;
pub const COALITION_NUM_TYPES: i32 = COALITION_TYPE_MAX + 1;

pub const COALITION_TASKROLE_NONE: i32 = -1;
pub const COALITION_TASKROLE_UNDEF: i32 = 0;
pub const COALITION_TASKROLE_LEADER: i32 = 1;
pub const COALITION_TASKROLE_XPC: i32 = 2;
pub const COALITION_TASKROLE_EXT: i32 = 3;
pub const COALITION_NUM_TASKROLES: i32 = 4;
pub const COALITION_ROLEMASK_ALLROLES: u32 = (1 << COALITION_NUM_TASKROLES) - 1;
pub const COALITION_ROLEMASK_UNDEF: u32 = 1 << COALITION_TASKROLE_UNDEF;
pub const COALITION_ROLEMASK_LEADER: u32 = 1 << COALITION_TASKROLE_LEADER;
pub const COALITION_ROLEMASK_XPC: u32 = 1 << COALITION_TASKROLE_XPC;
pub const COALITION_ROLEMASK_EXT: u32 = 1 << COALITION_TASKROLE_EXT;

pub const COALITION_SORT_NOSORT: i32 = 0;
pub const COALITION_SORT_DEFAULT: i32 = 1;
pub const COALITION_SORT_MEM_ASC: i32 = 2;
pub const COALITION_SORT_MEM_DEC: i32 = 3;
pub const COALITION_SORT_USER_ASC: i32 = 4;
pub const COALITION_SORT_USER_DEC: i32 = 5;
pub const COALITION_NUM_SORT: i32 = 6;
pub const COALITION_NUM_THREAD_QOS_TYPES: usize = 7;

pub const COALITION_FLAGS_EFFICIENT: u32 = 0x1;
pub const COALITION_EFFICIENCY_VALID_FLAGS: u32 = COALITION_FLAGS_EFFICIENT;
pub const COALITION_ID_KERNEL: u64 = 1;
pub const COALITION_OP_CREATE: i32 = 1;
pub const COALITION_OP_TERMINATE: i32 = 2;
pub const COALITION_OP_REAP: i32 = 3;
pub const COALITION_INFO_RESOURCE_USAGE: i32 = 1;
pub const COALITION_INFO_SET_NAME: i32 = 2;
pub const COALITION_INFO_SET_EFFICIENCY: i32 = 3;
pub const COALITION_INFO_GET_DEBUG_INFO: i32 = 4;
pub const COALITION_INFO_PID_LIST: i32 = 5;
pub const COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT: i32 = 1;
pub const COALITION_MAX_LOGICAL_WRITES_LIMIT: u64 = 1u64 << 24;
pub const COALITION_LEDGER_MONITOR_INTERVAL_SECS: u64 = 24 * 60 * 60;
pub const CGE_SELF: u32 = 0x1;
pub const CGE_BILLED: u32 = 0x2;
pub const CGE_OTHERS: u32 = 0x4;

#[inline] pub const fn coalition_create_flags_get_type(f: u32) -> u32 { (f & COALITION_CREATE_FLAGS_TYPE_MASK) >> COALITION_CREATE_FLAGS_TYPE_SHIFT }
#[inline] pub const fn coalition_create_flags_set_type(f: u32, t: u32) -> u32 { (f & !COALITION_CREATE_FLAGS_TYPE_MASK) | ((t << COALITION_CREATE_FLAGS_TYPE_SHIFT) & COALITION_CREATE_FLAGS_TYPE_MASK) }
#[inline] pub const fn coalition_create_flags_get_role(f: u32) -> u32 { (f & COALITION_CREATE_FLAGS_ROLE_MASK) >> COALITION_CREATE_FLAGS_ROLE_SHIFT }
#[inline] pub const fn coalition_create_flags_set_role(f: u32, r: u32) -> u32 { (f & !COALITION_CREATE_FLAGS_ROLE_MASK) | ((r << COALITION_CREATE_FLAGS_ROLE_SHIFT) & COALITION_CREATE_FLAGS_ROLE_MASK) }
#[inline] pub const fn is_valid_coalition_type(t: i32) -> bool { t >= COALITION_TYPE_RESOURCE && t <= COALITION_TYPE_MAX }
#[inline] pub const fn is_valid_coalition_role(r: i32) -> bool { r >= COALITION_ROLE_UNDEF && r < COALITION_NUM_ROLES }
#[inline] pub const fn is_valid_coalition_taskrole(r: i32) -> bool { r >= COALITION_TASKROLE_NONE && r < COALITION_NUM_TASKROLES }
#[inline] pub const fn is_valid_coalition_sort(s: i32) -> bool { s >= COALITION_SORT_NOSORT && s < COALITION_NUM_SORT }

/// LP64 wire layout for `struct coalinfo_debuginfo` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoalInfoDebugInfoWire {
    pub thread_group_id: u64, pub thread_group_recommendation: u32, pub thread_group_flags: u32,
    pub focal_task_count: u32, pub nonfocal_task_count: u32, pub game_task_count: u32, pub carplay_task_count: u32,
}
impl CoalInfoDebugInfoWire {
    pub const WIRE_SIZE: usize = 32;
    pub fn to_le_bytes(self) -> [u8; Self::WIRE_SIZE] {
        let mut o = [0u8; Self::WIRE_SIZE];
        o[0..8].copy_from_slice(&self.thread_group_id.to_le_bytes());
        o[8..12].copy_from_slice(&self.thread_group_recommendation.to_le_bytes());
        o[12..16].copy_from_slice(&self.thread_group_flags.to_le_bytes());
        o[16..20].copy_from_slice(&self.focal_task_count.to_le_bytes());
        o[20..24].copy_from_slice(&self.nonfocal_task_count.to_le_bytes());
        o[24..28].copy_from_slice(&self.game_task_count.to_le_bytes());
        o[28..32].copy_from_slice(&self.carplay_task_count.to_le_bytes());
        o
    }
    pub fn from_le_bytes(b: [u8; Self::WIRE_SIZE]) -> Self {
        Self { thread_group_id: rd_u64(&b, 0), thread_group_recommendation: rd_u32(&b, 8), thread_group_flags: rd_u32(&b, 12), focal_task_count: rd_u32(&b, 16), nonfocal_task_count: rd_u32(&b, 20), game_task_count: rd_u32(&b, 24), carplay_task_count: rd_u32(&b, 28) }
    }
}

/// LP64 wire layout for `struct procinfo_coalinfo` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcInfoCoalInfoWire { pub coalition_id: u64, pub coalition_type: u32, pub coalition_tasks: u32 }
impl ProcInfoCoalInfoWire {
    pub const WIRE_SIZE: usize = 16;
    pub fn to_le_bytes(self) -> [u8; Self::WIRE_SIZE] {
        let mut o = [0u8; Self::WIRE_SIZE];
        o[0..8].copy_from_slice(&self.coalition_id.to_le_bytes());
        o[8..12].copy_from_slice(&self.coalition_type.to_le_bytes());
        o[12..16].copy_from_slice(&self.coalition_tasks.to_le_bytes());
        o
    }
    pub fn from_le_bytes(b: [u8; Self::WIRE_SIZE]) -> Self {
        Self { coalition_id: rd_u64(&b, 0), coalition_type: rd_u32(&b, 8), coalition_tasks: rd_u32(&b, 12) }
    }
}

// --- osfmk/kern/turnstile.h ---
pub const TURNSTILE_MAX_HOP_DEFAULT: u32 = 10;
pub const TURNSTILE_NONE: u8 = 0;
pub const TURNSTILE_KERNEL_MUTEX: u8 = 1;
pub const TURNSTILE_ULOCK: u8 = 2;
pub const TURNSTILE_PTHREAD_MUTEX: u8 = 3;
pub const TURNSTILE_SYNC_IPC: u8 = 4;
pub const TURNSTILE_WORKLOOPS: u8 = 5;
pub const TURNSTILE_WORKQS: u8 = 6;
pub const TURNSTILE_KNOTE: u8 = 7;
pub const TURNSTILE_SLEEP_INHERITOR: u8 = 8;
pub const TURNSTILE_EPOCH_KERNEL: u8 = 9;
pub const TURNSTILE_EPOCH_USER: u8 = 10;
pub const TURNSTILE_TOTAL_TYPES: u8 = 11;

pub const TURNSTILE_PROMOTE_NONE: u32 = 0;
pub const TURNSTILE_KERNEL_PROMOTE: u32 = 0x1;
pub const TURNSTILE_USER_PROMOTE: u32 = 0x2;
pub const TURNSTILE_USER_IPC_PROMOTE: u32 = 0x4;
pub const TURNSTILE_HASH_LOCK_POLICY_NONE: u32 = 0;
pub const TURNSTILE_IRQ_UNSAFE_HASH: u32 = 0x1;
pub const TURNSTILE_LOCKED_HASH: u32 = 0x2;

pub const TURNSTILE_STATE_THREAD: u8 = 0x1;
pub const TURNSTILE_STATE_FREELIST: u8 = 0x2;
pub const TURNSTILE_STATE_HASHTABLE: u8 = 0x4;
pub const TURNSTILE_STATE_PROPRIETOR: u8 = 0x8;

pub const TURNSTILE_UPDATE_FLAGS_NONE: u8 = 0;
pub const TURNSTILE_IMMEDIATE_UPDATE: u8 = 0x1;
pub const TURNSTILE_DELAYED_UPDATE: u8 = 0x2;
pub const TURNSTILE_INHERITOR_THREAD: u8 = 0x4;
pub const TURNSTILE_INHERITOR_TURNSTILE: u8 = 0x8;
pub const TURNSTILE_INHERITOR_NEEDS_PRI_UPDATE: u8 = 0x10;
pub const TURNSTILE_NEEDS_PRI_UPDATE: u8 = 0x20;
pub const TURNSTILE_INHERITOR_WORKQ: u8 = 0x40;
pub const TURNSTILE_UPDATE_BOOST: u8 = 0x80;

pub const TSU_FLAGS_NONE: u32 = 0;
pub const TSU_TURNSTILE_BLOCK_COUNT: u32 = 0x1;
pub const TSU_REGULAR_WAITQ_BLOCK_COUNT: u32 = 0x2;
pub const TSU_PRI_PROPAGATION: u32 = 0x4;
pub const TSU_NO_INHERITOR: u32 = 0x8;
pub const TSU_NO_TURNSTILE: u32 = 0x10;
pub const TSU_NO_PRI_CHANGE_NEEDED: u32 = 0x20;
pub const TSU_THREAD_RUNNABLE: u32 = 0x40;
pub const TSU_ABOVE_UI_PRI_CHANGE: u32 = 0x80;
pub const TSU_THREAD_ARG: u32 = 0x100;
pub const TSU_TURNSTILE_ARG: u32 = 0x200;
pub const TSU_BOOST_ARG: u32 = 0x400;

pub const CTSID_BITS: u32 = 20;
pub const CTSID_MASK: u32 = (1u32 << CTSID_BITS) - 1;
pub const CTSID_MAX: u32 = CTSID_MASK - 1;
pub const SYSCTL_TURNSTILE_TEST_USER_DEFAULT: i32 = 1;
pub const SYSCTL_TURNSTILE_TEST_USER_HASHTABLE: i32 = 2;
pub const SYSCTL_TURNSTILE_TEST_KERNEL_DEFAULT: i32 = 3;
pub const SYSCTL_TURNSTILE_TEST_KERNEL_HASHTABLE: i32 = 4;

#[inline] pub const fn is_valid_turnstile_type(ts_type: u8) -> bool { ts_type < TURNSTILE_TOTAL_TYPES }
#[inline] pub const fn encode_ctsid(id: u32, upper_flags: u32) -> Option<u32> { if id > CTSID_MAX { None } else { Some((id & CTSID_MASK) | (upper_flags & !CTSID_MASK)) } }
#[inline] pub const fn decode_ctsid(raw: u32) -> u32 { raw & CTSID_MASK }

// --- osfmk/kern/thread_group.h ---
pub const THREAD_GROUP_MAXNAME: usize = 32;
pub const THREAD_GROUP_SYSTEM: u64 = 0;
pub const THREAD_GROUP_BACKGROUND: u64 = 1;
pub const THREAD_GROUP_VM: u64 = 3;
pub const THREAD_GROUP_IO_STORAGE: u64 = 4;
pub const THREAD_GROUP_PERF_CONTROLLER: u64 = 5;
pub const THREAD_GROUP_CELLULAR: u64 = 6;
pub const THREAD_GROUP_INVALID: u64 = u64::MAX;

pub const THREAD_GROUP_EXCLUSIVE_FLAGS_MASK: u32 = 0xFF;
pub const THREAD_GROUP_FLAGS_DEFAULT: u32 = 0x0;
pub const THREAD_GROUP_FLAGS_EFFICIENT: u32 = 0x1;
pub const THREAD_GROUP_FLAGS_APPLICATION: u32 = 0x2;
pub const THREAD_GROUP_FLAGS_CRITICAL: u32 = 0x4;
pub const THREAD_GROUP_FLAGS_BEST_EFFORT: u32 = 0x8;
pub const THREAD_GROUP_FLAGS_UI_APP: u32 = 0x100;
pub const THREAD_GROUP_FLAGS_MANAGED: u32 = 0x200;
pub const THREAD_GROUP_FLAGS_STRICT_TIMERS: u32 = 0x400;
pub const THREAD_GROUP_FLAGS_GAME_MODE: u32 = 0x800;
pub const THREAD_GROUP_FLAGS_CARPLAY_MODE: u32 = 0x1000;
pub const THREAD_GROUP_FLAGS_EXCLUSIVE: u32 = THREAD_GROUP_FLAGS_EFFICIENT | THREAD_GROUP_FLAGS_APPLICATION | THREAD_GROUP_FLAGS_CRITICAL | THREAD_GROUP_FLAGS_BEST_EFFORT;
pub const THREAD_GROUP_FLAGS_SHARED: u32 = THREAD_GROUP_FLAGS_UI_APP | THREAD_GROUP_FLAGS_MANAGED | THREAD_GROUP_FLAGS_STRICT_TIMERS | THREAD_GROUP_FLAGS_GAME_MODE | THREAD_GROUP_FLAGS_CARPLAY_MODE;
pub const THREAD_GROUP_FLAGS_ABSENT: u32 = 0xFFFF_FFFF;

#[inline] pub const fn is_valid_thread_group_flags(flags: u32) -> bool {
    (flags & !(THREAD_GROUP_FLAGS_EXCLUSIVE | THREAD_GROUP_FLAGS_SHARED)) == 0 && (flags & THREAD_GROUP_EXCLUSIVE_FLAGS_MASK).count_ones() <= 1
}

// --- osfmk/mach/sfi_class.h ---
pub const SFI_CLASS_DEFINITIONS: u32 = 20_140_526;
pub const MAX_SFI_CLASS_ID: u32 = 0x12;
pub const SFI_CLASS_UNSPECIFIED: u32 = 0x00;
pub const SFI_CLASS_DARWIN_BG: u32 = 0x01;
pub const SFI_CLASS_APP_NAP: u32 = 0x02;
pub const SFI_CLASS_MANAGED_FOCAL: u32 = 0x03;
pub const SFI_CLASS_MANAGED_NONFOCAL: u32 = 0x04;
pub const SFI_CLASS_MANAGED: u32 = SFI_CLASS_MANAGED_FOCAL;
pub const SFI_CLASS_DEFAULT_FOCAL: u32 = 0x05;
pub const SFI_CLASS_DEFAULT_NONFOCAL: u32 = 0x06;
pub const SFI_CLASS_DEFAULT: u32 = SFI_CLASS_DEFAULT_FOCAL;
pub const SFI_CLASS_KERNEL: u32 = 0x07;
pub const SFI_CLASS_OPTED_OUT: u32 = 0x08;
pub const SFI_CLASS_UTILITY: u32 = 0x09;
pub const SFI_CLASS_LEGACY_FOCAL: u32 = 0x0A;
pub const SFI_CLASS_LEGACY_NONFOCAL: u32 = 0x0B;
pub const SFI_CLASS_USER_INITIATED_FOCAL: u32 = 0x0C;
pub const SFI_CLASS_USER_INITIATED_NONFOCAL: u32 = 0x0D;
pub const SFI_CLASS_USER_INTERACTIVE_FOCAL: u32 = 0x0E;
pub const SFI_CLASS_USER_INTERACTIVE_NONFOCAL: u32 = 0x0F;
pub const SFI_CLASS_MAINTENANCE: u32 = 0x10;
pub const SFI_CLASS_RUNAWAY_MITIGATION: u32 = 0x11;
pub const MIN_SFI_WINDOW_USEC: u64 = 500;
#[inline] pub const fn is_valid_sfi_class(class_id: u32) -> bool { class_id < MAX_SFI_CLASS_ID }

// --- osfmk/corpses/task_corpse.h & osfmk/vm/vm_compressor_xnu.h ---
pub const CORPSEINFO_ALLOCATION_SIZE: usize = 1024 * 48;
pub const BTINFO_ALLOCATION_SIZE: usize = 1024 * 20;
pub const DEFAULT_TOTAL_CORPSES_ALLOWED: usize = 5;
pub const TOTAL_USER_FAULTS_ALLOWED: usize = 1;
pub const CORPSE_CRASHINFO_HAS_REF: u16 = 0x1;
pub const CORPSE_CRASHINFO_USER_FAULT: u16 = 0x2;

pub const C_SEG_OFFSET_BITS: u32 = 16;
pub const C_SLOT_MAX_INDEX: usize = 1 << 10;
pub const C_SEG_OFFSET_ALIGNMENT_MASK: u64 = 0x3;
pub const C_SEG_OFFSET_ALIGNMENT_BOUNDARY: u64 = 0x4;
pub const C_SLOT_PACKED_PTR_BITS_X86_64: u32 = 36;
pub const C_SLOT_PACKED_PTR_SHIFT_X86_64: u32 = 2;
pub const C_SLOT_C_SIZE_BITS_X86_64: u32 = 12;

pub const C_IS_EMPTY: u8 = 0;
pub const C_IS_FREE: u8 = 1;
pub const C_IS_FILLING: u8 = 2;
pub const C_ON_AGE_Q: u8 = 3;
pub const C_ON_SWAPOUT_Q: u8 = 4;
pub const C_ON_SWAPPEDOUT_Q: u8 = 5;
pub const C_ON_SWAPPEDOUTSPARSE_Q: u8 = 6;
pub const C_ON_SWAPPEDIN_Q: u8 = 7;
pub const C_ON_MAJORCOMPACT_Q: u8 = 8;
pub const C_ON_BAD_Q: u8 = 9;
pub const C_ON_SWAPIO_Q: u8 = 10;
pub const C_STATE_MAX: u8 = C_ON_SWAPIO_Q;

pub const C_SWAPOUT_NONE: u8 = 0x0;
pub const C_SWAPOUT_FREEZER: u8 = 0x1;
pub const C_SWAPOUT_DONATE: u8 = 0x2;
pub const C_SWAPOUT_RIPE: u8 = 0x3;
pub const C_SWAPOUT_REG: u8 = 0x4;
pub const C_SWAPOUT_DARKWAKE: u8 = 0x5;
pub const C_SWAPOUT_REASON_MAX: u8 = C_SWAPOUT_DARKWAKE;

pub const AVAILABLE_NON_COMPRESSED_MIN: u64 = 20_000;
pub const COMPRESSOR_FREE_RESERVED_LIMIT_DEFAULT: u64 = 128;
pub const HIBERNATE_FLUSHING_SECS_TO_COMPLETE: u64 = 120;

#[inline] pub const fn is_valid_c_state(state: u8) -> bool { state <= C_STATE_MAX }
#[inline] pub const fn is_valid_c_swapout_reason(reason: u8) -> bool { reason <= C_SWAPOUT_REASON_MAX }
#[inline] pub const fn c_seg_round_to_alignment(offset: u64) -> u64 { (offset + C_SEG_OFFSET_ALIGNMENT_MASK) & !C_SEG_OFFSET_ALIGNMENT_MASK }
