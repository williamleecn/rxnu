//! Authentic Darwin 25 (`xnu-12377.121.6`) `osfmk/mach/sync_policy.h`,
//! `clock_types.h`, `memory_object_types.h`, and `policy.h` constants and pure validators.

// ---------------------------------------------------------------------------
// osfmk/mach/sync_policy.h
// ---------------------------------------------------------------------------

/// Synchronizer wait ordering options (`sync_policy_t`).
pub const SYNC_POLICY_FIFO: i32 = 0x0;
pub const SYNC_POLICY_FIXED_PRIORITY: i32 = 0x1;
pub const SYNC_POLICY_REVERSED: i32 = 0x2;
pub const SYNC_POLICY_ORDER_MASK: i32 = 0x3;
pub const SYNC_POLICY_LIFO: i32 = SYNC_POLICY_FIFO | SYNC_POLICY_REVERSED;

/// `KERNEL_PRIVATE` obsolete flag retained for kext compatibility.
pub const SYNC_POLICY_PREPOST: i32 = 0x4;

/// `XNU_KERNEL_PRIVATE` mask of allowed user-space sync policies
/// (`SYNC_POLICY_FIXED_PRIORITY` is no longer supported).
pub const SYNC_POLICY_USER_MASK: i32 =
    SYNC_POLICY_FIFO | SYNC_POLICY_LIFO | SYNC_POLICY_PREPOST;

/// `XNU_KERNEL_PRIVATE` flag to initialize a synchronizer in the locked state.
pub const SYNC_POLICY_INIT_LOCKED: i32 = 0x08;

/// Returns `true` if `policy` contains only bits allowed by Darwin 25 `SYNC_POLICY_USER_MASK`.
#[inline]
pub const fn is_valid_user_sync_policy(policy: i32) -> bool {
    policy >= 0 && (policy & !SYNC_POLICY_USER_MASK) == 0
}

// ---------------------------------------------------------------------------
// osfmk/mach/clock_types.h
// ---------------------------------------------------------------------------

/// Reserved clock IDs for default clocks (`clock_id_t`).
pub const SYSTEM_CLOCK: i32 = 0;
pub const CALENDAR_CLOCK: i32 = 1;
pub const REALTIME_CLOCK: i32 = 0;

/// Clock attribute flavor names (`clock_flavor_t`).
pub const CLOCK_GET_TIME_RES: i32 = 1;
pub const CLOCK_ALARM_CURRES: i32 = 3;
pub const CLOCK_ALARM_MINRES: i32 = 4;
pub const CLOCK_ALARM_MAXRES: i32 = 5;

/// Standard time unit conversion factors.
pub const NSEC_PER_USEC: u64 = 1_000;
pub const USEC_PER_SEC: u64 = 1_000_000;
pub const NSEC_PER_SEC: u64 = 1_000_000_000;
pub const NSEC_PER_MSEC: u64 = 1_000_000;

/// Alarm parameter defines (`alarm_type_t`).
pub const ALRMTYPE: i32 = 0xff;
pub const TIME_ABSOLUTE: i32 = 0x00;
pub const TIME_RELATIVE: i32 = 0x01;

/// Returns `true` when `alarm_type` is valid per Darwin 25 `BAD_ALRMTYPE(t)`.
#[inline]
pub const fn is_valid_mach_alarm_type(alarm_type: i32) -> bool {
    (alarm_type & !TIME_RELATIVE) == 0
}

// ---------------------------------------------------------------------------
// osfmk/mach/memory_object_types.h
// ---------------------------------------------------------------------------

/// Memory object copy strategies (`memory_object_copy_strategy_t`).
pub const MEMORY_OBJECT_COPY_NONE: i32 = 0;
pub const MEMORY_OBJECT_COPY_CALL: i32 = 1;
pub const MEMORY_OBJECT_COPY_DELAY: i32 = 2;
pub const MEMORY_OBJECT_COPY_TEMPORARY: i32 = 3;
pub const MEMORY_OBJECT_COPY_SYMMETRIC: i32 = 4;
pub const MEMORY_OBJECT_COPY_INVALID: i32 = 5;
pub const MEMORY_OBJECT_COPY_DELAY_FORK: i32 = 6;

/// Memory object page return strategies (`memory_object_return_t`).
pub const MEMORY_OBJECT_RETURN_NONE: i32 = 0;
pub const MEMORY_OBJECT_RETURN_DIRTY: i32 = 1;
pub const MEMORY_OBJECT_RETURN_ALL: i32 = 2;
pub const MEMORY_OBJECT_RETURN_ANYTHING: i32 = 3;

/// Data lock request flags.
pub const MEMORY_OBJECT_DATA_FLUSH: i32 = 0x1;
pub const MEMORY_OBJECT_DATA_NO_CHANGE: i32 = 0x2;
pub const MEMORY_OBJECT_DATA_PURGE: i32 = 0x4;
pub const MEMORY_OBJECT_COPY_SYNC: i32 = 0x8;
pub const MEMORY_OBJECT_DATA_SYNC: i32 = 0x10;
pub const MEMORY_OBJECT_IO_SYNC: i32 = 0x20;
pub const MEMORY_OBJECT_DATA_FLUSH_ALL: i32 = 0x40;

/// Memory object info flavors and `mach_msg_type_number_t` word counts.
pub const MEMORY_OBJECT_INFO_MAX: usize = 1024;
pub const OLD_MEMORY_OBJECT_BEHAVIOR_INFO: i32 = 10;
pub const MEMORY_OBJECT_PERFORMANCE_INFO: i32 = 11;
pub const OLD_MEMORY_OBJECT_ATTRIBUTE_INFO: i32 = 12;
pub const MEMORY_OBJECT_ATTRIBUTE_INFO: i32 = 14;
pub const MEMORY_OBJECT_BEHAVIOR_INFO: i32 = 15;

pub const OLD_MEMORY_OBJECT_BEHAVE_INFO_COUNT: u32 = 3;
pub const OLD_MEMORY_OBJECT_ATTR_INFO_COUNT: u32 = 3;
pub const MEMORY_OBJECT_PERF_INFO_COUNT: u32 = 2;
pub const MEMORY_OBJECT_ATTR_INFO_COUNT: u32 = 4;
pub const MEMORY_OBJECT_BEHAVE_INFO_COUNT: u32 = 5;

/// Returns `true` if `flavor` is valid per Darwin 25 `invalid_memory_object_flavor(f)`.
#[inline]
pub const fn is_valid_memory_object_flavor(flavor: i32) -> bool {
    matches!(
        flavor,
        MEMORY_OBJECT_ATTRIBUTE_INFO
            | MEMORY_OBJECT_PERFORMANCE_INFO
            | OLD_MEMORY_OBJECT_BEHAVIOR_INFO
            | MEMORY_OBJECT_BEHAVIOR_INFO
            | OLD_MEMORY_OBJECT_ATTRIBUTE_INFO
    )
}

/// Options for `memory_object_release_name`.
pub const MEMORY_OBJECT_TERMINATE_IDLE: i32 = 0x1;
pub const MEMORY_OBJECT_RESPECT_CACHE: i32 = 0x2;
pub const MEMORY_OBJECT_RELEASE_NO_OP: i32 = 0x4;

/// Named entry processor caching options (`MAP_MEM_*`).
pub const MAP_MEM_NOOP: u32 = 0;
pub const MAP_MEM_COPYBACK: u32 = 1;
pub const MAP_MEM_IO: u32 = 2;
pub const MAP_MEM_WTHRU: u32 = 3;
pub const MAP_MEM_WCOMB: u32 = 4;
pub const MAP_MEM_INNERWBACK: u32 = 5;
pub const MAP_MEM_POSTED: u32 = 6;
pub const MAP_MEM_RT: u32 = 7;
pub const MAP_MEM_POSTED_REORDERED: u32 = 8;
pub const MAP_MEM_POSTED_COMBINED_REORDERED: u32 = 9;

pub const MAP_MEM_PROT_MASK: u32 = 0xFF;
pub const MAP_MEM_LEDGER_TAGGED: u32 = 0x00_2000;
pub const MAP_MEM_PURGABLE_KERNEL_ONLY: u32 = 0x00_4000;
pub const MAP_MEM_GRAB_SECLUDED: u32 = 0x00_8000;
pub const MAP_MEM_ONLY: u32 = 0x01_0000;
pub const MAP_MEM_NAMED_CREATE: u32 = 0x02_0000;
pub const MAP_MEM_PURGABLE: u32 = 0x04_0000;
pub const MAP_MEM_NAMED_REUSE: u32 = 0x08_0000;
pub const MAP_MEM_USE_DATA_ADDR: u32 = 0x10_0000;
pub const MAP_MEM_VM_COPY: u32 = 0x20_0000;
pub const MAP_MEM_VM_SHARE: u32 = 0x40_0000;
pub const MAP_MEM_4K_DATA_ADDR: u32 = 0x80_0000;

pub const MAP_MEM_FLAGS_MASK: u32 = 0x00FF_FF00;
pub const MAP_MEM_FLAGS_USER: u32 = MAP_MEM_PURGABLE_KERNEL_ONLY
    | MAP_MEM_GRAB_SECLUDED
    | MAP_MEM_ONLY
    | MAP_MEM_NAMED_CREATE
    | MAP_MEM_PURGABLE
    | MAP_MEM_NAMED_REUSE
    | MAP_MEM_USE_DATA_ADDR
    | MAP_MEM_VM_COPY
    | MAP_MEM_VM_SHARE
    | MAP_MEM_LEDGER_TAGGED
    | MAP_MEM_4K_DATA_ADDR;
pub const MAP_MEM_FLAGS_ALL: u32 = MAP_MEM_FLAGS_USER;

/// Universal Page List (`UPL`) sizing limits.
pub const MAX_UPL_TRANSFER_BYTES: usize = 1024 * 1024;
pub const MAX_UPL_SIZE_BYTES: usize = 1024 * 1024 * 64;

/// Universal Page List invocation flags (`upl_control_flags_t`).
pub const UPL_FLAGS_NONE: u64 = 0x0000_0000;
pub const UPL_COPYOUT_FROM: u64 = 0x0000_0001;
pub const UPL_PRECIOUS: u64 = 0x0000_0002;
pub const UPL_NO_SYNC: u64 = 0x0000_0004;
pub const UPL_CLEAN_IN_PLACE: u64 = 0x0000_0008;
pub const UPL_NOBLOCK: u64 = 0x0000_0010;
pub const UPL_RET_ONLY_DIRTY: u64 = 0x0000_0020;
pub const UPL_SET_INTERNAL: u64 = 0x0000_0040;
pub const UPL_QUERY_OBJECT_TYPE: u64 = 0x0000_0080;
pub const UPL_RET_ONLY_ABSENT: u64 = 0x0000_0100;
pub const UPL_FILE_IO: u64 = 0x0000_0200;
pub const UPL_SET_LITE: u64 = 0x0000_0400;
pub const UPL_SET_INTERRUPTIBLE: u64 = 0x0000_0800;
pub const UPL_SET_IO_WIRE: u64 = 0x0000_1000;
pub const UPL_FOR_PAGEOUT: u64 = 0x0000_2000;
pub const UPL_WILL_BE_DUMPED: u64 = 0x0000_4000;
pub const UPL_FORCE_DATA_SYNC: u64 = 0x0000_8000;

pub const UPL_PAGE_TICKET_MASK: u64 = 0x000F_0000;
pub const UPL_PAGE_TICKET_SHIFT: u32 = 16;

pub const UPL_BLOCK_ACCESS: u64 = 0x0010_0000;
pub const UPL_ENCRYPT: u64 = 0x0020_0000;
pub const UPL_NOZEROFILL: u64 = 0x0040_0000;
pub const UPL_WILL_MODIFY: u64 = 0x0080_0000;

pub const UPL_NEED_32BIT_ADDR: u64 = 0x0100_0000;
pub const UPL_UBC_MSYNC: u64 = 0x0200_0000;
pub const UPL_UBC_PAGEOUT: u64 = 0x0400_0000;
pub const UPL_UBC_PAGEIN: u64 = 0x0800_0000;
pub const UPL_REQUEST_SET_DIRTY: u64 = 0x1000_0000;
pub const UPL_REQUEST_NO_FAULT: u64 = 0x2000_0000;
pub const UPL_NOZEROFILLIO: u64 = 0x4000_0000;
pub const UPL_REQUEST_FORCE_COHERENCY: u64 = 0x8000_0000;

pub const UPL_CARRY_VA_TAG: u64 = 0x100_0000_0000;
pub const UPL_VALID_FLAGS: u64 = 0x1FF_FFFF_FFFF;

/// UPL abort error flags.
pub const UPL_ABORT_RESTART: u32 = 0x1;
pub const UPL_ABORT_UNAVAILABLE: u32 = 0x2;
pub const UPL_ABORT_ERROR: u32 = 0x4;
pub const UPL_ABORT_FREE_ON_EMPTY: u32 = 0x8;
pub const UPL_ABORT_DUMP_PAGES: u32 = 0x10;
pub const UPL_ABORT_NOTIFY_EMPTY: u32 = 0x20;
pub const UPL_ABORT_REFERENCE: u32 = 0x80;

/// UPL pages check flags.
pub const UPL_CHECK_DIRTY: u32 = 0x1;

/// UPL pagein/pageout flags.
pub const UPL_IOSYNC: u32 = 0x1;
pub const UPL_NOCOMMIT: u32 = 0x2;
pub const UPL_NORDAHEAD: u32 = 0x4;
pub const UPL_VNODE_PAGER: u32 = 0x8;
pub const UPL_MSYNC: u32 = 0x10;
pub const UPL_PAGING_ENCRYPTED: u32 = 0x20;
pub const UPL_KEEPCACHED: u32 = 0x40;
pub const UPL_NESTED_PAGEOUT: u32 = 0x80;
pub const UPL_IOSTREAMING: u32 = 0x100;
pub const UPL_IGNORE_VALID_PAGE_CHECK: u32 = 0x200;

/// UPL commit flags.
pub const UPL_COMMIT_FREE_ON_EMPTY: u32 = 0x1;
pub const UPL_COMMIT_CLEAR_DIRTY: u32 = 0x2;
pub const UPL_COMMIT_SET_DIRTY: u32 = 0x4;
pub const UPL_COMMIT_INACTIVATE: u32 = 0x8;
pub const UPL_COMMIT_NOTIFY_EMPTY: u32 = 0x10;
pub const UPL_COMMIT_CS_VALIDATED: u32 = 0x40;
pub const UPL_COMMIT_CLEAR_PRECIOUS: u32 = 0x80;
pub const UPL_COMMIT_SPECULATE: u32 = 0x100;
pub const UPL_COMMIT_FREE_ABSENT: u32 = 0x200;
pub const UPL_COMMIT_WRITTEN_BY_KERNEL: u32 = 0x400;
pub const UPL_COMMIT_KERNEL_ONLY_FLAGS: u32 = UPL_COMMIT_CS_VALIDATED | UPL_COMMIT_FREE_ABSENT;

/// UPL return state flags from `vm_map_get_upl`.
pub const UPL_DEV_MEMORY: u32 = 0x1;
pub const UPL_PHYS_CONTIG: u32 = 0x2;

/// UPL page op flags (`UPL_POP_*`).
pub const UPL_POP_DIRTY: u32 = 0x1;
pub const UPL_POP_PAGEOUT: u32 = 0x2;
pub const UPL_POP_PRECIOUS: u32 = 0x4;
pub const UPL_POP_ABSENT: u32 = 0x8;
pub const UPL_POP_BUSY: u32 = 0x10;
pub const UPL_POP_PHYSICAL: u32 = 0x1000_0000;
pub const UPL_POP_DUMP: u32 = 0x2000_0000;
pub const UPL_POP_SET: u32 = 0x4000_0000;
pub const UPL_POP_CLR: u32 = 0x8000_0000;

/// UPL range op flags (`UPL_ROP_*`).
pub const UPL_ROP_ABSENT: u32 = 0x01;
pub const UPL_ROP_PRESENT: u32 = 0x02;
pub const UPL_ROP_DUMP: u32 = 0x04;

/// UPL reprioritization info field mask/shift.
pub const UPL_REPRIO_INFO_MASK: u64 = 0xFFFF_FFFF;
pub const UPL_REPRIO_INFO_SHIFT: u32 = 32;

// ---------------------------------------------------------------------------
// osfmk/mach/policy.h
// ---------------------------------------------------------------------------

/// Obsolete Mach scheduling policy identifiers (`policy_t`).
pub const POLICY_NULL: i32 = 0;
pub const POLICY_TIMESHARE: i32 = 1;
pub const POLICY_RR: i32 = 2;
pub const POLICY_FIFO: i32 = 4;
pub const POLICYCLASS_FIXEDPRI: i32 = POLICY_RR | POLICY_FIFO;

/// LP64 word counts for `policy_*` structures (`sizeof(struct)/sizeof(integer_t)`).
pub const POLICY_TIMESHARE_BASE_COUNT: u32 = 1;
pub const POLICY_TIMESHARE_LIMIT_COUNT: u32 = 1;
pub const POLICY_TIMESHARE_INFO_COUNT: u32 = 5;

pub const POLICY_RR_BASE_COUNT: u32 = 2;
pub const POLICY_RR_LIMIT_COUNT: u32 = 1;
pub const POLICY_RR_INFO_COUNT: u32 = 5;

pub const POLICY_FIFO_BASE_COUNT: u32 = 1;
pub const POLICY_FIFO_LIMIT_COUNT: u32 = 1;
pub const POLICY_FIFO_INFO_COUNT: u32 = 4;

/// Returns `true` if `policy` is a valid single-bit scheduling policy per Darwin 25 `invalid_policy`.
#[inline]
pub const fn is_valid_mach_sched_policy(policy: i32) -> bool {
    matches!(policy, POLICY_TIMESHARE | POLICY_RR | POLICY_FIFO)
}
