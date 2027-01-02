//! Stage M68 (`v12.3.0`) & Wave 24 Track 6 (Phase 145) — Darwin `coalition`
//! (`#458`/`#459`/`#532`, `xnu-12377.121.6/osfmk/mach/coalition.h`)
//! & `persona` (`#494`, `xnu-12377.121.6/bsd/sys/persona.h`) Constants.

pub const COALITION_ID_KERNEL: u64 = 1;
pub const COALITION_SPAWN_ENTITLEMENT: &str = "com.apple.private.coalition-spawn";

pub const COALITION_OP_CREATE: u32 = 1;
pub const COALITION_OP_TERMINATE: u32 = 2;
pub const COALITION_OP_REAP: u32 = 3;

pub const COALITION_INFO_RESOURCE_USAGE: u32 = 1;
pub const COALITION_INFO_SET_NAME: u32 = 2;
pub const COALITION_INFO_SET_EFFICIENCY: u32 = 3;
pub const COALITION_INFO_GET_DEBUG_INFO: u32 = 4;
pub const COALITION_INFO_PID_LIST: u32 = 5;

pub const COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT: u32 = 1;

pub const COALITION_TYPE_RESOURCE: u32 = 0;
pub const COALITION_TYPE_JETSAM: u32 = 1;
pub const COALITION_TYPE_MAX: u32 = 1;
pub const COALITION_NUM_TYPES: u32 = COALITION_TYPE_MAX + 1;

pub const COALITION_CREATE_FLAGS_MASK: u32 = 0xFF3;
pub const COALITION_CREATE_FLAGS_PRIVILEGED: u32 = 0x01;
pub const COALITION_CREATE_FLAGS_EFFICIENT: u32 = 0x02;
pub const COALITION_CREATE_FLAGS_TYPE_MASK: u32 = 0xF0;
pub const COALITION_CREATE_FLAGS_TYPE_SHIFT: u32 = 4;
pub const COALITION_CREATE_FLAGS_ROLE_MASK: u32 = 0xF00;
pub const COALITION_CREATE_FLAGS_ROLE_SHIFT: u32 = 8;

/// Default scheduling policy roles of the lead/parent task in a coalition (`mach/coalition.h`).
pub const COALITION_ROLE_UNDEF: u32 = 0;
pub const COALITION_ROLE_SYSTEM: u32 = 1;
pub const COALITION_ROLE_BACKGROUND: u32 = 2;
pub const COALITION_ROLE_ADAPTIVE: u32 = 3;
pub const COALITION_ROLE_INTERACTIVE: u32 = 4;
pub const COALITION_NUM_ROLES: u32 = 5;

/// Task roles within a coalition (`mach/coalition.h`).
pub const COALITION_TASKROLE_NONE: i32 = -1;
pub const COALITION_TASKROLE_UNDEF: i32 = 0;
pub const COALITION_TASKROLE_LEADER: i32 = 1;
pub const COALITION_TASKROLE_XPC: i32 = 2;
pub const COALITION_TASKROLE_EXT: i32 = 3;
pub const COALITION_NUM_TASKROLES: u32 = 4;

pub const COALITION_ROLEMASK_ALLROLES: u32 = (1 << COALITION_NUM_TASKROLES) - 1;
pub const COALITION_ROLEMASK_UNDEF: u32 = 1 << COALITION_TASKROLE_UNDEF;
pub const COALITION_ROLEMASK_LEADER: u32 = 1 << COALITION_TASKROLE_LEADER;
pub const COALITION_ROLEMASK_XPC: u32 = 1 << COALITION_TASKROLE_XPC;
pub const COALITION_ROLEMASK_EXT: u32 = 1 << COALITION_TASKROLE_EXT;

/// Coalition sort orders (`mach/coalition.h`).
pub const COALITION_SORT_NOSORT: u32 = 0;
pub const COALITION_SORT_DEFAULT: u32 = 1;
pub const COALITION_SORT_MEM_ASC: u32 = 2;
pub const COALITION_SORT_MEM_DEC: u32 = 3;
pub const COALITION_SORT_USER_ASC: u32 = 4;
pub const COALITION_SORT_USER_DEC: u32 = 5;
pub const COALITION_NUM_SORT: u32 = 6;

pub const COALITION_FLAGS_EFFICIENT: u64 = 0x1;
pub const COALITION_EFFICIENCY_VALID_FLAGS: u64 = COALITION_FLAGS_EFFICIENT;
pub const COALITION_NUM_THREAD_QOS_TYPES: u64 = 7;

/// `COALITION_CREATE_FLAGS_GET_TYPE(flags)` helper (`mach/coalition.h`).
#[inline]
pub const fn coalition_create_flags_get_type(flags: u32) -> u32 {
    (flags & COALITION_CREATE_FLAGS_TYPE_MASK) >> COALITION_CREATE_FLAGS_TYPE_SHIFT
}

/// `COALITION_CREATE_FLAGS_SET_TYPE(flags, type)` pure helper (`mach/coalition.h`).
#[inline]
pub const fn coalition_create_flags_set_type(flags: u32, ty: u32) -> u32 {
    (flags & !COALITION_CREATE_FLAGS_TYPE_MASK)
        | ((ty << COALITION_CREATE_FLAGS_TYPE_SHIFT) & COALITION_CREATE_FLAGS_TYPE_MASK)
}

/// `COALITION_CREATE_FLAGS_GET_ROLE(flags)` helper (`mach/coalition.h`).
#[inline]
pub const fn coalition_create_flags_get_role(flags: u32) -> u32 {
    (flags & COALITION_CREATE_FLAGS_ROLE_MASK) >> COALITION_CREATE_FLAGS_ROLE_SHIFT
}

/// `COALITION_CREATE_FLAGS_SET_ROLE(flags, role)` pure helper (`mach/coalition.h`).
#[inline]
pub const fn coalition_create_flags_set_role(flags: u32, role: u32) -> u32 {
    (flags & !COALITION_CREATE_FLAGS_ROLE_MASK)
        | ((role << COALITION_CREATE_FLAGS_ROLE_SHIFT) & COALITION_CREATE_FLAGS_ROLE_MASK)
}

/// `sizeof(struct coalition_resource_usage)` in XNU `osfmk/mach/coalition.h` (`46 * 8 = 368` bytes).
pub const COALITION_RESOURCE_USAGE_SIZE: usize = 368;
pub const COALINFO_DEBUGINFO_SIZE: usize = 28;

/// Darwin `persona` (`#494`) types, versions & opcodes (`xnu-12377.121.6/bsd/sys/persona.h`).
/// Note: `PA_*` flags are not present in `xnu-12377.121.6/bsd/sys/persona.h` and are intentionally omitted.
pub const PERSONA_INVALID: i32 = 0;
pub const PERSONA_GUEST: i32 = 1;
pub const PERSONA_MANAGED: i32 = 2;
pub const PERSONA_PRIV: i32 = 3;
pub const PERSONA_SYSTEM: i32 = 4;
pub const PERSONA_DEFAULT: i32 = 5;
pub const PERSONA_SYSTEM_PROXY: i32 = 6;
pub const PERSONA_SYS_EXT: i32 = 7;
pub const PERSONA_ENTERPRISE: i32 = 8;
pub const PERSONA_TYPE_MAX: i32 = PERSONA_ENTERPRISE;

pub const PERSONA_ID_NONE: u32 = u32::MAX;
pub const PERSONA_SYSTEM_ID: u32 = 1000;
pub const PERSONA_INFO_V1: u32 = 1;
pub const PERSONA_INFO_V2: u32 = 2;
pub const KPERSONA_INFO_V1_SIZE: usize = 344;
pub const KPERSONA_INFO_V2_SIZE: usize = 348;

pub const PERSONA_OP_ALLOC: u32 = 1;
pub const PERSONA_OP_PALLOC: u32 = 2;
pub const PERSONA_OP_DEALLOC: u32 = 3;
pub const PERSONA_OP_GET: u32 = 4;
pub const PERSONA_OP_INFO: u32 = 5;
pub const PERSONA_OP_PIDINFO: u32 = 6;
pub const PERSONA_OP_FIND: u32 = 7;
pub const PERSONA_OP_GETPATH: u32 = 8;
pub const PERSONA_OP_FIND_BY_TYPE: u32 = 9;

pub const PERSONA_MGMT_ENTITLEMENT: &str = "com.apple.private.persona-mgmt";

/// Returns `true` when `ty` is a valid non-invalid `persona_type_t` (`1..=PERSONA_TYPE_MAX`).
#[inline]
pub const fn is_valid_persona_type(ty: i32) -> bool {
    ty >= PERSONA_GUEST && ty <= PERSONA_TYPE_MAX
}

/// Returns `true` when `op` is a valid `PERSONA_OP_*` selector (`1..=9`).
#[inline]
pub const fn is_valid_persona_op(op: u32) -> bool {
    op >= PERSONA_OP_ALLOC && op <= PERSONA_OP_FIND_BY_TYPE
}

/// Number of 64B cache-line-aligned `IrqRwLock` shards backing `CoalitionPersonaSubsystem`.
pub const COALITION_PERSONA_SHARDS: usize = 16;
