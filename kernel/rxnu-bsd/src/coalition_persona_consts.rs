//! Stage M68 (`v12.3.0`) — Darwin `coalition` (`#458`/`#459`/`#532`, `xnu/osfmk/mach/coalition.h`)
//! & `persona` (`#494`, `xnu/bsd/sys/persona.h`) Constants.

pub const COALITION_ID_KERNEL: u64 = 1;

pub const COALITION_OP_CREATE: u32 = 1;
pub const COALITION_OP_TERMINATE: u32 = 2;
pub const COALITION_OP_REAP: u32 = 3;

pub const COALITION_INFO_RESOURCE_USAGE: u32 = 1;
pub const COALITION_INFO_SET_NAME: u32 = 2;
pub const COALITION_INFO_SET_EFFICIENCY: u32 = 3;
pub const COALITION_INFO_GET_DEBUG_INFO: u32 = 4;

pub const COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT: u32 = 1;

pub const COALITION_TYPE_RESOURCE: u32 = 0;
pub const COALITION_TYPE_JETSAM: u32 = 1;

pub const COALITION_CREATE_FLAGS_PRIVILEGED: u32 = 0x01;
pub const COALITION_CREATE_FLAGS_EFFICIENT: u32 = 0x02;
pub const COALITION_CREATE_FLAGS_TYPE_MASK: u32 = 0xF0;
pub const COALITION_CREATE_FLAGS_TYPE_SHIFT: u32 = 4;
pub const COALITION_CREATE_FLAGS_ROLE_MASK: u32 = 0xF00;
pub const COALITION_CREATE_FLAGS_ROLE_SHIFT: u32 = 8;

pub const COALITION_FLAGS_EFFICIENT: u64 = 0x1;
pub const COALITION_NUM_THREAD_QOS_TYPES: u64 = 7;

/// `sizeof(struct coalition_resource_usage)` in XNU `osfmk/mach/coalition.h` (`46 * 8 = 368` bytes).
pub const COALITION_RESOURCE_USAGE_SIZE: usize = 368;
pub const COALINFO_DEBUGINFO_SIZE: usize = 28;

/// Darwin `persona` (`#494`) types, versions & opcodes (`xnu/bsd/sys/persona.h`).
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

/// Number of 64B cache-line-aligned `IrqRwLock` shards backing `CoalitionPersonaSubsystem`.
pub const COALITION_PERSONA_SHARDS: usize = 16;
