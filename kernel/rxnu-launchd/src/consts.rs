//! Darwin XPC Wire Serializer v5, `bootstrap.h` & `launchd` Domain Constants.

pub const XPC_SERIALIZER_MAGIC: u32 = 0x4213_3742; // '@\x37\x13B' ("B\x137@" LE)
pub const XPC_SERIALIZER_VERSION: u32 = 5;

// Darwin 25 XPC wire type identifiers (0x0000_1000 stride).
pub const XPC_TYPE_NULL: u32 = 0x0000_1000;
pub const XPC_TYPE_BOOL: u32 = 0x0000_2000;
pub const XPC_TYPE_INT64: u32 = 0x0000_3000;
pub const XPC_TYPE_UINT64: u32 = 0x0000_4000;
pub const XPC_TYPE_DOUBLE: u32 = 0x0000_5000;
pub const XPC_TYPE_POINTER: u32 = 0x0000_6000;
pub const XPC_TYPE_DATE: u32 = 0x0000_7000;
pub const XPC_TYPE_DATA: u32 = 0x0000_8000;
pub const XPC_TYPE_STRING: u32 = 0x0000_9000;
pub const XPC_TYPE_UUID: u32 = 0x0000_A000;
pub const XPC_TYPE_FD: u32 = 0x0000_B000;
pub const XPC_TYPE_SHMEM: u32 = 0x0000_C000;
pub const XPC_TYPE_MACH_SEND: u32 = 0x0000_D000;
pub const XPC_TYPE_ARRAY: u32 = 0x0000_E000;
pub const XPC_TYPE_DICTIONARY: u32 = 0x0000_F000;
pub const XPC_TYPE_ERROR: u32 = 0x0001_0000;
pub const XPC_TYPE_CONNECTION: u32 = 0x0001_1000;
pub const XPC_TYPE_ENDPOINT: u32 = 0x0001_2000;
pub const XPC_TYPE_SERIALIZER: u32 = 0x0001_3000;
pub const XPC_TYPE_PIPE: u32 = 0x0001_4000;
pub const XPC_TYPE_MACH_RECV: u32 = 0x0001_5000;
pub const XPC_TYPE_BUNDLE: u32 = 0x0001_6000;
pub const XPC_TYPE_SERVICE: u32 = 0x0001_7000;
pub const XPC_TYPE_SERVICE_INSTANCE: u32 = 0x0001_8000;
pub const XPC_TYPE_ACTIVITY: u32 = 0x0001_9000;
pub const XPC_TYPE_FILE_TRANSFER: u32 = 0x0001_A000;

// `launchd` XPC domain types (`xpc/launch_private.h`).
pub const XPC_DOMAIN_SYSTEM: u32 = 1;
pub const XPC_DOMAIN_USER: u32 = 2;
pub const XPC_DOMAIN_USER_LOGIN: u32 = 3;
pub const XPC_DOMAIN_SESSION: u32 = 4;
pub const XPC_DOMAIN_PID: u32 = 5;
pub const XPC_DOMAIN_MANAGER: u32 = 6;
pub const XPC_DOMAIN_PORT: u32 = 7;
pub const XPC_DOMAIN_EXTENSION: u32 = 8;

pub const XPC_PIPE_ROUTINE_MSGH_ID: i32 = 0x1000_0000;
pub const XPC_PIPE_REPLY_MSGH_ID: i32 = 0x2000_0000;

// Standard `launchd` XPC pipe routine numbers (`xpc_pipe_routine`).
pub const XPC_ROUTINE_BOOTSTRAP_CREATE_SERVER: u64 = 201;
pub const XPC_ROUTINE_BOOTSTRAP_REGISTER: u64 = 206;
pub const XPC_ROUTINE_BOOTSTRAP_LOOK_UP: u64 = 207;
pub const XPC_ROUTINE_BOOTSTRAP_CHECK_IN: u64 = 209;
pub const XPC_ROUTINE_LOAD: u64 = 800;
pub const XPC_ROUTINE_UNLOAD: u64 = 801;
pub const XPC_ROUTINE_ENABLE: u64 = 808;
pub const XPC_ROUTINE_DISABLE: u64 = 809;
pub const XPC_ROUTINE_KICKSTART: u64 = 813;
pub const XPC_ROUTINE_LIST: u64 = 815;
pub const XPC_ROUTINE_PRINT: u64 = 828;
pub const XPC_ROUTINE_BOOTOUT: u64 = 829;
pub const XPC_ROUTINE_BOOTSTRAP: u64 = 830;

// Legacy bootstrap subsystem aliases preserved for backward compatibility.
pub const BOOTSTRAP_SUBSYSTEM_ROUTINE_REGISTER: u64 = XPC_ROUTINE_BOOTSTRAP_REGISTER;
pub const BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP: u64 = XPC_ROUTINE_BOOTSTRAP_LOOK_UP;
pub const BOOTSTRAP_SUBSYSTEM_ROUTINE_CHECK_IN: u64 = XPC_ROUTINE_BOOTSTRAP_CHECK_IN;
pub const BOOTSTRAP_SUBSYSTEM_ROUTINE_LIST_JOBS: u64 = XPC_ROUTINE_LIST;

// Darwin `servers/bootstrap.h` error codes and limits.
pub const BOOTSTRAP_SUCCESS: i64 = 0;
pub const BOOTSTRAP_NOT_PRIVILEGED: i64 = 1100;
pub const BOOTSTRAP_NAME_IN_USE: i64 = 1101;
pub const BOOTSTRAP_UNKNOWN_SERVICE: i64 = 1102;
pub const BOOTSTRAP_SERVICE_ACTIVE: i64 = 1103;
pub const BOOTSTRAP_BAD_COUNT: i64 = 1104;
pub const BOOTSTRAP_NO_MEMORY: i64 = 1105;
pub const BOOTSTRAP_NO_CHILDREN: i64 = 1106;
pub const BOOTSTRAP_MAX_LOOKUP_COUNT: usize = 20;
pub const BOOTSTRAP_MAX_NAME_LEN: usize = 128;
