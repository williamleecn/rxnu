//! Stage M73 (`v13.3.0`) — Darwin XNU Mach `ipc_voucher` Attribute Keys, Recipe Commands,
//! Packed Wire Header Constants, and MIG Routine Identifiers
//! (`xnu/osfmk/mach/mach_voucher_types.h`, `mach_voucher.defs`, `thread_act.defs`, `host.defs`).

/// Wildcard key selecting all attributes in a Mach voucher (`MACH_VOUCHER_ATTR_KEY_ALL`).
pub const MACH_VOUCHER_ATTR_KEY_ALL: u32 = 0xFFFF_FFFF;
/// Null/empty Mach voucher attribute key.
pub const MACH_VOUCHER_ATTR_KEY_NONE: u32 = 0;
/// Activity Trace Manager (`ATM`) voucher attribute key.
pub const MACH_VOUCHER_ATTR_KEY_ATM: u32 = 1;
/// IPC Importance donation / boost attribute key (`ipc_importance_task`).
pub const MACH_VOUCHER_ATTR_KEY_IMPORTANCE: u32 = 2;
/// Bank originator / persona / coalition XPC attribution attribute key.
pub const MACH_VOUCHER_ATTR_KEY_BANK: u32 = 3;
/// Darwin pthread / Clutch QoS priority propagation attribute key.
pub const MACH_VOUCHER_ATTR_KEY_PTHPRIORITY: u32 = 4;
/// Arbitrary user-data / bits payload attribute key.
pub const MACH_VOUCHER_ATTR_KEY_USER_DATA: u32 = 7;
/// XNU alias `MACH_VOUCHER_ATTR_KEY_BITS` (`MACH_VOUCHER_ATTR_KEY_USER_DATA`).
pub const MACH_VOUCHER_ATTR_KEY_BITS: u32 = MACH_VOUCHER_ATTR_KEY_USER_DATA;
/// XNU kernel voucher test attribute key.
pub const MACH_VOUCHER_ATTR_KEY_TEST: u32 = 8;
/// Highest well-known Mach voucher attribute key index.
pub const MACH_VOUCHER_ATTR_KEY_NUM_WELL_KNOWN: u32 = 8;

/// No-op recipe command (`MACH_VOUCHER_ATTR_NOOP`).
pub const MACH_VOUCHER_ATTR_NOOP: u32 = 0;
/// Copy key(s) from `previous_voucher` (`MACH_VOUCHER_ATTR_COPY`).
pub const MACH_VOUCHER_ATTR_COPY: u32 = 1;
/// Remove key(s) inherited from an earlier recipe (`MACH_VOUCHER_ATTR_REMOVE`).
pub const MACH_VOUCHER_ATTR_REMOVE: u32 = 2;
/// Store manager value handle / direct attribute bytes (`MACH_VOUCHER_ATTR_SET_VALUE_HANDLE`).
pub const MACH_VOUCHER_ATTR_SET_VALUE_HANDLE: u32 = 3;
/// Auto-redeem voucher attribute (`MACH_VOUCHER_ATTR_AUTO_REDEEM`).
pub const MACH_VOUCHER_ATTR_AUTO_REDEEM: u32 = 4;
/// Send-preprocess voucher attribute (`MACH_VOUCHER_ATTR_SEND_PREPROCESS`).
pub const MACH_VOUCHER_ATTR_SEND_PREPROCESS: u32 = 5;
/// Redeem voucher attribute (`MACH_VOUCHER_ATTR_REDEEM`).
pub const MACH_VOUCHER_ATTR_REDEEM: u32 = 10;

/// Create self-task importance attribute (`MACH_VOUCHER_ATTR_IMPORTANCE_SELF`).
pub const MACH_VOUCHER_ATTR_IMPORTANCE_SELF: u32 = 200;
/// Importance boost command (`MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL` / XNU `1`).
pub const MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL: u32 = 201;
/// Importance drop command (`MACH_VOUCHER_ATTR_IMPORTANCE_DROP_EXTERNAL` / XNU `2`).
pub const MACH_VOUCHER_ATTR_IMPORTANCE_DROP_EXTERNAL: u32 = 202;
/// XNU `mach_voucher_attr_command` external importance boost subcommand (`1`).
pub const MACH_VOUCHER_IMPORTANCE_ATTR_ADD_EXTERNAL: u32 = 1;
/// XNU `mach_voucher_attr_command` external importance drop subcommand (`2`).
pub const MACH_VOUCHER_IMPORTANCE_ATTR_DROP_EXTERNAL: u32 = 2;

/// Store user-data / bits payload (`MACH_VOUCHER_ATTR_USER_DATA_STORE`).
pub const MACH_VOUCHER_ATTR_USER_DATA_STORE: u32 = 211;

/// ATM attribute commands (`xnu/osfmk/mach/mach_voucher_types.h`).
pub const MACH_VOUCHER_ATTR_ATM_NULL: u32 = 300;
pub const MACH_VOUCHER_ATTR_ATM_CREATE: u32 = 310;
pub const MACH_VOUCHER_ATTR_ATM_REGISTER: u32 = 311;

/// BANK attribute commands (`xnu/osfmk/mach/mach_voucher_types.h`).
pub const MACH_VOUCHER_ATTR_BANK_NULL: u32 = 400;
pub const MACH_VOUCHER_ATTR_BANK_CREATE: u32 = 410;

/// PTHPRIORITY attribute commands (`xnu/osfmk/mach/mach_voucher_types.h`).
pub const MACH_VOUCHER_ATTR_PTHPRIORITY_NULL: u32 = 500;
pub const MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE: u32 = 510;

/// Thread voucher selector constants (`thread_get_mach_voucher`).
pub const MACH_VOUCHER_SELECTOR_CURRENT: u32 = 0;
pub const MACH_VOUCHER_SELECTOR_EFFECTIVE: u32 = 1;

/// Packed `#pragma pack(1)` `mach_voucher_attr_raw_recipe_data_t` wire header size (`16` bytes):
/// `[0..4] key: u32`, `[4..8] command: u32`, `[8..12] previous_voucher: u32`, `[12..16] content_size: u32`.
pub const MACH_VOUCHER_RECIPE_HDR_BYTES: usize = 16;
/// Maximum raw recipe array size (`MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE = 5120`).
pub const MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE: usize = 5120;
/// Maximum single attribute content byte count (`MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX = 4096`).
pub const MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX: usize = 4096;

/// Mach Trap `#70`: `host_create_mach_voucher_trap`.
pub const MACH_TRAP_HOST_CREATE_MACH_VOUCHER_NUM: u32 = 70;
/// Mach Trap `#72`: `mach_voucher_extract_attr_recipe_trap`.
pub const MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE_NUM: u32 = 72;

/// MIG Routine `222`: `host_create_mach_voucher` (`host.defs`).
pub const MIG_HOST_CREATE_MACH_VOUCHER: i32 = 222;
/// MIG Routine `3625`: `thread_get_mach_voucher` (`thread_act.defs`).
pub const MIG_THREAD_GET_MACH_VOUCHER: i32 = 3625;
/// MIG Routine `3626`: `thread_set_mach_voucher` (`thread_act.defs`).
pub const MIG_THREAD_SET_MACH_VOUCHER: i32 = 3626;
/// MIG Routine `3627`: `thread_swap_mach_voucher` (`thread_act.defs`).
pub const MIG_THREAD_SWAP_MACH_VOUCHER: i32 = 3627;
/// MIG Routine `5400`: `mach_voucher_extract_attr_content` (`mach_voucher.defs`).
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT: i32 = 5400;
/// MIG Routine `5401`: `mach_voucher_extract_attr_recipe` (`mach_voucher.defs`).
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: i32 = 5401;
/// MIG Routine `5402`: `mach_voucher_extract_all_attr_recipes` (`mach_voucher.defs`).
pub const MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES: i32 = 5402;
/// MIG Routine `5403`: `mach_voucher_attr_command` (`mach_voucher.defs`).
pub const MIG_MACH_VOUCHER_ATTR_COMMAND: i32 = 5403;

/// `sysctl kern.mach_voucher_summary` MIB leaf (`[1, 154]`).
pub const SYSCTL_KERN_MACH_VOUCHER_SUMMARY_LEAF: i32 = 154;

/// Legacy Stage M5 16-byte raw opaque `launchd` voucher blob signature words.
pub const LEGACY_M5_VOUCHER_CMD_MAGIC: u32 = 0x3556_FECA;
pub const LEGACY_M5_VOUCHER_SZ_MAGIC: u32 = 0x5258_4E55;

// ============================================================================
// Darwin 25 `osfmk/mach/mach_voucher_types.h` (`xnu-12377.121.6`) parity additions
// ============================================================================

/// Null Mach voucher port handle (`MACH_VOUCHER_NULL`).
pub const MACH_VOUCHER_NULL: u32 = 0;
/// Null Mach voucher port name (`MACH_VOUCHER_NAME_NULL`).
pub const MACH_VOUCHER_NAME_NULL: u32 = 0;
/// Null Mach voucher attribute manager handle (`MACH_VOUCHER_ATTR_MANAGER_NULL`).
pub const MACH_VOUCHER_ATTR_MANAGER_NULL: u32 = 0;
/// Null Mach voucher attribute control handle (`MACH_VOUCHER_ATTR_CONTROL_NULL`).
pub const MACH_VOUCHER_ATTR_CONTROL_NULL: u32 = 0;

/// Deprecated alias for `MACH_VOUCHER_ATTR_USER_DATA_STORE`.
pub const MACH_VOUCHER_ATTR_BITS_STORE: u32 = MACH_VOUCHER_ATTR_USER_DATA_STORE;
/// Test attribute store command alias (`MACH_VOUCHER_ATTR_TEST_STORE`).
pub const MACH_VOUCHER_ATTR_TEST_STORE: u32 = MACH_VOUCHER_ATTR_USER_DATA_STORE;

/// Stack buffer limit for voucher Mach traps (`MACH_VOUCHER_TRAP_STACK_LIMIT = 256`).
pub const MACH_VOUCHER_TRAP_STACK_LIMIT: usize = 256;

/// Maximum nested voucher attribute value handles (`MACH_VOUCHER_ATTR_VALUE_MAX_NESTED = 4`).
pub const MACH_VOUCHER_ATTR_VALUE_MAX_NESTED: u32 = 4;
/// Voucher attribute value flags (`MACH_VOUCHER_ATTR_VALUE_FLAGS_*`).
pub const MACH_VOUCHER_ATTR_VALUE_FLAGS_NONE: u32 = 0;
pub const MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST: u32 = 1;
/// Voucher attribute control flags (`MACH_VOUCHER_ATTR_CONTROL_FLAGS_NONE`).
pub const MACH_VOUCHER_ATTR_CONTROL_FLAGS_NONE: u32 = 0;

/// Maximum activity ID count (`MACH_ACTIVITY_ID_COUNT_MAX = 16`).
pub const MACH_ACTIVITY_ID_COUNT_MAX: u32 = 16;

/// Returns `true` if `key` is a well-known Darwin 25 `MACH_VOUCHER_ATTR_KEY_*`
/// (`ATM`, `IMPORTANCE`, `BANK`, `PTHPRIORITY`, `USER_DATA`/`BITS`, `TEST`).
#[inline]
pub const fn is_well_known_voucher_attr_key(key: u32) -> bool {
    matches!(
        key,
        MACH_VOUCHER_ATTR_KEY_ATM
            | MACH_VOUCHER_ATTR_KEY_IMPORTANCE
            | MACH_VOUCHER_ATTR_KEY_BANK
            | MACH_VOUCHER_ATTR_KEY_PTHPRIORITY
            | MACH_VOUCHER_ATTR_KEY_USER_DATA
            | MACH_VOUCHER_ATTR_KEY_TEST
    )
}

