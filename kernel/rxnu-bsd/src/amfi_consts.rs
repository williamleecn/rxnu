//! Stage M45 (`v8.0.0` GA) — `AppleMobileFileIntegrity` (`AMFI`), `HOST_AMFID_PORT` (`18`),
//! and `dyld` / `libamfi` `__mac_syscall("AMFI", ...)` Protocol Constants
//! (`xnu/osfmk/mach/host_special_ports.h` & `dyld/DyldProcessConfig.cpp`).

/// `HOST_AMFID_PORT = 11 + HOST_MAX_SPECIAL_KERNEL_PORT (7) = 18` (`host_special_ports.h`).
pub const HOST_AMFID_PORT: i32 = 18;
/// `HOST_SYSPOLICYD_PORT = 22 + HOST_MAX_SPECIAL_KERNEL_PORT (7) = 29` (`host_special_ports.h`).
pub const HOST_SYSPOLICYD_PORT: i32 = 29;

/// `__mac_syscall("AMFI", call, arg)` selector numbers (`libamfi.h`).
pub const AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF: i32 = 90;
pub const AMFI_SYSCALL_GET_DEVELOPMENT_MODE: i32 = 91;
pub const AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE: i32 = 95;
pub const AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS: i32 = 102;

/// `amfi_dyld_policy_input_flag_set` & `amfi_dyld_policy_output_flag_set` (`DyldProcessConfig.cpp`).
pub const AMFI_DYLD_INPUT_PROC_IN_SIMULATOR: u64 = 1 << 0;

pub const AMFI_DYLD_OUTPUT_ALLOW_AT_PATH: u64 = 1 << 0;
pub const AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS: u64 = 1 << 1;
pub const AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE: u64 = 1 << 2;
pub const AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS: u64 = 1 << 3;
pub const AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS: u64 = 1 << 4;
pub const AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION: u64 = 1 << 5;
pub const AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING: u64 = 1 << 6;
pub const AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS: u64 = 1 << 7;

pub const AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK: u64 = AMFI_DYLD_OUTPUT_ALLOW_AT_PATH
    | AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS
    | AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE
    | AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS
    | AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS
    | AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS;

/// `AppleMobileFileIntegrityUserClient` external method selectors.
pub const K_AMFI_VERIFY_CDHASH: u32 = 0;
pub const K_AMFI_GET_TRUST_STATE: u32 = 1;
