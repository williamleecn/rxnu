//! Stage M50 (`v9.0.0` GA), Wave 12 (`v47.0.0` GA) & Wave 13 (`Phase XLIX`) — Darwin Seatbelt
//! `Sandbox` Mandatory Access Control (`MACF`), `HOST_SEATBELT_PORT` (`14`), `HOST_SYSPOLICYD_PORT`
//! (`29`), Darwin 24 `libsystem_sandbox.dylib` (`Sandbox-2401.61.2`) Real `#381 __mac_syscall("Sandbox", ...)`
//! Selectors, & `AppleSystemPolicy` (`ASP`) Constants (`host_special_ports.h` & `sandbox/private.h`).

pub const MAC_POLICY_NAME_SANDBOX: &str = "Sandbox";
pub const MAC_POLICY_NAME_ASP: &str = "ASP";
pub const MAC_POLICY_NAME_QUARANTINE: &str = "Quarantine";

/// `HOST_SEATBELT_PORT = 7 + HOST_MAX_SPECIAL_KERNEL_PORT (7) = 14` (`host_special_ports.h`).
pub const HOST_SEATBELT_PORT: i32 = 14;
/// `HOST_SYSPOLICYD_PORT = 22 + HOST_MAX_SPECIAL_KERNEL_PORT (7) = 29` (`host_special_ports.h`).
pub const HOST_SYSPOLICYD_PORT: i32 = 29;

// BSD `#381 __mac_syscall("Sandbox", call, arg)` Darwin 24 real selectors (`libsystem_sandbox.dylib`)
pub const SANDBOX_SYSCALL_APPLY: i32 = 0;
pub const SANDBOX_DARWIN24_INSPECT_SMEM: i32 = 1;
pub const SANDBOX_SYSCALL_CHECK: i32 = 2;
pub const SANDBOX_SYSCALL_NOTE: i32 = 3;
pub const SANDBOX_DARWIN24_CONTAINER_PATH: i32 = 4;
pub const SANDBOX_DARWIN24_EXTENSION_ISSUE: i32 = 5;
pub const SANDBOX_DARWIN24_EXTENSION_CONSUME: i32 = 6;
pub const SANDBOX_DARWIN24_EXTENSION_RELEASE: i32 = 7;
pub const SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID: i32 = 13;
pub const SANDBOX_DARWIN24_PROC_GET_INFO: i32 = 51;
pub const SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN: i32 = 66;
pub const SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED: i32 = 67;
pub const SANDBOX_DARWIN24_REGISTER_APP_CONTAINER: i32 = 75;
pub const SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER: i32 = 76;
pub const SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER: i32 = 77;
pub const SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST: i32 = 80;
pub const SANDBOX_DARWIN24_ROOTLESS_SET_STORAGE_CLASS: i32 = 0x105;

/// Extended attribute checked by `libsystem_sandbox.dylib` `_rootless_check_datavault_flag`.
pub const XATTR_APPLE_ROOTLESS: &str = "com.apple.rootless";

// RXNU Stage M50 host integration test capability extension & container introspection selectors
pub const SANDBOX_SYSCALL_EXTENSION_ISSUE: i32 = 101;
pub const SANDBOX_SYSCALL_EXTENSION_CONSUME: i32 = 102;
pub const SANDBOX_SYSCALL_EXTENSION_RELEASE: i32 = 103;
pub const SANDBOX_SYSCALL_CONTAINER_PATH: i32 = 104;
pub const SANDBOX_SYSCALL_INSPECT_PID: i32 = 105;

// `SANDBOX_DARWIN24_PROC_GET_INFO` (`call = 51`) sub-commands (`libsystem_sandbox.dylib:0x3a2e..0x3a8f`)
pub const SANDBOX_PROC_INFO_PROFILENAME: u64 = 0;
pub const SANDBOX_PROC_INFO_CONTAINER: u64 = 1;

// `enum sandbox_filter_type` (`sandbox/private.h`)
pub const SANDBOX_FILTER_NONE: u32 = 0;
pub const SANDBOX_FILTER_PATH: u32 = 1;
pub const SANDBOX_FILTER_GLOBAL_NAME: u32 = 2;
pub const SANDBOX_FILTER_LOCAL_NAME: u32 = 3;
pub const SANDBOX_FILTER_XPC_SERVICE_NAME: u32 = 12;
pub const SANDBOX_FILTER_TYPE_MASK: u32 = 0x0000_FFFF;
pub const SANDBOX_CHECK_NO_REPORT: u32 = 0x4000_0000;

// Sandbox Extension Classes (`sandbox/private.h`)
pub const APP_SANDBOX_READ: &str = "com.apple.app-sandbox.read";
pub const APP_SANDBOX_READ_WRITE: &str = "com.apple.app-sandbox.read-write";
pub const APP_SANDBOX_MACH: &str = "com.apple.security.exception.mach-lookup.global-name";
pub const SANDBOX_CONTAINER_EXT_CLASS: &str = "com.apple.sandbox.container";

// BSD `#381 __mac_syscall("ASP", call, arg)` (`AppleSystemPolicy` Gatekeeper) selector numbers
pub const ASP_SYSCALL_GET_STATUS: i32 = 0;
pub const ASP_SYSCALL_ASSESS_EXEC_PATH: i32 = 1;

// `AppleSystemPolicyUserClient` external method selectors
pub const K_ASP_GET_POLICY_STATE: u32 = 0;
pub const K_ASP_CHECK_OPERATION: u32 = 1;

// BSD Socket Address Families for Network MAC Enforcement
pub const DARWIN_AF_UNIX: i32 = 1;
pub const DARWIN_AF_INET: i32 = 2;
pub const DARWIN_AF_INET6: i32 = 30;
