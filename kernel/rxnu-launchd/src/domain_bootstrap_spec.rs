#![forbid(unsafe_code)]

//! Authoritative Darwin 25 `bootstrap.h` / `xpc` / `launch.h` domain, service-state,
//! process-type, endpoint, and `launchd.plist(5)` Jetsam-properties specification parity.

// `servers/bootstrap.h` limits and `kern_return_t` / bootstrap status codes (`i32`).
pub const BOOTSTRAP_MAX_NAME_LEN: usize = 128;
pub const BOOTSTRAP_MAX_CMD_LEN: usize = 512;

pub const BOOTSTRAP_SUCCESS: i32 = 0;
pub const BOOTSTRAP_NOT_PRIVILEGED: i32 = 1100;
pub const BOOTSTRAP_NAME_IN_USE: i32 = 1101;
pub const BOOTSTRAP_UNKNOWN_SERVICE: i32 = 1102;
pub const BOOTSTRAP_SERVICE_ACTIVE: i32 = 1103;
pub const BOOTSTRAP_BAD_COUNT: i32 = 1104;
pub const BOOTSTRAP_NO_MEMORY: i32 = 1105;
pub const BOOTSTRAP_NO_CHILDREN: i32 = 1106;

// `launchd` XPC domain types (`xpc/launch_private.h`).
pub const XPC_DOMAIN_SYSTEM: u32 = 1;
pub const XPC_DOMAIN_USER: u32 = 2;
pub const XPC_DOMAIN_USER_LOGIN: u32 = 3;
pub const XPC_DOMAIN_SESSION: u32 = 4;
pub const XPC_DOMAIN_PID: u32 = 5;
pub const XPC_DOMAIN_MANAGER: u32 = 6;
pub const XPC_DOMAIN_PORT: u32 = 7;

// `launchd` job lifecycle states.
pub const LAUNCH_JOBSTATE_LOADED: u32 = 0;
pub const LAUNCH_JOBSTATE_WAITING: u32 = 1;
pub const LAUNCH_JOBSTATE_RUNNING: u32 = 2;
pub const LAUNCH_JOBSTATE_EXITED: u32 = 3;

// Canonical `launchd.plist(5)` `ProcessType` values.
pub const LAUNCHD_PROCESS_TYPE_BACKGROUND: &str = "Background";
pub const LAUNCHD_PROCESS_TYPE_STANDARD: &str = "Standard";
pub const LAUNCHD_PROCESS_TYPE_ADAPTIVE: &str = "Adaptive";
pub const LAUNCHD_PROCESS_TYPE_INTERACTIVE: &str = "Interactive";
pub const LAUNCHD_PROCESS_TYPE_APP: &str = "App";

pub const CANONICAL_LAUNCHD_PROCESS_TYPES: &[&str] = &[
    LAUNCHD_PROCESS_TYPE_BACKGROUND,
    LAUNCHD_PROCESS_TYPE_STANDARD,
    LAUNCHD_PROCESS_TYPE_ADAPTIVE,
    LAUNCHD_PROCESS_TYPE_INTERACTIVE,
    LAUNCHD_PROCESS_TYPE_APP,
];

// Darwin 25 `launchd.plist(5)` key constants (including Jetsam & spawn properties).
pub const LAUNCHD_KEY_LABEL: &str = "Label";
pub const LAUNCHD_KEY_PROGRAM: &str = "Program";
pub const LAUNCHD_KEY_PROGRAM_ARGUMENTS: &str = "ProgramArguments";
pub const LAUNCHD_KEY_MACH_SERVICES: &str = "MachServices";
pub const LAUNCHD_KEY_KEEP_ALIVE: &str = "KeepAlive";
pub const LAUNCHD_KEY_RUN_AT_LOAD: &str = "RunAtLoad";
pub const LAUNCHD_KEY_PROCESS_TYPE: &str = "ProcessType";
pub const LAUNCHD_KEY_JETSAM_PROPERTIES: &str = "JetsamProperties";
pub const LAUNCHD_KEY_JETSAM_PRIORITY: &str = "JetsamPriority";
pub const LAUNCHD_KEY_JETSAM_MEMORY_LIMIT: &str = "JetsamMemoryLimit";
pub const LAUNCHD_KEY_POSIX_SPAWN_TYPE: &str = "POSIXSpawnType";
pub const LAUNCHD_KEY_ENABLE_TRANSACTIONS: &str = "EnableTransactions";
pub const LAUNCHD_KEY_ENABLE_PRESSURED_EXIT: &str = "EnablePressuredExit";
pub const LAUNCHD_KEY_THROTTLE_INTERVAL: &str = "ThrottleInterval";
pub const LAUNCHD_KEY_EXIT_TIMEOUT: &str = "ExitTimeOut";
pub const LAUNCHD_KEY_ENVIRONMENT_VARIABLES: &str = "EnvironmentVariables";
pub const LAUNCHD_KEY_USER_NAME: &str = "UserName";
pub const LAUNCHD_KEY_GROUP_NAME: &str = "GroupName";
pub const LAUNCHD_KEY_ROOT_DIRECTORY: &str = "RootDirectory";
pub const LAUNCHD_KEY_WORKING_DIRECTORY: &str = "WorkingDirectory";
pub const LAUNCHD_KEY_STANDARD_OUT_PATH: &str = "StandardOutPath";
pub const LAUNCHD_KEY_STANDARD_ERROR_PATH: &str = "StandardErrorPath";
pub const LAUNCHD_KEY_SOCKETS: &str = "Sockets";
pub const LAUNCHD_KEY_LAUNCH_EVENTS: &str = "LaunchEvents";

pub const CANONICAL_LAUNCHD_PLIST_KEYS: &[&str] = &[
    LAUNCHD_KEY_LABEL,
    LAUNCHD_KEY_PROGRAM,
    LAUNCHD_KEY_PROGRAM_ARGUMENTS,
    LAUNCHD_KEY_MACH_SERVICES,
    LAUNCHD_KEY_KEEP_ALIVE,
    LAUNCHD_KEY_RUN_AT_LOAD,
    LAUNCHD_KEY_PROCESS_TYPE,
    LAUNCHD_KEY_JETSAM_PROPERTIES,
    LAUNCHD_KEY_JETSAM_PRIORITY,
    LAUNCHD_KEY_JETSAM_MEMORY_LIMIT,
    LAUNCHD_KEY_POSIX_SPAWN_TYPE,
    LAUNCHD_KEY_ENABLE_TRANSACTIONS,
    LAUNCHD_KEY_ENABLE_PRESSURED_EXIT,
    LAUNCHD_KEY_THROTTLE_INTERVAL,
    LAUNCHD_KEY_EXIT_TIMEOUT,
    LAUNCHD_KEY_ENVIRONMENT_VARIABLES,
    LAUNCHD_KEY_USER_NAME,
    LAUNCHD_KEY_GROUP_NAME,
    LAUNCHD_KEY_ROOT_DIRECTORY,
    LAUNCHD_KEY_WORKING_DIRECTORY,
    LAUNCHD_KEY_STANDARD_OUT_PATH,
    LAUNCHD_KEY_STANDARD_ERROR_PATH,
    LAUNCHD_KEY_SOCKETS,
    LAUNCHD_KEY_LAUNCH_EVENTS,
];

/// Returns a human-readable description matching Darwin `bootstrap_strerror(3)`.
pub const fn bootstrap_strerror(code: i32) -> &'static str {
    match code {
        BOOTSTRAP_SUCCESS => "Success",
        BOOTSTRAP_NOT_PRIVILEGED => "Permission denied",
        BOOTSTRAP_NAME_IN_USE => "Service name already exists",
        BOOTSTRAP_UNKNOWN_SERVICE => "Unknown service name",
        BOOTSTRAP_SERVICE_ACTIVE => "Service is active",
        BOOTSTRAP_BAD_COUNT => "Invalid count",
        BOOTSTRAP_NO_MEMORY => "Out of memory",
        BOOTSTRAP_NO_CHILDREN => "No children",
        _ => "Unknown bootstrap error",
    }
}

/// Maps a `launchd.plist(5)` `ProcessType` string to a Darwin QoS class ordinal:
/// - `"Background"` -> `0x09` (`QOS_CLASS_BACKGROUND`)
/// - `"Standard"` -> `0x15` (`QOS_CLASS_DEFAULT`)
/// - `"Adaptive"` -> `0x11` (`QOS_CLASS_UTILITY`)
/// - `"Interactive"` -> `0x21` (`QOS_CLASS_USER_INTERACTIVE`)
/// - `"App"` -> `0x19` (`QOS_CLASS_USER_INITIATED`)
/// - unknown -> `0x00` (`QOS_CLASS_UNSPECIFIED`)
pub fn classify_launchd_process_type_qos(proc_type: &str) -> u8 {
    match proc_type {
        LAUNCHD_PROCESS_TYPE_BACKGROUND => 0x09,
        LAUNCHD_PROCESS_TYPE_ADAPTIVE => 0x11,
        LAUNCHD_PROCESS_TYPE_STANDARD => 0x15,
        LAUNCHD_PROCESS_TYPE_APP => 0x19,
        LAUNCHD_PROCESS_TYPE_INTERACTIVE => 0x21,
        _ => 0x00,
    }
}

/// Validates a Mach bootstrap service name per Darwin `bootstrap.h` rules:
/// non-empty, strictly less than `BOOTSTRAP_MAX_NAME_LEN`, valid printable ASCII
/// without `/` or NUL bytes.
pub fn validate_bootstrap_service_name(name: &str) -> bool {
    if name.is_empty() || name.len() >= BOOTSTRAP_MAX_NAME_LEN {
        return false;
    }
    name.bytes()
        .all(|b| (0x20..=0x7E).contains(&b) && b != b'/')
}

/// Returns the symbolic name for a `launchd` `XPC_DOMAIN_*` identifier.
pub const fn xpc_domain_name(domain: u32) -> &'static str {
    match domain {
        XPC_DOMAIN_SYSTEM => "system",
        XPC_DOMAIN_USER => "user",
        XPC_DOMAIN_USER_LOGIN => "login",
        XPC_DOMAIN_SESSION => "session",
        XPC_DOMAIN_PID => "pid",
        XPC_DOMAIN_MANAGER => "manager",
        XPC_DOMAIN_PORT => "port",
        _ => "unknown",
    }
}

/// Returns the symbolic name for a `LAUNCH_JOBSTATE_*` constant.
pub const fn launch_jobstate_name(state: u32) -> &'static str {
    match state {
        LAUNCH_JOBSTATE_LOADED => "loaded",
        LAUNCH_JOBSTATE_WAITING => "waiting",
        LAUNCH_JOBSTATE_RUNNING => "running",
        LAUNCH_JOBSTATE_EXITED => "exited",
        _ => "unknown",
    }
}

/// Returns `true` if `key` is in `CANONICAL_LAUNCHD_PLIST_KEYS`.
pub fn is_canonical_launchd_plist_key(key: &str) -> bool {
    CANONICAL_LAUNCHD_PLIST_KEYS.contains(&key)
}
