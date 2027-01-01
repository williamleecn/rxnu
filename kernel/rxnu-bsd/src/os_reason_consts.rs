//! Stage M80 (`v15.0.0` GA) — Darwin `#439 kas_info` (`xnu/bsd/sys/kas_info.h`) & Structured
//! `os_reason` Crash/Fault Ring (`#520 terminate_with_payload`, `#521 abort_with_payload`,
//! `#529 os_fault_with_payload`, `xnu/bsd/sys/reason.h`) ABI Constants.

/// Darwin BSD syscall `#439 kas_info(int selector, void *value, size_t *size)`.
pub const SYS_KAS_INFO_NUM: u32 = 439;

/// Darwin BSD syscall `#520 terminate_with_payload(int pid, uint32_t reason_namespace, uint64_t reason_code, void *payload, uint32_t payload_size, const char *reason_string, uint64_t reason_flags)`.
pub const SYS_TERMINATE_WITH_PAYLOAD_NUM: u32 = 520;

/// Darwin BSD syscall `#521 abort_with_payload(uint32_t reason_namespace, uint64_t reason_code, void *payload, uint32_t payload_size, const char *reason_string, uint64_t reason_flags)`.
pub const SYS_ABORT_WITH_PAYLOAD_NUM: u32 = 521;

/// Darwin BSD syscall `#529 os_fault_with_payload(uint32_t reason_namespace, uint64_t reason_code, void *payload, uint32_t payload_size, const char *reason_string, uint64_t reason_flags)`.
pub const SYS_OS_FAULT_WITH_PAYLOAD_NUM: u32 = 529;

/// `kas_info` selector `0`: returns 64-bit KASLR kernel text slide (`uint64_t`).
pub const KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR: i32 = 0;

/// `kas_info` selector `1`: returns slid kernel high-half `__TEXT` segment base VM address (`uint64_t`).
pub const KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR: i32 = 1;

/// `kas_info` selector `2`: Apple Silicon SPTM text slide (`0` on `x86_64`).
pub const KAS_INFO_SPTM_TEXT_SLIDE_SELECTOR: i32 = 2;

/// `kas_info` selector `3`: Apple Silicon TXM text slide (`0` on `x86_64`).
pub const KAS_INFO_TXM_TEXT_SLIDE_SELECTOR: i32 = 3;

/// Exclusive upper bound on valid `kas_info` selectors (`xnu/bsd/sys/kas_info.h`).
pub const KAS_INFO_MAX_SELECTOR: i32 = 4;

/// Static unslid Darwin `x86_64` kernel `__TEXT` segment virtual base (`0xFFFF_FF80_0020_0000`).
pub const RXNU_KERNEL_STATIC_HIGH_HALF_BASE: u64 = 0xFFFF_FF80_0020_0000;

/// `OS_REASON_*` structured crash/fault/termination namespaces (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const OS_REASON_INVALID: u32 = 0;
pub const OS_REASON_JETSAM: u32 = 1;
pub const OS_REASON_SIGNAL: u32 = 2;
pub const OS_REASON_CODESIGNING: u32 = 3;
pub const OS_REASON_HANGTRACER: u32 = 4;
pub const OS_REASON_TEST: u32 = 5;
pub const OS_REASON_DYLD: u32 = 6;
pub const OS_REASON_LIBXPC: u32 = 7;
pub const OS_REASON_OBJC: u32 = 8;
pub const OS_REASON_EXEC: u32 = 9;
pub const OS_REASON_SPRINGBOARD: u32 = 10;
pub const OS_REASON_TCC: u32 = 11;
pub const OS_REASON_REPORTCRASH: u32 = 12;
pub const OS_REASON_COREANIMATION: u32 = 13;
pub const OS_REASON_AGGREGATED: u32 = 14;
pub const OS_REASON_RUNNINGBOARD: u32 = 15;
pub const OS_REASON_ASSERTIOND: u32 = OS_REASON_RUNNINGBOARD;
pub const OS_REASON_SKYWALK: u32 = 16;
pub const OS_REASON_SETTINGS: u32 = 17;
pub const OS_REASON_LIBSYSTEM: u32 = 18;
pub const OS_REASON_FOUNDATION: u32 = 19;
pub const OS_REASON_WATCHDOG: u32 = 20;
pub const OS_REASON_METAL: u32 = 21;
pub const OS_REASON_WATCHKIT: u32 = 22;
pub const OS_REASON_GUARD: u32 = 23;
pub const OS_REASON_ANALYTICS: u32 = 24;
pub const OS_REASON_SANDBOX: u32 = 25;
pub const OS_REASON_SECURITY: u32 = 26;
pub const OS_REASON_ENDPOINTSECURITY: u32 = 27;
pub const OS_REASON_PAC_EXCEPTION: u32 = 28;
pub const OS_REASON_BLUETOOTH_CHIP: u32 = 29;
pub const OS_REASON_PORT_SPACE: u32 = 30;
pub const OS_REASON_WEBKIT: u32 = 31;
pub const OS_REASON_BACKLIGHTSERVICES: u32 = 32;
pub const OS_REASON_MEDIA: u32 = 33;
pub const OS_REASON_ROSETTA: u32 = 34;
pub const OS_REASON_LIBIGNITION: u32 = 35;
pub const OS_REASON_BOOTMOUNT: u32 = 36;
pub const OS_REASON_MTE_FAIL: u32 = 37;
pub const OS_REASON_REALITYKIT: u32 = 38;
pub const OS_REASON_AUDIO: u32 = 39;
pub const OS_REASON_WAKEBOARD: u32 = 40;
pub const OS_REASON_CORERC: u32 = 41;
pub const OS_REASON_SELF_RESTRICT: u32 = 42;
pub const OS_REASON_ARKIT: u32 = 43;
pub const OS_REASON_CAMERA: u32 = 44;
pub const OS_REASON_BACKBOARD: u32 = 45;
pub const OS_REASON_POWEREXCEPTIONS: u32 = 46;
pub const OS_REASON_SECINIT: u32 = 47;
pub const OS_REASON_SECURITY_SOFT_TRAPS: u32 = 48;
pub const OS_REASON_RESOURCES: u32 = 49;

/// Maximum valid `OS_REASON_*` namespace identifier in Darwin 25 (`OS_REASON_RESOURCES = 49`).
pub const OS_REASON_MAX_VALID_NAMESPACE: u32 = OS_REASON_RESOURCES;

/// `OS_REASON_FLAG_*` bitflags (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const OS_REASON_FLAG_NO_CRASH_REPORT: u64 = 0x1;
pub const OS_REASON_FLAG_GENERATE_CRASH_REPORT: u64 = 0x2;
pub const OS_REASON_FLAG_FROM_USERSPACE: u64 = 0x4;
pub const OS_REASON_FLAG_FAILED_DATA_COPYIN: u64 = 0x8;
pub const OS_REASON_FLAG_PAYLOAD_TRUNCATED: u64 = 0x10;
pub const OS_REASON_FLAG_BAD_PARAMS: u64 = 0x20;
pub const OS_REASON_FLAG_CONSISTENT_FAILURE: u64 = 0x40;
pub const OS_REASON_FLAG_ONE_TIME_FAILURE: u64 = 0x80;
pub const OS_REASON_FLAG_NO_CRASHED_TID: u64 = 0x100;
pub const OS_REASON_FLAG_ABORT: u64 = 0x200;
pub const OS_REASON_FLAG_SHAREDREGION_FAULT: u64 = 0x400;
pub const OS_REASON_FLAG_CAPTURE_LOGS: u64 = 0x800;
pub const OS_REASON_FLAG_SECURITY_SENSITIVE: u64 = 0x1000;

/// Set of `OS_REASON_FLAG_*` flags allowed to be passed from userspace (`reason.h`).
pub const OS_REASON_FLAG_MASK_ALLOWED_FROM_USER: u64 = OS_REASON_FLAG_CONSISTENT_FAILURE
    | OS_REASON_FLAG_ONE_TIME_FAILURE
    | OS_REASON_FLAG_NO_CRASH_REPORT
    | OS_REASON_FLAG_ABORT
    | OS_REASON_FLAG_CAPTURE_LOGS
    | OS_REASON_FLAG_SECURITY_SENSITIVE;

/// Codesigning exit reasons (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const CODESIGNING_EXIT_REASON_TASKGATED_INVALID_SIG: u64 = 1;
pub const CODESIGNING_EXIT_REASON_INVALID_PAGE: u64 = 2;
pub const CODESIGNING_EXIT_REASON_TASK_ACCESS_PORT: u64 = 3;
pub const CODESIGNING_EXIT_REASON_LAUNCH_CONSTRAINT_VIOLATION: u64 = 4;

/// Exec path specific exit reasons (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const EXEC_EXIT_REASON_BAD_MACHO: u64 = 1;
pub const EXEC_EXIT_REASON_SUGID_FAILURE: u64 = 2;
pub const EXEC_EXIT_REASON_ACTV_THREADSTATE: u64 = 3;
pub const EXEC_EXIT_REASON_STACK_ALLOC: u64 = 4;
pub const EXEC_EXIT_REASON_APPLE_STRING_INIT: u64 = 5;
pub const EXEC_EXIT_REASON_COPYOUT_STRINGS: u64 = 6;
pub const EXEC_EXIT_REASON_COPYOUT_DYNLINKER: u64 = 7;
pub const EXEC_EXIT_REASON_SECURITY_POLICY: u64 = 8;
pub const EXEC_EXIT_REASON_TASKGATED_OTHER: u64 = 9;
pub const EXEC_EXIT_REASON_FAIRPLAY_DECRYPT: u64 = 10;
pub const EXEC_EXIT_REASON_DECRYPT: u64 = 11;
pub const EXEC_EXIT_REASON_UPX: u64 = 12;
pub const EXEC_EXIT_REASON_NO32EXEC: u64 = 13;
pub const EXEC_EXIT_REASON_WRONG_PLATFORM: u64 = 14;
pub const EXEC_EXIT_REASON_MAIN_FD_ALLOC: u64 = 15;
pub const EXEC_EXIT_REASON_COPYOUT_ROSETTA: u64 = 16;
pub const EXEC_EXIT_REASON_SET_DYLD_INFO: u64 = 17;
pub const EXEC_EXIT_REASON_MACHINE_THREAD: u64 = 18;
pub const EXEC_EXIT_REASON_BAD_PSATTR: u64 = 19;
pub const EXEC_EXIT_REASON_NOX86EXEC: u64 = 20;
pub const EXEC_EXIT_REASON_MAP_EXEC_FAILURE: u64 = 21;

/// Resource management exit reasons (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const RESOURCES_LIMIT_MACH_PORTS_EXHAUSTION: u64 = 1;
pub const RESOURCES_LIMIT_FILE_DESCRIPTORS_EXHAUSTION: u64 = 2;
pub const RESOURCES_LIMIT_KQWORKLOOPS_EXHAUSTION: u64 = 3;

/// Guard exit reasons (`xnu-12377.121.6/bsd/sys/reason.h`).
pub const GUARD_REASON_VNODE: u64 = 1;
pub const GUARD_REASON_VIRT_MEMORY: u64 = 2;
pub const GUARD_REASON_MACH_PORT: u64 = 3;
pub const GUARD_REASON_EXCLAVES: u64 = 4;
pub const GUARD_REASON_JIT: u64 = 5;

/// Maximum kernel `os_reason` binary kcdata/payload buffer size (`5120` bytes per `reason.h`).
pub const OS_REASON_BUFFER_MAX_SIZE: usize = 5120;

/// Maximum kernel `os_reason` NUL-terminated reason string length (`800` bytes).
pub const OS_REASON_STRING_MAX_LEN: usize = 800;

/// Bounded circular ring buffer capacity for recorded kernel `OsReasonRecord` events.
pub const OS_REASON_RING_CAP: usize = 64;

/// `CTL_KERN` leaf OID for `sysctl kern.os_reason_summary` (`[1, 161]`).
pub const KERN_OS_REASON_SUMMARY_OID: i32 = 161;

/// Returns `true` when `namespace` is a valid Darwin 25 `OS_REASON_*` namespace (`1..=49`).
#[inline]
pub const fn is_valid_os_reason_namespace(namespace: u32) -> bool {
    namespace > OS_REASON_INVALID && namespace <= OS_REASON_MAX_VALID_NAMESPACE
}

/// Packs `(namespace, code)` into a 64-bit Mach exception / `EXC_CRASH` reason code:
/// upper 32 bits carry `namespace` and lower 32 bits carry `code & 0xFFFF_FFFF`.
#[inline]
pub const fn encode_osr_mach_exception_code(namespace: u32, code: u64) -> u64 {
    ((namespace as u64) << 32) | (code & 0xFFFF_FFFF)
}

/// Unpacks `(namespace, low32_code)` from a 64-bit `os_reason` Mach exception code.
#[inline]
pub const fn decode_osr_mach_exception_code(exc_code: u64) -> (u32, u32) {
    ((exc_code >> 32) as u32, (exc_code & 0xFFFF_FFFF) as u32)
}

/// Human-readable name for all Darwin 25 `OS_REASON_*` namespaces (`0..=49`).
#[inline]
pub const fn os_reason_namespace_name(namespace: u32) -> &'static str {
    match namespace {
        OS_REASON_INVALID => "INVALID",
        OS_REASON_JETSAM => "JETSAM",
        OS_REASON_SIGNAL => "SIGNAL",
        OS_REASON_CODESIGNING => "CODESIGNING",
        OS_REASON_HANGTRACER => "HANGTRACER",
        OS_REASON_TEST => "TEST",
        OS_REASON_DYLD => "DYLD",
        OS_REASON_LIBXPC => "LIBXPC",
        OS_REASON_OBJC => "OBJC",
        OS_REASON_EXEC => "EXEC",
        OS_REASON_SPRINGBOARD => "SPRINGBOARD",
        OS_REASON_TCC => "TCC",
        OS_REASON_REPORTCRASH => "REPORTCRASH",
        OS_REASON_COREANIMATION => "COREANIMATION",
        OS_REASON_AGGREGATED => "AGGREGATED",
        OS_REASON_RUNNINGBOARD => "RUNNINGBOARD",
        OS_REASON_SKYWALK => "SKYWALK",
        OS_REASON_SETTINGS => "SETTINGS",
        OS_REASON_LIBSYSTEM => "LIBSYSTEM",
        OS_REASON_FOUNDATION => "FOUNDATION",
        OS_REASON_WATCHDOG => "WATCHDOG",
        OS_REASON_METAL => "METAL",
        OS_REASON_WATCHKIT => "WATCHKIT",
        OS_REASON_GUARD => "GUARD",
        OS_REASON_ANALYTICS => "ANALYTICS",
        OS_REASON_SANDBOX => "SANDBOX",
        OS_REASON_SECURITY => "SECURITY",
        OS_REASON_ENDPOINTSECURITY => "ENDPOINTSECURITY",
        OS_REASON_PAC_EXCEPTION => "PAC_EXCEPTION",
        OS_REASON_BLUETOOTH_CHIP => "BLUETOOTH_CHIP",
        OS_REASON_PORT_SPACE => "PORT_SPACE",
        OS_REASON_WEBKIT => "WEBKIT",
        OS_REASON_BACKLIGHTSERVICES => "BACKLIGHTSERVICES",
        OS_REASON_MEDIA => "MEDIA",
        OS_REASON_ROSETTA => "ROSETTA",
        OS_REASON_LIBIGNITION => "LIBIGNITION",
        OS_REASON_BOOTMOUNT => "BOOTMOUNT",
        OS_REASON_MTE_FAIL => "MTE_FAIL",
        OS_REASON_REALITYKIT => "REALITYKIT",
        OS_REASON_AUDIO => "AUDIO",
        OS_REASON_WAKEBOARD => "WAKEBOARD",
        OS_REASON_CORERC => "CORERC",
        OS_REASON_SELF_RESTRICT => "SELF_RESTRICT",
        OS_REASON_ARKIT => "ARKIT",
        OS_REASON_CAMERA => "CAMERA",
        OS_REASON_BACKBOARD => "BACKBOARD",
        OS_REASON_POWEREXCEPTIONS => "POWEREXCEPTIONS",
        OS_REASON_SECINIT => "SECINIT",
        OS_REASON_SECURITY_SOFT_TRAPS => "SECURITY_SOFT_TRAPS",
        OS_REASON_RESOURCES => "RESOURCES",
        _ => "CUSTOM",
    }
}
