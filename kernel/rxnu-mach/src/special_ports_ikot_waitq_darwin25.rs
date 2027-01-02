#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) complete special-port matrices, IPC kobject type tables,
//! and waitq type/flag/policy parity constants & pure lookup helpers.
//!
//! Primary headers verified directly from `xnu-12377.121.6/osfmk/`:
//! - `mach/host_special_ports.h`
//! - `mach/task_special_ports.h`
//! - `mach/thread_special_ports.h`
//! - `kern/ipc_kobject.h` (includes `ipc/ipc_types.h`)
//! - `mach_debug/ipc_info.h` (stable userspace `IPC_OTYPE_*` table replacing legacy `IKOT_*`)
//! - `kern/waitq.h` (pairs with `mach/sync_policy.h`)

pub use crate::vm::consts::{
    SYNC_POLICY_FIFO, SYNC_POLICY_FIXED_PRIORITY, SYNC_POLICY_INIT_LOCKED, SYNC_POLICY_LIFO,
    SYNC_POLICY_ORDER_MASK, SYNC_POLICY_PREPOST, SYNC_POLICY_REVERSED, SYNC_POLICY_USER_MASK,
};

// ============================================================================
// osfmk/mach/host_special_ports.h
// ============================================================================

pub const HOST_SECURITY_PORT: i32 = 0;
pub const HOST_MIN_SPECIAL_PORT: i32 = HOST_SECURITY_PORT;

pub const HOST_PORT: i32 = 1;
pub const HOST_PRIV_PORT: i32 = 2;
pub const HOST_IO_MAIN_PORT: i32 = 3;
pub const HOST_MAX_SPECIAL_KERNEL_PORT: i32 = 7;
pub const HOST_LAST_SPECIAL_KERNEL_PORT: i32 = HOST_IO_MAIN_PORT;

pub const HOST_DYNAMIC_PAGER_PORT: i32 = 1 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_AUDIT_CONTROL_PORT: i32 = 2 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_USER_NOTIFICATION_PORT: i32 = 3 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_AUTOMOUNTD_PORT: i32 = 4 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_LOCKD_PORT: i32 = 5 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_KTRACE_BACKGROUND_PORT: i32 = 6 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_SEATBELT_PORT: i32 = 7 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_KEXTD_PORT: i32 = 8 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_LAUNCHCTL_PORT: i32 = 9 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_UNFREED_PORT: i32 = 10 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_AMFID_PORT: i32 = 11 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_GSSD_PORT: i32 = 12 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_TELEMETRY_PORT: i32 = 13 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_ATM_NOTIFICATION_PORT: i32 = 14 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_COALITION_PORT: i32 = 15 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_SYSDIAGNOSE_PORT: i32 = 16 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_XPC_EXCEPTION_PORT: i32 = 17 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_CONTAINERD_PORT: i32 = 18 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_NODE_PORT: i32 = 19 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_RESOURCE_NOTIFY_PORT: i32 = 20 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_CLOSURED_PORT: i32 = 21 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_SYSPOLICYD_PORT: i32 = 22 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_FILECOORDINATIOND_PORT: i32 = 23 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_FAIRPLAYD_PORT: i32 = 24 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_IOCOMPRESSIONSTATS_PORT: i32 = 25 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_MEMORY_ERROR_PORT: i32 = 26 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_MANAGEDAPPDISTD_PORT: i32 = 27 + HOST_MAX_SPECIAL_KERNEL_PORT;
pub const HOST_DOUBLEAGENTD_PORT: i32 = 28 + HOST_MAX_SPECIAL_KERNEL_PORT;

pub const HOST_MAX_SPECIAL_PORT: i32 = HOST_DOUBLEAGENTD_PORT;
pub const HOST_CHUD_PORT: i32 = HOST_LAUNCHCTL_PORT;
pub const HOST_LOCAL_NODE: i32 = -1;

// ============================================================================
// osfmk/mach/task_special_ports.h
// ============================================================================

pub const TASK_KERNEL_PORT: i32 = 1;
pub const TASK_HOST_PORT: i32 = 2;
pub const TASK_NAME_PORT: i32 = 3;
pub const TASK_BOOTSTRAP_PORT: i32 = 4;
pub const TASK_INSPECT_PORT: i32 = 5;
pub const TASK_READ_PORT: i32 = 6;
// Slot 7 was TASK_SEATBELT_PORT (retired).
// Slot 8 was TASK_GSSD_PORT (moved to host special port).
pub const TASK_ACCESS_PORT: i32 = 9;
pub const TASK_DEBUG_CONTROL_PORT: i32 = 10;
pub const TASK_RESOURCE_NOTIFY_PORT: i32 = 11;
pub const TASK_MAX_SPECIAL_PORT: i32 = TASK_RESOURCE_NOTIFY_PORT;

pub const DEBUG_PORT_ENTITLEMENT: &str = "com.apple.private.debug_port";

// ============================================================================
// osfmk/mach/thread_special_ports.h
// ============================================================================

pub const THREAD_KERNEL_PORT: i32 = 1;
pub const THREAD_INSPECT_PORT: i32 = 2;
pub const THREAD_READ_PORT: i32 = 3;
pub const THREAD_MAX_SPECIAL_PORT: i32 = THREAD_READ_PORT;

// ============================================================================
// osfmk/mach_debug/ipc_info.h — Stable userspace IPC_OTYPE_* (legacy IKOT_*)
// ============================================================================

pub const IPC_OTYPE_NONE: u32 = 0;
pub const IPC_OTYPE_THREAD_CONTROL: u32 = 1;
pub const IPC_OTYPE_TASK_CONTROL: u32 = 2;
pub const IPC_OTYPE_HOST: u32 = 3;
pub const IPC_OTYPE_HOST_PRIV: u32 = 4;
pub const IPC_OTYPE_PROCESSOR: u32 = 5;
pub const IPC_OTYPE_PROCESSOR_SET: u32 = 6;
pub const IPC_OTYPE_PROCESSOR_SET_NAME: u32 = 7;
pub const IPC_OTYPE_TIMER: u32 = 8;
pub const IPC_OTYPE_PORT_SUBST_ONCE: u32 = 9;
pub const IPC_OTYPE_MIG: u32 = 10;
pub const IPC_OTYPE_MEMORY_OBJECT: u32 = 11;
pub const IPC_OTYPE_XMM_PAGER: u32 = 12;
pub const IPC_OTYPE_XMM_KERNEL: u32 = 13;
pub const IPC_OTYPE_XMM_REPLY: u32 = 14;
pub const IPC_OTYPE_UND_REPLY: u32 = 15;
pub const IPC_OTYPE_HOST_NOTIFY: u32 = 16;
pub const IPC_OTYPE_HOST_SECURITY: u32 = 17;
pub const IPC_OTYPE_LEDGER: u32 = 18;
pub const IPC_OTYPE_MAIN_DEVICE: u32 = 19;
pub const IPC_OTYPE_TASK_NAME: u32 = 20;
pub const IPC_OTYPE_SUBSYSTEM: u32 = 21;
pub const IPC_OTYPE_IO_DONE_QUEUE: u32 = 22;
pub const IPC_OTYPE_SEMAPHORE: u32 = 23;
pub const IPC_OTYPE_LOCK_SET: u32 = 24;
pub const IPC_OTYPE_CLOCK: u32 = 25;
pub const IPC_OTYPE_CLOCK_CTRL: u32 = 26;
pub const IPC_OTYPE_IOKIT_IDENT: u32 = 27;
pub const IPC_OTYPE_NAMED_ENTRY: u32 = 28;
pub const IPC_OTYPE_IOKIT_CONNECT: u32 = 29;
pub const IPC_OTYPE_IOKIT_OBJECT: u32 = 30;
pub const IPC_OTYPE_UPL: u32 = 31;
pub const IPC_OTYPE_MEM_OBJ_CONTROL: u32 = 32;
pub const IPC_OTYPE_AU_SESSIONPORT: u32 = 33;
pub const IPC_OTYPE_FILEPORT: u32 = 34;
pub const IPC_OTYPE_LABELH: u32 = 35;
pub const IPC_OTYPE_TASK_RESUME: u32 = 36;
pub const IPC_OTYPE_VOUCHER: u32 = 37;
pub const IPC_OTYPE_VOUCHER_ATTR_CONTROL: u32 = 38;
pub const IPC_OTYPE_WORK_INTERVAL: u32 = 39;
pub const IPC_OTYPE_UX_HANDLER: u32 = 40;
pub const IPC_OTYPE_UEXT_OBJECT: u32 = 41;
pub const IPC_OTYPE_ARCADE_REG: u32 = 42;
pub const IPC_OTYPE_EVENTLINK: u32 = 43;
pub const IPC_OTYPE_TASK_INSPECT: u32 = 44;
pub const IPC_OTYPE_TASK_READ: u32 = 45;
pub const IPC_OTYPE_THREAD_INSPECT: u32 = 46;
pub const IPC_OTYPE_THREAD_READ: u32 = 47;
pub const IPC_OTYPE_SUID_CRED: u32 = 48;
pub const IPC_OTYPE_HYPERVISOR: u32 = 49;
pub const IPC_OTYPE_TASK_ID_TOKEN: u32 = 50;
pub const IPC_OTYPE_TASK_FATAL: u32 = 51;
pub const IPC_OTYPE_KCDATA: u32 = 52;
pub const IPC_OTYPE_EXCLAVES_RESOURCE: u32 = 53;
pub const IPC_OTYPE_THREAD_RESUME: u32 = 54;
pub const IPC_OTYPE_UNKNOWN: u32 = u32::MAX;
pub const IPC_OTYPE_MAX_DEFINED: u32 = IPC_OTYPE_THREAD_RESUME;

// ============================================================================
// osfmk/ipc/ipc_types.h (included by osfmk/kern/ipc_kobject.h) — internal enum
// ============================================================================

pub const IOT_PORT_SET: u8 = 0;
pub const IOT_PORT: u8 = 1;
pub const IOT_SERVICE_PORT: u8 = 2;
pub const IOT_BOOTSTRAP_PORT: u8 = 3;
pub const IOT_WEAK_SERVICE_PORT: u8 = 4;
pub const IOT_CONNECTION_PORT: u8 = 5;
pub const IOT_CONNECTION_PORT_WITH_PORT_ARRAY: u8 = 6;
pub const IOT_NOTIFICATION_PORT: u8 = 7;
pub const IOT_EXCEPTION_PORT: u8 = 8;
pub const IOT_TIMER_PORT: u8 = 9;
pub const IOT_REPLY_PORT: u8 = 10;
pub const IOT_SPECIAL_REPLY_PORT: u8 = 11;
pub const IOT_WEAK_REPLY_PORT: u8 = 12;

pub const __IKOT_FIRST: u8 = 13;
pub const IKOT_THREAD_CONTROL: u8 = 13;
pub const IKOT_THREAD_READ: u8 = 14;
pub const IKOT_THREAD_INSPECT: u8 = 15;
pub const IKOT_THREAD_RESUME: u8 = 16;
pub const IKOT_TASK_CONTROL: u8 = 17;
pub const IKOT_TASK_READ: u8 = 18;
pub const IKOT_TASK_INSPECT: u8 = 19;
pub const IKOT_TASK_NAME: u8 = 20;
pub const IKOT_TASK_RESUME: u8 = 21;
pub const IKOT_TASK_ID_TOKEN: u8 = 22;
pub const IKOT_TASK_FATAL: u8 = 23;
pub const IKOT_HOST: u8 = 24;
pub const IKOT_HOST_PRIV: u8 = 25;
pub const IKOT_CLOCK: u8 = 26;
pub const IKOT_PROCESSOR: u8 = 27;
pub const IKOT_PROCESSOR_SET: u8 = 28;
pub const IKOT_PROCESSOR_SET_NAME: u8 = 29;
pub const IKOT_EVENTLINK: u8 = 30;
pub const IKOT_FILEPORT: u8 = 31;
pub const IKOT_SEMAPHORE: u8 = 32;
pub const IKOT_VOUCHER: u8 = 33;
pub const IKOT_WORK_INTERVAL: u8 = 34;
pub const IKOT_MEMORY_OBJECT: u8 = 35;
pub const IKOT_NAMED_ENTRY: u8 = 36;
pub const IKOT_MAIN_DEVICE: u8 = 37;
pub const IKOT_IOKIT_IDENT: u8 = 38;
pub const IKOT_IOKIT_CONNECT: u8 = 39;
pub const IKOT_IOKIT_OBJECT: u8 = 40;
pub const IKOT_UEXT_OBJECT: u8 = 41;
pub const IKOT_EXCLAVES_RESOURCE: u8 = 42;
pub const IKOT_ARCADE_REG: u8 = 43;
pub const IKOT_AU_SESSIONPORT: u8 = 44;
pub const IKOT_HYPERVISOR: u8 = 45;
pub const IKOT_KCDATA: u8 = 46;
pub const IKOT_UND_REPLY: u8 = 47;
pub const IKOT_UX_HANDLER: u8 = 48;
pub const IOT_UNKNOWN: u8 = 49;
pub const IOT_ANY: u8 = 0xFF;

pub const IPC_KOBJECT_ALLOC_NONE: u32 = 0x0000_0000;
pub const IPC_KOBJECT_ALLOC_MAKE_SEND: u32 = 0x0000_0001;
pub const IPC_KOBJECT_NO_MSCOUNT: u64 = u64::MAX;

// ============================================================================
// osfmk/kern/waitq.h
// ============================================================================

pub const WAITQ_WAKEUP_DEFAULT: u32 = 0x0000;
pub const WAITQ_UPDATE_INHERITOR: u32 = 0x0001;
pub const WAITQ_PROMOTE_PRIORITY: u32 = 0x0002;
pub const WAITQ_UNLOCK: u32 = 0x0004;
pub const WAITQ_KEEP_LOCKED: u32 = 0x0000;
pub const WAITQ_HANDOFF: u32 = 0x0008;
pub const WAITQ_ENABLE_INTERRUPTS: u32 = 0x0010;
pub const WAITQ_CHECK_HAS_MORE: u32 = 0x0020;

pub const WAITQ_FLAGS_BITS: u32 = 5;

pub const WQ_OPAQUE_SIZE_X86_64: usize = 48;
pub const WQ_OPAQUE_ALIGN_X86_64: usize = 8;
pub const WQ_OPAQUE_SIZE_ARM64: usize = 40;
pub const WQ_OPAQUE_SIZE_ARM: usize = 32;

pub const WQT_INVALID: u32 = 0x0;
pub const WQT_QUEUE: u32 = 0x1;
pub const WQT_TURNSTILE: u32 = 0x2;
pub const WQT_PORT: u32 = 0x3;
pub const WQT_SELECT: u32 = 0x4;
pub const WQT_PORT_SET: u32 = 0x5;
pub const WQT_SELECT_SET: u32 = 0x6;

pub const WQS_PREPOST_PEEK: u32 = 0x1;
pub const WQS_PREPOST_LOCK: u32 = 0x2;

// Convenience aliases matching WAITQ_FIFO / WAITQ_LIFO policy semantics.
pub const WAITQ_FIFO: i32 = SYNC_POLICY_FIFO;
pub const WAITQ_LIFO: i32 = SYNC_POLICY_LIFO;

// ============================================================================
// Pure Lookup & Validation Helpers
// ============================================================================

/// Returns the canonical Darwin 25 `HOST_*_PORT` name for `which`.
#[inline]
pub const fn host_special_port_name(which: i32) -> Option<&'static str> {
    match which {
        HOST_SECURITY_PORT => Some("HOST_SECURITY_PORT"),
        HOST_PORT => Some("HOST_PORT"),
        HOST_PRIV_PORT => Some("HOST_PRIV_PORT"),
        HOST_IO_MAIN_PORT => Some("HOST_IO_MAIN_PORT"),
        HOST_DYNAMIC_PAGER_PORT => Some("HOST_DYNAMIC_PAGER_PORT"),
        HOST_AUDIT_CONTROL_PORT => Some("HOST_AUDIT_CONTROL_PORT"),
        HOST_USER_NOTIFICATION_PORT => Some("HOST_USER_NOTIFICATION_PORT"),
        HOST_AUTOMOUNTD_PORT => Some("HOST_AUTOMOUNTD_PORT"),
        HOST_LOCKD_PORT => Some("HOST_LOCKD_PORT"),
        HOST_KTRACE_BACKGROUND_PORT => Some("HOST_KTRACE_BACKGROUND_PORT"),
        HOST_SEATBELT_PORT => Some("HOST_SEATBELT_PORT"),
        HOST_KEXTD_PORT => Some("HOST_KEXTD_PORT"),
        HOST_LAUNCHCTL_PORT => Some("HOST_LAUNCHCTL_PORT"),
        HOST_UNFREED_PORT => Some("HOST_UNFREED_PORT"),
        HOST_AMFID_PORT => Some("HOST_AMFID_PORT"),
        HOST_GSSD_PORT => Some("HOST_GSSD_PORT"),
        HOST_TELEMETRY_PORT => Some("HOST_TELEMETRY_PORT"),
        HOST_ATM_NOTIFICATION_PORT => Some("HOST_ATM_NOTIFICATION_PORT"),
        HOST_COALITION_PORT => Some("HOST_COALITION_PORT"),
        HOST_SYSDIAGNOSE_PORT => Some("HOST_SYSDIAGNOSE_PORT"),
        HOST_XPC_EXCEPTION_PORT => Some("HOST_XPC_EXCEPTION_PORT"),
        HOST_CONTAINERD_PORT => Some("HOST_CONTAINERD_PORT"),
        HOST_NODE_PORT => Some("HOST_NODE_PORT"),
        HOST_RESOURCE_NOTIFY_PORT => Some("HOST_RESOURCE_NOTIFY_PORT"),
        HOST_CLOSURED_PORT => Some("HOST_CLOSURED_PORT"),
        HOST_SYSPOLICYD_PORT => Some("HOST_SYSPOLICYD_PORT"),
        HOST_FILECOORDINATIOND_PORT => Some("HOST_FILECOORDINATIOND_PORT"),
        HOST_FAIRPLAYD_PORT => Some("HOST_FAIRPLAYD_PORT"),
        HOST_IOCOMPRESSIONSTATS_PORT => Some("HOST_IOCOMPRESSIONSTATS_PORT"),
        HOST_MEMORY_ERROR_PORT => Some("HOST_MEMORY_ERROR_PORT"),
        HOST_MANAGEDAPPDISTD_PORT => Some("HOST_MANAGEDAPPDISTD_PORT"),
        HOST_DOUBLEAGENTD_PORT => Some("HOST_DOUBLEAGENTD_PORT"),
        _ => None,
    }
}

/// Returns `true` for kernel-owned host special ports (`HOST_PORT..=HOST_IO_MAIN_PORT`).
#[inline]
pub const fn is_kernel_owned_host_special_port(which: i32) -> bool {
    which >= HOST_PORT && which <= HOST_LAST_SPECIAL_KERNEL_PORT
}

/// Returns `true` for user-settable host special ports (`8..=HOST_MAX_SPECIAL_PORT`).
#[inline]
pub const fn is_user_settable_host_special_port(which: i32) -> bool {
    which > HOST_MAX_SPECIAL_KERNEL_PORT && which <= HOST_MAX_SPECIAL_PORT
}

/// Returns the canonical Darwin 25 `TASK_*_PORT` name for `which`.
#[inline]
pub const fn task_special_port_name(which: i32) -> Option<&'static str> {
    match which {
        TASK_KERNEL_PORT => Some("TASK_KERNEL_PORT"),
        TASK_HOST_PORT => Some("TASK_HOST_PORT"),
        TASK_NAME_PORT => Some("TASK_NAME_PORT"),
        TASK_BOOTSTRAP_PORT => Some("TASK_BOOTSTRAP_PORT"),
        TASK_INSPECT_PORT => Some("TASK_INSPECT_PORT"),
        TASK_READ_PORT => Some("TASK_READ_PORT"),
        TASK_ACCESS_PORT => Some("TASK_ACCESS_PORT"),
        TASK_DEBUG_CONTROL_PORT => Some("TASK_DEBUG_CONTROL_PORT"),
        TASK_RESOURCE_NOTIFY_PORT => Some("TASK_RESOURCE_NOTIFY_PORT"),
        _ => None,
    }
}

/// Returns the canonical Darwin 25 `THREAD_*_PORT` name for `which`.
#[inline]
pub const fn thread_special_port_name(which: i32) -> Option<&'static str> {
    match which {
        THREAD_KERNEL_PORT => Some("THREAD_KERNEL_PORT"),
        THREAD_INSPECT_PORT => Some("THREAD_INSPECT_PORT"),
        THREAD_READ_PORT => Some("THREAD_READ_PORT"),
        _ => None,
    }
}

/// Returns the stable Darwin 25 `IPC_OTYPE_*` name (formerly `IKOT_*` in `mach_debug/ipc_info.h`).
#[inline]
pub const fn ikot_type_name(ikot: u32) -> Option<&'static str> {
    match ikot {
        IPC_OTYPE_NONE => Some("IPC_OTYPE_NONE"),
        IPC_OTYPE_THREAD_CONTROL => Some("IPC_OTYPE_THREAD_CONTROL"),
        IPC_OTYPE_TASK_CONTROL => Some("IPC_OTYPE_TASK_CONTROL"),
        IPC_OTYPE_HOST => Some("IPC_OTYPE_HOST"),
        IPC_OTYPE_HOST_PRIV => Some("IPC_OTYPE_HOST_PRIV"),
        IPC_OTYPE_PROCESSOR => Some("IPC_OTYPE_PROCESSOR"),
        IPC_OTYPE_PROCESSOR_SET => Some("IPC_OTYPE_PROCESSOR_SET"),
        IPC_OTYPE_PROCESSOR_SET_NAME => Some("IPC_OTYPE_PROCESSOR_SET_NAME"),
        IPC_OTYPE_TIMER => Some("IPC_OTYPE_TIMER"),
        IPC_OTYPE_PORT_SUBST_ONCE => Some("IPC_OTYPE_PORT_SUBST_ONCE"),
        IPC_OTYPE_MIG => Some("IPC_OTYPE_MIG"),
        IPC_OTYPE_MEMORY_OBJECT => Some("IPC_OTYPE_MEMORY_OBJECT"),
        IPC_OTYPE_XMM_PAGER => Some("IPC_OTYPE_XMM_PAGER"),
        IPC_OTYPE_XMM_KERNEL => Some("IPC_OTYPE_XMM_KERNEL"),
        IPC_OTYPE_XMM_REPLY => Some("IPC_OTYPE_XMM_REPLY"),
        IPC_OTYPE_UND_REPLY => Some("IPC_OTYPE_UND_REPLY"),
        IPC_OTYPE_HOST_NOTIFY => Some("IPC_OTYPE_HOST_NOTIFY"),
        IPC_OTYPE_HOST_SECURITY => Some("IPC_OTYPE_HOST_SECURITY"),
        IPC_OTYPE_LEDGER => Some("IPC_OTYPE_LEDGER"),
        IPC_OTYPE_MAIN_DEVICE => Some("IPC_OTYPE_MAIN_DEVICE"),
        IPC_OTYPE_TASK_NAME => Some("IPC_OTYPE_TASK_NAME"),
        IPC_OTYPE_SUBSYSTEM => Some("IPC_OTYPE_SUBSYSTEM"),
        IPC_OTYPE_IO_DONE_QUEUE => Some("IPC_OTYPE_IO_DONE_QUEUE"),
        IPC_OTYPE_SEMAPHORE => Some("IPC_OTYPE_SEMAPHORE"),
        IPC_OTYPE_LOCK_SET => Some("IPC_OTYPE_LOCK_SET"),
        IPC_OTYPE_CLOCK => Some("IPC_OTYPE_CLOCK"),
        IPC_OTYPE_CLOCK_CTRL => Some("IPC_OTYPE_CLOCK_CTRL"),
        IPC_OTYPE_IOKIT_IDENT => Some("IPC_OTYPE_IOKIT_IDENT"),
        IPC_OTYPE_NAMED_ENTRY => Some("IPC_OTYPE_NAMED_ENTRY"),
        IPC_OTYPE_IOKIT_CONNECT => Some("IPC_OTYPE_IOKIT_CONNECT"),
        IPC_OTYPE_IOKIT_OBJECT => Some("IPC_OTYPE_IOKIT_OBJECT"),
        IPC_OTYPE_UPL => Some("IPC_OTYPE_UPL"),
        IPC_OTYPE_MEM_OBJ_CONTROL => Some("IPC_OTYPE_MEM_OBJ_CONTROL"),
        IPC_OTYPE_AU_SESSIONPORT => Some("IPC_OTYPE_AU_SESSIONPORT"),
        IPC_OTYPE_FILEPORT => Some("IPC_OTYPE_FILEPORT"),
        IPC_OTYPE_LABELH => Some("IPC_OTYPE_LABELH"),
        IPC_OTYPE_TASK_RESUME => Some("IPC_OTYPE_TASK_RESUME"),
        IPC_OTYPE_VOUCHER => Some("IPC_OTYPE_VOUCHER"),
        IPC_OTYPE_VOUCHER_ATTR_CONTROL => Some("IPC_OTYPE_VOUCHER_ATTR_CONTROL"),
        IPC_OTYPE_WORK_INTERVAL => Some("IPC_OTYPE_WORK_INTERVAL"),
        IPC_OTYPE_UX_HANDLER => Some("IPC_OTYPE_UX_HANDLER"),
        IPC_OTYPE_UEXT_OBJECT => Some("IPC_OTYPE_UEXT_OBJECT"),
        IPC_OTYPE_ARCADE_REG => Some("IPC_OTYPE_ARCADE_REG"),
        IPC_OTYPE_EVENTLINK => Some("IPC_OTYPE_EVENTLINK"),
        IPC_OTYPE_TASK_INSPECT => Some("IPC_OTYPE_TASK_INSPECT"),
        IPC_OTYPE_TASK_READ => Some("IPC_OTYPE_TASK_READ"),
        IPC_OTYPE_THREAD_INSPECT => Some("IPC_OTYPE_THREAD_INSPECT"),
        IPC_OTYPE_THREAD_READ => Some("IPC_OTYPE_THREAD_READ"),
        IPC_OTYPE_SUID_CRED => Some("IPC_OTYPE_SUID_CRED"),
        IPC_OTYPE_HYPERVISOR => Some("IPC_OTYPE_HYPERVISOR"),
        IPC_OTYPE_TASK_ID_TOKEN => Some("IPC_OTYPE_TASK_ID_TOKEN"),
        IPC_OTYPE_TASK_FATAL => Some("IPC_OTYPE_TASK_FATAL"),
        IPC_OTYPE_KCDATA => Some("IPC_OTYPE_KCDATA"),
        IPC_OTYPE_EXCLAVES_RESOURCE => Some("IPC_OTYPE_EXCLAVES_RESOURCE"),
        IPC_OTYPE_THREAD_RESUME => Some("IPC_OTYPE_THREAD_RESUME"),
        IPC_OTYPE_UNKNOWN => Some("IPC_OTYPE_UNKNOWN"),
        _ => None,
    }
}

/// Returns the internal Darwin 25 `ipc_object_type_t` name from `osfmk/ipc/ipc_types.h`.
#[inline]
pub const fn ipc_object_type_name(otype: u8) -> Option<&'static str> {
    match otype {
        IOT_PORT_SET => Some("IOT_PORT_SET"),
        IOT_PORT => Some("IOT_PORT"),
        IOT_SERVICE_PORT => Some("IOT_SERVICE_PORT"),
        IOT_BOOTSTRAP_PORT => Some("IOT_BOOTSTRAP_PORT"),
        IOT_WEAK_SERVICE_PORT => Some("IOT_WEAK_SERVICE_PORT"),
        IOT_CONNECTION_PORT => Some("IOT_CONNECTION_PORT"),
        IOT_CONNECTION_PORT_WITH_PORT_ARRAY => Some("IOT_CONNECTION_PORT_WITH_PORT_ARRAY"),
        IOT_NOTIFICATION_PORT => Some("IOT_NOTIFICATION_PORT"),
        IOT_EXCEPTION_PORT => Some("IOT_EXCEPTION_PORT"),
        IOT_TIMER_PORT => Some("IOT_TIMER_PORT"),
        IOT_REPLY_PORT => Some("IOT_REPLY_PORT"),
        IOT_SPECIAL_REPLY_PORT => Some("IOT_SPECIAL_REPLY_PORT"),
        IOT_WEAK_REPLY_PORT => Some("IOT_WEAK_REPLY_PORT"),
        IKOT_THREAD_CONTROL => Some("IKOT_THREAD_CONTROL"),
        IKOT_THREAD_READ => Some("IKOT_THREAD_READ"),
        IKOT_THREAD_INSPECT => Some("IKOT_THREAD_INSPECT"),
        IKOT_THREAD_RESUME => Some("IKOT_THREAD_RESUME"),
        IKOT_TASK_CONTROL => Some("IKOT_TASK_CONTROL"),
        IKOT_TASK_READ => Some("IKOT_TASK_READ"),
        IKOT_TASK_INSPECT => Some("IKOT_TASK_INSPECT"),
        IKOT_TASK_NAME => Some("IKOT_TASK_NAME"),
        IKOT_TASK_RESUME => Some("IKOT_TASK_RESUME"),
        IKOT_TASK_ID_TOKEN => Some("IKOT_TASK_ID_TOKEN"),
        IKOT_TASK_FATAL => Some("IKOT_TASK_FATAL"),
        IKOT_HOST => Some("IKOT_HOST"),
        IKOT_HOST_PRIV => Some("IKOT_HOST_PRIV"),
        IKOT_CLOCK => Some("IKOT_CLOCK"),
        IKOT_PROCESSOR => Some("IKOT_PROCESSOR"),
        IKOT_PROCESSOR_SET => Some("IKOT_PROCESSOR_SET"),
        IKOT_PROCESSOR_SET_NAME => Some("IKOT_PROCESSOR_SET_NAME"),
        IKOT_EVENTLINK => Some("IKOT_EVENTLINK"),
        IKOT_FILEPORT => Some("IKOT_FILEPORT"),
        IKOT_SEMAPHORE => Some("IKOT_SEMAPHORE"),
        IKOT_VOUCHER => Some("IKOT_VOUCHER"),
        IKOT_WORK_INTERVAL => Some("IKOT_WORK_INTERVAL"),
        IKOT_MEMORY_OBJECT => Some("IKOT_MEMORY_OBJECT"),
        IKOT_NAMED_ENTRY => Some("IKOT_NAMED_ENTRY"),
        IKOT_MAIN_DEVICE => Some("IKOT_MAIN_DEVICE"),
        IKOT_IOKIT_IDENT => Some("IKOT_IOKIT_IDENT"),
        IKOT_IOKIT_CONNECT => Some("IKOT_IOKIT_CONNECT"),
        IKOT_IOKIT_OBJECT => Some("IKOT_IOKIT_OBJECT"),
        IKOT_UEXT_OBJECT => Some("IKOT_UEXT_OBJECT"),
        IKOT_EXCLAVES_RESOURCE => Some("IKOT_EXCLAVES_RESOURCE"),
        IKOT_ARCADE_REG => Some("IKOT_ARCADE_REG"),
        IKOT_AU_SESSIONPORT => Some("IKOT_AU_SESSIONPORT"),
        IKOT_HYPERVISOR => Some("IKOT_HYPERVISOR"),
        IKOT_KCDATA => Some("IKOT_KCDATA"),
        IKOT_UND_REPLY => Some("IKOT_UND_REPLY"),
        IKOT_UX_HANDLER => Some("IKOT_UX_HANDLER"),
        IOT_UNKNOWN => Some("IOT_UNKNOWN"),
        IOT_ANY => Some("IOT_ANY"),
        _ => None,
    }
}

/// Returns the canonical `WQT_*` waitq type name from `osfmk/kern/waitq.h`.
#[inline]
pub const fn waitq_type_name(wqt: u32) -> Option<&'static str> {
    match wqt {
        WQT_INVALID => Some("WQT_INVALID"),
        WQT_QUEUE => Some("WQT_QUEUE"),
        WQT_TURNSTILE => Some("WQT_TURNSTILE"),
        WQT_PORT => Some("WQT_PORT"),
        WQT_SELECT => Some("WQT_SELECT"),
        WQT_PORT_SET => Some("WQT_PORT_SET"),
        WQT_SELECT_SET => Some("WQT_SELECT_SET"),
        _ => None,
    }
}

/// Mirrors `waitq_irq_safe()` in `osfmk/kern/waitq.h`.
#[inline]
pub const fn waitq_is_irq_safe_type(wqt: u32) -> bool {
    matches!(wqt, WQT_QUEUE | WQT_TURNSTILE)
}

/// Mirrors `waitq_preposts()` in `osfmk/kern/waitq.h`.
#[inline]
pub const fn waitq_preposts_type(wqt: u32) -> bool {
    matches!(wqt, WQT_PORT | WQT_SELECT)
}

/// Returns `true` for wait queue set types (`WQT_PORT_SET`, `WQT_SELECT_SET`).
#[inline]
pub const fn waitq_is_set_type(wqt: u32) -> bool {
    matches!(wqt, WQT_PORT_SET | WQT_SELECT_SET)
}

/// Returns `true` when `policy` selects FIFO wakeup order (`WAITQ_FIFO` / `SYNC_POLICY_FIFO`).
#[inline]
pub const fn waitq_is_fifo_policy(policy: i32) -> bool {
    (policy & SYNC_POLICY_ORDER_MASK) == SYNC_POLICY_FIFO
}

/// Returns `true` when `policy` selects LIFO wakeup order (`WAITQ_LIFO` / `SYNC_POLICY_LIFO`).
#[inline]
pub const fn waitq_is_lifo_policy(policy: i32) -> bool {
    (policy & SYNC_POLICY_ORDER_MASK) == SYNC_POLICY_LIFO
}
