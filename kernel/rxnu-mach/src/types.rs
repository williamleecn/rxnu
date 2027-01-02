//! Core Mach status codes (`KernReturn`), generational `PortName` encoding,
//! `KObjectOps` / `KernelObject` polymorphism, and `MachMessage` envelope types.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use crate::{BootstrapSpace, MachNamedMemoryEntry, MachSemaphore};

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernReturn {
    Success = 0,
    InvalidAddress = 1,
    ProtectionFailure = 2,
    NoSpace = 3,
    InvalidArgument = 4,
    Failure = 5,
    ResourceShortage = 6,
    NoAccess = 8,
    NameExists = 13,
    InvalidName = 15,
    InvalidTask = 16,
    InvalidRight = 17,
    InvalidValue = 18,
    Terminated = 37,
    NotSupported = 46,
    OperationTimedOut = 49,
    MigTypeError = -300,
    MigReplyMismatch = -301,
    MigRemoteError = -302,
    MigBadId = -303,
    MigBadArguments = -304,
    BootstrapNotPrivileged = 1100,
    BootstrapUnknownService = 1102,
    BootstrapServiceActive = 1103,
    IoUnsupported = -536870201,
    IoExclusiveAccess = -536870203,
    IoNotOpen = -536870195,
    IoNotReady = -536870184,
    IoBadArgument = -536870206,
    IoNotPrivileged = -536870207,
    IoNotFound = -536870160,
    IoNoDevice = -536870208,
}

impl KernReturn {
    #[inline]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

pub const MACH_PORT_NULL: u32 = 0;
pub const MACH_PORT_DEAD: u32 = 0xFFFF_FFFF;

pub const TASK_KERNEL_PORT: i32 = 1;
pub const TASK_HOST_PORT: i32 = 2;
pub const TASK_BOOTSTRAP_PORT: i32 = 4;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortName(pub u32);

impl PortName {
    pub const NULL: Self = Self(MACH_PORT_NULL);
    pub const DEAD: Self = Self(MACH_PORT_DEAD);

    /// Encodes `(slot, generation)` per official Darwin XNU `osfmk/ipc/ipc_entry.h` (`MACH_PORT_MAKE`):
    /// - Bits `8..31`: `MACH_PORT_INDEX(name)` (`slot + 1`, non-zero)
    /// - Bits `2..7`: 6-bit generation counter (`1..=63`)
    /// - Bits `0..1`: `0x3` (`IE_BITS_ROLL_MASK`), satisfying both `os_unfair_lock`
    ///   (`_OS_UNFAIR_LOCK_NO_WAITERS_BIT = 0x1`) and `libdispatch`
    ///   (`_dispatch_lock_owner(v & 0xfffffffc) == (v | 0x3) == name`).
    #[inline]
    pub fn from_slot_and_gen(slot: usize, generation: u8) -> Self {
        let idx_plus_1 = ((slot + 1) as u32) & 0x00FF_FFFF;
        let mut gen6 = (generation & 0x3F) as u32;
        if gen6 == 0 {
            gen6 = 1;
        }
        if idx_plus_1 == 0x00FF_FFFF && gen6 == 0x3F {
            gen6 = 0x3E;
        }
        Self((idx_plus_1 << 8) | (gen6 << 2) | 0x03)
    }

    #[inline]
    pub const fn slot_index(self) -> Option<usize> {
        if self.0 == MACH_PORT_NULL || self.0 == MACH_PORT_DEAD || (self.0 & 0x03) != 0x03 {
            return None;
        }
        let idx_plus_1 = self.0 >> 8;
        if idx_plus_1 == 0 {
            None
        } else {
            Some((idx_plus_1 - 1) as usize)
        }
    }

    #[inline]
    pub const fn generation(self) -> u8 {
        ((self.0 >> 2) & 0x3F) as u8
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

pub trait KObjectOps: Send + Sync + 'static {
    fn type_name(&self) -> &'static str;
    fn as_any(&self) -> &dyn Any;
    fn on_no_senders(&self) {}
}

/// Strongly-typed replacement for XNU's untyped `ipc_kobject_t` pointer.
#[derive(Clone)]
pub enum KernelObject {
    None,
    Host,
    Task { pid: u32, uid: u32 },
    Thread { tid: u64, pid: u32 },
    Bootstrap(Arc<BootstrapSpace>),
    Voucher(Arc<Vec<u8>>),
    Semaphore(Arc<MachSemaphore>),
    NamedMemoryEntry(Arc<MachNamedMemoryEntry>),
    IoService(Arc<dyn KObjectOps>),
    IoIterator(Arc<dyn KObjectOps>),
    IoUserClient(Arc<dyn KObjectOps>),
    IoMemoryEntry(Arc<dyn KObjectOps>),
}

impl KernelObject {
    pub fn notify_no_senders(&self) {
        match self {
            KernelObject::IoService(o)
            | KernelObject::IoIterator(o)
            | KernelObject::IoUserClient(o)
            | KernelObject::IoMemoryEntry(o) => o.on_no_senders(),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachMessage {
    pub msgh_bits: u32,
    pub msgh_id: i32,
    pub remote_port: PortName,
    pub local_port: PortName,
    pub payload: Vec<u8>,
}

// ============================================================================
// Darwin 25 `osfmk/mach/kern_return.h` (`xnu-12377.121.6`) complete `0..=57`
// ============================================================================

pub const KERN_SUCCESS: i32 = 0;
pub const KERN_INVALID_ADDRESS: i32 = 1;
pub const KERN_PROTECTION_FAILURE: i32 = 2;
pub const KERN_NO_SPACE: i32 = 3;
pub const KERN_INVALID_ARGUMENT: i32 = 4;
pub const KERN_FAILURE: i32 = 5;
pub const KERN_RESOURCE_SHORTAGE: i32 = 6;
pub const KERN_NOT_RECEIVER: i32 = 7;
pub const KERN_NO_ACCESS: i32 = 8;
pub const KERN_MEMORY_FAILURE: i32 = 9;
pub const KERN_MEMORY_ERROR: i32 = 10;
pub const KERN_ALREADY_IN_SET: i32 = 11;
pub const KERN_NOT_IN_SET: i32 = 12;
pub const KERN_NAME_EXISTS: i32 = 13;
pub const KERN_ABORTED: i32 = 14;
pub const KERN_INVALID_NAME: i32 = 15;
pub const KERN_INVALID_TASK: i32 = 16;
pub const KERN_INVALID_RIGHT: i32 = 17;
pub const KERN_INVALID_VALUE: i32 = 18;
pub const KERN_UREFS_OVERFLOW: i32 = 19;
pub const KERN_INVALID_CAPABILITY: i32 = 20;
pub const KERN_RIGHT_EXISTS: i32 = 21;
pub const KERN_INVALID_HOST: i32 = 22;
pub const KERN_MEMORY_PRESENT: i32 = 23;
pub const KERN_MEMORY_DATA_MOVED: i32 = 24;
pub const KERN_MEMORY_RESTART_COPY: i32 = 25;
pub const KERN_INVALID_PROCESSOR_SET: i32 = 26;
pub const KERN_POLICY_LIMIT: i32 = 27;
pub const KERN_INVALID_POLICY: i32 = 28;
pub const KERN_INVALID_OBJECT: i32 = 29;
pub const KERN_ALREADY_WAITING: i32 = 30;
pub const KERN_DEFAULT_SET: i32 = 31;
pub const KERN_EXCEPTION_PROTECTED: i32 = 32;
pub const KERN_INVALID_LEDGER: i32 = 33;
pub const KERN_INVALID_MEMORY_CONTROL: i32 = 34;
pub const KERN_INVALID_SECURITY: i32 = 35;
pub const KERN_NOT_DEPRESSED: i32 = 36;
pub const KERN_TERMINATED: i32 = 37;
pub const KERN_LOCK_SET_DESTROYED: i32 = 38;
pub const KERN_LOCK_UNSTABLE: i32 = 39;
pub const KERN_LOCK_OWNED: i32 = 40;
pub const KERN_LOCK_OWNED_SELF: i32 = 41;
pub const KERN_SEMAPHORE_DESTROYED: i32 = 42;
pub const KERN_RPC_SERVER_TERMINATED: i32 = 43;
pub const KERN_RPC_TERMINATE_ORPHAN: i32 = 44;
pub const KERN_RPC_CONTINUE_ORPHAN: i32 = 45;
pub const KERN_NOT_SUPPORTED: i32 = 46;
pub const KERN_NODE_DOWN: i32 = 47;
pub const KERN_NOT_WAITING: i32 = 48;
pub const KERN_OPERATION_TIMED_OUT: i32 = 49;
pub const KERN_CODESIGN_ERROR: i32 = 50;
pub const KERN_POLICY_STATIC: i32 = 51;
pub const KERN_INSUFFICIENT_BUFFER_SIZE: i32 = 52;
pub const KERN_DENIED: i32 = 53;
pub const KERN_MISSING_KC: i32 = 54;
pub const KERN_INVALID_KC: i32 = 55;
pub const KERN_NOT_FOUND: i32 = 56;
pub const KERN_INVALID_GUARD_OBJECT_SLOT: i32 = 57;
pub const KERN_RETURN_MAX: i32 = 0x100;

/// Returns the canonical Darwin 25 `KERN_*` constant name for `code` (`0..=57`).
pub const fn kern_return_name(code: i32) -> &'static str {
    match code {
        KERN_SUCCESS => "KERN_SUCCESS",
        KERN_INVALID_ADDRESS => "KERN_INVALID_ADDRESS",
        KERN_PROTECTION_FAILURE => "KERN_PROTECTION_FAILURE",
        KERN_NO_SPACE => "KERN_NO_SPACE",
        KERN_INVALID_ARGUMENT => "KERN_INVALID_ARGUMENT",
        KERN_FAILURE => "KERN_FAILURE",
        KERN_RESOURCE_SHORTAGE => "KERN_RESOURCE_SHORTAGE",
        KERN_NOT_RECEIVER => "KERN_NOT_RECEIVER",
        KERN_NO_ACCESS => "KERN_NO_ACCESS",
        KERN_MEMORY_FAILURE => "KERN_MEMORY_FAILURE",
        KERN_MEMORY_ERROR => "KERN_MEMORY_ERROR",
        KERN_ALREADY_IN_SET => "KERN_ALREADY_IN_SET",
        KERN_NOT_IN_SET => "KERN_NOT_IN_SET",
        KERN_NAME_EXISTS => "KERN_NAME_EXISTS",
        KERN_ABORTED => "KERN_ABORTED",
        KERN_INVALID_NAME => "KERN_INVALID_NAME",
        KERN_INVALID_TASK => "KERN_INVALID_TASK",
        KERN_INVALID_RIGHT => "KERN_INVALID_RIGHT",
        KERN_INVALID_VALUE => "KERN_INVALID_VALUE",
        KERN_UREFS_OVERFLOW => "KERN_UREFS_OVERFLOW",
        KERN_INVALID_CAPABILITY => "KERN_INVALID_CAPABILITY",
        KERN_RIGHT_EXISTS => "KERN_RIGHT_EXISTS",
        KERN_INVALID_HOST => "KERN_INVALID_HOST",
        KERN_MEMORY_PRESENT => "KERN_MEMORY_PRESENT",
        KERN_MEMORY_DATA_MOVED => "KERN_MEMORY_DATA_MOVED",
        KERN_MEMORY_RESTART_COPY => "KERN_MEMORY_RESTART_COPY",
        KERN_INVALID_PROCESSOR_SET => "KERN_INVALID_PROCESSOR_SET",
        KERN_POLICY_LIMIT => "KERN_POLICY_LIMIT",
        KERN_INVALID_POLICY => "KERN_INVALID_POLICY",
        KERN_INVALID_OBJECT => "KERN_INVALID_OBJECT",
        KERN_ALREADY_WAITING => "KERN_ALREADY_WAITING",
        KERN_DEFAULT_SET => "KERN_DEFAULT_SET",
        KERN_EXCEPTION_PROTECTED => "KERN_EXCEPTION_PROTECTED",
        KERN_INVALID_LEDGER => "KERN_INVALID_LEDGER",
        KERN_INVALID_MEMORY_CONTROL => "KERN_INVALID_MEMORY_CONTROL",
        KERN_INVALID_SECURITY => "KERN_INVALID_SECURITY",
        KERN_NOT_DEPRESSED => "KERN_NOT_DEPRESSED",
        KERN_TERMINATED => "KERN_TERMINATED",
        KERN_LOCK_SET_DESTROYED => "KERN_LOCK_SET_DESTROYED",
        KERN_LOCK_UNSTABLE => "KERN_LOCK_UNSTABLE",
        KERN_LOCK_OWNED => "KERN_LOCK_OWNED",
        KERN_LOCK_OWNED_SELF => "KERN_LOCK_OWNED_SELF",
        KERN_SEMAPHORE_DESTROYED => "KERN_SEMAPHORE_DESTROYED",
        KERN_RPC_SERVER_TERMINATED => "KERN_RPC_SERVER_TERMINATED",
        KERN_RPC_TERMINATE_ORPHAN => "KERN_RPC_TERMINATE_ORPHAN",
        KERN_RPC_CONTINUE_ORPHAN => "KERN_RPC_CONTINUE_ORPHAN",
        KERN_NOT_SUPPORTED => "KERN_NOT_SUPPORTED",
        KERN_NODE_DOWN => "KERN_NODE_DOWN",
        KERN_NOT_WAITING => "KERN_NOT_WAITING",
        KERN_OPERATION_TIMED_OUT => "KERN_OPERATION_TIMED_OUT",
        KERN_CODESIGN_ERROR => "KERN_CODESIGN_ERROR",
        KERN_POLICY_STATIC => "KERN_POLICY_STATIC",
        KERN_INSUFFICIENT_BUFFER_SIZE => "KERN_INSUFFICIENT_BUFFER_SIZE",
        KERN_DENIED => "KERN_DENIED",
        KERN_MISSING_KC => "KERN_MISSING_KC",
        KERN_INVALID_KC => "KERN_INVALID_KC",
        KERN_NOT_FOUND => "KERN_NOT_FOUND",
        KERN_INVALID_GUARD_OBJECT_SLOT => "KERN_INVALID_GUARD_OBJECT_SLOT",
        _ => "KERN_UNKNOWN",
    }
}

// ============================================================================
// Darwin 25 `osfmk/mach/machine.h` (`xnu-12377.121.6`) CPU/Arch constants
// ============================================================================

pub const CPU_STATE_MAX: i32 = 4;
pub const CPU_STATE_USER: i32 = 0;
pub const CPU_STATE_SYSTEM: i32 = 1;
pub const CPU_STATE_IDLE: i32 = 2;
pub const CPU_STATE_NICE: i32 = 3;

pub const CPU_ARCH_MASK: i32 = 0xFF00_0000_u32 as i32;
pub const CPU_ARCH_ABI64: i32 = 0x0100_0000;
pub const CPU_ARCH_ABI64_32: i32 = 0x0200_0000;

pub const CPU_TYPE_ANY: i32 = -1;
pub const CPU_TYPE_VAX: i32 = 1;
pub const CPU_TYPE_MC680X0: i32 = 6;
pub const CPU_TYPE_X86: i32 = 7;
pub const CPU_TYPE_I386: i32 = CPU_TYPE_X86;
pub const CPU_TYPE_X86_64: i32 = CPU_TYPE_X86 | CPU_ARCH_ABI64;
pub const CPU_TYPE_MC98000: i32 = 10;
pub const CPU_TYPE_HPPA: i32 = 11;
pub const CPU_TYPE_ARM: i32 = 12;
pub const CPU_TYPE_ARM64: i32 = CPU_TYPE_ARM | CPU_ARCH_ABI64;
pub const CPU_TYPE_ARM64_32: i32 = CPU_TYPE_ARM | CPU_ARCH_ABI64_32;
pub const CPU_TYPE_MC88000: i32 = 13;
pub const CPU_TYPE_SPARC: i32 = 14;
pub const CPU_TYPE_I860: i32 = 15;
pub const CPU_TYPE_POWERPC: i32 = 18;
pub const CPU_TYPE_POWERPC64: i32 = CPU_TYPE_POWERPC | CPU_ARCH_ABI64;

pub const CPU_SUBTYPE_MASK: i32 = 0xFF00_0000_u32 as i32;
pub const CPU_SUBTYPE_LIB64: i32 = 0x8000_0000_u32 as i32;
pub const CPU_SUBTYPE_PTRAUTH_ABI: i32 = 0x8000_0000_u32 as i32;
pub const CPU_SUBTYPE_ANY: i32 = -1;
pub const CPU_SUBTYPE_MULTIPLE: i32 = -1;
pub const CPU_SUBTYPE_LITTLE_ENDIAN: i32 = 0;
pub const CPU_SUBTYPE_BIG_ENDIAN: i32 = 1;

pub const CPU_SUBTYPE_X86_ALL: i32 = 3;
pub const CPU_SUBTYPE_X86_64_ALL: i32 = 3;
pub const CPU_SUBTYPE_X86_ARCH1: i32 = 4;
pub const CPU_SUBTYPE_X86_64_H: i32 = 8;

pub const CPU_SUBTYPE_ARM_ALL: i32 = 0;
pub const CPU_SUBTYPE_ARM_V7: i32 = 9;
pub const CPU_SUBTYPE_ARM_V7F: i32 = 10;
pub const CPU_SUBTYPE_ARM_V7S: i32 = 11;
pub const CPU_SUBTYPE_ARM_V7K: i32 = 12;
pub const CPU_SUBTYPE_ARM_V8: i32 = 13;

pub const CPU_SUBTYPE_ARM64_ALL: i32 = 0;
pub const CPU_SUBTYPE_ARM64_V8: i32 = 1;
pub const CPU_SUBTYPE_ARM64E: i32 = 2;
pub const CPU_SUBTYPE_ARM64_PTR_AUTH_MASK: i32 = 0x0F00_0000;

pub const CPU_SUBTYPE_ARM64_32_ALL: i32 = 0;
pub const CPU_SUBTYPE_ARM64_32_V8: i32 = 1;

pub const CPU_THREADTYPE_NONE: i32 = 0;
pub const CPU_THREADTYPE_INTEL_HTT: i32 = 1;

/// Returns `true` for Darwin 25 `cpu_type_t` values defined in `osfmk/mach/machine.h`.
#[inline]
pub const fn is_valid_darwin25_cpu_type(cputype: i32) -> bool {
    matches!(
        cputype,
        CPU_TYPE_ANY
            | CPU_TYPE_VAX
            | CPU_TYPE_MC680X0
            | CPU_TYPE_X86
            | CPU_TYPE_X86_64
            | CPU_TYPE_MC98000
            | CPU_TYPE_HPPA
            | CPU_TYPE_ARM
            | CPU_TYPE_ARM64
            | CPU_TYPE_ARM64_32
            | CPU_TYPE_MC88000
            | CPU_TYPE_SPARC
            | CPU_TYPE_I860
            | CPU_TYPE_POWERPC
            | CPU_TYPE_POWERPC64
    )
}

// ============================================================================
// Darwin 25 `osfmk/mach/task_info.h` (`xnu-12377.121.6`) flavors & LP64 counts
// ============================================================================

pub const TASK_INFO_MAX: u32 = 1024;

pub const TASK_ABSOLUTETIME_INFO: u32 = 1;
pub const TASK_EVENTS_INFO: u32 = 2;
pub const TASK_THREAD_TIMES_INFO: u32 = 3;
pub const TASK_BASIC_INFO_32: u32 = 4;
pub const TASK_BASIC_INFO_64: u32 = 5;
pub const TASK_BASIC2_INFO_32: u32 = 6;
pub const TASK_KERNELMEMORY_INFO: u32 = 7;
pub const TASK_BASIC_INFO: u32 = TASK_BASIC_INFO_64;
pub const TASK_SCHED_TIMESHARE_INFO: u32 = 10;
pub const TASK_SCHED_RR_INFO: u32 = 11;
pub const TASK_SCHED_FIFO_INFO: u32 = 12;
pub const TASK_SECURITY_TOKEN: u32 = 13;
pub const TASK_SCHED_INFO: u32 = 14;
pub const TASK_AUDIT_TOKEN: u32 = 15;
pub const TASK_AFFINITY_TAG_INFO: u32 = 16;
pub const TASK_DYLD_INFO: u32 = 17;
pub const TASK_BASIC_INFO_64_2: u32 = 18;
pub const TASK_EXTMOD_INFO: u32 = 19;
pub const MACH_TASK_BASIC_INFO: u32 = 20;
pub const TASK_POWER_INFO: u32 = 21;
pub const TASK_VM_INFO: u32 = 22;
pub const TASK_VM_INFO_PURGEABLE: u32 = 23;
pub const TASK_TRACE_MEMORY_INFO: u32 = 24;
pub const TASK_WAIT_STATE_INFO: u32 = 25;
pub const TASK_POWER_INFO_V2: u32 = 26;
pub const TASK_VM_INFO_PURGEABLE_ACCOUNT: u32 = 27;
pub const TASK_FLAGS_INFO: u32 = 28;
pub const TASK_DEBUG_INFO_INTERNAL: u32 = 29;
pub const TASK_SUSPEND_STATS_INFO: u32 = 30;
pub const TASK_SUSPEND_SOURCES_INFO: u32 = 31;
pub const TASK_SECURITY_CONFIG_INFO: u32 = 32;
pub const TASK_IPC_SPACE_POLICY_INFO: u32 = 33;

pub const TASK_BASIC_INFO_32_COUNT: u32 = 8;
pub const TASK_BASIC_INFO_64_COUNT: u32 = 10;
pub const TASK_BASIC_INFO_COUNT: u32 = 10;
pub const TASK_EVENTS_INFO_COUNT: u32 = 8;
pub const TASK_THREAD_TIMES_INFO_COUNT: u32 = 4;
pub const TASK_ABSOLUTETIME_INFO_COUNT: u32 = 8;
pub const TASK_KERNELMEMORY_INFO_COUNT: u32 = 8;
pub const TASK_SECURITY_TOKEN_COUNT: u32 = 2;
pub const TASK_AUDIT_TOKEN_COUNT: u32 = 8;
pub const TASK_AFFINITY_TAG_INFO_COUNT: u32 = 4;
pub const TASK_DYLD_INFO_COUNT: u32 = 5;
pub const TASK_EXTMOD_INFO_COUNT: u32 = 16;
pub const MACH_TASK_BASIC_INFO_COUNT: u32 = 12;
pub const TASK_POWER_INFO_COUNT: u32 = 12;
pub const TASK_VM_INFO_COUNT: u32 = 93;
pub const TASK_VM_INFO_REV7_COUNT: u32 = TASK_VM_INFO_COUNT;
pub const TASK_VM_INFO_REV6_COUNT: u32 = TASK_VM_INFO_REV7_COUNT - 4;
pub const TASK_VM_INFO_REV5_COUNT: u32 = TASK_VM_INFO_REV6_COUNT - 2;
pub const TASK_VM_INFO_REV4_COUNT: u32 = TASK_VM_INFO_REV5_COUNT - 1;
pub const TASK_VM_INFO_REV3_COUNT: u32 = TASK_VM_INFO_REV4_COUNT - 2;
pub const TASK_VM_INFO_REV2_COUNT: u32 = TASK_VM_INFO_REV3_COUNT - 42;
pub const TASK_VM_INFO_REV1_COUNT: u32 = TASK_VM_INFO_REV2_COUNT - 4;
pub const TASK_VM_INFO_REV0_COUNT: u32 = TASK_VM_INFO_REV1_COUNT - 2;
pub const TASK_TRACE_MEMORY_INFO_COUNT: u32 = 6;
pub const TASK_WAIT_STATE_INFO_COUNT: u32 = 8;
pub const TASK_POWER_INFO_V2_COUNT: u32 = 24;
pub const TASK_FLAGS_INFO_COUNT: u32 = 1;
pub const TASK_DEBUG_INFO_INTERNAL_COUNT: u32 = 3;
pub const TASK_SUSPEND_SOURCES_MAX: u32 = 4;
pub const TASK_SECURITY_CONFIG_INFO_COUNT: u32 = 1;
pub const TASK_IPC_SPACE_POLICY_INFO_COUNT: u32 = 1;

pub const TASK_DYLD_ALL_IMAGE_INFO_32: i32 = 0;
pub const TASK_DYLD_ALL_IMAGE_INFO_64: i32 = 1;

pub const TF_LP64: u32 = 0x0000_0001;
pub const TF_64B_DATA: u32 = 0x0000_0002;

pub const TASK_EXC_GUARD_NONE: u32 = 0x00;
pub const TASK_EXC_GUARD_VM_DELIVER: u32 = 0x01;
pub const TASK_EXC_GUARD_VM_ONCE: u32 = 0x02;
pub const TASK_EXC_GUARD_VM_CORPSE: u32 = 0x04;
pub const TASK_EXC_GUARD_VM_FATAL: u32 = 0x08;
pub const TASK_EXC_GUARD_VM_ALL: u32 = 0x0F;
pub const TASK_EXC_GUARD_MP_DELIVER: u32 = 0x10;
pub const TASK_EXC_GUARD_MP_ONCE: u32 = 0x20;
pub const TASK_EXC_GUARD_MP_CORPSE: u32 = 0x40;
pub const TASK_EXC_GUARD_MP_FATAL: u32 = 0x80;
pub const TASK_EXC_GUARD_MP_ALL: u32 = 0xF0;
pub const TASK_EXC_GUARD_ALL: u32 = 0xFF;

// ============================================================================
// Darwin 25 `osfmk/mach/thread_info.h` (`xnu-12377.121.6`)
// ============================================================================

pub const THREAD_INFO_MAX: u32 = 32;

pub const THREAD_BASIC_INFO: u32 = 3;
pub const THREAD_IDENTIFIER_INFO: u32 = 4;
pub const THREAD_EXTENDED_INFO: u32 = 5;
pub const THREAD_DEBUG_INFO_INTERNAL: u32 = 6;
pub const THREAD_SCHED_TIMESHARE_INFO: u32 = 10;
pub const THREAD_SCHED_RR_INFO: u32 = 11;
pub const THREAD_SCHED_FIFO_INFO: u32 = 12;

pub const THREAD_BASIC_INFO_COUNT: u32 = 10;
pub const THREAD_IDENTIFIER_INFO_COUNT: u32 = 6;
pub const THREAD_EXTENDED_INFO_COUNT: u32 = 28;
pub const THREAD_DEBUG_INFO_INTERNAL_COUNT: u32 = 2;

pub const TH_USAGE_SCALE: i32 = 1000;

pub const TH_STATE_RUNNING: i32 = 1;
pub const TH_STATE_STOPPED: i32 = 2;
pub const TH_STATE_WAITING: i32 = 3;
pub const TH_STATE_UNINTERRUPTIBLE: i32 = 4;
pub const TH_STATE_HALTED: i32 = 5;

pub const TH_FLAGS_SWAPPED: i32 = 0x1;
pub const TH_FLAGS_IDLE: i32 = 0x2;
pub const TH_FLAGS_GLOBAL_FORCED_IDLE: i32 = 0x4;

pub const MAXTHREADNAMESIZE: usize = 64;
pub const IO_NUM_PRIORITIES: usize = 4;

// ============================================================================
// Darwin 25 `osfmk/mach/host_info.h` (`xnu-12377.121.6`)
// ============================================================================

pub const HOST_INFO_MAX: u32 = 1024;
pub const KERNEL_VERSION_MAX: usize = 512;
pub const KERNEL_BOOT_INFO_MAX: usize = 4096;

pub const HOST_BASIC_INFO: i32 = 1;
pub const HOST_SCHED_INFO: i32 = 3;
pub const HOST_RESOURCE_SIZES: i32 = 4;
pub const HOST_PRIORITY_INFO: i32 = 5;
pub const HOST_SEMAPHORE_TRAPS: i32 = 7;
pub const HOST_MACH_MSG_TRAP: i32 = 8;
pub const HOST_VM_PURGABLE: i32 = 9;
pub const HOST_DEBUG_INFO_INTERNAL: i32 = 10;
pub const HOST_CAN_HAS_DEBUGGER: i32 = 11;
pub const HOST_PREFERRED_USER_ARCH: i32 = 12;

pub const HOST_LOAD_INFO: i32 = 1;
pub const HOST_VM_INFO: i32 = 2;
pub const HOST_CPU_LOAD_INFO: i32 = 3;
pub const HOST_VM_INFO64: i32 = 4;
pub const HOST_EXTMOD_INFO64: i32 = 5;
pub const HOST_EXPIRED_TASK_INFO: i32 = 6;
pub const HOST_VM_COMPRESSOR_Q_LENS: i32 = 7;

pub const HOST_CAN_HAS_DEBUGGER_COUNT: u32 = 1;
pub const HOST_BASIC_INFO_COUNT: u32 = 12;
pub const HOST_SCHED_INFO_COUNT: u32 = 2;
pub const HOST_RESOURCE_SIZES_COUNT: u32 = 5;
pub const HOST_PRIORITY_INFO_COUNT: u32 = 8;
pub const HOST_LOAD_INFO_COUNT: u32 = 6;
pub const HOST_VM_PURGABLE_COUNT: u32 = 68;
pub const HOST_VM_INFO_COUNT: u32 = 15;
pub const HOST_VM_INFO_LATEST_COUNT: u32 = HOST_VM_INFO_COUNT;
pub const HOST_VM_INFO_REV2_COUNT: u32 = HOST_VM_INFO_LATEST_COUNT;
pub const HOST_VM_INFO_REV1_COUNT: u32 = HOST_VM_INFO_REV2_COUNT - 1;
pub const HOST_VM_INFO_REV0_COUNT: u32 = HOST_VM_INFO_REV1_COUNT - 2;
pub const HOST_VM_INFO64_COUNT: u32 = 62;
pub const HOST_VM_INFO64_LATEST_COUNT: u32 = HOST_VM_INFO64_COUNT;
pub const HOST_EXTMOD_INFO64_COUNT: u32 = 12;
pub const HOST_CPU_LOAD_INFO_COUNT: u32 = 4;
pub const HOST_PREFERRED_USER_ARCH_COUNT: u32 = 2;
pub const HOST_DEBUG_INFO_INTERNAL_COUNT: u32 = 2;

// ============================================================================
// Darwin 25 `osfmk/mach/task_policy.h` (`xnu-12377.121.6`)
// ============================================================================

pub const TASK_CATEGORY_POLICY: u32 = 1;
pub const TASK_SUPPRESSION_POLICY: u32 = 3;
pub const TASK_POLICY_STATE: u32 = 4;
pub const TASK_BASE_QOS_POLICY: u32 = 8;
pub const TASK_OVERRIDE_QOS_POLICY: u32 = 9;
pub const TASK_BASE_LATENCY_QOS_POLICY: u32 = 10;
pub const TASK_BASE_THROUGHPUT_QOS_POLICY: u32 = 11;

pub const TASK_RENICED: i32 = -1;
pub const TASK_UNSPECIFIED: i32 = 0;
pub const TASK_FOREGROUND_APPLICATION: i32 = 1;
pub const TASK_BACKGROUND_APPLICATION: i32 = 2;
pub const TASK_CONTROL_APPLICATION: i32 = 3;
pub const TASK_GRAPHICS_SERVER: i32 = 4;
pub const TASK_THROTTLE_APPLICATION: i32 = 5;
pub const TASK_NONUI_APPLICATION: i32 = 6;
pub const TASK_DEFAULT_APPLICATION: i32 = 7;
pub const TASK_DARWINBG_APPLICATION: i32 = 8;
pub const TASK_USER_INIT_APPLICATION: i32 = 9;

pub const TASK_CATEGORY_POLICY_COUNT: u32 = 1;
pub const TASK_QOS_POLICY_COUNT: u32 = 2;

pub const LATENCY_QOS_TIER_UNSPECIFIED: i32 = 0x0;
pub const LATENCY_QOS_TIER_0: i32 = (0xFF << 16) | 1;
pub const LATENCY_QOS_TIER_1: i32 = (0xFF << 16) | 2;
pub const LATENCY_QOS_TIER_2: i32 = (0xFF << 16) | 3;
pub const LATENCY_QOS_TIER_3: i32 = (0xFF << 16) | 4;
pub const LATENCY_QOS_TIER_4: i32 = (0xFF << 16) | 5;
pub const LATENCY_QOS_TIER_5: i32 = (0xFF << 16) | 6;
pub const LATENCY_QOS_LAUNCH_DEFAULT_TIER: i32 = LATENCY_QOS_TIER_3;

pub const THROUGHPUT_QOS_TIER_UNSPECIFIED: i32 = 0x0;
pub const THROUGHPUT_QOS_TIER_0: i32 = (0xFE << 16) | 1;
pub const THROUGHPUT_QOS_TIER_1: i32 = (0xFE << 16) | 2;
pub const THROUGHPUT_QOS_TIER_2: i32 = (0xFE << 16) | 3;
pub const THROUGHPUT_QOS_TIER_3: i32 = (0xFE << 16) | 4;
pub const THROUGHPUT_QOS_TIER_4: i32 = (0xFE << 16) | 5;
pub const THROUGHPUT_QOS_TIER_5: i32 = (0xFE << 16) | 6;
pub const THROUGHPUT_QOS_LAUNCH_DEFAULT_TIER: i32 = THROUGHPUT_QOS_TIER_3;

/// Returns `true` for defined Darwin 25 `task_flavor_t` values in `osfmk/mach/task_info.h`.
#[inline]
pub const fn is_valid_darwin_task_info_flavor(flavor: u32) -> bool {
    matches!(
        flavor,
        TASK_ABSOLUTETIME_INFO
            | TASK_EVENTS_INFO
            | TASK_THREAD_TIMES_INFO
            | TASK_BASIC_INFO_32
            | TASK_BASIC_INFO_64
            | TASK_BASIC2_INFO_32
            | TASK_KERNELMEMORY_INFO
            | TASK_SECURITY_TOKEN
            | TASK_AUDIT_TOKEN
            | TASK_AFFINITY_TAG_INFO
            | TASK_DYLD_INFO
            | TASK_BASIC_INFO_64_2
            | TASK_EXTMOD_INFO
            | MACH_TASK_BASIC_INFO
            | TASK_POWER_INFO
            | TASK_VM_INFO
            | TASK_VM_INFO_PURGEABLE
            | TASK_TRACE_MEMORY_INFO
            | TASK_WAIT_STATE_INFO
            | TASK_POWER_INFO_V2
            | TASK_VM_INFO_PURGEABLE_ACCOUNT
            | TASK_FLAGS_INFO
            | TASK_DEBUG_INFO_INTERNAL
            | TASK_SUSPEND_STATS_INFO
            | TASK_SUSPEND_SOURCES_INFO
            | TASK_SECURITY_CONFIG_INFO
            | TASK_IPC_SPACE_POLICY_INFO
    )
}

/// Returns `true` for Darwin 25 `TH_STATE_*` thread run states (`1..=5`).
#[inline]
pub const fn is_valid_darwin_thread_state(state: i32) -> bool {
    matches!(
        state,
        TH_STATE_RUNNING
            | TH_STATE_STOPPED
            | TH_STATE_WAITING
            | TH_STATE_UNINTERRUPTIBLE
            | TH_STATE_HALTED
    )
}

