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
