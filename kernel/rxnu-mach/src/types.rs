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
