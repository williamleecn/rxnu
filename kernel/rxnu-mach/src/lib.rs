#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-mach` — Generational Mach Port namespace (`IpcSpace`), cross-task `IpcPort` queues,
//! `BootstrapSpace` service directory, Mach Vouchers, `TaskVmSpace`, and 64-bit Mach/MIG wire codecs.

extern crate alloc;

pub mod kmsg;
pub mod pset_notify;
pub mod vm;
pub mod wire;
pub use pset_notify::*;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;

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
    InvalidName = 15,
    InvalidTask = 16,
    InvalidRight = 17,
    InvalidValue = 18,
    NotSupported = 46,
    MigTypeError = -300,
    MigReplyMismatch = -301,
    MigRemoteError = -302,
    MigBadId = -303,
    MigBadArguments = -304,
    BootstrapNotPrivileged = 1100,
    BootstrapUnknownService = 1102,
    BootstrapServiceActive = 1103,
    IoUnsupported = -536870201,
    IoNotOpen = -536870195,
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

/// System/domain Mach Bootstrap service directory (`launchd` XPC / Mach service namespace).
pub struct BootstrapSpace {
    services: IrqSpinLock<BTreeMap<String, Arc<IpcPort>>>,
}

impl BootstrapSpace {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            services: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn register(&self, name: &str, port: Arc<IpcPort>) -> Result<(), KernReturn> {
        self.register_checked(name, port, 0)
    }

    /// Privilege-aware Mach Bootstrap registration (`launchd` / `bootstrap_register` `#404`):
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to claim system-reserved
    ///   `com.apple.*` or `org.rxnu.system.*` namespaces;
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to overwrite/hijack an
    ///   already-active registered service endpoint!
    pub fn register_checked(
        &self,
        name: &str,
        port: Arc<IpcPort>,
        caller_uid: u32,
    ) -> Result<(), KernReturn> {
        if name.is_empty() || name.len() > 255 || !port.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        if caller_uid != 0
            && (name.starts_with("com.apple.") || name.starts_with("org.rxnu.system."))
        {
            return Err(KernReturn::BootstrapNotPrivileged);
        }
        let mut g = self.services.lock();
        if caller_uid != 0 {
            if let Some(existing) = g.get(name) {
                if existing.is_active() {
                    return Err(KernReturn::BootstrapServiceActive);
                }
            }
        }
        g.insert(String::from(name), port);
        Ok(())
    }

    pub fn look_up(&self, name: &str) -> Result<Arc<IpcPort>, KernReturn> {
        let port = self
            .services
            .lock()
            .get(name)
            .cloned()
            .ok_or(KernReturn::BootstrapUnknownService)?;
        if !port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(port)
    }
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

static NEXT_PORT_KUID: AtomicU64 = AtomicU64::new(1);

/// Cross-task shared `ipc_port_t` with embedded thread-safe `ipc_mqueue`!
pub struct IpcPort {
    kuid: u64,
    active: AtomicBool,
    send_right_holders: AtomicU32,
    pub(crate) make_send_count: AtomicU32,
    send_once_holders: AtomicU32,
    context: AtomicU64,
    kobject: KernelObject,
    mqueue: IrqSpinLock<VecDeque<kmsg::QueuedKmsg>>,
    pub(crate) no_senders_notify: IrqSpinLock<Option<(Arc<IpcPort>, u32)>>,
    pub(crate) dead_name_watchers: IrqSpinLock<Vec<(Arc<IpcPort>, PortName)>>,
}

impl IpcPort {
    pub fn new_kobject(kobject: KernelObject) -> Arc<Self> {
        Arc::new(Self {
            kuid: NEXT_PORT_KUID.fetch_add(1, Ordering::Relaxed),
            active: AtomicBool::new(true),
            send_right_holders: AtomicU32::new(0),
            make_send_count: AtomicU32::new(0),
            send_once_holders: AtomicU32::new(0),
            context: AtomicU64::new(0),
            kobject,
            mqueue: IrqSpinLock::new(VecDeque::new()),
            no_senders_notify: IrqSpinLock::new(None),
            dead_name_watchers: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn new_message_queue() -> Arc<Self> {
        Self::new_kobject(KernelObject::None)
    }

    #[inline]
    pub fn kuid(&self) -> u64 {
        self.kuid
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kobject(&self) -> &KernelObject {
        &self.kobject
    }

    #[inline]
    pub fn context(&self) -> u64 {
        self.context.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_context(&self, ctx: u64) {
        self.context.store(ctx, Ordering::Release);
    }

    pub fn enqueue_message(&self, msg: MachMessage) -> Result<(), KernReturn> {
        self.enqueue_kmsg(kmsg::QueuedKmsg { msg, ext: None })
    }

    pub fn enqueue_kmsg(&self, qmsg: kmsg::QueuedKmsg) -> Result<(), KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        self.mqueue.lock().push_back(qmsg);
        Ok(())
    }

    pub fn dequeue_kmsg(&self) -> Option<kmsg::QueuedKmsg> {
        self.mqueue.lock().pop_front()
    }

    pub fn dequeue_message(&self) -> Option<MachMessage> {
        self.mqueue.lock().pop_front().map(|q| q.msg)
    }

    #[inline]
    pub fn total_senders(&self) -> u32 {
        self.send_right_holders
            .load(Ordering::Acquire)
            .saturating_add(self.send_once_holders.load(Ordering::Acquire))
    }

    pub(crate) fn inc_send_once(&self) {
        self.send_once_holders.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn dec_send_once(&self, notify_destroyed: bool) {
        let mut cur = self.send_once_holders.load(Ordering::Acquire);
        while cur > 0 {
            match self.send_once_holders.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        if notify_destroyed && self.is_active() {
            let _ = self.enqueue_message(build_mach_notify_message(MACH_NOTIFY_SEND_ONCE, 0));
        }
    }

    pub fn pending_messages(&self) -> usize {
        self.mqueue.lock().len()
    }

    pub(crate) fn inc_senders(&self) {
        self.make_send_count.fetch_add(1, Ordering::Relaxed);
        self.send_right_holders.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn dec_senders(&self) {
        let prev = self.send_right_holders.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.kobject.notify_no_senders();
            self.fire_no_senders_if_registered();
        }
    }
}

pub(crate) struct PortEntry {
    pub(crate) port: Arc<IpcPort>,
    pub(crate) send_urefs: u32,
    pub(crate) send_once_urefs: u32,
    pub(crate) has_receive: bool,
    pub(crate) is_port_set: bool,
    pub(crate) pset_members: Vec<PortName>,
    pub(crate) pset_rr_cursor: usize,
}

struct PortSlot {
    generation: u8,
    entry: Option<Box<PortEntry>>,
}

pub struct IpcSpace {
    task_pid: u32,
    slots: Vec<PortSlot>,
    free_slots: Vec<usize>,
}

impl IpcSpace {
    pub fn new(task_pid: u32) -> Self {
        Self {
            task_pid,
            slots: Vec::with_capacity(32),
            free_slots: Vec::new(),
        }
    }

    #[inline]
    pub const fn task_pid(&self) -> u32 {
        self.task_pid
    }

    fn alloc_slot(&mut self, entry: PortEntry) -> PortName {
        if let Some(idx) = self.free_slots.pop() {
            let slot = &mut self.slots[idx];
            slot.generation = (slot.generation.wrapping_add(1)) & 0x3F;
            if slot.generation == 0 {
                slot.generation = 1;
            }
            slot.entry = Some(Box::new(entry));
            PortName::from_slot_and_gen(idx, slot.generation)
        } else {
            let idx = self.slots.len();
            let gen = 1u8;
            self.slots.push(PortSlot {
                generation: gen,
                entry: Some(Box::new(entry)),
            });
            PortName::from_slot_and_gen(idx, gen)
        }
    }

    pub fn allocate_receive_port(&mut self) -> PortName {
        let port = IpcPort::new_message_queue();
        self.alloc_slot(PortEntry {
            port,
            send_urefs: 0,
            send_once_urefs: 0,
            has_receive: true,
            is_port_set: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        })
    }

    pub fn insert_send_right(&mut self, port: Arc<IpcPort>) -> Result<PortName, KernReturn> {
        if !port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if e.port.kuid() == port.kuid() {
                    if e.send_urefs == 0 {
                        port.inc_senders();
                    }
                    e.send_urefs = e.send_urefs.saturating_add(1);
                    return Ok(PortName::from_slot_and_gen(idx, slot.generation));
                }
            }
        }

        port.inc_senders();
        Ok(self.alloc_slot(PortEntry {
            port,
            send_urefs: 1,
            send_once_urefs: 0,
            has_receive: false,
            is_port_set: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        }))
    }

    pub fn make_send_from_receive(&mut self, recv_name: PortName) -> Result<PortName, KernReturn> {
        let idx = recv_name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != recv_name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive {
            return Err(KernReturn::InvalidRight);
        }
        if entry.send_urefs == 0 {
            entry.port.inc_senders();
        }
        entry.send_urefs = entry.send_urefs.saturating_add(1);
        Ok(recv_name)
    }

    pub fn make_send_once(&mut self, recv_name: PortName) -> Result<PortName, KernReturn> {
        let idx = recv_name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != recv_name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive {
            return Err(KernReturn::InvalidRight);
        }
        entry.port.inc_send_once();
        entry.send_once_urefs = entry.send_once_urefs.saturating_add(1);
        Ok(recv_name)
    }

    pub fn lookup_send(&self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 {
            return Err(KernReturn::InvalidRight);
        }
        if !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(Arc::clone(&entry.port))
    }

    /// Looks up a port where this task holds either a Receive right or a Send right (e.g. for `bootstrap_register` or `EVFILT_MACHPORT`).
    pub fn lookup_receive_or_send(&self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive && entry.send_urefs == 0 && entry.send_once_urefs == 0 {
            return Err(KernReturn::InvalidRight);
        }
        if !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(Arc::clone(&entry.port))
    }

    pub fn post_message(&mut self, target: PortName, msg: MachMessage) -> Result<(), KernReturn> {
        let idx = target.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != target.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive && entry.send_urefs == 0 && entry.send_once_urefs == 0 {
            return Err(KernReturn::InvalidRight);
        }
        if entry.send_once_urefs > 0 && ((msg.msgh_bits & 0x1F) == 18 || entry.send_urefs == 0) {
            entry.send_once_urefs -= 1;
            entry.port.dec_send_once(false);
        }
        let res = entry.port.enqueue_message(msg);
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        res
    }

    pub fn try_recv_message(
        &mut self,
        recv_name: PortName,
    ) -> Result<Option<MachMessage>, KernReturn> {
        let idx = recv_name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != recv_name.generation() {
            return Err(KernReturn::InvalidName);
        }
        Ok(self.try_recv_from_port_or_pset(recv_name)?.map(|(m, _, _)| m))
    }

    /// Returns XNU `mach_port_type_t` bitmask (`SEND=0x10000`, `RECEIVE=0x20000`, `SEND_ONCE=0x40000`).
    pub fn port_type_mask(&self, name: PortName) -> Result<u32, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if entry.is_port_set {
            return Ok(MACH_PORT_TYPE_PORT_SET);
        }
        if !entry.port.is_active() {
            return Ok(0x0010_0000); // MACH_PORT_TYPE_DEAD_NAME
        }
        let mut mask = 0u32;
        if entry.send_urefs > 0 {
            mask |= 0x0001_0000;
        }
        if entry.has_receive {
            mask |= 0x0002_0000;
        }
        if entry.send_once_urefs > 0 {
            mask |= 0x0004_0000;
        }
        Ok(mask)
    }

    /// Modifies user reference counts on `name` (`MACH_PORT_RIGHT_SEND=0`, `RECEIVE=1`, `SEND_ONCE=2`).
    pub fn mod_refs(&mut self, name: PortName, right: u32, delta: i32) -> Result<(), KernReturn> {
        if name.raw() == MACH_PORT_NULL || name.raw() == MACH_PORT_DEAD || delta == 0 {
            return Ok(());
        }
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        match right {
            0 => {
                if delta > 0 {
                    if entry.send_urefs == 0 {
                        entry.port.inc_senders();
                    }
                    entry.send_urefs = entry.send_urefs.saturating_add(delta as u32);
                } else {
                    let sub = (-delta) as u32;
                    entry.send_urefs = entry.send_urefs.saturating_sub(sub);
                    if entry.send_urefs == 0 {
                        entry.port.dec_senders();
                    }
                }
            }
            1 => {
                if delta < 0 && entry.has_receive {
                    entry.has_receive = false;
                    entry.port.mark_receive_dead_and_notify();
                }
            }
            2 => {
                if delta > 0 {
                    for _ in 0..(delta as u32) {
                        entry.port.inc_send_once();
                    }
                    entry.send_once_urefs = entry.send_once_urefs.saturating_add(delta as u32);
                } else {
                    let sub = ((-delta) as u32).min(entry.send_once_urefs);
                    entry.send_once_urefs -= sub;
                    for _ in 0..sub {
                        entry.port.dec_send_once(true);
                    }
                }
            }
            _ => {}
        }
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(())
    }

    pub fn deallocate_port(&mut self, name: PortName) -> Result<(), KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;

        if entry.send_urefs > 0 {
            entry.send_urefs -= 1;
            if entry.send_urefs == 0 {
                entry.port.dec_senders();
            }
        } else if entry.send_once_urefs > 0 {
            entry.send_once_urefs -= 1;
            entry.port.dec_send_once(true);
        } else if entry.has_receive {
            entry.has_receive = false;
            entry.port.mark_receive_dead_and_notify();
        } else if entry.is_port_set {
            entry.is_port_set = false;
            entry.pset_members.clear();
        }

        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(())
    }

}

impl IpcSpace {
    /// Immediately releases every receive, send, and send-once right in this `IpcSpace`
    /// upon process exit, firing `MACH_NOTIFY_DEAD_NAME` (`72`), `MACH_NOTIFY_NO_SENDERS` (`70`),
    /// and `MACH_NOTIFY_SEND_ONCE` (`71`) to watching tasks (such as `PID 1 /sbin/launchd`)!
    pub fn teardown_all_rights(&mut self) {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(entry) = slot.entry.take() {
                if entry.send_urefs > 0 {
                    entry.port.dec_senders();
                }
                for _ in 0..entry.send_once_urefs {
                    entry.port.dec_send_once(true);
                }
                if entry.has_receive {
                    entry.port.mark_receive_dead_and_notify();
                }
                self.free_slots.push(idx);
            }
        }
    }

    pub fn lookup_receive_only(&self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive || !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(Arc::clone(&entry.port))
    }

    pub(crate) fn consume_dest_right_for_send(
        &mut self,
        name: PortName,
        remote_disp: u8,
    ) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        let port = Arc::clone(&entry.port);
        match remote_disp {
            wire::MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if entry.send_once_urefs == 0 && !entry.has_receive && entry.send_urefs == 0 {
                    return Err(KernReturn::InvalidRight);
                }
                if entry.send_once_urefs > 0 {
                    entry.send_once_urefs -= 1;
                    port.dec_send_once(false);
                }
            }
            wire::MACH_MSG_TYPE_MOVE_SEND => {
                if entry.send_urefs == 0 {
                    return Err(KernReturn::InvalidRight);
                }
                entry.send_urefs -= 1;
                if entry.send_urefs == 0 {
                    port.dec_senders();
                }
            }
            wire::MACH_MSG_TYPE_MAKE_SEND | wire::MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                if !entry.has_receive {
                    return Err(KernReturn::InvalidRight);
                }
            }
            _ => {
                if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive {
                    return Err(KernReturn::InvalidRight);
                }
            }
        }
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(port)
    }

    pub(crate) fn extract_one_send_for_move(&mut self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if entry.send_urefs == 0 || !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        let port = Arc::clone(&entry.port);
        if entry.send_urefs > 1 {
            entry.send_urefs -= 1;
            port.inc_senders();
        } else {
            // Transfer the single active sender holder directly to the in-flight right!
            entry.send_urefs = 0;
        }
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(port)
    }

    pub(crate) fn extract_one_send_once_for_move(&mut self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if entry.send_once_urefs == 0 || !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        let port = Arc::clone(&entry.port);
        entry.send_once_urefs -= 1;
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(port)
    }

    pub(crate) fn extract_receive_for_move(&mut self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive || !entry.port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        let port = Arc::clone(&entry.port);
        entry.has_receive = false;
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        for pslot in &mut self.slots {
            if let Some(ref mut pe) = pslot.entry {
                if pe.is_port_set {
                    pe.pset_members.retain(|&m| m != name);
                }
            }
        }
        Ok(port)
    }

    pub(crate) fn adopt_inflight_send(&mut self, port: Arc<IpcPort>) -> PortName {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if !e.is_port_set && e.port.kuid() == port.kuid() {
                    if e.send_urefs > 0 {
                        // Already counted in `send_right_holders`, balance the in-flight +1!
                        port.dec_senders();
                    }
                    e.send_urefs = e.send_urefs.saturating_add(1);
                    return PortName::from_slot_and_gen(idx, slot.generation);
                }
            }
        }
        self.alloc_slot(PortEntry {
            port,
            send_urefs: 1,
            send_once_urefs: 0,
            has_receive: false,
            is_port_set: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        })
    }

    pub(crate) fn adopt_inflight_send_once(&mut self, port: Arc<IpcPort>) -> PortName {
        // Per XNU `ipc_right_copyout`: every SEND_ONCE right gets its own unique `PortName`!
        self.alloc_slot(PortEntry {
            port,
            send_urefs: 0,
            send_once_urefs: 1,
            has_receive: false,
            is_port_set: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        })
    }

    pub(crate) fn adopt_inflight_receive(&mut self, port: Arc<IpcPort>) -> PortName {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if !e.is_port_set && e.port.kuid() == port.kuid() {
                    e.has_receive = true;
                    return PortName::from_slot_and_gen(idx, slot.generation);
                }
            }
        }
        self.alloc_slot(PortEntry {
            port,
            send_urefs: 0,
            send_once_urefs: 0,
            has_receive: true,
            is_port_set: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        })
    }

    /// Inserts a right into `self` under the caller-chosen `target_name` (or coalesces if `target_name`
    /// already names the same `IpcPort`), implementing `mach_port_insert_right` (`#21` / `MIG 3214`).
    pub fn insert_right_with_name(
        &mut self,
        target_name: PortName,
        port: Arc<IpcPort>,
        kind: kmsg::InFlightRightKind,
    ) -> Result<(), KernReturn> {
        if target_name.raw() == 0 || target_name == PortName::DEAD {
            return Err(KernReturn::InvalidName);
        }
        // Check if `target_name` already exists in `self` (most common case: `mach_port_insert_right(self, p, p, MAKE_SEND)`)!
        if let Some(idx) = target_name.slot_index() {
            if let Some(slot) = self.slots.get_mut(idx) {
                if slot.generation == target_name.generation() {
                    if let Some(ref mut e) = slot.entry {
                        if e.port.kuid() != port.kuid() {
                            return Err(KernReturn::InvalidName);
                        }
                        match kind {
                            kmsg::InFlightRightKind::Send => {
                                if e.send_urefs == 0 {
                                    e.port.inc_senders();
                                }
                                e.send_urefs = e.send_urefs.saturating_add(1);
                            }
                            kmsg::InFlightRightKind::SendOnce => {
                                e.port.inc_send_once();
                                e.send_once_urefs = e.send_once_urefs.saturating_add(1);
                            }
                            kmsg::InFlightRightKind::Receive => {
                                e.has_receive = true;
                            }
                        }
                        return Ok(());
                    }
                }
            }
            if idx < 4096 {
                while self.slots.len() <= idx {
                    let cur = self.slots.len();
                    self.slots.push(PortSlot {
                        generation: 1,
                        entry: None,
                    });
                    if cur != idx {
                        self.free_slots.push(cur);
                    }
                }
                self.free_slots.retain(|&f| f != idx);
                let slot = &mut self.slots[idx];
                if slot.entry.is_some() {
                    return Err(KernReturn::InvalidName);
                }
                slot.generation = target_name.generation().max(1);
                let (su, sou, hr) = match kind {
                    kmsg::InFlightRightKind::Send => {
                        port.inc_senders();
                        (1, 0, false)
                    }
                    kmsg::InFlightRightKind::SendOnce => {
                        port.inc_send_once();
                        (0, 1, false)
                    }
                    kmsg::InFlightRightKind::Receive => (0, 0, true),
                };
                slot.entry = Some(Box::new(PortEntry {
                    port,
                    send_urefs: su,
                    send_once_urefs: sou,
                    has_receive: hr,
                    is_port_set: false,
                    pset_members: Vec::new(),
                    pset_rr_cursor: 0,
                }));
                return Ok(());
            }
        }
        Err(KernReturn::InvalidName)
    }

    pub fn port_names_and_types(&self) -> (Vec<u32>, Vec<u32>) {
        let mut names = Vec::new();
        let mut types = Vec::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.entry.is_some() {
                let pn = PortName::from_slot_and_gen(idx, slot.generation);
                if let Ok(t) = self.port_type_mask(pn) {
                    names.push(pn.raw());
                    types.push(t);
                }
            }
        }
        (names, types)
    }

    /// Returns `true` if `recv_or_pset` is a Port Set OR a Receive Port that still has >= 1 active sender/send-once holder!
    pub fn port_or_pset_has_potential_senders(&self, recv_or_pset: PortName) -> bool {
        let Some(idx) = recv_or_pset.slot_index() else {
            return false;
        };
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        if slot.generation != recv_or_pset.generation() {
            return false;
        }
        let Some(ref entry) = slot.entry else {
            return false;
        };
        if entry.is_port_set {
            return true;
        }
        entry.has_receive && entry.port.total_senders() > 0
    }
}

impl Drop for IpcSpace {
    fn drop(&mut self) {
        self.teardown_all_rights();
    }
}
