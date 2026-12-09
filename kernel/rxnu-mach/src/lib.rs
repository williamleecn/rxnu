#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-mach` — Generational Mach Port namespace (`IpcSpace`), cross-task `IpcPort` queues,
//! `BootstrapSpace` service directory, Mach Vouchers, `TaskVmSpace`, and 64-bit Mach/MIG wire codecs.

extern crate alloc;

pub mod vm;
pub mod wire;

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
    BootstrapUnknownService = 1102,
    IoUnsupported = -536870201,
    IoNotOpen = -536870195,
    IoBadArgument = -536870206,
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
        if name.is_empty() || !port.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        self.services.lock().insert(String::from(name), port);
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
    context: AtomicU64,
    kobject: KernelObject,
    mqueue: IrqSpinLock<VecDeque<MachMessage>>,
}

impl IpcPort {
    pub fn new_kobject(kobject: KernelObject) -> Arc<Self> {
        Arc::new(Self {
            kuid: NEXT_PORT_KUID.fetch_add(1, Ordering::Relaxed),
            active: AtomicBool::new(true),
            send_right_holders: AtomicU32::new(0),
            context: AtomicU64::new(0),
            kobject,
            mqueue: IrqSpinLock::new(VecDeque::new()),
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
        if !self.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        self.mqueue.lock().push_back(msg);
        Ok(())
    }

    pub fn dequeue_message(&self) -> Option<MachMessage> {
        self.mqueue.lock().pop_front()
    }

    pub fn pending_messages(&self) -> usize {
        self.mqueue.lock().len()
    }

    pub(crate) fn inc_senders(&self) {
        self.send_right_holders.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn dec_senders(&self) {
        let prev = self.send_right_holders.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.kobject.notify_no_senders();
        }
    }
}

struct PortEntry {
    port: Arc<IpcPort>,
    send_urefs: u32,
    send_once_urefs: u32,
    has_receive: bool,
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
        if entry.send_once_urefs > 0 {
            entry.send_once_urefs -= 1;
        }
        entry.port.enqueue_message(msg)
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
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !entry.has_receive {
            return Err(KernReturn::InvalidRight);
        }
        Ok(entry.port.dequeue_message())
    }

    /// Returns XNU `mach_port_type_t` bitmask (`SEND=0x10000`, `RECEIVE=0x20000`, `SEND_ONCE=0x40000`).
    pub fn port_type_mask(&self, name: PortName) -> Result<u32, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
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
                    entry.port.active.store(false, Ordering::Release);
                }
            }
            2 => {
                if delta > 0 {
                    entry.send_once_urefs = entry.send_once_urefs.saturating_add(delta as u32);
                } else {
                    entry.send_once_urefs = entry.send_once_urefs.saturating_sub((-delta) as u32);
                }
            }
            _ => {}
        }
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive {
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
        } else if entry.has_receive {
            entry.has_receive = false;
            entry.port.active.store(false, Ordering::Release);
        }

        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.has_receive {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(())
    }
}

impl Drop for IpcSpace {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let Some(entry) = slot.entry.take() {
                if entry.send_urefs > 0 {
                    entry.port.dec_senders();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    struct DummyClient(Arc<AtomicUsize>);
    impl KObjectOps for DummyClient {
        fn type_name(&self) -> &'static str {
            "DummyUserClient"
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn on_no_senders(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_generational_aba_protection_and_no_senders_cleanup() {
        let closed_count = Arc::new(AtomicUsize::new(0));
        let mut space = IpcSpace::new(101);

        let port1 = IpcPort::new_kobject(KernelObject::IoUserClient(Arc::new(DummyClient(
            Arc::clone(&closed_count),
        ))));
        let name1 = space.insert_send_right(Arc::clone(&port1)).unwrap();
        let name1_dup = space.insert_send_right(port1).unwrap();
        assert_eq!(name1, name1_dup);

        space.deallocate_port(name1).unwrap();
        assert_eq!(closed_count.load(Ordering::SeqCst), 0);
        space.deallocate_port(name1).unwrap();
        assert_eq!(closed_count.load(Ordering::SeqCst), 1);

        let recv_new = space.allocate_receive_port();
        assert_eq!(recv_new.slot_index(), name1.slot_index());
        assert_ne!(recv_new.generation(), name1.generation());
        assert_eq!(space.lookup_send(name1).err(), Some(KernReturn::InvalidName));
    }

    #[test]
    fn test_cross_task_bootstrap_ipc() {
        let boot = BootstrapSpace::new();
        let mut task_a = IpcSpace::new(1);
        let mut task_b = IpcSpace::new(2);

        let rcv_a = task_a.allocate_receive_port();
        let shared_port = task_a.lookup_receive_or_send(rcv_a).unwrap();
        boot.register("org.rxnu.test", shared_port).unwrap();

        let looked_up = boot.look_up("org.rxnu.test").unwrap();
        let send_b = task_b.insert_send_right(looked_up).unwrap();
        task_b
            .post_message(
                send_b,
                MachMessage {
                    msgh_bits: 0x13,
                    msgh_id: 9001,
                    remote_port: send_b,
                    local_port: PortName::NULL,
                    payload: alloc::vec![0x42, 0x99],
                },
            )
            .unwrap();

        let got = task_a.try_recv_message(rcv_a).unwrap().unwrap();
        assert_eq!(got.msgh_id, 9001);
        assert_eq!(got.payload, alloc::vec![0x42, 0x99]);
    }

    #[test]
    fn test_xnu_mach_port_make_lock_owner_invariant_and_context() {
        let mut space = IpcSpace::new(400);
        for slot_idx in 0..32usize {
            let p = space.allocate_receive_port();
            // `osfmk/ipc/ipc_entry.h` & `libdispatch` `_dispatch_lock_owner`:
            assert_eq!(p.raw() & 0x03, 0x03);
            assert_eq!((p.raw() & 0xFFFF_FFFC) | 0x03, p.raw());
            assert_eq!((p.raw() >> 8) as usize, slot_idx + 1);
            let obj = space.lookup_receive_or_send(p).unwrap();
            obj.set_context(0xDEAD_BEEF_0000_0000 | (slot_idx as u64));
            assert_eq!(obj.context(), 0xDEAD_BEEF_0000_0000 | (slot_idx as u64));
        }
    }
}
