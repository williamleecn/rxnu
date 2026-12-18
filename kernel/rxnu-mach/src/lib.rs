#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-mach` — Generational Mach Port namespace (`IpcSpace`), cross-task `IpcPort` queues,
//! `BootstrapSpace` service directory, Mach Vouchers, `TaskVmSpace`, and 64-bit Mach/MIG wire codecs.

extern crate alloc;

pub mod bootstrap;
pub mod kmsg;
pub mod pset_notify;
pub mod types;
pub mod vm;
pub mod voucher;
pub mod voucher_consts;
pub mod wire;
mod ipc_rights;
pub use bootstrap::BootstrapSpace;
pub use pset_notify::*;
pub use types::*;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;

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
    pub(crate) dead_name_watchers: IrqSpinLock<Vec<(u32, Arc<IpcPort>, PortName)>>,
    pub(crate) send_possible_watchers: IrqSpinLock<Vec<(u32, Arc<IpcPort>, PortName)>>,
    pub(crate) port_destroyed_notify: IrqSpinLock<Option<Arc<IpcPort>>>,
    pub(crate) receiver_pid: AtomicU32,
    pub(crate) is_mk_timer: AtomicBool,
    pub(crate) mk_timer_deadline_ns: AtomicU64,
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
            send_possible_watchers: IrqSpinLock::new(Vec::new()),
            port_destroyed_notify: IrqSpinLock::new(None),
            receiver_pid: AtomicU32::new(0),
            is_mk_timer: AtomicBool::new(false),
            mk_timer_deadline_ns: AtomicU64::new(0),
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

    pub fn enqueue_kmsg(&self, mut qmsg: kmsg::QueuedKmsg) -> Result<(), KernReturn> {
        let dest_hold = {
            let mut mq = self.mqueue.lock();
            if !self.is_active() {
                drop(mq);
                return Err(KernReturn::InvalidRight);
            }
            let dh = qmsg.ext.as_mut().and_then(|e| e.dest_hold.take());
            mq.push_back(qmsg);
            dh
        };
        drop(dest_hold);
        Ok(())
    }

    pub fn dequeue_kmsg(&self) -> Option<kmsg::QueuedKmsg> {
        self.pump_mk_timer_if_due();
        self.mqueue.lock().pop_front()
    }

    pub fn dequeue_message(&self) -> Option<MachMessage> {
        self.pump_mk_timer_if_due();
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
        self.pump_mk_timer_if_due();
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
    pub(crate) dead_name_uref_granted: bool,
    pub(crate) pset_members: Vec<PortName>,
    pub(crate) pset_rr_cursor: usize,
}

impl PortEntry {
    #[inline]
    fn with_rights(
        port: Arc<IpcPort>,
        send_urefs: u32,
        send_once_urefs: u32,
        has_receive: bool,
    ) -> Self {
        Self {
            port,
            send_urefs,
            send_once_urefs,
            has_receive,
            is_port_set: false,
            dead_name_uref_granted: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        }
    }

    #[inline]
    fn is_vacant(&self) -> bool {
        self.send_urefs == 0
            && self.send_once_urefs == 0
            && !self.has_receive
            && !self.is_port_set
            && !self.dead_name_uref_granted
    }
}

pub(crate) struct PortSlot {
    pub(crate) generation: u8,
    pub(crate) entry: Option<Box<PortEntry>>,
}

pub struct IpcSpace {
    task_pid: u32,
    pub(crate) slots: Vec<PortSlot>,
    pub(crate) free_slots: Vec<usize>,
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
        port.set_receiver_pid(self.task_pid);
        self.alloc_slot(PortEntry::with_rights(port, 0, 0, true))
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
        Ok(self.alloc_slot(PortEntry::with_rights(port, 1, 0, false)))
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

    pub(crate) fn lookup_send_allow_dead(&self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if entry.send_urefs == 0 {
            return Err(KernReturn::InvalidRight);
        }
        Ok(Arc::clone(&entry.port))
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

    /// Looks up a port slot in `self` even if the underlying port has already transitioned to a dead name.
    pub fn lookup_any_port(&self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if entry.is_port_set {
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
        if entry.is_vacant() {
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
                    let mut sub = (-delta) as u32;
                    if !entry.port.is_active() && entry.dead_name_uref_granted && sub > 0 {
                        entry.dead_name_uref_granted = false;
                        sub -= 1;
                    }
                    if sub > 0 && entry.send_urefs > 0 {
                        entry.send_urefs = entry.send_urefs.saturating_sub(sub);
                        if entry.send_urefs == 0 {
                            entry.port.dec_senders();
                        }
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
        if delta < 0 && entry.port.is_active() {
            let _ = entry.port.prune_inactive_watchers();
        }
        if entry.is_vacant() {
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

        if !entry.port.is_active() && entry.dead_name_uref_granted {
            entry.dead_name_uref_granted = false;
        } else if entry.send_urefs > 0 {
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

        if entry.port.is_active() {
            let _ = entry.port.prune_inactive_watchers();
        }
        if entry.is_vacant() {
            slot.entry = None;
            self.free_slots.push(idx);
        }
        Ok(())
    }
}
