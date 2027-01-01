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
mod ipc_space_p63;
pub use self::ipc_space_p63::IpcSpace;
pub use bootstrap::BootstrapSpace;
pub use pset_notify::*;
pub use types::*;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqSpinLock;

static NEXT_PORT_KUID: AtomicU64 = AtomicU64::new(1);

const PID_IPC_GEN_BUCKETS: usize = 1024;
static PID_IPC_GEN: [AtomicU64; PID_IPC_GEN_BUCKETS] = {
    const INIT: AtomicU64 = AtomicU64::new(1);
    [INIT; PID_IPC_GEN_BUCKETS]
};
static ANON_IPC_GEN: AtomicU64 = AtomicU64::new(1);

/// Lock-free per-PID Mach IPC event generation counter (XNU `ipc_mqueue_post` / `KNOTE`
/// equivalent): bumped whenever a Mach message or notification lands on a port owned by `pid`
/// so idle processes with no new inbound messages skip workqueue/kqueue scans in `O(1)`.
#[inline]
pub fn bump_pid_ipc_gen(pid: u32) {
    if pid == 0 {
        ANON_IPC_GEN.fetch_add(1, Ordering::Release);
    } else {
        PID_IPC_GEN[(pid as usize) & (PID_IPC_GEN_BUCKETS - 1)].fetch_add(1, Ordering::Release);
    }
}

/// Reads the current `(pid_gen, anon_gen)` event generation for `pid` (100% lock-free).
#[inline]
pub fn pid_ipc_gen(pid: u32) -> (u64, u64) {
    let pgen = if pid == 0 {
        0
    } else {
        PID_IPC_GEN[(pid as usize) & (PID_IPC_GEN_BUCKETS - 1)].load(Ordering::Acquire)
    };
    (pgen, ANON_IPC_GEN.load(Ordering::Acquire))
}

/// Cross-task shared `ipc_port_t` with embedded thread-safe `ipc_mqueue`!
pub struct IpcPort {
    pub(crate) kuid: u64,
    pub(crate) active: AtomicBool,
    pub(crate) send_right_holders: AtomicU32,
    pub(crate) make_send_count: AtomicU32,
    pub(crate) send_once_holders: AtomicU32,
    pub(crate) qlimit: AtomicU32,
    pub(crate) seqno: AtomicU32,
    pub(crate) status_flags: AtomicU32,
    pub(crate) context: AtomicU64,
    pub(crate) kobject: KernelObject,
    pub(crate) msg_count: AtomicUsize,
    pub(crate) mqueue: IrqSpinLock<VecDeque<kmsg::QueuedKmsg>>,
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
            qlimit: AtomicU32::new(5), // MACH_PORT_QLIMIT_DEFAULT
            seqno: AtomicU32::new(0),
            status_flags: AtomicU32::new(0),
            context: AtomicU64::new(0),
            kobject,
            msg_count: AtomicUsize::new(0),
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

    #[inline]
    pub fn next_seqno(&self) -> u32 {
        self.seqno.fetch_add(1, Ordering::Relaxed)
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
            self.msg_count.store(mq.len(), Ordering::Release);
            dh
        };
        bump_pid_ipc_gen(self.receiver_pid.load(Ordering::Acquire));
        drop(dest_hold);
        Ok(())
    }

    pub fn dequeue_kmsg(&self) -> Option<kmsg::QueuedKmsg> {
        self.pump_mk_timer_if_due();
        let out = {
            let mut mq = self.mqueue.lock();
            let item = mq.pop_front();
            self.msg_count.store(mq.len(), Ordering::Release);
            item
        };
        if out.is_some() {
            self.seqno.fetch_add(1, Ordering::Relaxed);
        }
        out
    }

    pub fn dequeue_message(&self) -> Option<MachMessage> {
        self.dequeue_kmsg().map(|q| q.msg)
    }

    /// Implements XNU `ipc_mqueue_peek_locked` (`osfmk/ipc/ipc_mqueue.c:1156`):
    /// non-destructively inspects the queued message matching `req_seqno` (or the head
    /// message when `req_seqno == 0`), returning `(seqno, rounded_wire_msg_len, msgh_id, sender_audit)`.
    pub fn peek_message(&self, req_seqno: u32) -> Option<(u32, u32, i32, AuditToken)> {
        self.pump_mk_timer_if_due();
        let mq = self.mqueue.lock();
        let base_seqno = self.seqno.load(Ordering::Acquire);
        let (seqno, msgoff) = if req_seqno == 0 {
            (base_seqno, 0usize)
        } else if req_seqno >= base_seqno && (req_seqno - base_seqno) < (mq.len() as u32) {
            (req_seqno, (req_seqno - base_seqno) as usize)
        } else {
            return None;
        };
        let qmsg = mq.get(msgoff)?;
        let audit = qmsg
            .ext
            .as_ref()
            .map(|e| e.sender_audit)
            .unwrap_or(AuditToken::KERNEL);
        Some((
            seqno,
            qmsg.rounded_wire_msg_len() as u32,
            qmsg.msg.msgh_id,
            audit,
        ))
    }

    #[inline]
    pub fn set_make_send_count(&self, mscount: u32) {
        self.make_send_count.store(mscount, Ordering::Release);
    }

    #[inline]
    pub fn send_right_holders(&self) -> u32 {
        self.send_right_holders.load(Ordering::Acquire)
    }

    #[inline]
    pub fn make_send_count(&self) -> u32 {
        self.make_send_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn send_once_holders(&self) -> u32 {
        self.send_once_holders.load(Ordering::Acquire)
    }

    #[inline]
    pub fn qlimit(&self) -> u32 {
        self.qlimit.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_qlimit(&self, qlimit: u32) {
        self.qlimit.store(qlimit.min(1024), Ordering::Release);
    }

    #[inline]
    pub fn seqno(&self) -> u32 {
        self.seqno.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_seqno(&self, seqno: u32) {
        self.seqno.store(seqno, Ordering::Release);
    }

    #[inline]
    pub fn status_flags(&self) -> u32 {
        self.status_flags.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_status_flags(&self, flags: u32) {
        self.status_flags.store(flags, Ordering::Release);
    }

    #[inline]
    pub fn or_status_flags(&self, bits: u32) {
        self.status_flags.fetch_or(bits, Ordering::AcqRel);
    }

    #[inline]
    pub fn clear_status_flags(&self, bits: u32) {
        self.status_flags.fetch_and(!bits, Ordering::AcqRel);
    }

    #[inline]
    pub fn has_port_destroyed_notify(&self) -> bool {
        self.port_destroyed_notify.lock().is_some()
    }

    #[inline]
    pub fn has_no_senders_notify(&self) -> bool {
        self.no_senders_notify.lock().is_some()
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

    #[inline]
    pub fn pending_messages(&self) -> usize {
        self.pump_mk_timer_if_due();
        self.msg_count.load(Ordering::Acquire)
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
    pub(crate) fn with_rights(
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

    /// Returns true if this slot represents a coalescible Receive or Send right
    /// (never a port set or a standalone `SEND_ONCE`-only right per XNU `ipc_right_copyout`).
    #[inline]
    pub(crate) const fn is_coalescible_port_slot(&self) -> bool {
        !self.is_port_set && (self.has_receive || self.send_urefs > 0 || self.send_once_urefs == 0)
    }

    #[inline]
    pub(crate) fn is_vacant(&self) -> bool {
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
