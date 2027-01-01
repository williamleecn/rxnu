#![forbid(unsafe_code)]

//! Stage M29 (`v4.3.0`) — Mach Port Sets (`xnu/osfmk/ipc/ipc_pset.c`), Lifecycle Notifications
//! (`MACH_NOTIFY_NO_SENDERS = 70`, `MACH_NOTIFY_SEND_ONCE = 71`, `MACH_NOTIFY_DEAD_NAME = 72` per
//! `xnu/osfmk/ipc/ipc_notify.c`), and 32-byte `AuditToken` (`audit_token_t`).


mod pset_space;
mod sem_timer_entry;
pub use sem_timer_entry::*;

use crate::wire::NDR_RECORD_X86_64;
use crate::{kmsg, IpcPort, KernReturn, MachMessage, PortName};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const MACH_PORT_RIGHT_SEND: u32 = 0;
pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
pub const MACH_PORT_RIGHT_SEND_ONCE: u32 = 2;
pub const MACH_PORT_RIGHT_PORT_SET: u32 = 3;
pub const MACH_PORT_RIGHT_DEAD_NAME: u32 = 4;

pub const MACH_PORT_TYPE_PORT_SET: u32 = 0x0008_0000;

pub const MACH_NOTIFY_FIRST: i32 = 64;
pub const MACH_NOTIFY_PORT_DELETED: i32 = 65;
pub const MACH_NOTIFY_SEND_POSSIBLE: i32 = 66;
pub const MACH_NOTIFY_PORT_DESTROYED: i32 = 69;
pub const MACH_NOTIFY_NO_SENDERS: i32 = 70;
pub const MACH_NOTIFY_SEND_ONCE: i32 = 71;
pub const MACH_NOTIFY_DEAD_NAME: i32 = 72;

static NEXT_AUDIT_PIDVERSION: AtomicU32 = AtomicU32::new(1);

/// 32-byte Darwin `audit_token_t` (`[auid, euid, egid, ruid, rgid, pid, asid, pidversion]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditToken {
    pub vals: [u32; 8],
}

impl Default for AuditToken {
    fn default() -> Self {
        Self { vals: [0; 8] }
    }
}

impl AuditToken {
    pub const KERNEL: Self = Self {
        vals: [u32::MAX, 0, 0, 0, 0, 0, 100_000, 0],
    };

    pub fn for_task(pid: u32, uid: u32, gid: u32) -> Self {
        let pv = NEXT_AUDIT_PIDVERSION.fetch_add(1, Ordering::Relaxed);
        Self {
            vals: [uid, uid, gid, uid, gid, pid, 100_000, pv],
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &w) in self.vals.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Synthesizes a 12-byte MIG body (`[NDR_record_t (8B), arg_u32 (4B)]`) for `MACH_NOTIFY_NO_SENDERS` (`not_count`)
/// or `MACH_NOTIFY_DEAD_NAME` (`not_port`), yielding a 36-byte total Mach notification message (`24B hdr + 12B body`).
pub fn build_mach_notify_message(notify_id: i32, arg_u32: u32) -> MachMessage {
    let mut body = Vec::with_capacity(if notify_id == MACH_NOTIFY_SEND_ONCE { 0 } else { 12 });
    if notify_id != MACH_NOTIFY_SEND_ONCE {
        body.extend_from_slice(&NDR_RECORD_X86_64);
        body.extend_from_slice(&arg_u32.to_le_bytes());
    }
    MachMessage {
        msgh_bits: 18u32 << 8, // MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND_ONCE)
        msgh_id: notify_id,
        remote_port: PortName::NULL,
        local_port: PortName::NULL,
        payload: body,
    }
}

impl IpcPort {
    /// Non-destructively restores an unconsumed `QueuedKmsg` to the head of `self.mqueue`
    /// when `MACH_RCV_LARGE` (`0x4`) probes a message larger than `rcv_limit` (`xnu/osfmk/ipc/ipc_mqueue.c`).
    pub fn requeue_kmsg_front(&self, qmsg: crate::kmsg::QueuedKmsg) {
        {
            let mut mq = self.mqueue.lock();
            mq.push_front(qmsg);
            self.msg_count.store(mq.len(), Ordering::Release);
        }
        crate::bump_pid_ipc_gen(self.receiver_pid.load(Ordering::Acquire));
    }

    /// Prunes inactive (`!watcher_port.is_active()`) entries from `dead_name_watchers` and
    /// `send_possible_watchers` so long-lived daemons never accumulate dead `Arc<IpcPort>` watchers.
    pub fn prune_inactive_watchers(&self) -> usize {
        let mut removed = 0usize;
        {
            let mut g = self.dead_name_watchers.lock();
            let before = g.len();
            g.retain(|(_, watcher_port, _)| watcher_port.is_active());
            removed += before - g.len();
        }
        {
            let mut sp = self.send_possible_watchers.lock();
            let before = sp.len();
            sp.retain(|(_, watcher_port, _)| watcher_port.is_active());
            removed += before - sp.len();
        }
        removed
    }

    /// Returns the number of currently registered `MACH_NOTIFY_DEAD_NAME` watcher entries on `self`.
    #[inline]
    pub fn dead_name_watcher_count(&self) -> usize {
        if !self.dead_name_watchers.is_non_empty_fast() {
            return 0;
        }
        self.dead_name_watchers.read().len()
    }

    /// Registers a `MACH_NOTIFY_NO_SENDERS` (`70`) send-once target on `self` (`xnu/osfmk/ipc/ipc_notify.c`).
    /// Returns any superseded notification port. If `send_right_holders == 0` and `mscount == 0` (or `>= make_send_count`),
    /// fires immediately!
    pub fn register_no_senders_notify(
        &self,
        notify_port: Arc<IpcPort>,
        mscount: u32,
    ) -> Option<Arc<IpcPort>> {
        let prev = self
            .no_senders_notify
            .lock()
            .replace((Arc::clone(&notify_port), mscount))
            .map(|(p, _)| p);
        let cur_msc = self.make_send_count.load(Ordering::Acquire);
        if self.send_right_holders.load(Ordering::Acquire) == 0 && mscount <= cur_msc {
            let notify_opt = self.no_senders_notify.lock().take();
            if let Some((np, msc)) = notify_opt {
                np.dec_send_once(false);
                let _ = np.enqueue_message(build_mach_notify_message(
                    MACH_NOTIFY_NO_SENDERS,
                    cur_msc.max(msc).max(1),
                ));
            }
        }
        prev
    }

    /// Registers a `MACH_NOTIFY_DEAD_NAME` (`72`) watcher `(owner_pid, notify_port, watched_name)` on `self`.
    pub fn register_dead_name_watcher(
        &self,
        notify_port: Arc<IpcPort>,
        watched_name: PortName,
    ) -> Option<Arc<IpcPort>> {
        self.register_dead_name_watcher_for_task(0, notify_port, watched_name)
    }

    pub fn register_dead_name_watcher_for_task(
        &self,
        owner_pid: u32,
        notify_port: Arc<IpcPort>,
        watched_name: PortName,
    ) -> Option<Arc<IpcPort>> {
        if !self.is_active() {
            notify_port.dec_send_once(false);
            if notify_port.is_active() {
                let _ = notify_port.enqueue_message(build_mach_notify_message(
                    MACH_NOTIFY_DEAD_NAME,
                    watched_name.raw(),
                ));
            }
            return None;
        }
        let mut g = self.dead_name_watchers.lock();
        let mut old = None;
        if let Some(pos) = g.iter().position(|(pid, _, wn)| *pid == owner_pid && *wn == watched_name) {
            old = Some(g.remove(pos).1);
        }
        g.retain(|(_, watcher_port, _)| watcher_port.is_active());
        if notify_port.is_active() {
            g.push((owner_pid, notify_port, watched_name));
        }
        old
    }

    pub fn cancel_no_senders_notify(&self) -> Option<Arc<IpcPort>> {
        self.no_senders_notify.lock().take().map(|(p, _)| p)
    }

    pub fn cancel_dead_name_watcher(&self, watched_name: PortName) -> Option<Arc<IpcPort>> {
        self.cancel_dead_name_watcher_for_task(0, watched_name)
    }

    pub fn cancel_dead_name_watcher_for_task(&self, owner_pid: u32, watched_name: PortName) -> Option<Arc<IpcPort>> {
        let mut g = self.dead_name_watchers.lock();
        let old = g
            .iter()
            .position(|(pid, _, wn)| *pid == owner_pid && *wn == watched_name)
            .map(|pos| g.remove(pos).1);
        g.retain(|(_, watcher_port, _)| watcher_port.is_active());
        old
    }

    pub fn set_port_destroyed_notify(&self, notify_opt: Option<Arc<IpcPort>>) -> Option<Arc<IpcPort>> {
        let mut g = self.port_destroyed_notify.lock();
        core::mem::replace(&mut *g, notify_opt)
    }

    pub fn request_notification(
        &self,
        msgid: i32,
        sync: u32,
        watched_name: PortName,
        notify_opt: Option<Arc<IpcPort>>,
    ) -> Result<Option<Arc<IpcPort>>, KernReturn> {
        self.request_notification_for_task(0, msgid, sync, watched_name, notify_opt)
    }

    pub fn request_notification_for_task(
        &self,
        owner_pid: u32,
        msgid: i32,
        sync: u32,
        watched_name: PortName,
        notify_opt: Option<Arc<IpcPort>>,
    ) -> Result<Option<Arc<IpcPort>>, KernReturn> {
        match msgid {
            MACH_NOTIFY_PORT_DESTROYED => Ok(self.set_port_destroyed_notify(notify_opt)),
            MACH_NOTIFY_NO_SENDERS => Ok(match notify_opt {
                Some(np) => self.register_no_senders_notify(np, sync),
                None => self.cancel_no_senders_notify(),
            }),
            MACH_NOTIFY_DEAD_NAME => Ok(match notify_opt {
                Some(np) => self.register_dead_name_watcher_for_task(owner_pid, np, watched_name),
                None => self.cancel_dead_name_watcher_for_task(owner_pid, watched_name),
            }),
            MACH_NOTIFY_SEND_POSSIBLE => {
                let mut sp = self.send_possible_watchers.lock();
                let prev = sp
                    .iter()
                    .position(|(pid, _, wn)| *pid == owner_pid && *wn == watched_name)
                    .map(|pos| sp.remove(pos).1);
                sp.retain(|(_, watcher_port, _)| watcher_port.is_active());
                match notify_opt {
                    None => Ok(prev),
                    Some(np) => {
                        drop(sp);
                        if !self.is_active() {
                            np.dec_send_once(false);
                            if np.is_active() {
                                let _ = np.enqueue_message(build_mach_notify_message(
                                    MACH_NOTIFY_DEAD_NAME,
                                    watched_name.raw(),
                                ));
                            }
                            Ok(prev)
                        } else if sync != 0 {
                            np.dec_send_once(false);
                            if np.is_active() {
                                let _ = np.enqueue_message(build_mach_notify_message(
                                    MACH_NOTIFY_SEND_POSSIBLE,
                                    watched_name.raw(),
                                ));
                            }
                            Ok(prev)
                        } else {
                            if np.is_active() {
                                self.send_possible_watchers.lock().push((owner_pid, np, watched_name));
                            }
                            Ok(prev)
                        }
                    }
                }
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    pub(crate) fn fire_no_senders_if_registered(&self) {
        let taken = self.no_senders_notify.lock().take();
        if let Some((np, msc)) = taken {
            np.dec_send_once(false);
            if np.is_active() {
                let cur_msc = self.make_send_count.load(Ordering::Acquire);
                let _ = np.enqueue_message(build_mach_notify_message(
                    MACH_NOTIFY_NO_SENDERS,
                    cur_msc.max(msc).max(1),
                ));
            }
        }
    }

    /// Rescues the receive right via `MACH_NOTIFY_PORT_DESTROYED` (`69`) if registered (e.g. `launchd`
    /// `MachServices` endpoints), otherwise marks `active = false`, drains `mqueue`, and fires `MACH_NOTIFY_DEAD_NAME` (`72`).
    #[inline]
    pub fn receiver_pid(&self) -> u32 {
        self.receiver_pid.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn set_receiver_pid(&self, pid: u32) {
        self.receiver_pid.store(pid, Ordering::Release);
        if pid != 0
            && (self.msg_count.load(Ordering::Acquire) > 0
                || self.is_mk_timer.load(Ordering::Relaxed))
        {
            crate::bump_pid_ipc_gen(pid);
        }
    }

    #[inline]
    pub fn no_senders_receiver_pid(&self) -> u32 {
        self.no_senders_notify
            .lock()
            .as_ref()
            .map_or(0, |(np, _)| np.receiver_pid())
    }

    pub(crate) fn mark_receive_dead_and_notify(self: &Arc<Self>) {
        let old_rcv_pid = self.receiver_pid.load(Ordering::Acquire);
        self.set_receiver_pid(0);
        if self.is_active() {
            let pd_notify = self.port_destroyed_notify.lock().take();
            if let Some(np) = pd_notify {
                if np.is_active() {
                    np.dec_send_once(false);
                    let rescued = crate::kmsg::InFlightPortRight::new(
                        Arc::clone(self),
                        crate::kmsg::InFlightRightKind::Receive,
                    );
                    let qmsg = crate::kmsg::QueuedKmsg {
                        msg: MachMessage {
                            msgh_bits: crate::wire::MACH_MSGH_BITS_COMPLEX | (18u32 << 8),
                            msgh_id: MACH_NOTIFY_PORT_DESTROYED,
                            remote_port: PortName::NULL,
                            local_port: PortName::NULL,
                            payload: Vec::new(),
                        },
                        ext: Some(crate::kmsg::TranslatedKmsgExt {
                            dest_hold: None,
                            reply_right: None,
                            sender_audit: crate::AuditToken::KERNEL,
                            complex_descriptors: Some((
                                vec![crate::kmsg::KmsgDescriptor::Port(
                                    Some(rescued),
                                    crate::wire::MACH_MSG_TYPE_MOVE_RECEIVE,
                                )],
                                Vec::new(),
                            )),
                        }),
                    };
                    let _ = np.enqueue_kmsg(qmsg);
                    return;
                }
            }
        }
        let was_active = self.active.swap(false, Ordering::AcqRel);
        if was_active {
            let stale_msgs = {
                let mut mq = self.mqueue.lock();
                self.msg_count.store(0, Ordering::Release);
                core::mem::take(&mut *mq)
            };
            crate::bump_pid_ipc_gen(old_rcv_pid);
            drop(stale_msgs);
            let mut watchers: Vec<(u32, Arc<IpcPort>, PortName)> =
                core::mem::take(&mut *self.dead_name_watchers.lock());
            watchers.extend(core::mem::take(&mut *self.send_possible_watchers.lock()));
            for (_, np, watched_name) in watchers {
                np.dec_send_once(false);
                if np.is_active() {
                    let _ = np.enqueue_message(build_mach_notify_message(
                        MACH_NOTIFY_DEAD_NAME,
                        watched_name.raw(),
                    ));
                }
            }
        }
    }
}
