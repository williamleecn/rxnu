//! Stage M29 (`v4.3.0`) — Mach Port Sets (`xnu/osfmk/ipc/ipc_pset.c`), Lifecycle Notifications
//! (`MACH_NOTIFY_NO_SENDERS = 70`, `MACH_NOTIFY_SEND_ONCE = 71`, `MACH_NOTIFY_DEAD_NAME = 72` per
//! `xnu/osfmk/ipc/ipc_notify.c`), and 32-byte `AuditToken` (`audit_token_t`).

use crate::wire::NDR_RECORD_X86_64;
use crate::{kmsg, IpcPort, IpcSpace, KernReturn, MachMessage, PortEntry, PortName, PortSlot, MACH_PORT_NULL};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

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
        self.mqueue.lock().push_front(qmsg);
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
            let _ = notify_port.enqueue_message(build_mach_notify_message(
                MACH_NOTIFY_DEAD_NAME,
                watched_name.raw(),
            ));
            return None;
        }
        let mut g = self.dead_name_watchers.lock();
        let mut old = None;
        if let Some(pos) = g.iter().position(|(pid, _, wn)| *pid == owner_pid && *wn == watched_name) {
            old = Some(g.remove(pos).1);
        }
        g.push((owner_pid, notify_port, watched_name));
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
        g.iter()
            .position(|(pid, _, wn)| *pid == owner_pid && *wn == watched_name)
            .map(|pos| g.remove(pos).1)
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
                match notify_opt {
                    None => Ok(prev),
                    Some(np) => {
                        drop(sp);
                        if !self.is_active() {
                            np.dec_send_once(false);
                            let _ = np.enqueue_message(build_mach_notify_message(
                                MACH_NOTIFY_DEAD_NAME,
                                watched_name.raw(),
                            ));
                            Ok(prev)
                        } else if sync != 0 {
                            np.dec_send_once(false);
                            let _ = np.enqueue_message(build_mach_notify_message(
                                MACH_NOTIFY_SEND_POSSIBLE,
                                watched_name.raw(),
                            ));
                            Ok(prev)
                        } else {
                            self.send_possible_watchers.lock().push((owner_pid, np, watched_name));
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
            let cur_msc = self.make_send_count.load(Ordering::Acquire);
            let _ = np.enqueue_message(build_mach_notify_message(
                MACH_NOTIFY_NO_SENDERS,
                cur_msc.max(msc).max(1),
            ));
        }
    }

    /// Rescues the receive right via `MACH_NOTIFY_PORT_DESTROYED` (`69`) if registered (e.g. `launchd`
    /// `MachServices` endpoints), otherwise marks `active = false`, drains `mqueue`, and fires `MACH_NOTIFY_DEAD_NAME` (`72`).
    pub(crate) fn mark_receive_dead_and_notify(self: &Arc<Self>) {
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
            let stale_msgs = core::mem::take(&mut *self.mqueue.lock());
            drop(stale_msgs);
            let mut watchers: Vec<(u32, Arc<IpcPort>, PortName)> =
                core::mem::take(&mut *self.dead_name_watchers.lock());
            watchers.extend(core::mem::take(&mut *self.send_possible_watchers.lock()));
            for (_, np, watched_name) in watchers {
                np.dec_send_once(false);
                let _ = np.enqueue_message(build_mach_notify_message(
                    MACH_NOTIFY_DEAD_NAME,
                    watched_name.raw(),
                ));
            }
        }
    }
}

impl IpcSpace {
    /// Allocates a new Mach Port Set (`MACH_PORT_RIGHT_PORT_SET = 3`, `xnu/osfmk/ipc/ipc_pset.c`).
    pub fn allocate_port_set(&mut self) -> PortName {
        let dummy_port = IpcPort::new_message_queue();
        self.alloc_slot(PortEntry {
            port: dummy_port,
            send_urefs: 0,
            send_once_urefs: 0,
            has_receive: false,
            is_port_set: true,
            dead_name_uref_granted: false,
            pset_members: Vec::new(),
            pset_rr_cursor: 0,
        })
    }

    /// Inserts `member` receive right into `pset` (`#22 _kernelrpc_mach_port_insert_member_trap`).
    pub fn insert_pset_member(&mut self, member: PortName, pset: PortName) -> Result<(), KernReturn> {
        let m_idx = member.slot_index().ok_or(KernReturn::InvalidName)?;
        let m_slot = self.slots.get(m_idx).ok_or(KernReturn::InvalidName)?;
        if m_slot.generation != member.generation() {
            return Err(KernReturn::InvalidName);
        }
        let m_ent = m_slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if !m_ent.has_receive || m_ent.is_port_set {
            return Err(KernReturn::InvalidRight);
        }

        let p_idx = pset.slot_index().ok_or(KernReturn::InvalidName)?;
        let p_slot = self.slots.get_mut(p_idx).ok_or(KernReturn::InvalidName)?;
        if p_slot.generation != pset.generation() {
            return Err(KernReturn::InvalidName);
        }
        let p_ent = p_slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !p_ent.is_port_set {
            return Err(KernReturn::InvalidRight);
        }
        if !p_ent.pset_members.contains(&member) {
            p_ent.pset_members.push(member);
        }
        Ok(())
    }

    /// Extracts `member` from `pset` (`#23 _kernelrpc_mach_port_extract_member_trap`).
    pub fn extract_pset_member(&mut self, member: PortName, pset: PortName) -> Result<(), KernReturn> {
        let p_idx = pset.slot_index().ok_or(KernReturn::InvalidName)?;
        let p_slot = self.slots.get_mut(p_idx).ok_or(KernReturn::InvalidName)?;
        if p_slot.generation != pset.generation() {
            return Err(KernReturn::InvalidName);
        }
        let p_ent = p_slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if !p_ent.is_port_set {
            return Err(KernReturn::InvalidRight);
        }
        let before = p_ent.pset_members.len();
        p_ent.pset_members.retain(|&m| m != member);
        if p_ent.pset_members.len() == before {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(())
    }

    /// Moves `member` to `after_pset` (or removes from all Port Sets if `after_pset == MACH_PORT_NULL`)
    /// per `#20 _kernelrpc_mach_port_move_member_trap`.
    pub fn move_pset_member(&mut self, member: PortName, after_pset: PortName) -> Result<(), KernReturn> {
        let m_idx = member.slot_index().ok_or(KernReturn::InvalidName)?;
        let m_slot = self.slots.get(m_idx).ok_or(KernReturn::InvalidName)?;
        if m_slot.generation != member.generation() {
            return Err(KernReturn::InvalidName);
        }
        let m_ent = m_slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if !m_ent.has_receive || m_ent.is_port_set {
            return Err(KernReturn::InvalidRight);
        }

        for slot in &mut self.slots {
            if let Some(ref mut e) = slot.entry {
                if e.is_port_set {
                    e.pset_members.retain(|&m| m != member);
                }
            }
        }
        if after_pset.raw() != MACH_PORT_NULL {
            self.insert_pset_member(member, after_pset)?;
        }
        Ok(())
    }

    /// Peeks without dequeuing and returns the `PortName` of `name` (or the first active member of a
    /// Port Set starting from `pset_rr_cursor`) that currently has `>= 1` queued Mach message,
    /// matching XNU `filt_machportprocess` `kev->data` (`mach_port_name_t`) semantics!
    pub fn first_ready_member_on_port_or_pset(&self, name: PortName) -> Option<PortName> {
        let idx = name.slot_index()?;
        let slot = self.slots.get(idx)?;
        if slot.generation != name.generation() {
            return None;
        }
        let entry = slot.entry.as_ref()?;
        if entry.is_port_set {
            let n = entry.pset_members.len();
            if n == 0 {
                return None;
            }
            for step in 0..n {
                let m = entry.pset_members[(entry.pset_rr_cursor + step) % n];
                if let Ok(p) = self.lookup_receive_or_send(m) {
                    if p.pending_messages() > 0 {
                        return Some(m);
                    }
                }
            }
            None
        } else if entry.has_receive && entry.port.pending_messages() > 0 {
            Some(name)
        } else {
            None
        }
    }

    /// Returns total queued Mach messages across either a single receive port OR all active members of a Port Set!
    pub fn pending_messages_on_port_or_pset(&self, name: PortName) -> Result<usize, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if entry.is_port_set {
            let mut sum = 0usize;
            for &m in &entry.pset_members {
                if let Ok(p) = self.lookup_receive_or_send(m) {
                    sum += p.pending_messages();
                }
            }
            Ok(sum)
        } else if entry.has_receive {
            Ok(entry.port.pending_messages())
        } else {
            Err(KernReturn::InvalidRight)
        }
    }

    /// Dequeues one message from a receive port OR round-robins across members of a Port Set,
    /// returning `(MachMessage, actual_member_port_name, port_context)`!
    pub fn get_pset_members(&self, pset: PortName) -> Result<Vec<u32>, KernReturn> {
        let idx = pset.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != pset.generation() {
            return Err(KernReturn::InvalidName);
        }
        let ent = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
        if !ent.is_port_set {
            return Err(KernReturn::InvalidRight);
        }
        Ok(ent.pset_members.iter().map(|m| m.raw()).collect())
    }

    pub fn try_recv_from_port_or_pset(
        &mut self,
        recv_or_pset: PortName,
    ) -> Result<Option<(MachMessage, PortName, u64)>, KernReturn> {
        Ok(self
            .try_recv_kmsg_from_port_or_pset(recv_or_pset)?
            .map(|(q, pn, ctx)| (q.msg, pn, ctx)))
    }

    pub fn try_recv_kmsg_from_port_or_pset(
        &mut self,
        recv_or_pset: PortName,
    ) -> Result<Option<(crate::kmsg::QueuedKmsg, PortName, u64)>, KernReturn> {
        let idx = recv_or_pset.slot_index().ok_or(KernReturn::InvalidName)?;
        let (is_pset, members, cursor) = {
            let slot = self.slots.get(idx).ok_or(KernReturn::InvalidName)?;
            if slot.generation != recv_or_pset.generation() {
                return Err(KernReturn::InvalidName);
            }
            let entry = slot.entry.as_ref().ok_or(KernReturn::InvalidName)?;
            if entry.is_port_set {
                (true, entry.pset_members.clone(), entry.pset_rr_cursor)
            } else if entry.has_receive {
                (false, vec![recv_or_pset], 0)
            } else {
                return Err(KernReturn::InvalidRight);
            }
        };

        if members.is_empty() {
            return Ok(None);
        }

        let n = members.len();
        for step in 0..n {
            let m_pos = (cursor + step) % n;
            let m_name = members[m_pos];
            let Some(m_idx) = m_name.slot_index() else {
                continue;
            };
            let Some(m_slot) = self.slots.get(m_idx) else {
                continue;
            };
            if m_slot.generation != m_name.generation() {
                continue;
            }
            let Some(ref m_ent) = m_slot.entry else {
                continue;
            };
            if !m_ent.has_receive {
                continue;
            }
            if let Some(mut qmsg) = m_ent.port.dequeue_kmsg() {
                let ctx = m_ent.port.context();
                if qmsg.msg.remote_port == PortName::NULL {
                    qmsg.msg.remote_port = m_name;
                }
                if is_pset {
                    if let Some(ref mut p_ent) = self.slots[idx].entry {
                        p_ent.pset_rr_cursor = (m_pos + 1) % n;
                    }
                }
                return Ok(Some((qmsg, m_name, ctx)));
            }
        }
        Ok(None)
    }

    /// MIG `3213` `mach_port_request_notification(task, name, msgid, sync, notify_port)`.
    pub fn request_port_notification(
        &mut self,
        target_name: PortName,
        msgid: i32,
        sync: u32,
        notify_name: PortName,
    ) -> Result<Option<PortName>, KernReturn> {
        let notify_opt = if notify_name == PortName::NULL || notify_name == PortName::DEAD {
            None
        } else {
            Some(self.lookup_receive_or_send(notify_name)?)
        };
        let target_port = self.lookup_any_port(target_name)?;
        if msgid == MACH_NOTIFY_DEAD_NAME {
            self.set_dead_name_uref_granted(target_name, notify_opt.is_some());
        }
        let owner_pid = self.task_pid;
        let prev_opt = match msgid {
            MACH_NOTIFY_PORT_DESTROYED
            | MACH_NOTIFY_NO_SENDERS
            | MACH_NOTIFY_DEAD_NAME
            | MACH_NOTIFY_SEND_POSSIBLE => target_port
                .request_notification_for_task(owner_pid, msgid, sync, target_name, notify_opt)
                .ok(),
            MACH_NOTIFY_SEND_ONCE | MACH_NOTIFY_PORT_DELETED => None,
            _ => return Err(KernReturn::InvalidArgument),
        };
        if let Some(Some(prev_port)) = prev_opt {
            if prev_port.is_active() {
                if let Ok(pn) = self.insert_send_right(prev_port) {
                    return Ok(Some(pn));
                }
            }
        }
        Ok(None)
    }

    /// XNU `ipc_right_destruct` (`#25 _kernelrpc_mach_port_destruct_trap`):
    /// Atomically destroys the receive right on `name` (removing it from any port sets)
    /// and applies `srdelta` (`<= 0`) to `send_urefs` without firing a bogus `SEND_ONCE` to self.
    pub fn destruct_port(&mut self, name: PortName, srdelta: i32) -> Result<(), KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let had_receive = {
            let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
            if slot.generation != name.generation() {
                return Err(KernReturn::InvalidName);
            }
            let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
            let was_rcv = entry.has_receive;
            if entry.has_receive {
                entry.has_receive = false;
                entry.port.mark_receive_dead_and_notify();
            }
            if srdelta < 0 && entry.send_urefs > 0 {
                let sub = ((-srdelta) as u32).min(entry.send_urefs);
                entry.send_urefs -= sub;
                if entry.send_urefs == 0 {
                    entry.port.dec_senders();
                }
            }
            if entry.send_urefs == 0
                && entry.send_once_urefs == 0
                && !entry.has_receive
                && !entry.is_port_set
            {
                slot.entry = None;
                self.free_slots.push(idx);
            }
            was_rcv
        };
        if had_receive {
            for slot in &mut self.slots {
                if let Some(ref mut pset_ent) = slot.entry {
                    if pset_ent.is_port_set {
                        pset_ent.pset_members.retain(|&m| m != name);
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when `recv_or_pset` names a live receive right or port set in this `IpcSpace`.
    pub fn is_active_receive_or_pset(&self, recv_or_pset: PortName) -> bool {
        let Some(idx) = recv_or_pset.slot_index() else {
            return false;
        };
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        if slot.generation != recv_or_pset.generation() {
            return false;
        }
        slot.entry
            .as_ref()
            .map_or(false, |e| e.is_port_set || e.has_receive)
    }
}

impl IpcSpace {
    /// Inserts a consumed `InFlightPortRight` `(port, kind)` into `self` under `target_name`
    /// (coalescing if `target_name` already names the same `IpcPort`), implementing `mach_port_insert_right`
    /// (`#21` / `MIG 3214`) without double-incrementing `send_right_holders` or `send_once_holders`!
    pub fn insert_right_with_name(
        &mut self,
        target_name: PortName,
        port: Arc<IpcPort>,
        kind: kmsg::InFlightRightKind,
    ) -> Result<(), KernReturn> {
        if target_name.raw() == 0 || target_name == PortName::DEAD {
            return Err(KernReturn::InvalidName);
        }
        if let Some(idx) = target_name.slot_index() {
            if let Some(slot) = self.slots.get_mut(idx) {
                if slot.generation == target_name.generation() {
                    if let Some(ref mut e) = slot.entry {
                        if e.port.kuid() != port.kuid() {
                            return Err(KernReturn::InvalidName);
                        }
                        match kind {
                            kmsg::InFlightRightKind::Send => {
                                if e.send_urefs > 0 {
                                    // Already counted as a send holder in this space; balance in-flight +1.
                                    e.port.dec_senders();
                                }
                                e.send_urefs = e.send_urefs.saturating_add(1);
                            }
                            kmsg::InFlightRightKind::SendOnce => {
                                // `copyin_port_right` already incremented `send_once_holders`.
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
                    kmsg::InFlightRightKind::Send => (1, 0, false),
                    kmsg::InFlightRightKind::SendOnce => (0, 1, false),
                    kmsg::InFlightRightKind::Receive => (0, 0, true),
                };
                slot.entry = Some(Box::new(PortEntry {
                    port,
                    send_urefs: su,
                    send_once_urefs: sou,
                    has_receive: hr,
                    dead_name_uref_granted: false, is_port_set: false,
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

static NEXT_SEM_KUID: AtomicU64 = AtomicU64::new(1);
static DESTROYED_SEM_RING: rxnu_hal::sync::IrqSpinLock<([u64; 64], usize)> =
    rxnu_hal::sync::IrqSpinLock::new(([0; 64], 0));

pub fn is_semaphore_destroyed(sem_kuid: u64) -> bool {
    sem_kuid != 0 && DESTROYED_SEM_RING.lock().0.contains(&sem_kuid)
}

/// Cross-thread / cross-task Mach `semaphore_t` (`xnu/osfmk/kern/sync_sema.c`), backing
/// `libdispatch` `dispatch_semaphore_t` / `dispatch_group_t` (`MIG 3418/3419` + traps `#33..#38`).
pub struct MachSemaphore {
    kuid: u64,
    count: AtomicI32,
    active: AtomicBool,
}

impl MachSemaphore {
    pub fn new(initial_value: i32) -> Arc<Self> {
        Arc::new(Self {
            kuid: NEXT_SEM_KUID.fetch_add(1, Ordering::Relaxed),
            count: AtomicI32::new(initial_value.max(0)),
            active: AtomicBool::new(true),
        })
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
    pub fn current_count(&self) -> i32 {
        self.count.load(Ordering::Acquire)
    }

    pub fn destroy(&self) {
        self.active.store(false, Ordering::Release);
        let mut g = DESTROYED_SEM_RING.lock();
        let idx = g.1;
        g.0[idx] = self.kuid;
        g.1 = (idx + 1) % 64;
    }

    pub fn increment(&self) -> Result<(), KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::Terminated);
        }
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn try_acquire(&self) -> Result<bool, KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::Terminated);
        }
        let mut cur = self.count.load(Ordering::Acquire);
        while cur > 0 {
            match self.count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(true),
                Err(next) => cur = next,
            }
            if !self.is_active() {
                return Err(KernReturn::Terminated);
            }
        }
        Ok(false)
    }
}

/// Backing store for a Mach Named Memory Entry (`mach_make_memory_entry_64`, `MIG 4817`).
pub enum NamedEntryBacking {
    CopyBytes(Arc<Vec<u8>>),
    SharedPages {
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<crate::vm::SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<rxnu_hal::sync::IrqSpinLock<[u8; 4096]>>>>>,
    },
}

/// Kernel object representing a `mem_entry_name_port_t` created by `mach_make_memory_entry_64`.
pub struct MachNamedMemoryEntry {
    pub byte_len: usize,
    pub protection: i32,
    pub backing: NamedEntryBacking,
}

impl MachNamedMemoryEntry {
    pub fn read_copy_slice(&self, offset: usize, req_len: usize) -> Vec<u8> {
        if offset >= self.byte_len || req_len == 0 {
            return Vec::new();
        }
        let take = req_len.min(self.byte_len - offset);
        match &self.backing {
            NamedEntryBacking::CopyBytes(bytes) => {
                if offset >= bytes.len() {
                    return alloc::vec![0u8; take];
                }
                let avail = take.min(bytes.len() - offset);
                let mut out = Vec::with_capacity(take);
                out.extend_from_slice(&bytes[offset..offset + avail]);
                if out.len() < take {
                    out.resize(take, 0);
                }
                out
            }
            NamedEntryBacking::SharedPages {
                phys_addrs,
                sim_rw_pages,
                ..
            } => {
                let mut out = alloc::vec![0u8; take];
                let mut done = 0usize;
                while done < take {
                    let cur = offset + done;
                    let pidx = cur / 4096;
                    let poff = cur & 0xFFF;
                    let chunk = (4096 - poff).min(take - done);
                    if let Some(sim_vec) = sim_rw_pages {
                        if let Some(sp) = sim_vec.get(pidx) {
                            let g = sp.lock();
                            out[done..done + chunk].copy_from_slice(&g[poff..poff + chunk]);
                        }
                    } else if let Some(&pa) = phys_addrs.get(pidx) {
                        let _ = rxnu_hal::mm::KERNEL_PMAP.copy_from_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa + (poff as u64),
                            &mut out[done..done + chunk],
                        );
                    }
                    done += chunk;
                }
                out
            }
        }
    }
}


impl IpcPort {
    /// Materializes a 48-byte `mk_timer_expire_msg_t` (`24B mach_msg_header_t + 24B unused[3]`,
    /// `msgh_id = 0`) when an armed XNU `mk_timer` reaches `mk_timer_deadline_ns`
    /// (`xnu/osfmk/kern/mk_timer.c`, `xnu/osfmk/mach/mk_timer.h`).
    #[inline]
    pub fn pump_mk_timer_if_due(&self) {
        if !self.is_mk_timer.load(Ordering::Relaxed) {
            return;
        }
        let dl = self.mk_timer_deadline_ns.load(Ordering::Acquire);
        if dl == 0 || rxnu_hal::time::monotonic_ns() < dl {
            return;
        }
        if self
            .mk_timer_deadline_ns
            .compare_exchange(dl, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
            && self.is_active()
        {
            let mut q = self.mqueue.lock();
            if q.is_empty() {
                q.push_back(kmsg::QueuedKmsg {
                    msg: MachMessage {
                        msgh_bits: 17u32 << 8, // MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)
                        msgh_id: 0,
                        remote_port: PortName::NULL,
                        local_port: PortName::NULL,
                        payload: vec![0u8; 24],
                    },
                    ext: None,
                });
            }
        }
    }

    fn enqueue_mk_timer_expire_msg(&self) {
        if self.is_active() {
            let mut q = self.mqueue.lock();
            if q.is_empty() {
                q.push_back(kmsg::QueuedKmsg {
                    msg: MachMessage {
                        msgh_bits: 17u32 << 8, // MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)
                        msgh_id: 0,
                        remote_port: PortName::NULL,
                        local_port: PortName::NULL,
                        payload: vec![0u8; 24],
                    },
                    ext: None,
                });
            }
        }
    }

    pub fn arm_mk_timer(&self, expire_time_ns: u64) -> Result<(), KernReturn> {
        if !self.is_mk_timer.load(Ordering::Acquire) || !self.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        if expire_time_ns <= rxnu_hal::time::monotonic_ns() {
            self.mk_timer_deadline_ns.store(0, Ordering::Release);
            self.enqueue_mk_timer_expire_msg();
        } else {
            self.mk_timer_deadline_ns
                .store(expire_time_ns, Ordering::Release);
            self.pump_mk_timer_if_due();
        }
        Ok(())
    }

    pub fn cancel_mk_timer(&self) -> Result<u64, KernReturn> {
        if !self.is_mk_timer.load(Ordering::Acquire) {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.mk_timer_deadline_ns.swap(0, Ordering::AcqRel))
    }
}

impl IpcSpace {
    pub fn allocate_mk_timer_port(&mut self) -> PortName {
        let name = self.allocate_receive_port();
        if let Ok(port) = self.lookup_receive_only(name) {
            port.is_mk_timer.store(true, Ordering::Release);
        }
        name
    }

    pub fn destroy_mk_timer_port(&mut self, name: PortName) -> Result<(), KernReturn> {
        let port = self.lookup_receive_only(name)?;
        if !port.is_mk_timer.load(Ordering::Acquire) {
            return Err(KernReturn::InvalidArgument);
        }
        port.mk_timer_deadline_ns.store(0, Ordering::Release);
        self.destruct_port(name, 0)
    }

    pub fn next_mk_timer_deadline_ns(&self) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for entry in self.slots.iter().filter_map(|s| s.entry.as_deref()) {
            let dl = entry.port.mk_timer_deadline_ns.load(Ordering::Acquire);
            if dl > 0 && entry.port.is_active() {
                earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
            }
        }
        earliest
    }
}
