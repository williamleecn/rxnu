#![forbid(unsafe_code)]

//! `IpcSpace` Port Notifications, `destruct_port`, `insert_right_with_name`, & Right Introspection.

use super::*;
use crate::{IpcSpace, PortEntry, PortSlot};
use alloc::boxed::Box;

impl IpcSpace {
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
            if entry.port.is_active() {
                let _ = entry.port.prune_inactive_watchers();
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
        let owner_pid = self.task_pid();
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
                                e.port.set_receiver_pid(owner_pid);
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
                    kmsg::InFlightRightKind::Receive => {
                        port.set_receiver_pid(owner_pid);
                        (0, 0, true)
                    }
                };
                slot.entry = Some(Box::new(PortEntry {
                    port,
                    send_urefs: su,
                    send_once_urefs: sou,
                    has_receive: hr,
                    dead_name_uref_granted: false,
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
        };
        let Some(ref entry) = slot.entry else {
            return false;
        };
        if entry.is_port_set {
            return true;
        }
        entry.has_receive && entry.port.total_senders() > 0
    }

    /// Returns `true` if `member` is currently a member of any port set in this `IpcSpace`.
    pub fn is_member_of_any_pset(&self, member: PortName) -> bool {
        self.slots.iter().any(|slot| {
            slot.entry
                .as_ref()
                .is_some_and(|e| e.is_port_set && e.pset_members.contains(&member))
        })
    }

    /// Implements XNU `mach_port_get_attributes` (`osfmk/ipc/mach_port.c:1785`) for
    /// `MACH_PORT_LIMITS_INFO` (`1`), `MACH_PORT_RECEIVE_STATUS` (`2`),
    /// `MACH_PORT_DNREQUESTS_SIZE` (`3`), and `MACH_PORT_INFO_EXT` (`7`).
    pub fn get_port_attributes(
        &self,
        name: PortName,
        flavor: i32,
        max_words: usize,
    ) -> Result<Vec<u32>, KernReturn> {
        let req_words = match flavor {
            1 | 3 => 1usize, // MACH_PORT_LIMITS_INFO / MACH_PORT_DNREQUESTS_SIZE
            2 => 10usize,    // MACH_PORT_RECEIVE_STATUS (`mach_port_status_t`)
            7 => 17usize,    // MACH_PORT_INFO_EXT (`mach_port_info_ext_t`)
            _ => return Err(KernReturn::InvalidArgument),
        };
        if name.raw() == 0 || name == PortName::DEAD {
            return Err(match flavor {
                2 | 7 => KernReturn::InvalidRight,
                _ => KernReturn::InvalidName,
            });
        }
        let port = self.lookup_receive_only(name)?;
        if max_words < req_words {
            return Err(KernReturn::Failure);
        }
        match flavor {
            1 => Ok(alloc::vec![port.qlimit()]),
            3 => Ok(alloc::vec![port.dead_name_watcher_count() as u32]),
            2 | 7 => {
                let mut words = alloc::vec![0u32; req_words];
                words[0] = u32::from(self.is_member_of_any_pset(name));
                words[1] = port.seqno();
                words[2] = port.make_send_count();
                words[3] = port.qlimit();
                words[4] = port.pending_messages() as u32;
                words[5] = port.send_once_holders();
                words[6] = u32::from(port.send_right_holders() > 0);
                words[7] = u32::from(port.has_port_destroyed_notify());
                words[8] = u32::from(
                    matches!(*port.kobject(), crate::KernelObject::None)
                        && port.has_no_senders_notify(),
                );
                words[9] = port.status_flags();
                Ok(words)
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    /// Implements XNU `mach_port_set_attributes` (`osfmk/ipc/mach_port.c:1915`) for queue limits
    /// and status flags (`MACH_PORT_LIMITS_INFO`, `TEMPOWNER`, `IMPORTANCE_RECEIVER`).
    pub fn set_port_attributes(
        &self,
        name: PortName,
        flavor: i32,
        words: &[u32],
    ) -> Result<(), KernReturn> {
        let port = self.lookup_receive_only(name)?;
        match flavor {
            1 => {
                let ql = *words.first().ok_or(KernReturn::Failure)?;
                if ql > 1024 {
                    return Err(KernReturn::InvalidValue);
                }
                port.set_qlimit(ql);
                Ok(())
            }
            4 => {
                // MACH_PORT_TEMPOWNER (`MACH_PORT_STATUS_FLAG_TEMPOWNER = 0x01`)
                port.or_status_flags(0x01);
                Ok(())
            }
            5 => {
                // MACH_PORT_IMPORTANCE_RECEIVER (`MACH_PORT_STATUS_FLAG_IMP_DONATION = 0x08`)
                port.or_status_flags(0x08);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
