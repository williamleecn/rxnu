#![forbid(unsafe_code)]

//! Generational Per-Task Mach Port Namespace (`IpcSpace`) Slot Allocation, Lookups, & Ref Counting.

use super::*;

pub struct IpcSpace {
    pub(crate) task_pid: u32,
    pub(crate) slots: Vec<PortSlot>,
    pub(crate) free_slots: Vec<usize>,
    pub(crate) mk_timer_ports: Vec<PortName>,
    pub(crate) kuid_to_slot: alloc::collections::BTreeMap<u64, usize>,
}

impl IpcSpace {
    pub fn new(task_pid: u32) -> Self {
        Self {
            task_pid,
            slots: Vec::with_capacity(32),
            free_slots: Vec::new(),
            mk_timer_ports: Vec::new(),
            kuid_to_slot: alloc::collections::BTreeMap::new(),
        }
    }

    #[inline]
    pub const fn task_pid(&self) -> u32 {
        self.task_pid
    }

    #[inline]
    pub(crate) fn remove_kuid_slot_if_matches(&mut self, kuid: u64, idx: usize) {
        if self.kuid_to_slot.get(&kuid) == Some(&idx) {
            self.kuid_to_slot.remove(&kuid);
        }
    }

    pub(crate) fn alloc_slot(&mut self, entry: PortEntry) -> PortName {
        let index_kuid = if entry.is_coalescible_port_slot() {
            Some(entry.port.kuid())
        } else {
            None
        };
        let (idx, gen) = if let Some(idx) = self.free_slots.pop() {
            let slot = &mut self.slots[idx];
            slot.generation = (slot.generation.wrapping_add(1)) & 0x3F;
            if slot.generation == 0 {
                slot.generation = 1;
            }
            slot.entry = Some(Box::new(entry));
            (idx, slot.generation)
        } else {
            let idx = self.slots.len();
            let gen = 1u8;
            self.slots.push(PortSlot {
                generation: gen,
                entry: Some(Box::new(entry)),
            });
            (idx, gen)
        };
        if let Some(kuid) = index_kuid {
            let keep_existing = self.kuid_to_slot.get(&kuid).is_some_and(|&cur_idx| {
                cur_idx != idx
                    && self
                        .slots
                        .get(cur_idx)
                        .and_then(|sl| sl.entry.as_ref())
                        .is_some_and(|e| e.is_coalescible_port_slot() && e.port.kuid() == kuid)
            });
            if !keep_existing {
                self.kuid_to_slot.insert(kuid, idx);
            }
        }
        PortName::from_slot_and_gen(idx, gen)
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
        let kuid = port.kuid();
        if let Some(&idx) = self.kuid_to_slot.get(&kuid) {
            if let Some(slot) = self.slots.get_mut(idx) {
                if let Some(ref mut e) = slot.entry {
                    if e.is_coalescible_port_slot() && e.port.kuid() == kuid {
                        if e.send_urefs == 0 {
                            port.inc_senders();
                        }
                        e.send_urefs = e.send_urefs.saturating_add(1);
                        return Ok(PortName::from_slot_and_gen(idx, slot.generation));
                    }
                }
            }
            // Self-heal stale hint if an unowned mutator vacated/reused the slot.
            self.kuid_to_slot.remove(&kuid);
        }
        // Fallback scan for slots inserted directly outside `alloc_slot`; backfill index.
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if e.is_coalescible_port_slot() && e.port.kuid() == kuid {
                    if e.send_urefs == 0 {
                        port.inc_senders();
                    }
                    e.send_urefs = e.send_urefs.saturating_add(1);
                    self.kuid_to_slot.insert(kuid, idx);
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
    #[inline]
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
            let dead_kuid = if entry.is_port_set { None } else { Some(entry.port.kuid()) };
            slot.entry = None;
            self.free_slots.push(idx);
            if let Some(kuid) = dead_kuid {
                self.remove_kuid_slot_if_matches(kuid, idx);
            }
        }
        res
    }

    /// Non-destructively inspects a queued message on a Receive right matching `req_seqno`
    /// (`0` for head message), per `xnu-12377.121.6/osfmk/ipc/mach_port.c:966`.
    /// Returns `(seqno, rounded_wire_msg_len, msgh_id, sender_audit)` without dequeuing.
    pub fn mach_port_peek(
        &self,
        name: PortName,
        req_seqno: u32,
    ) -> Result<(u32, u32, i32, AuditToken), KernReturn> {
        if name.raw() == MACH_PORT_NULL || name.raw() == MACH_PORT_DEAD {
            return Err(KernReturn::InvalidRight);
        }
        let port = self.lookup_receive_only(name)?;
        port.peek_message(req_seqno).ok_or(KernReturn::Failure)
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
        if !self.is_live_receive_or_pset(recv_name) {
            return Err(KernReturn::InvalidRight);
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
        let mut destroyed_receive = false;
        {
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
                        destroyed_receive = true;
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
                let dead_kuid = if entry.is_port_set { None } else { Some(entry.port.kuid()) };
                slot.entry = None;
                self.free_slots.push(idx);
                if let Some(kuid) = dead_kuid {
                    self.remove_kuid_slot_if_matches(kuid, idx);
                }
                if !self.mk_timer_ports.is_empty() {
                    self.mk_timer_ports.retain(|&p| p != name);
                }
            }
        }
        if destroyed_receive {
            self.remove_from_all_port_sets(name);
        }
        Ok(())
    }

    pub fn deallocate_port(&mut self, name: PortName) -> Result<(), KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let mut destroyed_receive = false;
        {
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
                destroyed_receive = true;
            } else if entry.is_port_set {
                entry.is_port_set = false;
                entry.pset_members.clear();
            }

            if entry.port.is_active() {
                let _ = entry.port.prune_inactive_watchers();
            }
            if entry.is_vacant() {
                let dead_kuid = if entry.is_port_set { None } else { Some(entry.port.kuid()) };
                slot.entry = None;
                self.free_slots.push(idx);
                if let Some(kuid) = dead_kuid {
                    self.remove_kuid_slot_if_matches(kuid, idx);
                }
                if !self.mk_timer_ports.is_empty() {
                    self.mk_timer_ports.retain(|&p| p != name);
                }
            }
        }
        if destroyed_receive {
            self.remove_from_all_port_sets(name);
        }
        Ok(())
    }
}
