#![forbid(unsafe_code)]

//! `IpcSpace` Process-Exit Right Teardown, In-Flight Mach Right Extraction/Adoption,
//! and `Drop` Cleanup.

use super::*;

impl IpcSpace {
    /// Immediately releases every receive, send, and send-once right in this `IpcSpace`
    /// upon process exit, firing `MACH_NOTIFY_DEAD_NAME` (`72`), `MACH_NOTIFY_NO_SENDERS` (`70`),
    /// and `MACH_NOTIFY_SEND_ONCE` (`71`) to watching tasks (such as `PID 1 /sbin/launchd`),
    /// then prunes any dead watcher `Arc<IpcPort>` references from surviving daemon ports!
    pub fn teardown_all_rights(&mut self) {
        for slot in &mut self.slots {
            if let Some(ref entry) = slot.entry {
                if entry.send_urefs > 0 {
                    entry.port.dec_senders();
                }
                for _ in 0..entry.send_once_urefs {
                    entry.port.dec_send_once(true);
                }
                if entry.has_receive {
                    entry.port.mark_receive_dead_and_notify();
                }
            }
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(entry) = slot.entry.take() {
                if entry.port.is_active() {
                    let _ = entry.port.prune_inactive_watchers();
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

    pub fn set_dead_name_uref_granted(&mut self, name: PortName, granted: bool) {
        if let Some(idx) = name.slot_index() {
            if let Some(slot) = self.slots.get_mut(idx) {
                if slot.generation == name.generation() {
                    if let Some(ref mut entry) = slot.entry {
                        entry.dead_name_uref_granted = granted;
                    }
                }
            }
        }
    }

    pub(crate) fn consume_dest_right_for_send(
        &mut self,
        name: PortName,
        remote_disp: u8,
    ) -> Result<(Arc<IpcPort>, Option<kmsg::InFlightPortRight>), KernReturn> {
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
        let mut dest_hold = None;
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
                    // Defer `dec_senders()` until `enqueue_kmsg` pushes `qmsg` so `NO_SENDERS` never precedes `qmsg`!
                    dest_hold = Some(kmsg::InFlightPortRight::new(
                        Arc::clone(&port),
                        kmsg::InFlightRightKind::Send,
                    ));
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
        if entry.is_vacant() {
            slot.entry = None;
            self.free_slots.push(idx);
            self.remove_kuid_slot_if_matches(port.kuid(), idx);
        }
        Ok((port, dest_hold))
    }

    pub(crate) fn extract_one_send_for_move(&mut self, name: PortName) -> Result<Arc<IpcPort>, KernReturn> {
        let idx = name.slot_index().ok_or(KernReturn::InvalidName)?;
        let slot = self.slots.get_mut(idx).ok_or(KernReturn::InvalidName)?;
        if slot.generation != name.generation() {
            return Err(KernReturn::InvalidName);
        }
        let entry = slot.entry.as_mut().ok_or(KernReturn::InvalidName)?;
        if entry.send_urefs == 0 {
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
        if entry.is_vacant() {
            slot.entry = None;
            self.free_slots.push(idx);
            self.remove_kuid_slot_if_matches(port.kuid(), idx);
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
        if entry.send_once_urefs == 0 {
            return Err(KernReturn::InvalidRight);
        }
        let port = Arc::clone(&entry.port);
        entry.send_once_urefs -= 1;
        if entry.is_vacant() {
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
        port.set_receiver_pid(0);
        entry.has_receive = false;
        if entry.send_urefs == 0 && entry.send_once_urefs == 0 && !entry.is_port_set {
            slot.entry = None;
            self.free_slots.push(idx);
            self.remove_kuid_slot_if_matches(port.kuid(), idx);
        }
        self.remove_from_all_port_sets(name);
        Ok(port)
    }

    pub(crate) fn remove_from_all_port_sets(&mut self, name: PortName) {
        for pslot in &mut self.slots {
            if let Some(ref mut pe) = pslot.entry {
                if pe.is_port_set {
                    pe.pset_members.retain(|&m| m != name);
                }
            }
        }
    }

    /// Returns `true` when `recv_or_pset` names a live, active receive right (`has_receive && port.is_active()`)
    /// or a port set containing at least one live, active receive-right member.
    pub fn is_live_receive_or_pset(&self, recv_or_pset: PortName) -> bool {
        let Some(idx) = recv_or_pset.slot_index() else {
            return false;
        };
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        if slot.generation != recv_or_pset.generation() {
            return false;
        }
        let Some(entry) = slot.entry.as_ref() else {
            return false;
        };
        if entry.is_port_set {
            entry
                .pset_members
                .iter()
                .any(|&m| self.lookup_receive_only(m).is_ok())
        } else {
            entry.has_receive && entry.port.is_active()
        }
    }

    pub(crate) fn adopt_inflight_send(&mut self, port: Arc<IpcPort>) -> PortName {
        let kuid = port.kuid();
        if let Some(&idx) = self.kuid_to_slot.get(&kuid) {
            if let Some(slot) = self.slots.get_mut(idx) {
                if let Some(ref mut e) = slot.entry {
                    if e.is_coalescible_port_slot() && e.port.kuid() == kuid {
                        if e.send_urefs > 0 {
                            port.dec_senders();
                        }
                        e.send_urefs = e.send_urefs.saturating_add(1);
                        return PortName::from_slot_and_gen(idx, slot.generation);
                    }
                }
            }
            self.kuid_to_slot.remove(&kuid);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if e.is_coalescible_port_slot() && e.port.kuid() == kuid {
                    if e.send_urefs > 0 {
                        // Already counted in `send_right_holders`, balance the in-flight +1!
                        port.dec_senders();
                    }
                    e.send_urefs = e.send_urefs.saturating_add(1);
                    self.kuid_to_slot.insert(kuid, idx);
                    return PortName::from_slot_and_gen(idx, slot.generation);
                }
            }
        }
        self.alloc_slot(PortEntry::with_rights(port, 1, 0, false))
    }

    pub fn adopt_inflight_send_once(&mut self, port: Arc<IpcPort>) -> PortName {
        // Per XNU `ipc_right_copyout`: every SEND_ONCE right gets its own unique `PortName`!
        self.alloc_slot(PortEntry::with_rights(port, 0, 1, false))
    }

    pub(crate) fn adopt_inflight_receive(&mut self, port: Arc<IpcPort>) -> PortName {
        port.set_receiver_pid(self.task_pid);
        let kuid = port.kuid();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(ref mut e) = slot.entry {
                if e.is_coalescible_port_slot() && e.port.kuid() == kuid {
                    e.has_receive = true;
                    self.kuid_to_slot.insert(kuid, idx);
                    return PortName::from_slot_and_gen(idx, slot.generation);
                }
            }
        }
        self.alloc_slot(PortEntry::with_rights(port, 0, 0, true))
    }
}

impl Drop for IpcSpace {
    fn drop(&mut self) {
        self.teardown_all_rights();
    }
}
