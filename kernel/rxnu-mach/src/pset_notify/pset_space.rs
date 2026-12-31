#![forbid(unsafe_code)]

//! `IpcSpace` Mach Port Set (`ipc_pset.c`) Operations & Receive Multiplexing.

use super::*;
use crate::{IpcSpace, PortEntry, MACH_PORT_NULL};

#[path = "pset_space_p64.rs"]
mod pset_space_p64;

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
        let has_pending = m_ent.port.pending_messages() > 0;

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
        if has_pending {
            crate::bump_pid_ipc_gen(self.task_pid);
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

    #[inline]
    fn active_member_port_ref(&self, name: PortName) -> Option<&IpcPort> {
        let idx = name.slot_index()?;
        let slot = self.slots.get(idx)?;
        if slot.generation != name.generation() {
            return None;
        }
        let entry = slot.entry.as_ref()?;
        if !entry.has_receive && entry.send_urefs == 0 && entry.send_once_urefs == 0 {
            return None;
        }
        if !entry.port.is_active() {
            return None;
        }
        Some(&entry.port)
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
                if let Some(p) = self.active_member_port_ref(m) {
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

    /// Early-exit lock-free readiness probe for a receive port or Port Set (zero `Arc::clone` and
    /// zero per-port `mqueue.lock()`).
    #[inline]
    pub fn has_pending_messages_on_port_or_pset(&self, name: PortName) -> bool {
        self.first_ready_member_on_port_or_pset(name).is_some()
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
                if let Some(p) = self.active_member_port_ref(m) {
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
}
