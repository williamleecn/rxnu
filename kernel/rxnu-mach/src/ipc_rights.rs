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

// ============================================================================
// Darwin 25 `osfmk/mach/port.h` (`xnu-12377.121.6`) Rights, Types, Limits,
// Status Flags, Info Flavors, `MPO_*` Construction Options & `MPG_*` Guard Flags
// ============================================================================

/// Obsolete `MACH_PORT_RIGHT_LABELH` (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MACH_PORT_RIGHT_LABELH: u32 = 5;
/// Sentinel `MACH_PORT_RIGHT_NUMBER` (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MACH_PORT_RIGHT_NUMBER: u32 = 6;

/// `MACH_PORT_TYPE(right) = 1u32 << (right + 16)`.
#[allow(dead_code)]
#[inline]
pub const fn mach_port_type(right: u32) -> u32 {
    1u32 << (right + 16)
}

#[allow(dead_code)]
pub const MACH_PORT_TYPE_NONE: u32 = 0;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_SEND: u32 = mach_port_type(MACH_PORT_RIGHT_SEND);
#[allow(dead_code)]
pub const MACH_PORT_TYPE_RECEIVE: u32 = mach_port_type(MACH_PORT_RIGHT_RECEIVE);
#[allow(dead_code)]
pub const MACH_PORT_TYPE_SEND_ONCE: u32 = mach_port_type(MACH_PORT_RIGHT_SEND_ONCE);
#[allow(dead_code)]
pub const MACH_PORT_TYPE_DEAD_NAME: u32 = mach_port_type(MACH_PORT_RIGHT_DEAD_NAME);
#[allow(dead_code)]
pub const MACH_PORT_TYPE_LABELH: u32 = mach_port_type(MACH_PORT_RIGHT_LABELH);

#[allow(dead_code)]
pub const MACH_PORT_TYPE_DNREQUEST: u32 = 0x8000_0000;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_SPREQUEST: u32 = 0x4000_0000;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_SPREQUEST_DELAYED: u32 = 0x2000_0000;

#[allow(dead_code)]
pub const MACH_PORT_TYPE_SEND_RECEIVE: u32 = MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_RECEIVE;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_SEND_RIGHTS: u32 = MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_SEND_ONCE;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_PORT_RIGHTS: u32 = MACH_PORT_TYPE_SEND_RIGHTS | MACH_PORT_TYPE_RECEIVE;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_PORT_OR_DEAD: u32 = MACH_PORT_TYPE_PORT_RIGHTS | MACH_PORT_TYPE_DEAD_NAME;
#[allow(dead_code)]
pub const MACH_PORT_TYPE_ALL_RIGHTS: u32 = MACH_PORT_TYPE_PORT_OR_DEAD | MACH_PORT_TYPE_PORT_SET;

#[allow(dead_code)]
pub const MACH_PORT_SRIGHTS_NONE: u32 = 0;
#[allow(dead_code)]
pub const MACH_PORT_SRIGHTS_PRESENT: u32 = 1;

/// System-wide port message queue limits (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_ZERO: u32 = 0;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_BASIC: u32 = 5;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_SMALL: u32 = 16;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_LARGE: u32 = 1024;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_KERNEL: u32 = 65534;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_MIN: u32 = MACH_PORT_QLIMIT_ZERO;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_DEFAULT: u32 = MACH_PORT_QLIMIT_BASIC;
#[allow(dead_code)]
pub const MACH_PORT_QLIMIT_MAX: u32 = MACH_PORT_QLIMIT_LARGE;

/// `mach_port_status_t.mps_flags` bits (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_TEMPOWNER: u32 = 0x01;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_GUARDED: u32 = 0x02;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_STRICT_GUARD: u32 = 0x04;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_IMP_DONATION: u32 = 0x08;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_REVIVE: u32 = 0x10;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_TASKPTR: u32 = 0x20;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_GUARD_IMMOVABLE_RECEIVE: u32 = 0x40;
#[allow(dead_code)]
pub const MACH_PORT_STATUS_FLAG_NO_GRANT: u32 = 0x80;

/// Flavors for `mach_port_get/set/assert_attributes()` (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MACH_PORT_LIMITS_INFO: i32 = 1;
#[allow(dead_code)]
pub const MACH_PORT_RECEIVE_STATUS: i32 = 2;
#[allow(dead_code)]
pub const MACH_PORT_DNREQUESTS_SIZE: i32 = 3;
#[allow(dead_code)]
pub const MACH_PORT_TEMPOWNER: i32 = 4;
#[allow(dead_code)]
pub const MACH_PORT_IMPORTANCE_RECEIVER: i32 = 5;
#[allow(dead_code)]
pub const MACH_PORT_DENAP_RECEIVER: i32 = 6;
#[allow(dead_code)]
pub const MACH_PORT_INFO_EXT: i32 = 7;
#[allow(dead_code)]
pub const MACH_PORT_GUARD_INFO: i32 = 8;
#[allow(dead_code)]
pub const MACH_PORT_SERVICE_THROTTLED: i32 = 9;

/// `mach_port_options_t.flags` option bits (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const MPO_CONTEXT_AS_GUARD: u32 = 0x01;
#[allow(dead_code)]
pub const MPO_QLIMIT: u32 = 0x02;
#[allow(dead_code)]
pub const MPO_TEMPOWNER: u32 = 0x04;
#[allow(dead_code)]
pub const MPO_IMPORTANCE_RECEIVER: u32 = 0x08;
#[allow(dead_code)]
pub const MPO_INSERT_SEND_RIGHT: u32 = 0x10;
#[allow(dead_code)]
pub const MPO_STRICT: u32 = 0x20;
#[allow(dead_code)]
pub const MPO_DENAP_RECEIVER: u32 = 0x40;
#[allow(dead_code)]
pub const MPO_IMMOVABLE_RECEIVE: u32 = 0x80;
#[allow(dead_code)]
pub const MPO_FILTER_MSG: u32 = 0x100;
#[allow(dead_code)]
pub const MPO_TG_BLOCK_TRACKING: u32 = 0x200;
#[allow(dead_code)]
pub const MPO_ENFORCE_REPLY_PORT_SEMANTICS: u32 = 0x2000;

/// `MPO_MAKE_PORT_TYPE(a, b) = (((a & 0x7) << 14) | ((b & 0x7) << 10))`.
#[allow(dead_code)]
pub const MPO_PORT: u32 = 0x0;
#[allow(dead_code)]
pub const MPO_SERVICE_PORT: u32 = 0x400;
#[allow(dead_code)]
pub const MPO_CONNECTION_PORT: u32 = 0x800;
#[allow(dead_code)]
pub const MPO_REPLY_PORT: u32 = 0x1000;
#[allow(dead_code)]
pub const MPO_WEAK_REPLY_PORT: u32 = 0x4000;
#[allow(dead_code)]
pub const MPO_PROVISIONAL_REPLY_PORT: u32 = MPO_WEAK_REPLY_PORT;
#[allow(dead_code)]
pub const MPO_NOTIFICATION_PORT: u32 = 0x4400;
#[allow(dead_code)]
pub const MPO_EXCEPTION_PORT: u32 = 0x8000;
#[allow(dead_code)]
pub const MPO_CONNECTION_PORT_WITH_PORT_ARRAY: u32 = 0x1_0000;
#[allow(dead_code)]
pub const MPO_STRICT_SERVICE_PORT: u32 = MPO_SERVICE_PORT | MPO_ENFORCE_REPLY_PORT_SEMANTICS;

#[allow(dead_code)]
pub const MPO_OPTIONS_MASK: u32 = MPO_CONTEXT_AS_GUARD
    | MPO_QLIMIT
    | MPO_TEMPOWNER
    | MPO_IMPORTANCE_RECEIVER
    | MPO_INSERT_SEND_RIGHT
    | MPO_STRICT
    | MPO_DENAP_RECEIVER
    | MPO_IMMOVABLE_RECEIVE
    | MPO_FILTER_MSG
    | MPO_TG_BLOCK_TRACKING
    | MPO_ENFORCE_REPLY_PORT_SEMANTICS;
#[allow(dead_code)]
pub const MPO_PORT_TYPE_MASK: u32 = 0x1_DC00;
#[allow(dead_code)]
pub const MPO_UNUSED_BITS: u32 = !(MPO_OPTIONS_MASK | MPO_PORT_TYPE_MASK);
#[allow(dead_code)]
pub const MPO_ANONYMOUS_SERVICE: u32 = MACH_PORT_DEAD - 1;

/// Mach port guarding definitions (`osfmk/mach/port.h`).
#[allow(dead_code)]
pub const GUARD_TYPE_MACH_PORT: u32 = 0x1;
#[allow(dead_code)]
pub const MPG_NONE: u32 = 0x00;
#[allow(dead_code)]
pub const MPG_FLAGS_NONE: u32 = 0x00;
#[allow(dead_code)]
pub const MPG_STRICT: u32 = 0x01;
#[allow(dead_code)]
pub const MPG_IMMOVABLE_RECEIVE: u32 = 0x02;

// ============================================================================
// Darwin 25 `osfmk/mach/exception_types.h` & `i386/exception.h` (`xnu-12377.121.6`)
// ============================================================================

#[allow(dead_code)]
pub const FIRST_EXCEPTION: u32 = 1;
#[allow(dead_code)]
pub const EXC_TYPES_COUNT: u32 = 14;

#[allow(dead_code)]
pub const EXC_BAD_ACCESS: u32 = 1;
#[allow(dead_code)]
pub const EXC_BAD_INSTRUCTION: u32 = 2;
#[allow(dead_code)]
pub const EXC_ARITHMETIC: u32 = 3;
#[allow(dead_code)]
pub const EXC_EMULATION: u32 = 4;
#[allow(dead_code)]
pub const EXC_SOFTWARE: u32 = 5;
#[allow(dead_code)]
pub const EXC_BREAKPOINT: u32 = 6;
#[allow(dead_code)]
pub const EXC_SYSCALL: u32 = 7;
#[allow(dead_code)]
pub const EXC_MACH_SYSCALL: u32 = 8;
#[allow(dead_code)]
pub const EXC_RPC_ALERT: u32 = 9;
#[allow(dead_code)]
pub const EXC_CRASH: u32 = 10;
#[allow(dead_code)]
pub const EXC_RESOURCE: u32 = 11;
#[allow(dead_code)]
pub const EXC_GUARD: u32 = 12;
#[allow(dead_code)]
pub const EXC_CORPSE_NOTIFY: u32 = 13;

#[allow(dead_code)]
pub const EXC_MASK_BAD_ACCESS: u32 = 1u32 << EXC_BAD_ACCESS;
#[allow(dead_code)]
pub const EXC_MASK_BAD_INSTRUCTION: u32 = 1u32 << EXC_BAD_INSTRUCTION;
#[allow(dead_code)]
pub const EXC_MASK_ARITHMETIC: u32 = 1u32 << EXC_ARITHMETIC;
#[allow(dead_code)]
pub const EXC_MASK_EMULATION: u32 = 1u32 << EXC_EMULATION;
#[allow(dead_code)]
pub const EXC_MASK_SOFTWARE: u32 = 1u32 << EXC_SOFTWARE;
#[allow(dead_code)]
pub const EXC_MASK_BREAKPOINT: u32 = 1u32 << EXC_BREAKPOINT;
#[allow(dead_code)]
pub const EXC_MASK_SYSCALL: u32 = 1u32 << EXC_SYSCALL;
#[allow(dead_code)]
pub const EXC_MASK_MACH_SYSCALL: u32 = 1u32 << EXC_MACH_SYSCALL;
#[allow(dead_code)]
pub const EXC_MASK_RPC_ALERT: u32 = 1u32 << EXC_RPC_ALERT;
#[allow(dead_code)]
pub const EXC_MASK_CRASH: u32 = 1u32 << EXC_CRASH;
#[allow(dead_code)]
pub const EXC_MASK_RESOURCE: u32 = 1u32 << EXC_RESOURCE;
#[allow(dead_code)]
pub const EXC_MASK_GUARD: u32 = 1u32 << EXC_GUARD;
#[allow(dead_code)]
pub const EXC_MASK_CORPSE_NOTIFY: u32 = 1u32 << EXC_CORPSE_NOTIFY;
#[allow(dead_code)]
pub const EXC_MASK_MACHINE: u32 = 0;

#[allow(dead_code)]
pub const EXC_MASK_ALL: u32 = EXC_MASK_BAD_ACCESS
    | EXC_MASK_BAD_INSTRUCTION
    | EXC_MASK_ARITHMETIC
    | EXC_MASK_EMULATION
    | EXC_MASK_SOFTWARE
    | EXC_MASK_BREAKPOINT
    | EXC_MASK_SYSCALL
    | EXC_MASK_MACH_SYSCALL
    | EXC_MASK_RPC_ALERT
    | EXC_MASK_RESOURCE
    | EXC_MASK_GUARD
    | EXC_MASK_MACHINE;
#[allow(dead_code)]
pub const EXC_MASK_VALID: u32 = EXC_MASK_ALL | EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY;

/// Machine-independent exception behaviors (`osfmk/mach/exception_types.h`).
#[allow(dead_code)]
pub const EXCEPTION_DEFAULT: i32 = 1;
#[allow(dead_code)]
pub const EXCEPTION_STATE: i32 = 2;
#[allow(dead_code)]
pub const EXCEPTION_STATE_IDENTITY: i32 = 3;
#[allow(dead_code)]
pub const EXCEPTION_IDENTITY_PROTECTED: i32 = 4;
#[allow(dead_code)]
pub const EXCEPTION_STATE_IDENTITY_PROTECTED: i32 = 5;

#[allow(dead_code)]
pub const MACH_EXCEPTION_BACKTRACE_PREFERRED: i32 = 0x2000_0000;
#[allow(dead_code)]
pub const MACH_EXCEPTION_ERRORS: i32 = 0x4000_0000;
#[allow(dead_code)]
pub const MACH_EXCEPTION_CODES: i32 = 0x8000_0000_u32 as i32;
#[allow(dead_code)]
pub const MACH_EXCEPTION_MASK: i32 =
    MACH_EXCEPTION_CODES | MACH_EXCEPTION_ERRORS | MACH_EXCEPTION_BACKTRACE_PREFERRED;

#[allow(dead_code)]
pub const EXC_SOFT_SIGNAL: u32 = 0x10003;
#[allow(dead_code)]
pub const EXC_MACF_MIN: u32 = 0x20000;
#[allow(dead_code)]
pub const EXC_MACF_MAX: u32 = 0x2FFFF;

/// Converts a Darwin 25 `EXC_*` exception type (`1..EXC_TYPES_COUNT`) to its `EXC_MASK_*` bit.
#[allow(dead_code)]
#[inline]
pub const fn mach_exc_type_to_mask(exc_type: u32) -> u32 {
    if exc_type >= FIRST_EXCEPTION && exc_type < EXC_TYPES_COUNT {
        1u32 << exc_type
    } else {
        0
    }
}

