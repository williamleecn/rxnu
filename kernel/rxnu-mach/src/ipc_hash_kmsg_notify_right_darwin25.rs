#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `ipc_hash.h`, `ipc_kmsg.h`,
//! `ipc_notify.h` / `mach/notify.h`, `ipc_pset.h`, `ipc_right.h`, and `ipc_space.h`.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

// 1. IPC Reverse-Hash Table (`osfmk/ipc/ipc_hash.h`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashSlot {
    Empty,
    Tombstone,
    Occupied { space_id: u64, obj_id: u64, name: u32, entry_index: u32 },
}

/// Open-addressed reverse capability hash table `(space_id, obj_id) -> (name, entry_index)`.
#[derive(Debug, Clone)]
pub struct IpcReverseHashTable {
    slots: Vec<HashSlot>,
    live: usize,
    tombstones: usize,
}

impl IpcReverseHashTable {
    pub fn with_capacity_pow2(cap: usize) -> Self {
        let size = cap.max(8).next_power_of_two();
        Self { slots: vec![HashSlot::Empty; size], live: 0, tombstones: 0 }
    }

    pub fn len(&self) -> usize { self.live }
    pub fn is_empty(&self) -> bool { self.live == 0 }
    pub fn capacity(&self) -> usize { self.slots.len() }

    fn hash_key(space_id: u64, obj_id: u64) -> usize {
        let mut x = space_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ obj_id.rotate_left(17);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x as usize
    }

    pub fn insert(&mut self, space_id: u64, obj_id: u64, name: u32, entry_index: u32) {
        if (self.live + self.tombstones + 1) * 4 >= self.slots.len() * 3 {
            let new_cap = if self.live * 2 >= self.slots.len() {
                self.slots.len() * 2
            } else {
                self.slots.len()
            };
            self.rehash(new_cap);
        }
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(space_id, obj_id) & mask;
        let mut first_tombstone = None;

        for _ in 0..self.slots.len() {
            match self.slots[idx] {
                HashSlot::Empty => {
                    let dst = first_tombstone.unwrap_or(idx);
                    if first_tombstone.is_some() {
                        self.tombstones -= 1;
                    }
                    self.slots[dst] = HashSlot::Occupied { space_id, obj_id, name, entry_index };
                    self.live += 1;
                    return;
                }
                HashSlot::Tombstone => {
                    if first_tombstone.is_none() {
                        first_tombstone = Some(idx);
                    }
                }
                HashSlot::Occupied { space_id: s, obj_id: o, .. } if s == space_id && o == obj_id => {
                    self.slots[idx] = HashSlot::Occupied { space_id, obj_id, name, entry_index };
                    return;
                }
                HashSlot::Occupied { .. } => {}
            }
            idx = (idx + 1) & mask;
        }
    }

    pub fn lookup(&self, space_id: u64, obj_id: u64) -> Option<(u32, u32)> {
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(space_id, obj_id) & mask;
        for _ in 0..self.slots.len() {
            match self.slots[idx] {
                HashSlot::Empty => return None,
                HashSlot::Tombstone => {}
                HashSlot::Occupied { space_id: s, obj_id: o, name, entry_index }
                    if s == space_id && o == obj_id => return Some((name, entry_index)),
                HashSlot::Occupied { .. } => {}
            }
            idx = (idx + 1) & mask;
        }
        None
    }

    pub fn delete(&mut self, space_id: u64, obj_id: u64) -> bool {
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(space_id, obj_id) & mask;
        for _ in 0..self.slots.len() {
            match self.slots[idx] {
                HashSlot::Empty => return false,
                HashSlot::Tombstone => {}
                HashSlot::Occupied { space_id: s, obj_id: o, .. } if s == space_id && o == obj_id => {
                    self.slots[idx] = HashSlot::Tombstone;
                    self.live -= 1;
                    self.tombstones += 1;
                    return true;
                }
                HashSlot::Occupied { .. } => {}
            }
            idx = (idx + 1) & mask;
        }
        false
    }

    pub fn rehash(&mut self, new_cap: usize) {
        let size = new_cap.max(8).next_power_of_two();
        let old = core::mem::replace(&mut self.slots, vec![HashSlot::Empty; size]);
        self.live = 0;
        self.tombstones = 0;
        for slot in old {
            if let HashSlot::Occupied { space_id, obj_id, name, entry_index } = slot {
                self.insert(space_id, obj_id, name, entry_index);
            }
        }
    }
}

// 2. Kmsg Descriptor Validation (`osfmk/ipc/ipc_kmsg.h`, `osfmk/mach/message.h`)
pub const MACH_MSG_TYPE_MOVE_RECEIVE: u8 = 16;
pub const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
pub const MACH_MSG_TYPE_MOVE_SEND_ONCE: u8 = 18;
pub const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub const MACH_MSG_TYPE_MAKE_SEND: u8 = 20;
pub const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;

pub const MACH_MSG_TYPE_PORT_RECEIVE: u8 = MACH_MSG_TYPE_MOVE_RECEIVE;
pub const MACH_MSG_TYPE_PORT_SEND: u8 = MACH_MSG_TYPE_MOVE_SEND;
pub const MACH_MSG_TYPE_PORT_SEND_ONCE: u8 = MACH_MSG_TYPE_MOVE_SEND_ONCE;

pub const KMSG_MAX_DESCRIPTORS: usize = 1024;
pub const KMSG_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Translates a `copyin` port disposition to its in-kernel message disposition.
pub const fn ipc_kmsg_copyin_type(disp: u8) -> Option<u8> {
    match disp {
        MACH_MSG_TYPE_MOVE_RECEIVE => Some(MACH_MSG_TYPE_PORT_RECEIVE),
        MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MOVE_SEND => {
            Some(MACH_MSG_TYPE_PORT_SEND)
        }
        MACH_MSG_TYPE_MAKE_SEND_ONCE | MACH_MSG_TYPE_MOVE_SEND_ONCE => {
            Some(MACH_MSG_TYPE_PORT_SEND_ONCE)
        }
        _ => None,
    }
}

pub const fn validate_kmsg_budget(desc_count: usize, total_bytes: usize) -> bool {
    desc_count <= KMSG_MAX_DESCRIPTORS && total_bytes <= KMSG_MAX_BODY_BYTES
}

// 3. Mach Notifications (`osfmk/mach/notify.h`, `osfmk/ipc/ipc_notify.h`)
pub const MACH_NOTIFY_FIRST: u32 = 64; // 0100 octal
pub const MACH_NOTIFY_PORT_DELETED: u32 = MACH_NOTIFY_FIRST + 1;
pub const MACH_NOTIFY_SEND_POSSIBLE: u32 = MACH_NOTIFY_FIRST + 2;
pub const MACH_NOTIFY_PORT_DESTROYED: u32 = MACH_NOTIFY_FIRST + 5;
pub const MACH_NOTIFY_NO_SENDERS: u32 = MACH_NOTIFY_FIRST + 6;
pub const MACH_NOTIFY_SEND_ONCE: u32 = MACH_NOTIFY_FIRST + 7;
pub const MACH_NOTIFY_DEAD_NAME: u32 = MACH_NOTIFY_FIRST + 8;
pub const MACH_NOTIFY_LAST: u32 = MACH_NOTIFY_FIRST + 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachNotifyWire {
    pub msgh_id: u32,
    pub not_port: u32,
    pub not_count_or_mscount: u32,
}

impl MachNotifyWire {
    pub const WIRE_LEN: usize = 12;

    pub const fn no_senders(port: u32, mscount: u32) -> Self {
        Self { msgh_id: MACH_NOTIFY_NO_SENDERS, not_port: port, not_count_or_mscount: mscount }
    }

    pub const fn dead_name(port: u32) -> Self {
        Self { msgh_id: MACH_NOTIFY_DEAD_NAME, not_port: port, not_count_or_mscount: 0 }
    }

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0..4].copy_from_slice(&self.msgh_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.not_port.to_le_bytes());
        buf[8..12].copy_from_slice(&self.not_count_or_mscount.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::WIRE_LEN {
            return None;
        }
        let msgh_id = u32::from_le_bytes(buf[0..4].try_into().ok()?);
        if msgh_id < MACH_NOTIFY_FIRST || msgh_id > MACH_NOTIFY_LAST {
            return None;
        }
        Some(Self {
            msgh_id,
            not_port: u32::from_le_bytes(buf[4..8].try_into().ok()?),
            not_count_or_mscount: u32::from_le_bytes(buf[8..12].try_into().ok()?),
        })
    }
}

// 4. Port-Set Membership & Fan-In (`osfmk/ipc/ipc_pset.h`)
#[derive(Debug, Default)]
pub struct IpcPortSetModel {
    pub pset_id: u32,
    members: BTreeSet<u32>,
    messages: VecDeque<(u32, u64)>, // (source_port, msg_id)
}

impl IpcPortSetModel {
    pub fn new(pset_id: u32) -> Self {
        Self { pset_id, members: BTreeSet::new(), messages: VecDeque::new() }
    }

    pub fn add_member(&mut self, port_id: u32) -> bool {
        self.members.insert(port_id)
    }

    pub fn detach_member(&mut self, port_id: u32) -> bool {
        let removed = self.members.remove(&port_id);
        if removed {
            self.messages.retain(|&(src, _)| src != port_id);
        }
        removed
    }

    pub fn member_count(&self) -> usize { self.members.len() }

    pub fn post_from_member(&mut self, port_id: u32, msg_id: u64) -> bool {
        if !self.members.contains(&port_id) {
            return false;
        }
        self.messages.push_back((port_id, msg_id));
        true
    }

    pub fn receive_next(&mut self) -> Option<(u32, u64)> {
        self.messages.pop_front()
    }
}

// 5. IPC Space & Right State Machine (`osfmk/ipc/ipc_space.h`, `osfmk/ipc/ipc_right.h`)
pub const IS_FLAGS_BITS: u32 = 6;
pub const MACH_PORT_RIGHT_SEND: u32 = 0;
pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
pub const MACH_PORT_RIGHT_SEND_ONCE: u32 = 2;
pub const MACH_PORT_RIGHT_PORT_SET: u32 = 3;
pub const MACH_PORT_RIGHT_DEAD_NAME: u32 = 4;

pub const MACH_PORT_UREFS_MAX: u16 = u16::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RightEntry {
    pub right_type: u32,
    pub urefs: u16,
    pub dead_name_requested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RightDeltaError {
    InvalidRight,
    UrefsOverflow,
    UrefsUnderflow,
    SpaceInactive,
}

#[derive(Debug)]
pub struct IpcSpaceRightsModel {
    pub is_active: bool,
    pub is_growing: bool,
    entries: BTreeMap<u32, RightEntry>,
    pub notifications: Vec<MachNotifyWire>,
}

impl Default for IpcSpaceRightsModel {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcSpaceRightsModel {
    pub fn new() -> Self {
        Self { is_active: true, is_growing: false, entries: BTreeMap::new(), notifications: Vec::new() }
    }

    pub fn insert_right(&mut self, name: u32, right_type: u32, urefs: u16) -> Result<(), RightDeltaError> {
        if !self.is_active {
            return Err(RightDeltaError::SpaceInactive);
        }
        self.entries.insert(name, RightEntry { right_type, urefs, dead_name_requested: false });
        Ok(())
    }

    pub fn request_dead_name(&mut self, name: u32) -> bool {
        let Some(e) = self.entries.get_mut(&name) else { return false; };
        e.dead_name_requested = true;
        true
    }

    pub fn right(&self, name: u32) -> Option<&RightEntry> {
        self.entries.get(&name)
    }

    /// Applies a signed urefs delta with overflow/underflow checks.
    pub fn delta_urefs(&mut self, name: u32, right_type: u32, delta: i32) -> Result<u16, RightDeltaError> {
        if !self.is_active {
            return Err(RightDeltaError::SpaceInactive);
        }
        let Some(e) = self.entries.get_mut(&name) else { return Err(RightDeltaError::InvalidRight); };
        if e.right_type != right_type {
            return Err(RightDeltaError::InvalidRight);
        }
        let next = (e.urefs as i32) + delta;
        if next < 0 {
            return Err(RightDeltaError::UrefsUnderflow);
        }
        if next > (MACH_PORT_UREFS_MAX as i32) {
            return Err(RightDeltaError::UrefsOverflow);
        }
        e.urefs = next as u16;
        if e.urefs == 0 && e.right_type != MACH_PORT_RIGHT_RECEIVE {
            self.entries.remove(&name);
            return Ok(0);
        }
        Ok(e.urefs)
    }

    /// Converts a Send right to `DEAD_NAME` when the underlying Receive right dies,
    /// firing `MACH_NOTIFY_DEAD_NAME` if requested.
    pub fn destroy_receive_target(&mut self, name: u32) -> bool {
        let Some(e) = self.entries.get_mut(&name) else { return false; };
        if e.right_type != MACH_PORT_RIGHT_SEND && e.right_type != MACH_PORT_RIGHT_SEND_ONCE {
            return false;
        }
        e.right_type = MACH_PORT_RIGHT_DEAD_NAME;
        if e.dead_name_requested {
            self.notifications.push(MachNotifyWire::dead_name(name));
            e.dead_name_requested = false;
        }
        true
    }
}
