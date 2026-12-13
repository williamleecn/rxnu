#![forbid(unsafe_code)]

//! Stage M171 (`v33.1.0`, Phase XXXV) — Darwin Mach `IKOT_PORT_SET` (`3`) Starvation-Free
//! Round-Robin Multiplexer (`MIG 3201..3203`: `mach_port_insert_member`,
//! `mach_port_extract_member`, `mach_port_move_member`) & `MACH_RCV_SYNC_WAIT` (`0x0000_4000`)
//! Turnstile Receive-Side QoS Inheritance Handoff Engine (`/dev/machportset`, `sysctl [1, 252]`
//! `kern.mach_port_set_summary`), Constants, and Fixed-Size `32B` Little-Endian `ioctl` Codecs.

/// VFS character device path for Darwin Mach `IKOT_PORT_SET` multiplexer (`/dev/machportset`).
pub const DEV_MACHPORTSET_PATH: &str = "/dev/machportset";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_port_set_summary` (`[1, 252]`).
pub const KERN_MACH_PORT_SET_SUMMARY_OID: i32 = 252;

/// Alias for `KERN_MACH_PORT_SET_SUMMARY_OID` (`252`).
pub const CTL_KERN_MACH_PORT_SET_SUMMARY: i32 = KERN_MACH_PORT_SET_SUMMARY_OID;

/// Canonical sysctl name for `sysctl [1, 252]` (`kern.mach_port_set_summary`).
pub const KERN_MACH_PORT_SET_SUMMARY_NAME: &str = "kern.mach_port_set_summary";

/// Alias for `KERN_MACH_PORT_SET_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_PORT_SET_SUMMARY_NAME: &str = KERN_MACH_PORT_SET_SUMMARY_NAME;

/// Darwin XNU `ipc_kobject_type_t` kernel object discriminator for a Mach port set (`3`).
pub const IKOT_PORT_SET: u32 = 3;

/// Darwin Mach MIG routine ID for `mach_port_insert_member` (`3201`).
pub const MIG_PORT_INSERT_MEMBER_ID: u32 = 3201;

/// Darwin Mach MIG routine ID for `mach_port_extract_member` (`3202`).
pub const MIG_PORT_EXTRACT_MEMBER_ID: u32 = 3202;

/// Darwin Mach MIG routine ID for `mach_port_move_member` (`3203`).
pub const MIG_PORT_MOVE_MEMBER_ID: u32 = 3203;

/// `mach_msg` option flag arming synchronous Turnstile receive-wait QoS inheritance (`0x0000_4000`).
pub const MACH_RCV_SYNC_WAIT: u32 = 0x0000_4000;

/// `mach_msg` option flag for synchronous receive-queue peek (`0x0000_8000`).
pub const MACH_RCV_SYNC_PEEK: u32 = 0x0000_8000;

/// Maximum concurrent `IKOT_PORT_SET` objects managed by `MachPortSetSubsystem` (`32`).
pub const MPSET_MAX_SETS: usize = 32;

/// Maximum member receive ports attached to a single `IKOT_PORT_SET` (`32`).
pub const MPSET_MAX_MEMBERS: usize = 32;

/// Maximum queued message tags per member-capable Mach receive port (`32`).
pub const MPSET_PORT_QUEUE_CAP: usize = 32;

/// Upper bound on total member-capable Mach receive ports across all tasks (`1024`).
pub const MPSET_MAX_PORTS: usize = 1024;

/// Minimum allocated Mach port-set name managed by `/dev/machportset` (`0xB101`).
pub const MPSET_NAME_BASE: u32 = 0xB101;

/// Minimum allocated member-capable Mach receive port name managed by `/dev/machportset` (`0xC101`).
pub const MPSET_PORT_BASE: u32 = 0xC101;

/// Null Mach port / port-set sentinel (`MACH_PORT_NULL = 0`).
pub const MPSET_PORT_NULL: u32 = 0;

/// Minimum valid Turnstile thread QoS priority accepted by `MACH_RCV_SYNC_WAIT` (`1`).
pub const MPSET_QOS_MIN: u32 = 1;

/// Maximum valid Turnstile thread QoS priority accepted by `MACH_RCV_SYNC_WAIT` (`63`).
pub const MPSET_QOS_MAX: u32 = 63;

/// Fixed wire payload byte length (`32` bytes) for `MPSET_IOC_MEMBER_OP`.
pub const MACH_PSET_MEMBER_WIRE_LEN: usize = 32;

/// Fixed wire payload byte length (`32` bytes) for `MPSET_IOC_MUX_SYNC_RCV`.
pub const MACH_PSET_MUX_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('S', 1, MachPortSetMemberWire)` (`32` bytes): port-set / port allocation,
/// `MIG 3202..3203` member move & extraction, and per-port message tag enqueue.
pub const MPSET_IOC_MEMBER_OP: u64 = 0xC020_5301;

/// Darwin `ioctl` `_IOWR('S', 2, MachPortSetMuxRcvWire)` (`32` bytes): starvation-free round-robin
/// port-set dequeue and `MACH_RCV_SYNC_WAIT` Turnstile QoS boost & completion handoff.
pub const MPSET_IOC_MUX_SYNC_RCV: u64 = 0xC020_5302;

/// `MachPortSetMemberWire::op` selector to allocate a new `IKOT_PORT_SET` (`>= 0xB101`).
pub const MPSET_OP_ALLOC_SET: u32 = 1;

/// `MachPortSetMemberWire::op` selector to allocate a member-capable receive port (`>= 0xC101`).
pub const MPSET_OP_ALLOC_PORT: u32 = 2;

/// `MachPortSetMemberWire::op` selector for `MIG 3203` `mach_port_move_member` (`pset_name == 0` detaches).
pub const MPSET_OP_MOVE_MEMBER: u32 = 3;

/// `MachPortSetMemberWire::op` selector for `MIG 3202` `mach_port_extract_member`.
pub const MPSET_OP_EXTRACT_MEMBER: u32 = 4;

/// `MachPortSetMemberWire::op` selector to enqueue a non-zero `msg_tag` onto `port_name`.
pub const MPSET_OP_ENQUEUE_MSG: u32 = 5;

/// `MachPortSetMuxRcvWire::op` selector to pop one message in starvation-free round-robin order.
pub const MPSET_MUX_OP_DEQUEUE_RR: u32 = 1;

/// `MachPortSetMuxRcvWire::op` selector to arm `MACH_RCV_SYNC_WAIT` Turnstile QoS boost (`1..=63`).
pub const MPSET_MUX_OP_ARM_SYNC_WAIT: u32 = 2;

/// `MachPortSetMuxRcvWire::op` selector to complete `MACH_RCV_SYNC_WAIT` handoff & restore sender QoS.
pub const MPSET_MUX_OP_COMPLETE_SYNC_WAIT: u32 = 3;

/// 32-byte little-endian wire payload for `MPSET_IOC_MEMBER_OP` (`0xC020_5301`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `pset_name: u32`
/// - `[8..12]`  `port_name: u32`
/// - `[12..16]` `msg_tag: u32`
/// - `[16..20]` `out_member_count: u32`
/// - `[20..24]` `out_port_queued: u32`
/// - `[24..28]` `out_total_queued: u32`
/// - `[28..32]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortSetMemberWire {
    pub op: u32,
    pub pset_name: u32,
    pub port_name: u32,
    pub msg_tag: u32,
    pub out_member_count: u32,
    pub out_port_queued: u32,
    pub out_total_queued: u32,
    pub reserved: u32,
}

impl MachPortSetMemberWire {
    pub const SIZE: usize = MACH_PSET_MEMBER_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            pset_name: 0,
            port_name: 0,
            msg_tag: 0,
            out_member_count: 0,
            out_port_queued: 0,
            out_total_queued: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_alloc_set() -> Self {
        Self {
            op: MPSET_OP_ALLOC_SET,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_alloc_port() -> Self {
        Self {
            op: MPSET_OP_ALLOC_PORT,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_move_member(pset_name: u32, port_name: u32) -> Self {
        Self {
            op: MPSET_OP_MOVE_MEMBER,
            pset_name,
            port_name,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_extract_member(pset_name: u32, port_name: u32) -> Self {
        Self {
            op: MPSET_OP_EXTRACT_MEMBER,
            pset_name,
            port_name,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_enqueue_msg(port_name: u32, msg_tag: u32) -> Self {
        Self {
            op: MPSET_OP_ENQUEUE_MSG,
            port_name,
            msg_tag,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PSET_MEMBER_WIRE_LEN] {
        let mut out = [0u8; MACH_PSET_MEMBER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.pset_name.to_le_bytes());
        out[8..12].copy_from_slice(&self.port_name.to_le_bytes());
        out[12..16].copy_from_slice(&self.msg_tag.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_member_count.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_port_queued.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_total_queued.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PSET_MEMBER_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pset_name: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            port_name: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            msg_tag: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_member_count: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_port_queued: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_total_queued: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            reserved: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 32-byte little-endian wire payload for `MPSET_IOC_MUX_SYNC_RCV` (`0xC020_5302`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `pset_or_port: u32`
/// - `[8..12]`  `receiver_qos: u32`
/// - `[12..16]` `sender_qos: u32`
/// - `[16..20]` `out_selected_port: u32`
/// - `[20..24]` `out_msg_tag: u32`
/// - `[24..28]` `out_boosted_qos: u32`
/// - `[28..32]` `out_restored_qos: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortSetMuxRcvWire {
    pub op: u32,
    pub pset_or_port: u32,
    pub receiver_qos: u32,
    pub sender_qos: u32,
    pub out_selected_port: u32,
    pub out_msg_tag: u32,
    pub out_boosted_qos: u32,
    pub out_restored_qos: u32,
}

impl MachPortSetMuxRcvWire {
    pub const SIZE: usize = MACH_PSET_MUX_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            pset_or_port: 0,
            receiver_qos: 0,
            sender_qos: 0,
            out_selected_port: 0,
            out_msg_tag: 0,
            out_boosted_qos: 0,
            out_restored_qos: 0,
        }
    }

    #[inline]
    pub const fn new_dequeue_rr(pset_name: u32) -> Self {
        Self {
            op: MPSET_MUX_OP_DEQUEUE_RR,
            pset_or_port: pset_name,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_arm_sync_wait(port_name: u32, receiver_qos: u32, sender_qos: u32) -> Self {
        Self {
            op: MPSET_MUX_OP_ARM_SYNC_WAIT,
            pset_or_port: port_name,
            receiver_qos,
            sender_qos,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_complete_sync_wait(port_name: u32) -> Self {
        Self {
            op: MPSET_MUX_OP_COMPLETE_SYNC_WAIT,
            pset_or_port: port_name,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PSET_MUX_WIRE_LEN] {
        let mut out = [0u8; MACH_PSET_MUX_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.pset_or_port.to_le_bytes());
        out[8..12].copy_from_slice(&self.receiver_qos.to_le_bytes());
        out[12..16].copy_from_slice(&self.sender_qos.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_selected_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_msg_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_boosted_qos.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_restored_qos.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PSET_MUX_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pset_or_port: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            receiver_qos: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            sender_qos: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_selected_port: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_msg_tag: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_boosted_qos: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_restored_qos: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
