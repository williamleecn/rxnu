#![forbid(unsafe_code)]

//! Stage M166 (`v32.1.0`, Phase XXXIV) — Darwin Mach Port Lifecycle Asynchronous
//! Notifications (`MIG 3206 mach_port_request_notification`: `MACH_NOTIFY_PORT_DESTROYED = 69`,
//! `MACH_NOTIFY_NO_SENDERS = 70`, `MACH_NOTIFY_DEAD_NAME = 72`), Receive-Queue `mpl_qlimit`
//! Backpressure Engine (`/dev/machnotify`, `sysctl [1, 247]` `kern.mach_port_notify_summary`),
//! and Fixed-Size Little-Endian `ioctl` Wire Codecs (`32B` & `24B`).

/// VFS character device path for Darwin Mach Port Lifecycle Notifications (`/dev/machnotify`).
pub const DEV_MACHNOTIFY_PATH: &str = "/dev/machnotify";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_port_notify_summary` (`[1, 247]`).
pub const KERN_MACH_PORT_NOTIFY_SUMMARY_OID: i32 = 247;

/// Alias for `KERN_MACH_PORT_NOTIFY_SUMMARY_OID` (`247`).
pub const CTL_KERN_MACH_PORT_NOTIFY_SUMMARY: i32 = KERN_MACH_PORT_NOTIFY_SUMMARY_OID;

/// Canonical sysctl name for `sysctl [1, 247]` (`kern.mach_port_notify_summary`).
pub const KERN_MACH_PORT_NOTIFY_SUMMARY_NAME: &str = "kern.mach_port_notify_summary";

/// Darwin Mach MIG routine ID for `mach_port_request_notification` (`3206`).
pub const MIG_REQUEST_NOTIFICATION_ID: u32 = 3206;

/// Base Darwin Mach notification message ID (`MACH_NOTIFY_FIRST = 64`).
pub const MACH_NOTIFY_FIRST: u32 = 64;

/// Mach notification message ID sent when a port name is deleted (`65`).
pub const MACH_NOTIFY_PORT_DELETED: u32 = 65;

/// Mach notification message ID sent when a forced message is accepted (`66`).
pub const MACH_NOTIFY_MSG_ACCEPTED: u32 = 66;

/// Mach notification message ID transferring a destroyed receive right to its backup port (`69`).
pub const MACH_NOTIFY_PORT_DESTROYED: u32 = 69;

/// Mach notification message ID delivered when extant send rights reach zero (`70`).
pub const MACH_NOTIFY_NO_SENDERS: u32 = 70;

/// Mach notification message ID delivered when a send-once right dies unused (`71`).
pub const MACH_NOTIFY_SEND_ONCE: u32 = 71;

/// Mach notification message ID delivered when an observed right becomes a dead name (`72`).
pub const MACH_NOTIFY_DEAD_NAME: u32 = 72;

/// Minimum Mach receive-queue message limit (`MACH_PORT_QLIMIT_MIN = 0`).
pub const MACH_PORT_QLIMIT_MIN: u32 = 0;

/// Default Mach receive-queue message limit (`MACH_PORT_QLIMIT_DEFAULT = 5`).
pub const MACH_PORT_QLIMIT_DEFAULT: u32 = 5;

/// Large Mach receive-queue message limit preset (`MACH_PORT_QLIMIT_LARGE = 1024`).
pub const MACH_PORT_QLIMIT_LARGE: u32 = 1024;

/// Hard ceiling for Mach receive-queue message limit (`MACH_PORT_QLIMIT_MAX = 16384`).
pub const MACH_PORT_QLIMIT_MAX: u32 = 16384;

/// Maximum concurrent managed Mach ports tracked by `MachPortNotifySubsystem` (`64`).
pub const MNOTIFY_MAX_PORTS: usize = 64;

/// Minimum allocated Mach port name managed by `/dev/machnotify` (`0xA101`).
pub const MNOTIFY_PORT_BASE: u32 = 0xA101;

/// Fixed wire payload byte length (`32` bytes) for `MNOTIFY_IOC_REQUEST`.
pub const MACH_NOTIFY_REG_WIRE_LEN: usize = 32;

/// Fixed wire payload byte length (`24` bytes) for `MNOTIFY_IOC_QUEUE_OP`.
pub const MACH_PORT_QLIMIT_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOWR('M', 1, MachNotifyRegWire)` (`32` bytes): port lifecycle & `MIG 3206`
/// asynchronous notification registration / firing operations.
pub const MNOTIFY_IOC_REQUEST: u64 = 0xC020_4D01;

/// Darwin `ioctl` `_IOWR('M', 2, MachPortQlimitWire)` (`24` bytes): `mpl_qlimit` configuration,
/// user message enqueue with `EAGAIN` backpressure, and owner receive-queue dequeue.
pub const MNOTIFY_IOC_QUEUE_OP: u64 = 0xC018_4D02;

/// `MachNotifyRegWire::op` selector to allocate a managed Mach receive port (`>= 0xA101`).
pub const MNOTIFY_OP_ALLOC_PORT: u32 = 1;

/// `MachNotifyRegWire::op` selector to execute `MIG 3206` `mach_port_request_notification`.
pub const MNOTIFY_OP_REQ_NOTIFICATION: u32 = 2;

/// `MachNotifyRegWire::op` selector to drop one send right and evaluate `NO_SENDERS` (`70`).
pub const MNOTIFY_OP_DROP_SEND_RIGHT: u32 = 3;

/// `MachNotifyRegWire::op` selector to destroy a receive right (`PORT_DESTROYED` / `DEAD_NAME`).
pub const MNOTIFY_OP_DESTROY_RECEIVE: u32 = 4;

/// `MachPortQlimitWire::op` selector to update `mpl_qlimit` (`0..=16384`, owner-only).
pub const MQUEUE_OP_SET_QLIMIT: u32 = 1;

/// `MachPortQlimitWire::op` selector to enqueue a user message subject to `mpl_qlimit` backpressure.
pub const MQUEUE_OP_ENQUEUE_USER_MSG: u32 = 2;

/// `MachPortQlimitWire::op` selector to dequeue one message from the receive queue (owner-only).
pub const MQUEUE_OP_DEQUEUE_MSG: u32 = 3;

/// 32-byte little-endian wire payload for `MNOTIFY_IOC_REQUEST` (`0xC020_4D01`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `port_name: u32`
/// - `[8..12]`  `notify_port: u32`
/// - `[12..16]` `notify_msgid: u32`
/// - `[16..20]` `sync_or_srights: u32`
/// - `[20..24]` `out_mscount: u32`
/// - `[24..28]` `out_delivered_msgid: u32`
/// - `[28..32]` `out_srights_rem: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachNotifyRegWire {
    pub op: u32,
    pub port_name: u32,
    pub notify_port: u32,
    pub notify_msgid: u32,
    pub sync_or_srights: u32,
    pub out_mscount: u32,
    pub out_delivered_msgid: u32,
    pub out_srights_rem: u32,
}

impl MachNotifyRegWire {
    pub const SIZE: usize = MACH_NOTIFY_REG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            port_name: 0,
            notify_port: 0,
            notify_msgid: 0,
            sync_or_srights: 0,
            out_mscount: 0,
            out_delivered_msgid: 0,
            out_srights_rem: 0,
        }
    }

    #[inline]
    pub const fn new_alloc_port(initial_srights: u32) -> Self {
        Self {
            op: MNOTIFY_OP_ALLOC_PORT,
            port_name: 0,
            notify_port: 0,
            notify_msgid: 0,
            sync_or_srights: initial_srights,
            out_mscount: 0,
            out_delivered_msgid: 0,
            out_srights_rem: 0,
        }
    }

    #[inline]
    pub const fn new_req_notification(
        port_name: u32,
        notify_port: u32,
        notify_msgid: u32,
        sync: u32,
    ) -> Self {
        Self {
            op: MNOTIFY_OP_REQ_NOTIFICATION,
            port_name,
            notify_port,
            notify_msgid,
            sync_or_srights: sync,
            out_mscount: 0,
            out_delivered_msgid: 0,
            out_srights_rem: 0,
        }
    }

    #[inline]
    pub const fn new_drop_send_right(port_name: u32) -> Self {
        Self {
            op: MNOTIFY_OP_DROP_SEND_RIGHT,
            port_name,
            notify_port: 0,
            notify_msgid: 0,
            sync_or_srights: 0,
            out_mscount: 0,
            out_delivered_msgid: 0,
            out_srights_rem: 0,
        }
    }

    #[inline]
    pub const fn new_destroy_receive(port_name: u32) -> Self {
        Self {
            op: MNOTIFY_OP_DESTROY_RECEIVE,
            port_name,
            notify_port: 0,
            notify_msgid: 0,
            sync_or_srights: 0,
            out_mscount: 0,
            out_delivered_msgid: 0,
            out_srights_rem: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_NOTIFY_REG_WIRE_LEN] {
        let mut out = [0u8; MACH_NOTIFY_REG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.port_name.to_le_bytes());
        out[8..12].copy_from_slice(&self.notify_port.to_le_bytes());
        out[12..16].copy_from_slice(&self.notify_msgid.to_le_bytes());
        out[16..20].copy_from_slice(&self.sync_or_srights.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_mscount.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_delivered_msgid.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_srights_rem.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_NOTIFY_REG_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            port_name: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            notify_port: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            notify_msgid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            sync_or_srights: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_mscount: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_delivered_msgid: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_srights_rem: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 24-byte little-endian wire payload for `MNOTIFY_IOC_QUEUE_OP` (`0xC018_4D02`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `port_name: u32`
/// - `[8..12]`  `qlimit_in: u32`
/// - `[12..16]` `out_qlimit: u32`
/// - `[16..20]` `out_queued_msgs: u32`
/// - `[20..24]` `out_backpressures: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortQlimitWire {
    pub op: u32,
    pub port_name: u32,
    pub qlimit_in: u32,
    pub out_qlimit: u32,
    pub out_queued_msgs: u32,
    pub out_backpressures: u32,
}

impl MachPortQlimitWire {
    pub const SIZE: usize = MACH_PORT_QLIMIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            port_name: 0,
            qlimit_in: 0,
            out_qlimit: 0,
            out_queued_msgs: 0,
            out_backpressures: 0,
        }
    }

    #[inline]
    pub const fn new_set_qlimit(port_name: u32, qlimit_in: u32) -> Self {
        Self {
            op: MQUEUE_OP_SET_QLIMIT,
            port_name,
            qlimit_in,
            out_qlimit: 0,
            out_queued_msgs: 0,
            out_backpressures: 0,
        }
    }

    #[inline]
    pub const fn new_enqueue_msg(port_name: u32) -> Self {
        Self {
            op: MQUEUE_OP_ENQUEUE_USER_MSG,
            port_name,
            qlimit_in: 0,
            out_qlimit: 0,
            out_queued_msgs: 0,
            out_backpressures: 0,
        }
    }

    #[inline]
    pub const fn new_dequeue_msg(port_name: u32) -> Self {
        Self {
            op: MQUEUE_OP_DEQUEUE_MSG,
            port_name,
            qlimit_in: 0,
            out_qlimit: 0,
            out_queued_msgs: 0,
            out_backpressures: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PORT_QLIMIT_WIRE_LEN] {
        let mut out = [0u8; MACH_PORT_QLIMIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.port_name.to_le_bytes());
        out[8..12].copy_from_slice(&self.qlimit_in.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_qlimit.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_queued_msgs.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_backpressures.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PORT_QLIMIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            port_name: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            qlimit_in: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_qlimit: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_queued_msgs: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_backpressures: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
