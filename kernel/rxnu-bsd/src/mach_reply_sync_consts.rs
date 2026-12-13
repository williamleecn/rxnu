#![forbid(unsafe_code)]

//! Stage M156 (`v30.1.0`, Phase XXXII) — Darwin Mach Strict Reply-Port Defense
//! (`IKOT_SPECIAL_REPLY`, `MPG_FLAGS_STRICT_REPLY` Single-Use Context Guard `EXC_GUARD`),
//! XPC `MACH_SEND_SYNC_OVERRIDE` Turnstile QoS Priority Inheritance (`/dev/machreply`),
//! and Fixed-Size 24-Byte Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for Darwin Mach Strict Reply-Port & Sync QoS Override (`/dev/machreply`).
pub const DEV_MACHREPLY_PATH: &str = "/dev/machreply";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_reply_sync_summary` (`[1, 237]`).
pub const KERN_MACH_REPLY_SYNC_SUMMARY_OID: i32 = 237;

/// Alias for `KERN_MACH_REPLY_SYNC_SUMMARY_OID` (`237`).
pub const CTL_KERN_MACH_REPLY_SYNC_SUMMARY: i32 = KERN_MACH_REPLY_SYNC_SUMMARY_OID;

/// Darwin Mach IPC kernel object type for thread-bound special reply ports (`IKOT_SPECIAL_REPLY = 37`).
pub const IKOT_SPECIAL_REPLY: u32 = 37;

/// Darwin Mach port guard flag enforcing strict single-use reply context redemption (`0x0002`).
pub const MPG_FLAGS_STRICT_REPLY: u16 = 0x0002;

/// Darwin `mach_msg` option flag requesting synchronous XPC Turnstile QoS override (`0x0010_0000`).
pub const MACH_SEND_SYNC_OVERRIDE: u32 = 0x0010_0000;

/// Darwin `EXC_GUARD` guard exception flavor for Mach port strict-reply violations (`1`).
pub const EXC_GUARD_TYPE_MACH_PORT: u32 = 1;

/// Raw Darwin QoS class value for `QOS_CLASS_DEFAULT` (`21`).
pub const QOS_CLASS_DEFAULT_RAW: u8 = 21;

/// Raw Darwin QoS class value for `QOS_CLASS_USER_INTERACTIVE` (`33`).
pub const QOS_CLASS_USER_INTERACTIVE_RAW: u8 = 33;

/// Maximum concurrent active `IKOT_SPECIAL_REPLY` slots tracked by `MachReplySyncSubsystem` (`64`).
pub const SPECIAL_REPLY_MAX_SLOTS: usize = 64;

/// Minimum allocated Mach port name for `IKOT_SPECIAL_REPLY` strict reply ports (`0x7101`).
pub const SPECIAL_REPLY_PORT_BASE: u32 = 0x7101;

/// Fixed wire payload byte lengths (`24` bytes) for `/dev/machreply` Darwin `ioctl` commands.
pub const MACH_SPECIAL_REPLY_WIRE_LEN: usize = 24;
pub const MACH_REPLY_REDEEM_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOWR('R', 1, MachSpecialReplyWire)` (`24` bytes): allocates a single-use
/// `IKOT_SPECIAL_REPLY` strict-guarded reply port and computes Turnstile QoS priority inheritance.
pub const MREPLY_IOC_ALLOC_SPECIAL: u64 = 0xC018_5201;

/// Darwin `ioctl` `_IOWR('R', 2, MachReplyRedeemWire)` (`24` bytes): redeems a single-use
/// strict-guarded `IKOT_SPECIAL_REPLY` port, invalidating and raising `EPERM` (`EXC_GUARD`) on mismatch.
pub const MREPLY_IOC_REDEEM_REPLY: u64 = 0xC018_5202;

/// 24-byte wire payload for `MREPLY_IOC_ALLOC_SPECIAL` (`0xC018_5201`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachSpecialReplyWire {
    pub thread_id: u32,
    pub client_qos: u8,
    pub server_qos: u8,
    pub flags: u16,
    pub guard_context: u64,
    pub out_reply_port: u32,
    pub out_boosted_qos: u32,
}

impl MachSpecialReplyWire {
    pub const SIZE: usize = MACH_SPECIAL_REPLY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            thread_id: 0,
            client_qos: 0,
            server_qos: 0,
            flags: 0,
            guard_context: 0,
            out_reply_port: 0,
            out_boosted_qos: 0,
        }
    }

    #[inline]
    pub const fn new(
        thread_id: u32,
        client_qos: u8,
        server_qos: u8,
        flags: u16,
        guard_context: u64,
    ) -> Self {
        Self {
            thread_id,
            client_qos,
            server_qos,
            flags,
            guard_context,
            out_reply_port: 0,
            out_boosted_qos: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_SPECIAL_REPLY_WIRE_LEN] {
        let mut out = [0u8; MACH_SPECIAL_REPLY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.thread_id.to_le_bytes());
        out[4] = self.client_qos;
        out[5] = self.server_qos;
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.guard_context.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_reply_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_boosted_qos.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_SPECIAL_REPLY_WIRE_LEN {
            return None;
        }
        Some(Self {
            thread_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            client_qos: raw[4],
            server_qos: raw[5],
            flags: u16::from_le_bytes([raw[6], raw[7]]),
            guard_context: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_reply_port: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_boosted_qos: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 24-byte wire payload for `MREPLY_IOC_REDEEM_REPLY` (`0xC018_5202`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachReplyRedeemWire {
    pub reply_port: u32,
    pub sender_pid: u32,
    pub out_restored_qos: u32,
    pub pad: u32,
    pub supplied_context: u64,
}

impl MachReplyRedeemWire {
    pub const SIZE: usize = MACH_REPLY_REDEEM_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            reply_port: 0,
            sender_pid: 0,
            out_restored_qos: 0,
            pad: 0,
            supplied_context: 0,
        }
    }

    #[inline]
    pub const fn new(reply_port: u32, sender_pid: u32, supplied_context: u64) -> Self {
        Self {
            reply_port,
            sender_pid,
            out_restored_qos: 0,
            pad: 0,
            supplied_context,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_REPLY_REDEEM_WIRE_LEN] {
        let mut out = [0u8; MACH_REPLY_REDEEM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.reply_port.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_restored_qos.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.supplied_context.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_REPLY_REDEEM_WIRE_LEN {
            return None;
        }
        Some(Self {
            reply_port: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            sender_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_restored_qos: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            supplied_context: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
