#![forbid(unsafe_code)]

//! Stage M191 (`v37.1.0`, Phase XXXIX) — Darwin 24.2 Mach `EVFILT_MACHPORT` / `filt_machport`
//! Zero-Copy Direct Knote Linker & Single-Consumer Turnstile QoS Wake Chain
//! (`/dev/machknote`, `sysctl [1, 272]` `kern.mach_kqueue_port_filt_summary`) Constants,
//! Validation Predicates, and Fixed-Size `48B` / `40B` Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach `EVFILT_MACHPORT` / `filt_machport` (`/dev/machknote`).
pub const DEV_MACHKNOTE_PATH: &str = "/dev/machknote";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_kqueue_port_filt_summary` (`[1, 272]`).
pub const KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID: i32 = 272;

/// Alias for `KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID` (`272`).
pub const CTL_KERN_MACH_KQUEUE_PORT_FILT_SUMMARY: i32 = KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID;

/// Canonical `sysctl` name for `sysctl [1, 272]` (`kern.mach_kqueue_port_filt_summary`).
pub const KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_NAME: &str = "kern.mach_kqueue_port_filt_summary";

/// Compatibility alias for `KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_NAME: &str =
    KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_NAME;

/// Maximum concurrent active `EVFILT_MACHPORT` knotes across the kernel (`64`).
pub const MKNOTE_MAX_KNOTES: usize = 64;

/// Maximum valid Darwin Mach thread / Turnstile QoS scheduling priority (`63`).
pub const MKNOTE_QOS_MAX: u32 = 63;

/// Minimum valid inline Mach message receive buffer size in bytes (`64`).
pub const MKNOTE_RCV_BUF_MIN: u64 = 64;

/// Maximum valid inline Mach message receive buffer size in bytes (`65_536`).
pub const MKNOTE_RCV_BUF_MAX: u64 = 65_536;

/// Minimum valid posted Mach message payload size in bytes (`1`).
pub const MKNOTE_MSG_BYTES_MIN: u32 = 1;

/// Maximum valid posted Mach message payload size in bytes (`65_536`).
pub const MKNOTE_MSG_BYTES_MAX: u32 = 65_536;

/// `EVFILT_MACHPORT` filter flag enabling zero-copy direct inline receive (`MACH_RCV_MSG`, `1 << 0`).
pub const MKNOTE_FFLAG_MACH_RCV_MSG_INLINE: u32 = 1 << 0;

/// `EVFILT_MACHPORT` filter flag selecting single-consumer highest-QoS waiter wake (`1 << 1`).
pub const MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER: u32 = 1 << 1;

/// Bitmask of all valid `MachKnoteAttachWire::fflags` bits (`0x03`).
pub const MKNOTE_FFLAG_MASK_ALL: u32 =
    MKNOTE_FFLAG_MACH_RCV_MSG_INLINE | MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER;

/// Privileged (`euid == 0`) wake flag overriding single-consumer mode to broadcast wake (`1 << 0`).
pub const MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE: u32 = 1 << 0;

/// Bitmask of all valid `MachKnoteDirectWakeWire::flags` bits (`0x01`).
pub const MKNOTE_WAKE_FLAG_MASK_ALL: u32 = MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE;

/// `MachKnoteAttachWire::op` selector to attach a new `EVFILT_MACHPORT` knote (`1`).
pub const MKNOTE_OP_ATTACH: u32 = 1;

/// `MachKnoteAttachWire::op` selector to detach an existing `EVFILT_MACHPORT` knote (`2`).
pub const MKNOTE_OP_DETACH: u32 = 2;

/// Fixed wire payload byte length (`48` bytes) for `MKNOTE_IOC_ATTACH_DETACH`.
pub const MACH_KNOTE_ATTACH_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `MKNOTE_IOC_POST_WAKE`.
pub const MACH_KNOTE_WAKE_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('K', 1, MachKnoteAttachWire)` (`48` bytes): direct `filt_machport`
/// knote registration (`MKNOTE_OP_ATTACH = 1`) and teardown (`MKNOTE_OP_DETACH = 2`).
pub const MKNOTE_IOC_ATTACH_DETACH: u64 = 0xC030_4B01;

/// Darwin `ioctl` `_IOWR('K', 2, MachKnoteDirectWakeWire)` (`40` bytes): single-consumer or
/// broadcast `filt_machport` wake with Turnstile QoS boost & zero-copy inline receive check.
pub const MKNOTE_IOC_POST_WAKE: u64 = 0xC028_4B02;

/// Returns `true` when `qos` lies within valid Darwin Mach thread QoS bounds (`0..=63`).
#[inline]
pub const fn is_valid_mknote_qos(qos: u32) -> bool {
    qos <= MKNOTE_QOS_MAX
}

/// Returns `true` when `fflags` contains only supported `MKNOTE_FFLAG_*` bits (`0..=0x03`).
#[inline]
pub const fn is_valid_mknote_fflags(fflags: u32) -> bool {
    (fflags & !MKNOTE_FFLAG_MASK_ALL) == 0
}

/// Returns `true` when `rcv_buf_size` satisfies `64..=65_536` whenever
/// `MKNOTE_FFLAG_MACH_RCV_MSG_INLINE` is requested.
#[inline]
pub const fn is_valid_mknote_rcv_buf(fflags: u32, rcv_buf_size: u64) -> bool {
    if (fflags & MKNOTE_FFLAG_MACH_RCV_MSG_INLINE) != 0 {
        rcv_buf_size >= MKNOTE_RCV_BUF_MIN && rcv_buf_size <= MKNOTE_RCV_BUF_MAX
    } else {
        true
    }
}

/// Returns `true` when `msg_bytes` lies within valid Mach message payload bounds (`1..=65_536`).
#[inline]
pub const fn is_valid_mknote_msg_bytes(msg_bytes: u32) -> bool {
    msg_bytes >= MKNOTE_MSG_BYTES_MIN && msg_bytes <= MKNOTE_MSG_BYTES_MAX
}

/// Returns `true` when `flags` contains only supported `MKNOTE_WAKE_FLAG_*` bits.
#[inline]
pub const fn is_valid_mknote_wake_flags(flags: u32) -> bool {
    (flags & !MKNOTE_WAKE_FLAG_MASK_ALL) == 0
}

/// 48-byte little-endian wire payload for `MKNOTE_IOC_ATTACH_DETACH` (`0xC030_4B01`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32` (`MKNOTE_OP_ATTACH = 1`, `MKNOTE_OP_DETACH = 2`)
/// - `[4..8]`   `kq_id: u32`
/// - `[8..12]`  `port_name: u32`
/// - `[12..16]` `fflags: u32`
/// - `[16..20]` `waiter_qos: u32`
/// - `[20..24]` `knote_id_in: u32`
/// - `[24..32]` `rcv_buf_size: u64`
/// - `[32..36]` `out_knote_id: u32`
/// - `[36..40]` `out_active_knotes: u32`
/// - `[40..44]` `out_propagated_qos: u32`
/// - `[44..48]` `out_reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKnoteAttachWire {
    pub op: u32,
    pub kq_id: u32,
    pub port_name: u32,
    pub fflags: u32,
    pub waiter_qos: u32,
    pub knote_id_in: u32,
    pub rcv_buf_size: u64,
    pub out_knote_id: u32,
    pub out_active_knotes: u32,
    pub out_propagated_qos: u32,
    pub out_reserved: u32,
}

impl MachKnoteAttachWire {
    pub const SIZE: usize = MACH_KNOTE_ATTACH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            kq_id: 0,
            port_name: 0,
            fflags: 0,
            waiter_qos: 0,
            knote_id_in: 0,
            rcv_buf_size: 0,
            out_knote_id: 0,
            out_active_knotes: 0,
            out_propagated_qos: 0,
            out_reserved: 0,
        }
    }

    #[inline]
    pub const fn new_attach(
        kq_id: u32,
        port_name: u32,
        fflags: u32,
        waiter_qos: u32,
        rcv_buf_size: u64,
    ) -> Self {
        Self {
            op: MKNOTE_OP_ATTACH,
            kq_id,
            port_name,
            fflags,
            waiter_qos,
            rcv_buf_size,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_detach(knote_id_in: u32) -> Self {
        Self {
            op: MKNOTE_OP_DETACH,
            knote_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KNOTE_ATTACH_WIRE_LEN] {
        let mut out = [0u8; MACH_KNOTE_ATTACH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.kq_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.port_name.to_le_bytes());
        out[12..16].copy_from_slice(&self.fflags.to_le_bytes());
        out[16..20].copy_from_slice(&self.waiter_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.knote_id_in.to_le_bytes());
        out[24..32].copy_from_slice(&self.rcv_buf_size.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_knote_id.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_active_knotes.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_propagated_qos.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..MACH_KNOTE_ATTACH_WIRE_LEN].copy_from_slice(&self.encode());
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KNOTE_ATTACH_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            kq_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            port_name: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            fflags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            waiter_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            knote_id_in: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            rcv_buf_size: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_knote_id: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_active_knotes: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_propagated_qos: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_reserved: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte little-endian wire payload for `MKNOTE_IOC_POST_WAKE` (`0xC028_4B02`).
///
/// Exact byte layout:
/// - `[0..4]`   `port_name: u32` (`!= 0`)
/// - `[4..8]`   `sender_qos: u32` (`<= 63`)
/// - `[8..12]`  `msg_bytes: u32` (`1..=65_536`)
/// - `[12..16]` `flags: u32` (`MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE = 1 << 0`)
/// - `[16..24]` `msg_tag: u64`
/// - `[24..28]` `out_woken_knotes: u32`
/// - `[28..32]` `out_inline_copied: u32`
/// - `[32..36]` `out_effective_wake_qos: u32`
/// - `[36..40]` `out_direct_rcvs_total: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKnoteDirectWakeWire {
    pub port_name: u32,
    pub sender_qos: u32,
    pub msg_bytes: u32,
    pub flags: u32,
    pub msg_tag: u64,
    pub out_woken_knotes: u32,
    pub out_inline_copied: u32,
    pub out_effective_wake_qos: u32,
    pub out_direct_rcvs_total: u32,
}

impl MachKnoteDirectWakeWire {
    pub const SIZE: usize = MACH_KNOTE_WAKE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_name: 0,
            sender_qos: 0,
            msg_bytes: 0,
            flags: 0,
            msg_tag: 0,
            out_woken_knotes: 0,
            out_inline_copied: 0,
            out_effective_wake_qos: 0,
            out_direct_rcvs_total: 0,
        }
    }

    #[inline]
    pub const fn new_wake(
        port_name: u32,
        sender_qos: u32,
        msg_bytes: u32,
        flags: u32,
        msg_tag: u64,
    ) -> Self {
        Self {
            port_name,
            sender_qos,
            msg_bytes,
            flags,
            msg_tag,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KNOTE_WAKE_WIRE_LEN] {
        let mut out = [0u8; MACH_KNOTE_WAKE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_name.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_qos.to_le_bytes());
        out[8..12].copy_from_slice(&self.msg_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.msg_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_woken_knotes.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_inline_copied.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_wake_qos.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_direct_rcvs_total.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..MACH_KNOTE_WAKE_WIRE_LEN].copy_from_slice(&self.encode());
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KNOTE_WAKE_WIRE_LEN {
            return None;
        }
        Some(Self {
            port_name: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            sender_qos: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            msg_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            msg_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_woken_knotes: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_inline_copied: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_wake_qos: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_direct_rcvs_total: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
