#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `mach_port_backpressure_consts.rs`.

use super::{
    MACH_PORT_SEND_THROTTLE_WIRE_LEN,
};

/// 40-byte little-endian wire payload for `MQLIM_IOC_ENQUEUE_ARBITRATE` (`0xC028_5102`).
///
/// Exact byte layout:
/// - `[0..4]`   `port_id: u32`
/// - `[4..8]`   `sender_tid: u32`
/// - `[8..12]`  `send_flags: u32`
/// - `[12]`     `qos_tier: u8` (`1..=6`)
/// - `[13]`     `rel_prio: u8`
/// - `[14..16]` `msg_bytes: u16`
/// - `[16..24]` `msg_tag: u64`
/// - `[24..28]` `out_verdict: u32`
/// - `[28..32]` `out_queued_msgs: u32`
/// - `[32..36]` `out_sender_inflight: u32`
/// - `[36..40]` `out_inherited_qos: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortSendThrottleWire {
    pub port_id: u32,
    pub sender_tid: u32,
    pub send_flags: u32,
    pub qos_tier: u8,
    pub rel_prio: u8,
    pub msg_bytes: u16,
    pub msg_tag: u64,
    pub out_verdict: u32,
    pub out_queued_msgs: u32,
    pub out_sender_inflight: u32,
    pub out_inherited_qos: u32,
}

impl MachPortSendThrottleWire {
    pub const SIZE: usize = MACH_PORT_SEND_THROTTLE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_id: 0,
            sender_tid: 0,
            send_flags: 0,
            qos_tier: 0,
            rel_prio: 0,
            msg_bytes: 0,
            msg_tag: 0,
            out_verdict: 0,
            out_queued_msgs: 0,
            out_sender_inflight: 0,
            out_inherited_qos: 0,
        }
    }

    #[inline]
    pub const fn new_send(
        port_id: u32,
        sender_tid: u32,
        send_flags: u32,
        qos_tier: u8,
        rel_prio: u8,
        msg_bytes: u16,
        msg_tag: u64,
    ) -> Self {
        Self {
            port_id,
            sender_tid,
            send_flags,
            qos_tier,
            rel_prio,
            msg_bytes,
            msg_tag,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PORT_SEND_THROTTLE_WIRE_LEN] {
        let mut out = [0u8; MACH_PORT_SEND_THROTTLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.send_flags.to_le_bytes());
        out[12] = self.qos_tier;
        out[13] = self.rel_prio;
        out[14..16].copy_from_slice(&self.msg_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.msg_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_verdict.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_queued_msgs.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_sender_inflight.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_inherited_qos.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_PORT_SEND_THROTTLE_WIRE_LEN {
            dst[..MACH_PORT_SEND_THROTTLE_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PORT_SEND_THROTTLE_WIRE_LEN {
            return None;
        }
        Some(Self {
            port_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            sender_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            send_flags: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            qos_tier: raw[12],
            rel_prio: raw[13],
            msg_bytes: u16::from_le_bytes([raw[14], raw[15]]),
            msg_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_verdict: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_queued_msgs: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_sender_inflight: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_inherited_qos: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
