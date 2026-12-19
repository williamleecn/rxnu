#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_reporter_consts.rs`.

use super::{
    IOINT_OP_DEQUEUE_EVENT,
    IOINT_OP_POST_EVENT,
    IOINT_OP_SUBSCRIBE,
    IOSERVICE_INTEREST_WIRE_LEN,
};

/// 32-byte wire payload for `IOREP_IOC_INTEREST_NOTIFY` (`0xC020_4902`, `MIG 2807`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `interest_type: u32`
/// - `[8..16]`  `registry_entry_id: u64`
/// - `[16..20]` `sub_id: u32`
/// - `[20..24]` `msg_type_or_fanout: u32`
/// - `[24..28]` `out_pending_events: u32`
/// - `[28..32]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoServiceInterestWire {
    pub op: u32,
    pub interest_type: u32,
    pub registry_entry_id: u64,
    pub sub_id: u32,
    pub msg_type_or_fanout: u32,
    pub out_pending_events: u32,
    pub reserved: u32,
}

impl IoServiceInterestWire {
    pub const SIZE: usize = IOSERVICE_INTEREST_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            interest_type: 0,
            registry_entry_id: 0,
            sub_id: 0,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_subscribe(registry_entry_id: u64, interest_type: u32) -> Self {
        Self {
            op: IOINT_OP_SUBSCRIBE,
            interest_type,
            registry_entry_id,
            sub_id: 0,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_post_event(
        registry_entry_id: u64,
        interest_type: u32,
        msg_type: u32,
    ) -> Self {
        Self {
            op: IOINT_OP_POST_EVENT,
            interest_type,
            registry_entry_id,
            sub_id: 0,
            msg_type_or_fanout: msg_type,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_dequeue_event(sub_id: u32) -> Self {
        Self {
            op: IOINT_OP_DEQUEUE_EVENT,
            interest_type: 0,
            registry_entry_id: 0,
            sub_id,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOSERVICE_INTEREST_WIRE_LEN] {
        let mut out = [0u8; IOSERVICE_INTEREST_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.interest_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.registry_entry_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.sub_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.msg_type_or_fanout.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_pending_events.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOSERVICE_INTEREST_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            interest_type: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            registry_entry_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            sub_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            msg_type_or_fanout: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_pending_events: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            reserved: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
