#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_darkwake_consts.rs`.

use super::{
    DRIVER_SLEEP_ACK_WIRE_LEN,
    DWAKE_ACK_OP_ACK_PREP,
    DWAKE_ACK_OP_EXPIRE_TARDY,
    DWAKE_ACK_OP_REGISTER,
};

/// 32-byte wire payload for `DWAKE_IOC_DRIVER_ACK` (`0xC020_4402`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`REGISTER = 1`, `ACK_PREP = 2`, `EXPIRE_TARDY = 3`)
/// - `[4..8]`   `driver_id: u32`
/// - `[8..16]`  `ack_cookie: u64`
/// - `[16..20]` `elapsed_ms: u32`
/// - `[20..24]` `timeout_ms: u32`
/// - `[24..28]` `out_remaining_acks: u32`
/// - `[28..32]` `out_tardy_timeouts: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverSleepAckBarrierWire {
    pub op: u32,
    pub driver_id: u32,
    pub ack_cookie: u64,
    pub elapsed_ms: u32,
    pub timeout_ms: u32,
    pub out_remaining_acks: u32,
    pub out_tardy_timeouts: u32,
}

impl DriverSleepAckBarrierWire {
    pub const SIZE: usize = DRIVER_SLEEP_ACK_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms: 0,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_register(timeout_ms: u32) -> Self {
        Self {
            op: DWAKE_ACK_OP_REGISTER,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms: 0,
            timeout_ms,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_ack_prep(driver_id: u32, ack_cookie: u64) -> Self {
        Self {
            op: DWAKE_ACK_OP_ACK_PREP,
            driver_id,
            ack_cookie,
            elapsed_ms: 0,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_expire_tardy(elapsed_ms: u32) -> Self {
        Self {
            op: DWAKE_ACK_OP_EXPIRE_TARDY,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DRIVER_SLEEP_ACK_WIRE_LEN] {
        let mut out = [0u8; DRIVER_SLEEP_ACK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.driver_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.ack_cookie.to_le_bytes());
        out[16..20].copy_from_slice(&self.elapsed_ms.to_le_bytes());
        out[20..24].copy_from_slice(&self.timeout_ms.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_remaining_acks.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_tardy_timeouts.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DRIVER_SLEEP_ACK_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            driver_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ack_cookie: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elapsed_ms: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            timeout_ms: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_remaining_acks: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_tardy_timeouts: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
