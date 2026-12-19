#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `mach_sync_ipc_link_consts.rs`.

use super::{
    MACH_SYNC_DIRECT_WIRE_LEN,
};

/// 40-byte little-endian wire payload for `MSYNC_IOC_DIRECT_HANDOFF` (`0xC028_5302`).
///
/// Exact byte layout:
/// - `[0..4]`   `client_tid: u32`
/// - `[4..8]`   `server_tid: u32`
/// - `[8..12]`  `donated_quantum_us: u32` (`1..=50_000`)
/// - `[12..16]` `server_waiting: u32` (`0` or `1`)
/// - `[16..24]` `send_once_token: u64`
/// - `[24..28]` `out_direct_handoff_ok: u32`
/// - `[28..32]` `out_effective_qos: u32`
/// - `[32..36]` `out_granted_quantum_us: u32`
/// - `[36..40]` `out_direct_handoffs_total: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachSyncDirectHandoffWire {
    pub client_tid: u32,
    pub server_tid: u32,
    pub donated_quantum_us: u32,
    pub server_waiting: u32,
    pub send_once_token: u64,
    pub out_direct_handoff_ok: u32,
    pub out_effective_qos: u32,
    pub out_granted_quantum_us: u32,
    pub out_direct_handoffs_total: u32,
}

impl MachSyncDirectHandoffWire {
    pub const SIZE: usize = MACH_SYNC_DIRECT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            client_tid: 0,
            server_tid: 0,
            donated_quantum_us: 0,
            server_waiting: 0,
            send_once_token: 0,
            out_direct_handoff_ok: 0,
            out_effective_qos: 0,
            out_granted_quantum_us: 0,
            out_direct_handoffs_total: 0,
        }
    }

    #[inline]
    pub const fn new_handoff(
        client_tid: u32,
        server_tid: u32,
        donated_quantum_us: u32,
        server_waiting: u32,
        send_once_token: u64,
    ) -> Self {
        Self {
            client_tid,
            server_tid,
            donated_quantum_us,
            server_waiting,
            send_once_token,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_SYNC_DIRECT_WIRE_LEN] {
        let mut out = [0u8; MACH_SYNC_DIRECT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.client_tid.to_le_bytes());
        out[4..8].copy_from_slice(&self.server_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.donated_quantum_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.server_waiting.to_le_bytes());
        out[16..24].copy_from_slice(&self.send_once_token.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_direct_handoff_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_granted_quantum_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_direct_handoffs_total.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..MACH_SYNC_DIRECT_WIRE_LEN].copy_from_slice(&self.encode());
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_SYNC_DIRECT_WIRE_LEN {
            return None;
        }
        Some(Self {
            client_tid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            server_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            donated_quantum_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            server_waiting: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            send_once_token: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_direct_handoff_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_effective_qos: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_granted_quantum_us: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_direct_handoffs_total: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
