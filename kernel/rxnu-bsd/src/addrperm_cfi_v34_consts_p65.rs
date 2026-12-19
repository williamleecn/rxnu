#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `addrperm_cfi_v34_consts.rs`.

use super::{
    CFI_FRAME_AUTH_WIRE_LEN,
    CFI_OP_AUTH_FRAME,
    CFI_OP_SIGN_FRAME,
};

/// 40-byte wire payload for `KGUARD_IOC_CFI_AUTH` (`0xC028_4B02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `tid: u32`
/// - `[8..16]`  `sp_anchor: u64`
/// - `[16..24]` `return_pc: u64`
/// - `[24..32]` `pac_signature: u64`
/// - `[32..36]` `out_auth_ok: u32`
/// - `[36..40]` `out_active_frames: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CfiFrameAuthWire {
    pub op: u32,
    pub tid: u32,
    pub sp_anchor: u64,
    pub return_pc: u64,
    pub pac_signature: u64,
    pub out_auth_ok: u32,
    pub out_active_frames: u32,
}

impl CfiFrameAuthWire {
    pub const SIZE: usize = CFI_FRAME_AUTH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            tid: 0,
            sp_anchor: 0,
            return_pc: 0,
            pac_signature: 0,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub const fn new_sign(tid: u32, sp_anchor: u64, return_pc: u64) -> Self {
        Self {
            op: CFI_OP_SIGN_FRAME,
            tid,
            sp_anchor,
            return_pc,
            pac_signature: 0,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub const fn new_auth(
        tid: u32,
        sp_anchor: u64,
        return_pc: u64,
        pac_signature: u64,
    ) -> Self {
        Self {
            op: CFI_OP_AUTH_FRAME,
            tid,
            sp_anchor,
            return_pc,
            pac_signature,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CFI_FRAME_AUTH_WIRE_LEN] {
        let mut out = [0u8; CFI_FRAME_AUTH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..16].copy_from_slice(&self.sp_anchor.to_le_bytes());
        out[16..24].copy_from_slice(&self.return_pc.to_le_bytes());
        out[24..32].copy_from_slice(&self.pac_signature.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_auth_ok.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_active_frames.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < CFI_FRAME_AUTH_WIRE_LEN {
            return false;
        }
        dst[..CFI_FRAME_AUTH_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CFI_FRAME_AUTH_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            sp_anchor: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            return_pc: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            pac_signature: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_auth_ok: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_active_frames: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
