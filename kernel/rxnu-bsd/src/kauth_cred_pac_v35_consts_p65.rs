#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `kauth_cred_pac_v35_consts.rs`.

use super::{
    CRED_INTEGRITY_VERIFY_WIRE_LEN,
};

/// 32-byte wire payload for `CGUARD_IOC_VERIFY_MUTATION` (`0xC020_4B02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `target_pid: u32` (`!= 0`)
/// - `[4..8]`   `observed_euid: u32`
/// - `[8..12]`  `observed_ruid: u32`
/// - `[12..16]` `observed_svuid: u32`
/// - `[16..24]` `observed_pac_tag: u64`
/// - `[24..28]` `out_integrity_ok: u32`
/// - `[28..32]` `out_escalation_trapped: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CredIntegrityVerifyWire {
    pub target_pid: u32,
    pub observed_euid: u32,
    pub observed_ruid: u32,
    pub observed_svuid: u32,
    pub observed_pac_tag: u64,
    pub out_integrity_ok: u32,
    pub out_escalation_trapped: u32,
}

impl CredIntegrityVerifyWire {
    pub const SIZE: usize = CRED_INTEGRITY_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            target_pid: 0,
            observed_euid: 0,
            observed_ruid: 0,
            observed_svuid: 0,
            observed_pac_tag: 0,
            out_integrity_ok: 0,
            out_escalation_trapped: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        target_pid: u32,
        observed_euid: u32,
        observed_ruid: u32,
        observed_svuid: u32,
        observed_pac_tag: u64,
    ) -> Self {
        Self {
            target_pid,
            observed_euid,
            observed_ruid,
            observed_svuid,
            observed_pac_tag,
            out_integrity_ok: 0,
            out_escalation_trapped: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CRED_INTEGRITY_VERIFY_WIRE_LEN] {
        let mut out = [0u8; CRED_INTEGRITY_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.observed_euid.to_le_bytes());
        out[8..12].copy_from_slice(&self.observed_ruid.to_le_bytes());
        out[12..16].copy_from_slice(&self.observed_svuid.to_le_bytes());
        out[16..24].copy_from_slice(&self.observed_pac_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_integrity_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_escalation_trapped.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < CRED_INTEGRITY_VERIFY_WIRE_LEN {
            return false;
        }
        dst[..CRED_INTEGRITY_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CRED_INTEGRITY_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            observed_euid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            observed_ruid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            observed_svuid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            observed_pac_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_integrity_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_escalation_trapped: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
