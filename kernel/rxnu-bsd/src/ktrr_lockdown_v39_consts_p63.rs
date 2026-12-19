#![forbid(unsafe_code)]

//! Fixed-Size Little-Endian `/dev/ktrrseal` `ioctl` Wire Codecs (`KtrrAnchorLockWire` `48B`,
//! `KtrrAttestMutationWire` `40B`, extracted from `ktrr_lockdown_v39_consts.rs`).

use super::{
    KTRR_ANCHOR_WIRE_LEN, KTRR_ATTEST_WIRE_LEN, KTRR_OP_FREEZE_KTRR_LOCKDOWN,
    KTRR_OP_REGISTER_ROZONE_ANCHOR,
};

/// 48-byte wire payload for `KTRR_IOC_REGISTER_ANCHOR` (`0xC030_4B01`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtrrAnchorLockWire {
    pub op: u32,
    pub anchor_class: u32,
    pub anchor_base: u64,
    pub anchor_len: u64,
    pub anchor_digest: u64,
    pub out_anchor_handle: u64,
    pub out_ktrr_seal_mac: u64,
}

impl KtrrAnchorLockWire {
    pub const SIZE: usize = KTRR_ANCHOR_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            anchor_class: 0,
            anchor_base: 0,
            anchor_len: 0,
            anchor_digest: 0,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub const fn new_register(
        anchor_class: u32,
        anchor_base: u64,
        anchor_len: u64,
        anchor_digest: u64,
    ) -> Self {
        Self {
            op: KTRR_OP_REGISTER_ROZONE_ANCHOR,
            anchor_class,
            anchor_base,
            anchor_len,
            anchor_digest,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub const fn new_freeze() -> Self {
        Self {
            op: KTRR_OP_FREEZE_KTRR_LOCKDOWN,
            anchor_class: 0,
            anchor_base: 0,
            anchor_len: 0,
            anchor_digest: 0,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KTRR_ANCHOR_WIRE_LEN] {
        let mut out = [0u8; KTRR_ANCHOR_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.anchor_class.to_le_bytes());
        out[8..16].copy_from_slice(&self.anchor_base.to_le_bytes());
        out[16..24].copy_from_slice(&self.anchor_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.anchor_digest.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_anchor_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_ktrr_seal_mac.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < KTRR_ANCHOR_WIRE_LEN {
            return false;
        }
        dst[..KTRR_ANCHOR_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KTRR_ANCHOR_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            anchor_class: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            anchor_base: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            anchor_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            anchor_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_anchor_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_ktrr_seal_mac: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `KTRR_IOC_ATTEST_INVARIANT` (`0xC028_4B02`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtrrAttestMutationWire {
    pub audit_op: u32,
    pub reserved: u32,
    pub anchor_handle: u64,
    pub seal_mac: u64,
    pub observed_digest: u64,
    pub out_intact: u32,
    pub out_violation_traps: u32,
}

impl KtrrAttestMutationWire {
    pub const SIZE: usize = KTRR_ATTEST_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            audit_op: 0,
            reserved: 0,
            anchor_handle: 0,
            seal_mac: 0,
            observed_digest: 0,
            out_intact: 0,
            out_violation_traps: 0,
        }
    }

    #[inline]
    pub const fn new_attest(
        audit_op: u32,
        anchor_handle: u64,
        seal_mac: u64,
        observed_digest: u64,
    ) -> Self {
        Self {
            audit_op,
            reserved: 0,
            anchor_handle,
            seal_mac,
            observed_digest,
            out_intact: 0,
            out_violation_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KTRR_ATTEST_WIRE_LEN] {
        let mut out = [0u8; KTRR_ATTEST_WIRE_LEN];
        out[0..4].copy_from_slice(&self.audit_op.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.anchor_handle.to_le_bytes());
        out[16..24].copy_from_slice(&self.seal_mac.to_le_bytes());
        out[24..32].copy_from_slice(&self.observed_digest.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_intact.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_violation_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < KTRR_ATTEST_WIRE_LEN {
            return false;
        }
        dst[..KTRR_ATTEST_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KTRR_ATTEST_WIRE_LEN {
            return None;
        }
        Some(Self {
            audit_op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            reserved: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            anchor_handle: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            seal_mac: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            observed_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_intact: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_violation_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
