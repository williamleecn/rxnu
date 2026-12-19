#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — zalloc type guard wire structs.

use super::*;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZallocTypedElemWire {
    pub op: u32,
    pub zone_id: u32,
    pub type_signature: u64,
    pub elem_handle_in: u64,
    pub out_elem_handle: u64,
    pub out_auth_tag: u64,
}

impl ZallocTypedElemWire {
    pub const SIZE: usize = ZALLOC_TYPED_ELEM_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            zone_id: 0,
            type_signature: 0,
            elem_handle_in: 0,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub const fn new_alloc(zone_id: u32, type_signature: u64) -> Self {
        Self {
            op: ZGUARD_OP_ALLOC_TYPED,
            zone_id,
            type_signature,
            elem_handle_in: 0,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub const fn new_free_quarantine(zone_id: u32, elem_handle_in: u64) -> Self {
        Self {
            op: ZGUARD_OP_FREE_QUARANTINE,
            zone_id,
            type_signature: 0,
            elem_handle_in,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ZALLOC_TYPED_ELEM_WIRE_LEN] {
        let mut out = [0u8; ZALLOC_TYPED_ELEM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.zone_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.type_signature.to_le_bytes());
        out[16..24].copy_from_slice(&self.elem_handle_in.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_elem_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_auth_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < ZALLOC_TYPED_ELEM_WIRE_LEN {
            return false;
        }
        dst[..ZALLOC_TYPED_ELEM_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ZALLOC_TYPED_ELEM_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            zone_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            type_signature: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elem_handle_in: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_elem_handle: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_auth_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 32-byte wire payload for `ZGUARD_IOC_ZONE_REQUIRE` (`0xC020_5A02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `expected_zone_id: u32` (`1..=4`)
/// - `[4..8]`   `reserved: u32`
/// - `[8..16]`  `expected_type_sig: u64` (`!= 0`)
/// - `[16..24]` `elem_handle: u64`
/// - `[24..28]` `out_verified_ok: u32`
/// - `[28..32]` `out_confusion_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZoneRequireVerifyWire {
    pub expected_zone_id: u32,
    pub reserved: u32,
    pub expected_type_sig: u64,
    pub elem_handle: u64,
    pub out_verified_ok: u32,
    pub out_confusion_traps: u32,
}

impl ZoneRequireVerifyWire {
    pub const SIZE: usize = ZONE_REQUIRE_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            expected_zone_id: 0,
            reserved: 0,
            expected_type_sig: 0,
            elem_handle: 0,
            out_verified_ok: 0,
            out_confusion_traps: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        expected_zone_id: u32,
        expected_type_sig: u64,
        elem_handle: u64,
    ) -> Self {
        Self {
            expected_zone_id,
            reserved: 0,
            expected_type_sig,
            elem_handle,
            out_verified_ok: 0,
            out_confusion_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ZONE_REQUIRE_VERIFY_WIRE_LEN] {
        let mut out = [0u8; ZONE_REQUIRE_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.expected_zone_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.expected_type_sig.to_le_bytes());
        out[16..24].copy_from_slice(&self.elem_handle.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_verified_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_confusion_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < ZONE_REQUIRE_VERIFY_WIRE_LEN {
            return false;
        }
        dst[..ZONE_REQUIRE_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ZONE_REQUIRE_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            expected_zone_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            reserved: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            expected_type_sig: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elem_handle: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_verified_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_confusion_traps: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
