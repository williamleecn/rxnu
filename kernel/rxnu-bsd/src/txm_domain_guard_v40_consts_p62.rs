#![forbid(unsafe_code)]

//! `/dev/txmguard` (`v40.0.0`) Fixed-Width Little-Endian `48B` (`TxmFrameTypeBindWire`) and
//! `40B` (`TxmCrossDomainAuditWire`) `ioctl` Wire Codecs.

use super::{
    TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN, TXM_FRAME_TYPE_BIND_WIRE_LEN, TXM_OP_BIND_FRAME,
    TXM_OP_RETYPE_FRAME, TXM_OP_UNPIN_DMA,
};

/// 48-byte wire payload for `TXM_IOC_BIND_RETYPE` (`0xC030_5801`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32` (`1 = BIND_FRAME`, `2 = RETYPE_FRAME`, `3 = UNPIN_DMA`)
/// - `[4..8]`   `frame_id: u32`
/// - `[8]`      `target_type: u8` (`0..=4`)
/// - `[9]`      `pin_count: u8`
/// - `[10..12]` `vtd_domain: u16` (`0..=41`)
/// - `[12..16]` `flags: u32`
/// - `[16..24]` `phys_addr: u64` (`4 KiB`-aligned, non-zero on `BIND_FRAME`)
/// - `[24..32]` `in_ownership_token64: u64`
/// - `[32..40]` `out_ownership_token64: u64`
/// - `[40..44]` `out_active_frames: u32`
/// - `[44..48]` `out_retype_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxmFrameTypeBindWire {
    pub op: u32,
    pub frame_id: u32,
    pub target_type: u8,
    pub pin_count: u8,
    pub vtd_domain: u16,
    pub flags: u32,
    pub phys_addr: u64,
    pub in_ownership_token64: u64,
    pub out_ownership_token64: u64,
    pub out_active_frames: u32,
    pub out_retype_traps: u32,
}

impl TxmFrameTypeBindWire {
    pub const SIZE: usize = TXM_FRAME_TYPE_BIND_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            frame_id: 0,
            target_type: 0,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr: 0,
            in_ownership_token64: 0,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_bind(
        frame_id: u32,
        target_type: u8,
        pin_count: u8,
        vtd_domain: u16,
        flags: u32,
        phys_addr: u64,
    ) -> Self {
        Self {
            op: TXM_OP_BIND_FRAME,
            frame_id,
            target_type,
            pin_count,
            vtd_domain,
            flags,
            phys_addr,
            in_ownership_token64: 0,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_retype(
        frame_id: u32,
        target_type: u8,
        phys_addr: u64,
        in_ownership_token64: u64,
    ) -> Self {
        Self {
            op: TXM_OP_RETYPE_FRAME,
            frame_id,
            target_type,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr,
            in_ownership_token64,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_unpin(frame_id: u32, phys_addr: u64, in_ownership_token64: u64) -> Self {
        Self {
            op: TXM_OP_UNPIN_DMA,
            frame_id,
            target_type: 0,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr,
            in_ownership_token64,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TXM_FRAME_TYPE_BIND_WIRE_LEN] {
        let mut out = [0u8; TXM_FRAME_TYPE_BIND_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.frame_id.to_le_bytes());
        out[8] = self.target_type;
        out[9] = self.pin_count;
        out[10..12].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.phys_addr.to_le_bytes());
        out[24..32].copy_from_slice(&self.in_ownership_token64.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_ownership_token64.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_active_frames.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_retype_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < TXM_FRAME_TYPE_BIND_WIRE_LEN {
            return false;
        }
        dst[..TXM_FRAME_TYPE_BIND_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TXM_FRAME_TYPE_BIND_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            frame_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            target_type: raw[8],
            pin_count: raw[9],
            vtd_domain: u16::from_le_bytes([raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            phys_addr: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            in_ownership_token64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_ownership_token64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_active_frames: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_retype_traps: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte wire payload for `TXM_IOC_AUDIT_INVARIANT` (`0xC028_5802`).
///
/// Exact byte offsets:
/// - `[0..4]`   `expected_milestones: u32` (`205`)
/// - `[4..8]`   `expected_vtd_domains: u32` (`41`)
/// - `[8..12]`  `expected_bsd_syscalls: u32` (`455`)
/// - `[12..16]` `probe_frame_id: u32`
/// - `[16..24]` `audit_nonce: u64`
/// - `[24..32]` `out_attest_digest64: u64`
/// - `[32..36]` `out_verified_invariants: u32` (`41`)
/// - `[36..40]` `out_retype_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxmCrossDomainAuditWire {
    pub expected_milestones: u32,
    pub expected_vtd_domains: u32,
    pub expected_bsd_syscalls: u32,
    pub probe_frame_id: u32,
    pub audit_nonce: u64,
    pub out_attest_digest64: u64,
    pub out_verified_invariants: u32,
    pub out_retype_traps: u32,
}

impl TxmCrossDomainAuditWire {
    pub const SIZE: usize = TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            expected_milestones: 0,
            expected_vtd_domains: 0,
            expected_bsd_syscalls: 0,
            probe_frame_id: 0,
            audit_nonce: 0,
            out_attest_digest64: 0,
            out_verified_invariants: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_audit(
        expected_milestones: u32,
        expected_vtd_domains: u32,
        expected_bsd_syscalls: u32,
        probe_frame_id: u32,
        audit_nonce: u64,
    ) -> Self {
        Self {
            expected_milestones,
            expected_vtd_domains,
            expected_bsd_syscalls,
            probe_frame_id,
            audit_nonce,
            out_attest_digest64: 0,
            out_verified_invariants: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN] {
        let mut out = [0u8; TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.expected_milestones.to_le_bytes());
        out[4..8].copy_from_slice(&self.expected_vtd_domains.to_le_bytes());
        out[8..12].copy_from_slice(&self.expected_bsd_syscalls.to_le_bytes());
        out[12..16].copy_from_slice(&self.probe_frame_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.audit_nonce.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_attest_digest64.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_verified_invariants.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_retype_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN {
            return false;
        }
        dst[..TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            expected_milestones: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            expected_vtd_domains: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            expected_bsd_syscalls: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            probe_frame_id: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            audit_nonce: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_attest_digest64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_verified_invariants: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_retype_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
