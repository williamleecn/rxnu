#![forbid(unsafe_code)]

//! Fixed-size little-endian `48B` / `40B` `/dev/vmmapseal` wire codecs
//! (`VmMapRegionSealWire` & `VmMapMutationAuditWire`).

use super::{VMMAP_MUTATION_AUDIT_WIRE_LEN, VMMAP_REGION_SEAL_WIRE_LEN};

/// 48-byte wire payload for `VMSEAL_IOC_SEAL_REGION` (`0xC030_5601`).
///
/// Exact byte offsets:
/// - `[0..4]`   `seal_flags: u32` (`0x01..=0x0F`)
/// - `[4..8]`   `init_prot: u32` (`0..=7`, non-`W+X`)
/// - `[8..16]`  `vma_base: u64` (`>= 0x1000`, 4 KiB page-aligned)
/// - `[16..24]` `vma_len: u64` (`>= 0x1000`, 4 KiB page-aligned)
/// - `[24..32]` `out_seal_handle: u64`
/// - `[32..40]` `out_seal_tag: u64`
/// - `[40..44]` `out_sealed_regions: u32`
/// - `[44..48]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMapRegionSealWire {
    pub seal_flags: u32,
    pub init_prot: u32,
    pub vma_base: u64,
    pub vma_len: u64,
    pub out_seal_handle: u64,
    pub out_seal_tag: u64,
    pub out_sealed_regions: u32,
    pub reserved: u32,
}

impl VmMapRegionSealWire {
    pub const SIZE: usize = VMMAP_REGION_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            seal_flags: 0,
            init_prot: 0,
            vma_base: 0,
            vma_len: 0,
            out_seal_handle: 0,
            out_seal_tag: 0,
            out_sealed_regions: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_seal(seal_flags: u32, init_prot: u32, vma_base: u64, vma_len: u64) -> Self {
        Self {
            seal_flags,
            init_prot,
            vma_base,
            vma_len,
            out_seal_handle: 0,
            out_seal_tag: 0,
            out_sealed_regions: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMMAP_REGION_SEAL_WIRE_LEN] {
        let mut out = [0u8; VMMAP_REGION_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.seal_flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.init_prot.to_le_bytes());
        out[8..16].copy_from_slice(&self.vma_base.to_le_bytes());
        out[16..24].copy_from_slice(&self.vma_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_seal_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_seal_tag.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_sealed_regions.to_le_bytes());
        out[44..48].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < VMMAP_REGION_SEAL_WIRE_LEN {
            return false;
        }
        dst[..VMMAP_REGION_SEAL_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMMAP_REGION_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            seal_flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            init_prot: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            vma_base: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            vma_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_seal_handle: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_seal_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_sealed_regions: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            reserved: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte wire payload for `VMSEAL_IOC_AUDIT_MUTATION` (`0xC028_5602`).
///
/// Exact byte offsets:
/// - `[0..4]`   `mutation_op: u32` (`1..=3`)
/// - `[4..8]`   `new_prot: u32` (`0..=7`)
/// - `[8..16]`  `seal_handle: u64`
/// - `[16..24]` `seal_tag: u64`
/// - `[24..32]` `target_addr: u64`
/// - `[32..36]` `out_allowed: u32`
/// - `[36..40]` `out_seal_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMapMutationAuditWire {
    pub mutation_op: u32,
    pub new_prot: u32,
    pub seal_handle: u64,
    pub seal_tag: u64,
    pub target_addr: u64,
    pub out_allowed: u32,
    pub out_seal_traps: u32,
}

impl VmMapMutationAuditWire {
    pub const SIZE: usize = VMMAP_MUTATION_AUDIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            mutation_op: 0,
            new_prot: 0,
            seal_handle: 0,
            seal_tag: 0,
            target_addr: 0,
            out_allowed: 0,
            out_seal_traps: 0,
        }
    }

    #[inline]
    pub const fn new_audit(
        mutation_op: u32,
        new_prot: u32,
        seal_handle: u64,
        seal_tag: u64,
        target_addr: u64,
    ) -> Self {
        Self {
            mutation_op,
            new_prot,
            seal_handle,
            seal_tag,
            target_addr,
            out_allowed: 0,
            out_seal_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMMAP_MUTATION_AUDIT_WIRE_LEN] {
        let mut out = [0u8; VMMAP_MUTATION_AUDIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.mutation_op.to_le_bytes());
        out[4..8].copy_from_slice(&self.new_prot.to_le_bytes());
        out[8..16].copy_from_slice(&self.seal_handle.to_le_bytes());
        out[16..24].copy_from_slice(&self.seal_tag.to_le_bytes());
        out[24..32].copy_from_slice(&self.target_addr.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_allowed.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_seal_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < VMMAP_MUTATION_AUDIT_WIRE_LEN {
            return false;
        }
        dst[..VMMAP_MUTATION_AUDIT_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMMAP_MUTATION_AUDIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            mutation_op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            new_prot: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            seal_handle: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            seal_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            target_addr: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_allowed: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_seal_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
