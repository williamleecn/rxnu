#![forbid(unsafe_code)]

//! Wave 38 Track 5 (Phase 263): Apple APFS Container `prange_t`, `checkpoint_mapping_t` (`40`B),
//! `checkpoint_map_phys_t` (`obj_phys_t` `32`B + Fletcher-64 checksum), multi-block checkpoint
//! descriptor ring walker (`xp_desc_base`..`xp_desc_blocks`), and ephemeral OID resolver.

use alloc::vec::Vec;

pub use crate::consts::{
    APFS_BLOCK_SIZE, CHECKPOINT_MAP_LAST, OBJECT_TYPE_CHECKPOINT_MAP, OBJECT_TYPE_MASK,
    OBJ_PHYS_SIZE, OBJ_TYPE_CHECKPOINT_MAP,
};
use crate::fletcher64_apfs;

pub const PRANGE_WIRE_SIZE: usize = 16;
pub const CHECKPOINT_MAPPING_WIRE_SIZE: usize = 40;
pub const CHECKPOINT_MAP_PHYS_HDR_SIZE: usize = OBJ_PHYS_SIZE + 8; // 32B obj_phys_t + flags + count

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointSpecError {
    BufferTooShort,
    ChecksumMismatch { expected: u64, computed: u64 },
    InvalidObjectType(u32),
    RangeOverflow,
    CountOverflow,
    InvalidRingLength,
    MissingLastFlag,
    OidNotFound(u64),
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, CheckpointSpecError> {
    let b = buf.get(off..off + 4).ok_or(CheckpointSpecError::BufferTooShort)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, CheckpointSpecError> {
    let b = buf.get(off..off + 8).ok_or(CheckpointSpecError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Apple APFS `prange_t` (`16` bytes LE): physical address range `(start_paddr, block_count)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrangeWire {
    pub pr_start_paddr: u64,
    pub pr_block_count: u64,
}

impl PrangeWire {
    pub const fn new(pr_start_paddr: u64, pr_block_count: u64) -> Self {
        Self {
            pr_start_paddr,
            pr_block_count,
        }
    }

    pub fn encode_le(&self) -> [u8; PRANGE_WIRE_SIZE] {
        let mut out = [0u8; PRANGE_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.pr_start_paddr.to_le_bytes());
        out[8..16].copy_from_slice(&self.pr_block_count.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, CheckpointSpecError> {
        if buf.len() < PRANGE_WIRE_SIZE {
            return Err(CheckpointSpecError::BufferTooShort);
        }
        Ok(Self {
            pr_start_paddr: read_u64_le(buf, 0)?,
            pr_block_count: read_u64_le(buf, 8)?,
        })
    }

    /// Exclusive end physical block address, checked for `u64` overflow.
    pub fn end_paddr(&self) -> Result<u64, CheckpointSpecError> {
        self.pr_start_paddr
            .checked_add(self.pr_block_count)
            .ok_or(CheckpointSpecError::RangeOverflow)
    }

    pub fn contains_block(&self, paddr: u64) -> Result<bool, CheckpointSpecError> {
        let end = self.end_paddr()?;
        Ok(paddr >= self.pr_start_paddr && paddr < end)
    }

    pub fn contains_range(&self, other: &Self) -> Result<bool, CheckpointSpecError> {
        let self_end = self.end_paddr()?;
        let other_end = other.end_paddr()?;
        if other.pr_block_count == 0 {
            return Ok(other.pr_start_paddr >= self.pr_start_paddr && other.pr_start_paddr <= self_end);
        }
        Ok(other.pr_start_paddr >= self.pr_start_paddr && other_end <= self_end)
    }

    pub fn overlaps(&self, other: &Self) -> Result<bool, CheckpointSpecError> {
        let a_end = self.end_paddr()?;
        let b_end = other.end_paddr()?;
        if self.pr_block_count == 0 || other.pr_block_count == 0 {
            return Ok(false);
        }
        Ok(self.pr_start_paddr < b_end && other.pr_start_paddr < a_end)
    }

    /// Sums `pr_block_count` across ranges with overflow checking.
    pub fn total_blocks(ranges: &[Self]) -> Result<u64, CheckpointSpecError> {
        let mut total = 0u64;
        for r in ranges {
            let _ = r.end_paddr()?;
            total = total
                .checked_add(r.pr_block_count)
                .ok_or(CheckpointSpecError::RangeOverflow)?;
        }
        Ok(total)
    }
}

/// Apple APFS `checkpoint_mapping_t` (`40` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMappingWire {
    pub cpm_type: u32,
    pub cpm_subtype: u32,
    pub cpm_size: u32,
    pub cpm_pad: u32,
    pub cpm_fs_oid: u64,
    pub cpm_oid: u64,
    pub cpm_paddr: u64,
}

impl CheckpointMappingWire {
    pub fn encode_le(&self) -> [u8; CHECKPOINT_MAPPING_WIRE_SIZE] {
        let mut out = [0u8; CHECKPOINT_MAPPING_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.cpm_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.cpm_subtype.to_le_bytes());
        out[8..12].copy_from_slice(&self.cpm_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.cpm_pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.cpm_fs_oid.to_le_bytes());
        out[24..32].copy_from_slice(&self.cpm_oid.to_le_bytes());
        out[32..40].copy_from_slice(&self.cpm_paddr.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, CheckpointSpecError> {
        if buf.len() < CHECKPOINT_MAPPING_WIRE_SIZE {
            return Err(CheckpointSpecError::BufferTooShort);
        }
        Ok(Self {
            cpm_type: read_u32_le(buf, 0)?,
            cpm_subtype: read_u32_le(buf, 4)?,
            cpm_size: read_u32_le(buf, 8)?,
            cpm_pad: read_u32_le(buf, 12)?,
            cpm_fs_oid: read_u64_le(buf, 16)?,
            cpm_oid: read_u64_le(buf, 24)?,
            cpm_paddr: read_u64_le(buf, 32)?,
        })
    }
}

/// Apple APFS `checkpoint_map_phys_t` (`32`B `obj_phys_t` + `cpm_flags` + `cpm_count` + `cpm_map[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointMapPhysWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub cpm_flags: u32,
    pub cpm_map: Vec<CheckpointMappingWire>,
}

impl CheckpointMapPhysWire {
    pub fn new(o_oid: u64, o_xid: u64, is_last: bool, cpm_map: Vec<CheckpointMappingWire>) -> Self {
        Self {
            o_oid,
            o_xid,
            o_type: OBJECT_TYPE_CHECKPOINT_MAP,
            o_subtype: 0,
            cpm_flags: if is_last { CHECKPOINT_MAP_LAST } else { 0 },
            cpm_map,
        }
    }

    #[inline]
    pub const fn is_last(&self) -> bool {
        (self.cpm_flags & CHECKPOINT_MAP_LAST) != 0
    }

    /// Encodes and signs a `block_size`-byte `checkpoint_map_phys_t` block with Fletcher-64.
    pub fn encode_signed_block(&self, block_size: usize) -> Result<Vec<u8>, CheckpointSpecError> {
        let map_bytes = self
            .cpm_map
            .len()
            .checked_mul(CHECKPOINT_MAPPING_WIRE_SIZE)
            .ok_or(CheckpointSpecError::CountOverflow)?;
        let needed = CHECKPOINT_MAP_PHYS_HDR_SIZE
            .checked_add(map_bytes)
            .ok_or(CheckpointSpecError::CountOverflow)?;
        if block_size < needed {
            return Err(CheckpointSpecError::BufferTooShort);
        }

        let mut blk = alloc::vec![0u8; block_size];
        blk[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        blk[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        blk[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        blk[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        blk[32..36].copy_from_slice(&self.cpm_flags.to_le_bytes());
        blk[36..40].copy_from_slice(&(self.cpm_map.len() as u32).to_le_bytes());
        for (i, m) in self.cpm_map.iter().enumerate() {
            let off = CHECKPOINT_MAP_PHYS_HDR_SIZE + i * CHECKPOINT_MAPPING_WIRE_SIZE;
            blk[off..off + CHECKPOINT_MAPPING_WIRE_SIZE].copy_from_slice(&m.encode_le());
        }
        let cksum = fletcher64_apfs(&blk[8..]);
        blk[0..8].copy_from_slice(&cksum.to_le_bytes());
        Ok(blk)
    }

    /// Verifies Fletcher-64 checksum, object type, and decodes all `cpm_map` entries.
    pub fn decode_verified_block(blk: &[u8]) -> Result<Self, CheckpointSpecError> {
        if blk.len() < CHECKPOINT_MAP_PHYS_HDR_SIZE {
            return Err(CheckpointSpecError::BufferTooShort);
        }
        let expected = read_u64_le(blk, 0)?;
        let computed = fletcher64_apfs(&blk[8..]);
        if expected != computed {
            return Err(CheckpointSpecError::ChecksumMismatch { expected, computed });
        }
        let o_oid = read_u64_le(blk, 8)?;
        let o_xid = read_u64_le(blk, 16)?;
        let o_type = read_u32_le(blk, 24)?;
        if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_CHECKPOINT_MAP {
            return Err(CheckpointSpecError::InvalidObjectType(o_type));
        }
        let o_subtype = read_u32_le(blk, 28)?;
        let cpm_flags = read_u32_le(blk, 32)?;
        let cpm_count = read_u32_le(blk, 36)? as usize;

        let map_bytes = cpm_count
            .checked_mul(CHECKPOINT_MAPPING_WIRE_SIZE)
            .ok_or(CheckpointSpecError::CountOverflow)?;
        let end = CHECKPOINT_MAP_PHYS_HDR_SIZE
            .checked_add(map_bytes)
            .ok_or(CheckpointSpecError::CountOverflow)?;
        if blk.len() < end {
            return Err(CheckpointSpecError::BufferTooShort);
        }

        let mut cpm_map = Vec::with_capacity(cpm_count);
        for i in 0..cpm_count {
            let off = CHECKPOINT_MAP_PHYS_HDR_SIZE + i * CHECKPOINT_MAPPING_WIRE_SIZE;
            cpm_map.push(CheckpointMappingWire::decode_le(&blk[off..off + CHECKPOINT_MAPPING_WIRE_SIZE])?);
        }
        Ok(Self {
            o_oid,
            o_xid,
            o_type,
            o_subtype,
            cpm_flags,
            cpm_map,
        })
    }
}

/// Walks a multi-block checkpoint descriptor ring (`xp_desc_base`..`xp_desc_blocks`),
/// collecting all `checkpoint_map_phys_t` mappings belonging to `target_xid` until
/// `CHECKPOINT_MAP_LAST` is observed.
pub fn walk_xp_desc_ring<F>(
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    start_offset: u32,
    target_xid: u64,
    mut read_block: F,
) -> Result<Vec<CheckpointMappingWire>, CheckpointSpecError>
where
    F: FnMut(u64) -> Result<Vec<u8>, CheckpointSpecError>,
{
    if xp_desc_blocks == 0 {
        return Err(CheckpointSpecError::InvalidRingLength);
    }
    let mut collected = Vec::new();
    let mut saw_last = false;

    for step in 0..xp_desc_blocks {
        let idx = ((start_offset as u64) + (step as u64)) % (xp_desc_blocks as u64);
        let paddr = xp_desc_base
            .checked_add(idx)
            .ok_or(CheckpointSpecError::RangeOverflow)?;
        let blk = read_block(paddr)?;
        if blk.len() < CHECKPOINT_MAP_PHYS_HDR_SIZE {
            return Err(CheckpointSpecError::BufferTooShort);
        }
        let o_type = read_u32_le(&blk, 24)?;
        if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_CHECKPOINT_MAP {
            continue;
        }
        let parsed = CheckpointMapPhysWire::decode_verified_block(&blk)?;
        if parsed.o_xid != target_xid {
            continue;
        }
        collected.extend_from_slice(&parsed.cpm_map);
        if parsed.is_last() {
            saw_last = true;
            break;
        }
    }

    if !saw_last {
        return Err(CheckpointSpecError::MissingLastFlag);
    }
    Ok(collected)
}

/// Resolves an ephemeral OID (optionally scoped by `fs_oid`) to its physical block address.
pub fn resolve_ephemeral_oid(
    mappings: &[CheckpointMappingWire],
    fs_oid: Option<u64>,
    target_oid: u64,
) -> Result<u64, CheckpointSpecError> {
    mappings
        .iter()
        .find(|m| m.cpm_oid == target_oid && fs_oid.map_or(true, |f| m.cpm_fs_oid == f))
        .map(|m| m.cpm_paddr)
        .ok_or(CheckpointSpecError::OidNotFound(target_oid))
}
