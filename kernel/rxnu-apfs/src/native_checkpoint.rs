//! Native Apple APFS Container Superblock (`nx_superblock_t`) & Checkpoint Descriptor Ring.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{rd_u32, rd_u64, sign_obj_block, verify_obj_checksum, wr_u32, wr_u64};
use crate::native_btree::ChildAddressing;
use crate::ApfsError;

// ---------------------------------------------------------------------------
// Container Superblock (`nx_superblock_t`) & Checkpoint Descriptor Ring
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NxSuperblock {
    pub xid: u64,
    pub block_size: u32,
    pub block_count: u64,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub uuid: [u8; 16],
    pub next_oid: u64,
    pub next_xid: u64,
    pub xp_desc_blocks: u32,
    pub xp_data_blocks: u32,
    pub xp_desc_base: u64,
    pub xp_data_base: u64,
    pub xp_desc_next: u32,
    pub xp_data_next: u32,
    pub xp_desc_index: u32,
    pub xp_desc_len: u32,
    pub xp_data_index: u32,
    pub xp_data_len: u32,
    pub spaceman_oid: u64,
    pub omap_oid: u64,
    pub reaper_oid: u64,
    pub max_file_systems: u32,
    pub fs_oids: Vec<u64>,
    pub ephemeral_info: [u64; 4],
    pub highest_apfs_version: u64,
}

impl NxSuperblock {
    pub fn parse(blk: &[u8], pbn: u64) -> Result<Self, ApfsError> {
        if blk.len() < 0x588 {
            return Err(ApfsError::InvalidImageSize);
        }
        verify_obj_checksum(blk, pbn)?;
        let o_type = rd_u32(blk, 0x18)?;
        if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_NX_SUPERBLOCK {
            return Err(ApfsError::BadContainerMagic);
        }
        if rd_u32(blk, 0x20)? != NX_MAGIC {
            return Err(ApfsError::BadContainerMagic);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&blk[0x48..0x58]);
        let max_fs = (rd_u32(blk, 0xB4)? as usize).min(NX_MAX_FILE_SYSTEMS);
        let mut fs_oids = Vec::new();
        for i in 0..max_fs {
            let oid = rd_u64(blk, 0xB8 + i * 8)?;
            if oid != 0 {
                fs_oids.push(oid);
            }
        }
        let mut ephemeral_info = [0u64; 4];
        for (i, slot) in ephemeral_info.iter_mut().enumerate() {
            *slot = rd_u64(blk, 0x520 + i * 8)?;
        }
        Ok(Self {
            xid: rd_u64(blk, 0x10)?,
            block_size: rd_u32(blk, 0x24)?,
            block_count: rd_u64(blk, 0x28)?,
            features: rd_u64(blk, 0x30)?,
            ro_compat_features: rd_u64(blk, 0x38)?,
            incompat_features: rd_u64(blk, 0x40)?,
            uuid,
            next_oid: rd_u64(blk, 0x58)?,
            next_xid: rd_u64(blk, 0x60)?,
            xp_desc_blocks: rd_u32(blk, 0x68)?,
            xp_data_blocks: rd_u32(blk, 0x6C)?,
            xp_desc_base: rd_u64(blk, 0x70)?,
            xp_data_base: rd_u64(blk, 0x78)?,
            xp_desc_next: rd_u32(blk, 0x80)?,
            xp_data_next: rd_u32(blk, 0x84)?,
            xp_desc_index: rd_u32(blk, 0x88)?,
            xp_desc_len: rd_u32(blk, 0x8C)?,
            xp_data_index: rd_u32(blk, 0x90)?,
            xp_data_len: rd_u32(blk, 0x94)?,
            spaceman_oid: rd_u64(blk, 0x98)?,
            omap_oid: rd_u64(blk, 0xA0)?,
            reaper_oid: rd_u64(blk, 0xA8)?,
            max_file_systems: max_fs as u32,
            fs_oids,
            ephemeral_info,
            highest_apfs_version: rd_u64(blk, 0x568)?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let bs = (self.block_size as usize).max(APFS_BLOCK_SIZE);
        let mut blk = vec![0u8; bs];
        wr_u32(&mut blk, 0x20, NX_MAGIC);
        wr_u32(&mut blk, 0x24, self.block_size);
        wr_u64(&mut blk, 0x28, self.block_count);
        wr_u64(&mut blk, 0x30, self.features);
        wr_u64(&mut blk, 0x38, self.ro_compat_features);
        wr_u64(&mut blk, 0x40, self.incompat_features);
        blk[0x48..0x58].copy_from_slice(&self.uuid);
        wr_u64(&mut blk, 0x58, self.next_oid);
        wr_u64(&mut blk, 0x60, self.next_xid);
        wr_u32(&mut blk, 0x68, self.xp_desc_blocks);
        wr_u32(&mut blk, 0x6C, self.xp_data_blocks);
        wr_u64(&mut blk, 0x70, self.xp_desc_base);
        wr_u64(&mut blk, 0x78, self.xp_data_base);
        wr_u32(&mut blk, 0x80, self.xp_desc_next);
        wr_u32(&mut blk, 0x84, self.xp_data_next);
        wr_u32(&mut blk, 0x88, self.xp_desc_index);
        wr_u32(&mut blk, 0x8C, self.xp_desc_len);
        wr_u32(&mut blk, 0x90, self.xp_data_index);
        wr_u32(&mut blk, 0x94, self.xp_data_len);
        wr_u64(&mut blk, 0x98, self.spaceman_oid);
        wr_u64(&mut blk, 0xA0, self.omap_oid);
        wr_u64(&mut blk, 0xA8, self.reaper_oid);
        wr_u32(&mut blk, 0xB0, 0);
        wr_u32(&mut blk, 0xB4, self.max_file_systems.max(1));
        for (i, &oid) in self.fs_oids.iter().take(NX_MAX_FILE_SYSTEMS).enumerate() {
            wr_u64(&mut blk, 0xB8 + i * 8, oid);
        }
        for (i, &val) in self.ephemeral_info.iter().enumerate() {
            wr_u64(&mut blk, 0x520 + i * 8, val);
        }
        wr_u64(&mut blk, 0x568, self.highest_apfs_version);
        sign_obj_block(&mut blk, 1, self.xid, OBJECT_TYPE_NX_SUPERBLOCK, 0);
        blk
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMapping {
    pub cpm_type: u32,
    pub cpm_subtype: u32,
    pub cpm_size: u32,
    pub cpm_fs_oid: u64,
    pub cpm_oid: u64,
    pub cpm_paddr: u64,
}

#[derive(Debug, Clone)]
pub struct CheckpointState {
    pub nxsb: NxSuperblock,
    pub ephemeral_map: BTreeMap<u64, CheckpointMapping>,
}

/// Detect whether Block 0 holds a Native Apple APFS container (`nx_xp_desc_blocks > 0`)
/// as opposed to a legacy `RXNU-APFS-Lite` image (`nx_xp_desc_blocks == 0`).
pub fn is_native_apfs_block0(blk0: &[u8]) -> bool {
    if blk0.len() < 0x80 {
        return false;
    }
    let magic = u32::from_le_bytes([blk0[0x20], blk0[0x21], blk0[0x22], blk0[0x23]]);
    let xp_desc_blocks = u32::from_le_bytes([blk0[0x68], blk0[0x69], blk0[0x6A], blk0[0x6B]]);
    magic == NX_MAGIC && (xp_desc_blocks & !NX_XP_DESC_IS_BTREE_FLAG) > 0
}

/// Scan the APFS Checkpoint Descriptor Ring (`xp_desc`) to locate the latest valid
/// crash-consistent checkpoint (`NXSB` + `checkpoint_map_phys_t` ephemeral table).
pub fn scan_latest_checkpoint(
    cache: &mut StreamingBlockCache,
) -> Result<CheckpointState, ApfsError> {
    let b0 = cache.read_block_owned(0)?;
    let sb0 = NxSuperblock::parse(&b0, 0)?;
    let desc_count = sb0.xp_desc_blocks & !NX_XP_DESC_IS_BTREE_FLAG;
    if desc_count == 0 {
        return Err(ApfsError::BadContainerMagic);
    }

    // Enumerate physical block addresses belonging to the checkpoint descriptor area.
    let desc_pbns = collect_xp_desc_pbns(cache, &sb0)?;
    let mut best_sb: Option<NxSuperblock> = None;

    for &pbn in &desc_pbns {
        let blk = match cache.read_block_owned(pbn) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if verify_obj_checksum(&blk, pbn).is_err() {
            continue;
        }
        let o_type = match rd_u32(&blk, 0x18) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if (o_type & OBJECT_TYPE_MASK) == OBJ_TYPE_NX_SUPERBLOCK {
            if let Ok(candidate) = NxSuperblock::parse(&blk, pbn) {
                let is_newer = best_sb
                    .as_ref()
                    .map(|cur| candidate.xid > cur.xid)
                    .unwrap_or(true);
                if is_newer {
                    best_sb = Some(candidate);
                }
            }
        }
    }

    let nxsb = match best_sb {
        Some(sb) if sb.xid >= sb0.xid => sb,
        _ => sb0,
    };

    // Parse matching `checkpoint_map_phys_t` blocks for `nxsb.xid`.
    let mut ephemeral_map = BTreeMap::new();
    let ring_len = desc_pbns.len();
    if ring_len > 0 && nxsb.xp_desc_len > 0 {
        for offset in 0..(nxsb.xp_desc_len as usize).min(ring_len) {
            let slot = (nxsb.xp_desc_index as usize + offset) % ring_len;
            let pbn = desc_pbns[slot];
            let blk = match cache.read_block_owned(pbn) {
                Ok(b) => b,
                Err(_) => continue,
            };
            if verify_obj_checksum(&blk, pbn).is_err() {
                continue;
            }
            let o_type = rd_u32(&blk, 0x18)?;
            let o_xid = rd_u64(&blk, 0x10)?;
            if (o_type & OBJECT_TYPE_MASK) == OBJ_TYPE_CHECKPOINT_MAP && o_xid == nxsb.xid {
                parse_checkpoint_map_block(&blk, &mut ephemeral_map)?;
            }
        }
    }

    Ok(CheckpointState {
        nxsb,
        ephemeral_map,
    })
}

fn collect_xp_desc_pbns(
    cache: &mut StreamingBlockCache,
    sb0: &NxSuperblock,
) -> Result<Vec<u64>, ApfsError> {
    const MAX_XP_DESC_PBNS: usize = 4096;
    let count = (sb0.xp_desc_blocks & !NX_XP_DESC_IS_BTREE_FLAG) as u64;
    if (sb0.xp_desc_blocks & NX_XP_DESC_IS_BTREE_FLAG) == 0 {
        if count as usize > MAX_XP_DESC_PBNS {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut pbns = Vec::with_capacity(count as usize);
        for i in 0..count {
            pbns.push(sb0.xp_desc_base.checked_add(i).ok_or(ApfsError::InvalidImageSize)?);
        }
        return Ok(pbns);
    }
    let mut node_pbns = Vec::new();
    let mut entries = Vec::new();
    crate::native_btree::btree_collect_all(
        cache,
        sb0.xp_desc_base,
        ChildAddressing::Physical,
        &mut node_pbns,
        &mut entries,
    )?;
    let mut pbns = Vec::new();
    for (_k, v) in entries {
        if v.len() >= 16 {
            let start = rd_u64(&v, 0)?;
            let len = rd_u64(&v, 8)?;
            if pbns.len().saturating_add(len as usize) > MAX_XP_DESC_PBNS {
                return Err(ApfsError::InvalidImageSize);
            }
            for i in 0..len {
                pbns.push(start.checked_add(i).ok_or(ApfsError::InvalidImageSize)?);
            }
        }
    }
    Ok(pbns)
}

fn parse_checkpoint_map_block(
    blk: &[u8],
    out: &mut BTreeMap<u64, CheckpointMapping>,
) -> Result<(), ApfsError> {
    let count = rd_u32(blk, 0x24)? as usize;
    for i in 0..count {
        let off = 0x28 + i * 40;
        if off + 40 > blk.len() {
            return Err(ApfsError::InvalidImageSize);
        }
        let mapping = CheckpointMapping {
            cpm_type: rd_u32(blk, off)?,
            cpm_subtype: rd_u32(blk, off + 4)?,
            cpm_size: rd_u32(blk, off + 8)?,
            cpm_fs_oid: rd_u64(blk, off + 16)?,
            cpm_oid: rd_u64(blk, off + 24)?,
            cpm_paddr: rd_u64(blk, off + 32)?,
        };
        out.insert(mapping.cpm_oid, mapping);
    }
    Ok(())
}


pub(crate) fn build_checkpoint_map_block(
    bs: usize,
    cpm_pbn: u64,
    xid: u64,
    mappings: &[CheckpointMapping],
) -> Vec<u8> {
    let mut blk = vec![0u8; bs];
    wr_u32(&mut blk, 0x20, CHECKPOINT_MAP_LAST);
    wr_u32(&mut blk, 0x24, mappings.len() as u32);
    for (i, m) in mappings.iter().enumerate() {
        let off = 0x28 + i * 40;
        wr_u32(&mut blk, off, m.cpm_type);
        wr_u32(&mut blk, off + 4, m.cpm_subtype);
        wr_u32(&mut blk, off + 8, m.cpm_size);
        wr_u32(&mut blk, off + 12, 0);
        wr_u64(&mut blk, off + 16, m.cpm_fs_oid);
        wr_u64(&mut blk, off + 24, m.cpm_oid);
        wr_u64(&mut blk, off + 32, m.cpm_paddr);
    }
    sign_obj_block(&mut blk, cpm_pbn, xid, OBJECT_TYPE_CHECKPOINT_MAP, 0);
    blk
}

