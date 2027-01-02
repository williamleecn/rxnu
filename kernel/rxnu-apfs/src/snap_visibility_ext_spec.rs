#![forbid(unsafe_code)]

//! Wave 41 Track 5 (Phase 293): Apple APFS Extended Snapshot Metadata (`snap_meta_ext_obj_phys_t`
//! / `snap_meta_ext_t`) wire codec and Multi-Snapshot OMAP Temporal Visibility & CoW Pruning Engine.
//!
//! Note: re-exports `OBJECT_TYPE_SNAP_META_EXT` (`OBJ_PHYSICAL | 0x001D`) from `crate::consts`
//! (Apple File System Reference value; prompt cited `0x21`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

pub use crate::consts::{
    OBJECT_TYPE_MASK, OBJECT_TYPE_SNAP_META_EXT, OBJ_PHYS_SIZE, OBJ_TYPE_SNAP_META_EXT,
    OMAP_VAL_CRYPTO_GENERATION, OMAP_VAL_DELETED, OMAP_VAL_ENCRYPTED, OMAP_VAL_NOHEADER,
    OMAP_VAL_SAVED,
};
use crate::fletcher64_apfs;

pub const APFS_OBJECT_TYPE_SNAP_META_EXT: u32 = OBJECT_TYPE_SNAP_META_EXT;
pub const SNAP_META_EXT_VERSION_1: u32 = 1;
pub const SNAP_META_EXT_WIRE_SIZE: usize = OBJ_PHYS_SIZE + 36; // 32B obj_phys_t + 36B body

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapVisError {
    BufferTooShort,
    ChecksumMismatch { expected: u64, computed: u64 },
    InvalidObjectType(u32),
    UnsupportedVersion(u32),
    SnapshotNotFound(u64),
    DuplicateSnapshot(u64),
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, SnapVisError> {
    let b = buf.get(off..off + 4).ok_or(SnapVisError::BufferTooShort)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, SnapVisError> {
    let b = buf.get(off..off + 8).ok_or(SnapVisError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Apple APFS `snap_meta_ext_obj_phys_t` (`32`B `obj_phys_t` + `snap_meta_ext_t` `36`B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapMetaExtWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub sme_version: u32,
    pub sme_flags: u32,
    pub sme_snap_xid: u64,
    pub sme_uuid: [u8; 16],
    pub sme_token: u64,
}

impl SnapMetaExtWire {
    pub const fn new(
        o_oid: u64,
        o_xid: u64,
        sme_flags: u32,
        sme_snap_xid: u64,
        sme_uuid: [u8; 16],
        sme_token: u64,
    ) -> Self {
        Self {
            o_oid,
            o_xid,
            sme_version: SNAP_META_EXT_VERSION_1,
            sme_flags,
            sme_snap_xid,
            sme_uuid,
            sme_token,
        }
    }

    pub fn encode_signed_block(&self, block_size: usize) -> Result<Vec<u8>, SnapVisError> {
        let min_len = SNAP_META_EXT_WIRE_SIZE + 4; // room for u64 token at +64..+72
        if block_size < min_len {
            return Err(SnapVisError::BufferTooShort);
        }
        let mut blk = vec![0u8; block_size];
        blk[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        blk[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        blk[24..28].copy_from_slice(&APFS_OBJECT_TYPE_SNAP_META_EXT.to_le_bytes());
        blk[28..32].copy_from_slice(&0u32.to_le_bytes());
        blk[32..36].copy_from_slice(&self.sme_version.to_le_bytes());
        blk[36..40].copy_from_slice(&self.sme_flags.to_le_bytes());
        blk[40..48].copy_from_slice(&self.sme_snap_xid.to_le_bytes());
        blk[48..64].copy_from_slice(&self.sme_uuid);
        blk[64..72].copy_from_slice(&self.sme_token.to_le_bytes());
        let cksum = fletcher64_apfs(&blk[8..]);
        blk[0..8].copy_from_slice(&cksum.to_le_bytes());
        Ok(blk)
    }

    pub fn decode_verified_block(blk: &[u8]) -> Result<Self, SnapVisError> {
        if blk.len() < SNAP_META_EXT_WIRE_SIZE + 4 {
            return Err(SnapVisError::BufferTooShort);
        }
        let expected = read_u64_le(blk, 0)?;
        let computed = fletcher64_apfs(&blk[8..]);
        if expected != computed {
            return Err(SnapVisError::ChecksumMismatch { expected, computed });
        }
        let o_type = read_u32_le(blk, 24)?;
        if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_SNAP_META_EXT {
            return Err(SnapVisError::InvalidObjectType(o_type));
        }
        let sme_version = read_u32_le(blk, 32)?;
        if sme_version != SNAP_META_EXT_VERSION_1 {
            return Err(SnapVisError::UnsupportedVersion(sme_version));
        }
        let mut sme_uuid = [0u8; 16];
        sme_uuid.copy_from_slice(&blk[48..64]);
        Ok(Self {
            o_oid: read_u64_le(blk, 8)?,
            o_xid: read_u64_le(blk, 16)?,
            sme_version,
            sme_flags: read_u32_le(blk, 36)?,
            sme_snap_xid: read_u64_le(blk, 40)?,
            sme_uuid,
            sme_token: read_u64_le(blk, 64)?,
        })
    }
}

/// Versioned OMAP entry `(oid, xid) -> (flags, size, paddr)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapVersionEntry {
    pub oid: u64,
    pub xid: u64,
    pub flags: u32,
    pub size: u32,
    pub paddr: u64,
}

impl OmapVersionEntry {
    #[inline]
    pub const fn is_deleted(&self) -> bool {
        (self.flags & OMAP_VAL_DELETED) != 0
    }
}

/// Multi-snapshot OMAP temporal visibility and CoW pruning engine.
#[derive(Debug, Clone)]
pub struct SnapshotVisibilityEngine {
    active_snapshots: BTreeSet<u64>,
    live_xid: u64,
    versions: BTreeMap<(u64, u64), OmapVersionEntry>,
}

impl SnapshotVisibilityEngine {
    pub fn new(live_xid: u64) -> Self {
        Self {
            active_snapshots: BTreeSet::new(),
            live_xid,
            versions: BTreeMap::new(),
        }
    }

    pub fn set_live_xid(&mut self, xid: u64) {
        self.live_xid = xid;
    }

    pub const fn live_xid(&self) -> u64 {
        self.live_xid
    }

    pub fn active_snapshots(&self) -> Vec<u64> {
        self.active_snapshots.iter().copied().collect()
    }

    pub fn register_snapshot(&mut self, snap_xid: u64) -> Result<(), SnapVisError> {
        if !self.active_snapshots.insert(snap_xid) {
            return Err(SnapVisError::DuplicateSnapshot(snap_xid));
        }
        Ok(())
    }

    pub fn insert_version(&mut self, entry: OmapVersionEntry) {
        self.versions.insert((entry.oid, entry.xid), entry);
        if entry.xid > self.live_xid {
            self.live_xid = entry.xid;
        }
    }

    pub fn version_count(&self) -> usize {
        self.versions.len()
    }

    /// Returns the greatest `rec.xid <= query_xid` for `oid`, excluding `OMAP_VAL_DELETED` tombstones.
    pub fn lookup_at_xid(&self, oid: u64, query_xid: u64) -> Option<OmapVersionEntry> {
        let (_, entry) = self
            .versions
            .range((oid, 0)..=(oid, query_xid))
            .next_back()?;
        if entry.is_deleted() {
            None
        } else {
            Some(*entry)
        }
    }

    /// Removes `snap_xid` from `active_snapshots` and reclaims every `(oid, xid, paddr)` version
    /// that is no longer the winning visible record for any remaining snapshot or `live_xid`.
    pub fn delete_snapshot_and_reclaim(
        &mut self,
        snap_xid: u64,
    ) -> Result<Vec<OmapVersionEntry>, SnapVisError> {
        if !self.active_snapshots.remove(&snap_xid) {
            return Err(SnapVisError::SnapshotNotFound(snap_xid));
        }

        let mut checkpoints: Vec<u64> = self.active_snapshots.iter().copied().collect();
        if !checkpoints.contains(&self.live_xid) {
            checkpoints.push(self.live_xid);
        }

        // Gather all distinct OIDs.
        let mut oids = BTreeSet::new();
        for &(oid, _) in self.versions.keys() {
            oids.insert(oid);
        }

        // Mark every version that is the winning entry (even if tombstone) for at least one
        // remaining snapshot or live head.
        let mut pinned = BTreeSet::new();
        for oid in oids {
            for &cp_xid in &checkpoints {
                if let Some((&key, _)) = self.versions.range((oid, 0)..=(oid, cp_xid)).next_back() {
                    pinned.insert(key);
                }
            }
        }

        let mut reclaimed = Vec::new();
        let all_keys: Vec<(u64, u64)> = self.versions.keys().copied().collect();
        for key in all_keys {
            if !pinned.contains(&key) {
                if let Some(entry) = self.versions.remove(&key) {
                    reclaimed.push(entry);
                }
            }
        }
        Ok(reclaimed)
    }
}
