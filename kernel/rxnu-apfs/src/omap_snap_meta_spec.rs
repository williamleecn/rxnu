#![forbid(unsafe_code)]

//! Apple File System Reference Object Map (`omap_phys_t`, `omap_key_t`, `omap_val_t`,
//! `omap_snapshot_t`) and Snapshot Metadata (`j_snap_metadata_key_t`, `j_snap_metadata_val_t`)
//! wire specification, Fletcher-64 checksum verification, and snapshot-aware OID resolver.

use alloc::string::String;
use alloc::vec::Vec;

use crate::btree_pack::fletcher64_apfs;
pub use crate::consts::{
    APFS_TYPE_SNAP_METADATA, OBJ_ID_MASK, OBJ_TYPE_SHIFT, OMAP_MANUALLY_MANAGED,
    OMAP_SNAPSHOT_DELETED, OMAP_SNAPSHOT_REVERTED, OMAP_VAL_CRYPTO_GENERATION, OMAP_VAL_DELETED,
    OMAP_VAL_ENCRYPTED, OMAP_VAL_NOHEADER, OMAP_VAL_SAVED,
};

/// Raw APFS object type for Object Map (`OBJECT_TYPE_OMAP = 0x0B`).
pub const OBJECT_TYPE_OMAP: u32 = 0x0B;

/// Object map is currently being encrypted (`OMAP_ENCRYPTING`).
pub const OMAP_ENCRYPTING: u32 = 0x0000_0002;

/// Object map is currently being decrypted (`OMAP_DECRYPTING`).
pub const OMAP_DECRYPTING: u32 = 0x0000_0004;

/// Object map is undergoing a keyroll (`OMAP_KEYROLLING`).
pub const OMAP_KEYROLLING: u32 = 0x0000_0008;

/// Object map tracks crypto generation numbers (`OMAP_CRYPTO_GENERATION_TRACKING`).
pub const OMAP_CRYPTO_GENERATION_TRACKING: u32 = 0x0000_0010;

/// Mask of all valid `omap_phys_t.om_flags` bits (`OMAP_VALID_FLAGS`).
pub const OMAP_VALID_FLAGS: u32 = OMAP_MANUALLY_MANAGED
    | OMAP_ENCRYPTING
    | OMAP_DECRYPTING
    | OMAP_KEYROLLING
    | OMAP_CRYPTO_GENERATION_TRACKING;

/// Wire size of `omap_phys_t` including the 32-byte `obj_phys_t` header (`88` bytes LE).
pub const OMAP_PHYS_WIRE_SIZE: usize = 88;

/// Wire size of `omap_key_t` (`16` bytes LE).
pub const OMAP_KEY_WIRE_SIZE: usize = 16;

/// Wire size of `omap_val_t` (`16` bytes LE).
pub const OMAP_VAL_WIRE_SIZE: usize = 16;

/// Wire size of `omap_snapshot_t` (`16` bytes LE).
pub const OMAP_SNAPSHOT_WIRE_SIZE: usize = 16;

/// Wire size of `j_snap_metadata_key_t` (`8` bytes LE).
pub const SNAP_META_KEY_WIRE_SIZE: usize = 8;

/// Fixed header size of `j_snap_metadata_val_t` before the UTF-8 snapshot name (`50` bytes LE).
pub const SNAP_META_VAL_HEADER_SIZE: usize = 50;

/// Errors returned by APFS Object Map & Snapshot Metadata wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmapSpecError {
    /// Input buffer is shorter than the required wire structure or declared name length.
    Truncated,
    /// Snapshot metadata key record type nibble is not `APFS_TYPE_SNAP_METADATA`.
    InvalidKeyType,
    /// Snapshot name length overflows `u16`.
    NameTooLong,
    /// Snapshot name bytes are not valid UTF-8.
    InvalidUtf8,
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// On-disk `omap_phys_t` header (88 bytes LE, including 32-byte `obj_phys_t` header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsOmapPhysWire {
    pub o_cksum: u64,
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub om_flags: u32,
    pub om_snap_count: u32,
    pub om_tree_type: u32,
    pub om_snapshot_tree_type: u32,
    pub om_tree_oid: u64,
    pub om_snapshot_tree_oid: u64,
    pub om_most_recent_snap: u64,
    pub om_pending_revert_min: u64,
    pub om_pending_revert_max: u64,
}

impl ApfsOmapPhysWire {
    /// Encodes `omap_phys_t` into an 88-byte little-endian buffer using `self.o_cksum` verbatim.
    pub fn encode_le(&self) -> [u8; OMAP_PHYS_WIRE_SIZE] {
        let mut out = [0u8; OMAP_PHYS_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.o_cksum.to_le_bytes());
        out[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        out[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        out[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        out[32..36].copy_from_slice(&self.om_flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.om_snap_count.to_le_bytes());
        out[40..44].copy_from_slice(&self.om_tree_type.to_le_bytes());
        out[44..48].copy_from_slice(&self.om_snapshot_tree_type.to_le_bytes());
        out[48..56].copy_from_slice(&self.om_tree_oid.to_le_bytes());
        out[56..64].copy_from_slice(&self.om_snapshot_tree_oid.to_le_bytes());
        out[64..72].copy_from_slice(&self.om_most_recent_snap.to_le_bytes());
        out[72..80].copy_from_slice(&self.om_pending_revert_min.to_le_bytes());
        out[80..88].copy_from_slice(&self.om_pending_revert_max.to_le_bytes());
        out
    }

    /// Encodes `omap_phys_t` and writes the computed APFS Fletcher-64 checksum over `[8..88]`.
    pub fn encode_signed_le(&self) -> [u8; OMAP_PHYS_WIRE_SIZE] {
        let mut out = self.encode_le();
        let cksum = fletcher64_apfs(&out[8..OMAP_PHYS_WIRE_SIZE]);
        out[0..8].copy_from_slice(&cksum.to_le_bytes());
        out
    }

    /// Verifies the APFS Fletcher-64 checksum over `buf[8..OMAP_PHYS_WIRE_SIZE]`.
    pub fn verify_checksum(buf: &[u8]) -> bool {
        if buf.len() < OMAP_PHYS_WIRE_SIZE {
            return false;
        }
        let stored = rd_u64_le(buf, 0);
        stored == fletcher64_apfs(&buf[8..OMAP_PHYS_WIRE_SIZE])
    }

    /// Decodes an 88-byte little-endian `omap_phys_t`.
    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < OMAP_PHYS_WIRE_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        Ok(Self {
            o_cksum: rd_u64_le(buf, 0),
            o_oid: rd_u64_le(buf, 8),
            o_xid: rd_u64_le(buf, 16),
            o_type: rd_u32_le(buf, 24),
            o_subtype: rd_u32_le(buf, 28),
            om_flags: rd_u32_le(buf, 32),
            om_snap_count: rd_u32_le(buf, 36),
            om_tree_type: rd_u32_le(buf, 40),
            om_snapshot_tree_type: rd_u32_le(buf, 44),
            om_tree_oid: rd_u64_le(buf, 48),
            om_snapshot_tree_oid: rd_u64_le(buf, 56),
            om_most_recent_snap: rd_u64_le(buf, 64),
            om_pending_revert_min: rd_u64_le(buf, 72),
            om_pending_revert_max: rd_u64_le(buf, 80),
        })
    }
}

/// On-disk `omap_key_t` (16 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApfsOmapKeyWire {
    pub ok_oid: u64,
    pub ok_xid: u64,
}

impl ApfsOmapKeyWire {
    pub fn encode_le(&self) -> [u8; OMAP_KEY_WIRE_SIZE] {
        let mut out = [0u8; OMAP_KEY_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.ok_oid.to_le_bytes());
        out[8..16].copy_from_slice(&self.ok_xid.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < OMAP_KEY_WIRE_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        Ok(Self {
            ok_oid: rd_u64_le(buf, 0),
            ok_xid: rd_u64_le(buf, 8),
        })
    }
}

/// On-disk `omap_val_t` (16 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsOmapValWire {
    pub ov_flags: u32,
    pub ov_size: u32,
    pub ov_paddr: u64,
}

impl ApfsOmapValWire {
    pub fn encode_le(&self) -> [u8; OMAP_VAL_WIRE_SIZE] {
        let mut out = [0u8; OMAP_VAL_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.ov_flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.ov_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.ov_paddr.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < OMAP_VAL_WIRE_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        Ok(Self {
            ov_flags: rd_u32_le(buf, 0),
            ov_size: rd_u32_le(buf, 4),
            ov_paddr: rd_u64_le(buf, 8),
        })
    }
}

/// On-disk `omap_snapshot_t` value stored in the snapshot B-Tree (16 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsOmapSnapshotWire {
    pub oms_flags: u32,
    pub oms_pad: u32,
    pub oms_oid: u64,
}

impl ApfsOmapSnapshotWire {
    pub fn encode_le(&self) -> [u8; OMAP_SNAPSHOT_WIRE_SIZE] {
        let mut out = [0u8; OMAP_SNAPSHOT_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.oms_flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.oms_pad.to_le_bytes());
        out[8..16].copy_from_slice(&self.oms_oid.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < OMAP_SNAPSHOT_WIRE_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        Ok(Self {
            oms_flags: rd_u32_le(buf, 0),
            oms_pad: rd_u32_le(buf, 4),
            oms_oid: rd_u64_le(buf, 8),
        })
    }
}

/// Snapshot-aware Object-Map resolver selecting the entry for `target_oid` with the
/// greatest `ok_xid <= max_xid`. Returns `None` if no match exists or if the winning
/// entry carries `OMAP_VAL_DELETED`.
pub fn resolve_omap_for_xid(
    entries: &[(ApfsOmapKeyWire, ApfsOmapValWire)],
    target_oid: u64,
    max_xid: u64,
) -> Option<ApfsOmapValWire> {
    let mut best: Option<(u64, ApfsOmapValWire)> = None;
    for &(key, val) in entries {
        if key.ok_oid == target_oid && key.ok_xid <= max_xid {
            match best {
                None => best = Some((key.ok_xid, val)),
                Some((best_xid, _)) if key.ok_xid >= best_xid => best = Some((key.ok_xid, val)),
                _ => {}
            }
        }
    }
    let (_, val) = best?;
    if (val.ov_flags & OMAP_VAL_DELETED) != 0 {
        None
    } else {
        Some(val)
    }
}

/// On-disk `j_snap_metadata_key_t` (8 bytes LE: `APFS_TYPE_SNAP_METADATA = 1` in upper nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsSnapMetaKeyWire {
    pub snap_xid: u64,
}

impl ApfsSnapMetaKeyWire {
    pub fn encode_le(&self) -> [u8; SNAP_META_KEY_WIRE_SIZE] {
        let hdr = (self.snap_xid & OBJ_ID_MASK) | ((APFS_TYPE_SNAP_METADATA as u64) << OBJ_TYPE_SHIFT);
        hdr.to_le_bytes()
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < SNAP_META_KEY_WIRE_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        let hdr = rd_u64_le(buf, 0);
        let rec_type = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if rec_type != APFS_TYPE_SNAP_METADATA {
            return Err(OmapSpecError::InvalidKeyType);
        }
        Ok(Self {
            snap_xid: hdr & OBJ_ID_MASK,
        })
    }
}

/// On-disk `j_snap_metadata_val_t` (50-byte header + NUL-terminated UTF-8 snapshot name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsSnapMetaValWire {
    pub extentref_tree_oid: u64,
    pub sblock_oid: u64,
    pub create_time: u64,
    pub change_time: u64,
    pub inum: u64,
    pub extentref_tree_type: u32,
    pub flags: u32,
    pub name: String,
}

impl ApfsSnapMetaValWire {
    pub fn encode_le(&self) -> Result<Vec<u8>, OmapSpecError> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().checked_add(1).ok_or(OmapSpecError::NameTooLong)?;
        let name_len_u16 = u16::try_from(name_len).map_err(|_| OmapSpecError::NameTooLong)?;
        let mut out = Vec::with_capacity(SNAP_META_VAL_HEADER_SIZE + name_len);
        out.extend_from_slice(&self.extentref_tree_oid.to_le_bytes());
        out.extend_from_slice(&self.sblock_oid.to_le_bytes());
        out.extend_from_slice(&self.create_time.to_le_bytes());
        out.extend_from_slice(&self.change_time.to_le_bytes());
        out.extend_from_slice(&self.inum.to_le_bytes());
        out.extend_from_slice(&self.extentref_tree_type.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&name_len_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, OmapSpecError> {
        if buf.len() < SNAP_META_VAL_HEADER_SIZE {
            return Err(OmapSpecError::Truncated);
        }
        let name_len = u16::from_le_bytes([buf[48], buf[49]]) as usize;
        let end = SNAP_META_VAL_HEADER_SIZE
            .checked_add(name_len)
            .ok_or(OmapSpecError::Truncated)?;
        if buf.len() < end {
            return Err(OmapSpecError::Truncated);
        }
        let raw_name = &buf[SNAP_META_VAL_HEADER_SIZE..end];
        let trimmed = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
        let name_str = core::str::from_utf8(trimmed).map_err(|_| OmapSpecError::InvalidUtf8)?;
        Ok(Self {
            extentref_tree_oid: rd_u64_le(buf, 0),
            sblock_oid: rd_u64_le(buf, 8),
            create_time: rd_u64_le(buf, 16),
            change_time: rd_u64_le(buf, 24),
            inum: rd_u64_le(buf, 32),
            extentref_tree_type: rd_u32_le(buf, 40),
            flags: rd_u32_le(buf, 44),
            name: String::from(name_str),
        })
    }
}
