#![forbid(unsafe_code)]
//! Native Apple APFS File-System B-Tree Record Codecs & Key Comparator.
//!
//! Byte-exact encoder/decoder for every core Apple APFS FS tree & ExtentRef record:
//! - `APFS_TYPE_EXTENT (2)` (`extentref_tree` physical extent refcounts)
//! - `APFS_TYPE_INODE (3)` (92-byte `j_inode_val_t` + 8-byte-aligned `xf_blob_t`)
//! - `APFS_TYPE_XATTR (4)` (inline `XATTR_DATA_EMBEDDED`, `com.apple.fs.symlink`, and 48B `XATTR_DATA_STREAM`)
//! - `APFS_TYPE_SIBLING_LINK (5)` & `APFS_TYPE_SIBLING_MAP (12)` (hardlinks)
//! - `APFS_TYPE_DSTREAM_ID (6)` (data stream reference counting for CoW clones)
//! - `APFS_TYPE_FILE_EXTENT (8)` (24-byte `j_file_extent_val_t` keyed by `private_id`, sparse hole `pbn == 0`)
//! - `APFS_TYPE_DIR_REC (9)` (hashed CRC32C & unhashed keys + 18-byte val + optional `DREC_EXT_TYPE_SIBLING_ID`)
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

#[path = "native_fs_records_p63.rs"]
mod native_fs_records_p63;
pub use self::native_fs_records_p63::*;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::consts::*;
use crate::hash::{rd_u16, rd_u64, wr_u64};
use crate::ApfsError;

pub use crate::native_fs_records_ext::{
    decode_sibling_link, encode_dstream_id_kv, encode_sibling_link_kv, encode_sibling_map_kv,
    mode_to_dt, FsDirRec, FsFileExtent, FsXattr, FsXattrPayload, PhysExtentRef,
};
// ---------------------------------------------------------------------------
// FS Key Header & Exact Apple `apfs_key_compare` Ordering
// ---------------------------------------------------------------------------

#[inline]
pub fn pack_jkey_hdr(obj_id: u64, rec_type: u8) -> u64 {
    (obj_id & OBJ_ID_MASK) | ((rec_type as u64) << OBJ_TYPE_SHIFT)
}

#[inline]
pub fn unpack_jkey_hdr(hdr: u64) -> (u64, u8) {
    (hdr & OBJ_ID_MASK, (hdr >> OBJ_TYPE_SHIFT) as u8)
}

/// Exact Apple APFS FS B-Tree key comparator matching `apfs_key_compare` in `apfs.kext`.
pub fn cmp_fs_key(k1: &[u8], k2: &[u8], hashed_drec: bool) -> Ordering {
    if k1.len() < 8 || k2.len() < 8 {
        return k1.cmp(k2);
    }
    let hdr1 = u64::from_le_bytes([k1[0], k1[1], k1[2], k1[3], k1[4], k1[5], k1[6], k1[7]]);
    let hdr2 = u64::from_le_bytes([k2[0], k2[1], k2[2], k2[3], k2[4], k2[5], k2[6], k2[7]]);
    let (id1, t1) = unpack_jkey_hdr(hdr1);
    let (id2, t2) = unpack_jkey_hdr(hdr2);

    match id1.cmp(&id2) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match t1.cmp(&t2) {
        Ordering::Equal => {}
        ord => return ord,
    }

    match t1 {
        APFS_TYPE_XATTR | APFS_TYPE_SNAP_NAME => {
            if k1.len() < 10 || k2.len() < 10 {
                return k1[8..].cmp(&k2[8..]);
            }
            let l1 = u16::from_le_bytes([k1[8], k1[9]]) as usize;
            let l2 = u16::from_le_bytes([k2[8], k2[9]]) as usize;
            cmp_nul_terminated_bytes(&k1[10..], l1, &k2[10..], l2)
        }
        APFS_TYPE_SIBLING_LINK => {
            if k1.len() < 16 || k2.len() < 16 {
                return k1[8..].cmp(&k2[8..]);
            }
            let v1 = u64::from_le_bytes([
                k1[8], k1[9], k1[10], k1[11], k1[12], k1[13], k1[14], k1[15],
            ]);
            let v2 = u64::from_le_bytes([
                k2[8], k2[9], k2[10], k2[11], k2[12], k2[13], k2[14], k2[15],
            ]);
            v1.cmp(&v2)
        }
        APFS_TYPE_FILE_EXTENT => {
            if k1.len() < 16 || k2.len() < 16 {
                return k1[8..].cmp(&k2[8..]);
            }
            let v1 = u64::from_le_bytes([
                k1[8], k1[9], k1[10], k1[11], k1[12], k1[13], k1[14], k1[15],
            ]);
            let v2 = u64::from_le_bytes([
                k2[8], k2[9], k2[10], k2[11], k2[12], k2[13], k2[14], k2[15],
            ]);
            // Per apfs_jobj_inode.cpp: 0xFFFF_FFFF_FFFF_FFFF sentinel sorts first.
            match (v1 == u64::MAX, v2 == u64::MAX) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => v1.cmp(&v2),
            }
        }
        APFS_TYPE_DIR_REC => {
            if hashed_drec {
                if k1.len() < 12 || k2.len() < 12 {
                    return k1[8..].cmp(&k2[8..]);
                }
                let nl1 = u32::from_le_bytes([k1[8], k1[9], k1[10], k1[11]]);
                let nl2 = u32::from_le_bytes([k2[8], k2[9], k2[10], k2[11]]);
                let h1 = nl1 >> 10;
                let h2 = nl2 >> 10;
                match h1.cmp(&h2) {
                    Ordering::Equal => {}
                    ord => return ord,
                }
                let l1 = (nl1 & 0x3FF) as usize;
                let l2 = (nl2 & 0x3FF) as usize;
                cmp_nul_terminated_bytes(&k1[12..], l1, &k2[12..], l2)
            } else {
                if k1.len() < 10 || k2.len() < 10 {
                    return k1[8..].cmp(&k2[8..]);
                }
                let l1 = u16::from_le_bytes([k1[8], k1[9]]) as usize;
                let l2 = u16::from_le_bytes([k2[8], k2[9]]) as usize;
                cmp_nul_terminated_bytes(&k1[10..], l1, &k2[10..], l2)
            }
        }
        APFS_TYPE_INODE | APFS_TYPE_DSTREAM_ID | APFS_TYPE_DIR_STATS | APFS_TYPE_SIBLING_MAP => {
            Ordering::Equal
        }
        _ => k1[8..].cmp(&k2[8..]),
    }
}

fn cmp_nul_terminated_bytes(s1: &[u8], l1: usize, s2: &[u8], l2: usize) -> Ordering {
    let min_l = l1.min(l2);
    if min_l >= 2 {
        let count = (min_l - 1).min(s1.len()).min(s2.len());
        for i in 0..count {
            let c1 = s1[i];
            let c2 = s2[i];
            if c1 != c2 {
                return c1.cmp(&c2);
            }
            if c1 == 0 {
                break;
            }
        }
    }
    l1.cmp(&l2)
}

/// Physical Extent Reference Tree key comparator (8B keys ordered by physical block address).
pub fn cmp_extentref_key(k1: &[u8], k2: &[u8]) -> Ordering {
    if k1.len() < 8 || k2.len() < 8 {
        return k1.cmp(k2);
    }
    let h1 = u64::from_le_bytes([k1[0], k1[1], k1[2], k1[3], k1[4], k1[5], k1[6], k1[7]]);
    let h2 = u64::from_le_bytes([k2[0], k2[1], k2[2], k2[3], k2[4], k2[5], k2[6], k2[7]]);
    (h1 & OBJ_ID_MASK).cmp(&(h2 & OBJ_ID_MASK))
}

// ---------------------------------------------------------------------------
// Extended Fields Blob (`xf_blob_t` + `x_field_t`, 8-byte aligned payloads)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XField {
    pub x_type: u8,
    pub x_flags: u8,
    pub data: Vec<u8>,
}

pub fn decode_xf_blob(buf: &[u8]) -> Result<Vec<XField>, ApfsError> {
    if buf.len() < 4 {
        return Ok(Vec::new());
    }
    let num_exts = rd_u16(buf, 0)? as usize;
    let _used_data = rd_u16(buf, 2)? as usize;
    let headers_end = 4 + num_exts * 4;
    if headers_end > buf.len() {
        return Err(ApfsError::InvalidImageSize);
    }
    let mut fields = Vec::with_capacity(num_exts);
    let mut pos = headers_end;
    for i in 0..num_exts {
        let h_off = 4 + i * 4;
        let x_type = buf[h_off];
        let x_flags = buf[h_off + 1];
        let x_size = rd_u16(buf, h_off + 2)? as usize;
        if pos + x_size > buf.len() {
            return Err(ApfsError::InvalidImageSize);
        }
        fields.push(XField {
            x_type,
            x_flags,
            data: buf[pos..pos + x_size].to_vec(),
        });
        pos += (x_size + 7) & !7;
    }
    Ok(fields)
}

pub fn encode_xf_blob(fields: &[XField], out: &mut Vec<u8>) {
    if fields.is_empty() {
        return;
    }
    let mut used_data = 0usize;
    for f in fields {
        used_data += (f.data.len() + 7) & !7;
    }
    out.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    out.extend_from_slice(&(used_data as u16).to_le_bytes());
    for f in fields {
        out.push(f.x_type);
        out.push(f.x_flags);
        out.extend_from_slice(&(f.data.len() as u16).to_le_bytes());
    }
    for f in fields {
        out.extend_from_slice(&f.data);
        let pad = ((f.data.len() + 7) & !7) - f.data.len();
        for _ in 0..pad {
            out.push(0);
        }
    }
}

// ---------------------------------------------------------------------------
// Data Stream (`j_dstream_t`, 40 bytes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsDstream {
    pub size: u64,
    pub alloced_size: u64,
    pub default_crypto_id: u64,
    pub total_bytes_written: u64,
    pub total_bytes_read: u64,
}

impl FsDstream {
    pub fn decode(buf: &[u8]) -> Result<Self, ApfsError> {
        if buf.len() < 40 {
            return Err(ApfsError::InvalidImageSize);
        }
        Ok(Self {
            size: rd_u64(buf, 0)?,
            alloced_size: rd_u64(buf, 8)?,
            default_crypto_id: rd_u64(buf, 16)?,
            total_bytes_written: rd_u64(buf, 24)?,
            total_bytes_read: rd_u64(buf, 32)?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; 40];
        wr_u64(&mut out, 0, self.size);
        wr_u64(&mut out, 8, self.alloced_size);
        wr_u64(&mut out, 16, self.default_crypto_id);
        wr_u64(&mut out, 24, self.total_bytes_written);
        wr_u64(&mut out, 32, self.total_bytes_read);
        out
    }
}

/// Convert UTF-8 byte slice with optional trailing NUL(s) into a `String`.
pub fn trim_nul_utf8(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
