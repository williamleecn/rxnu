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

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::consts::*;
use crate::hash::{apfs_drec_name_len_and_hash, rd_u16, rd_u32, rd_u64, wr_u16, wr_u32, wr_u64};
use crate::ApfsError;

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

// ---------------------------------------------------------------------------
// Inode Record (`APFS_TYPE_INODE = 3`, 92B fixed + `xf_blob_t`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInodeVal {
    pub parent_id: u64,
    pub private_id: u64,
    pub create_time: u64,
    pub mod_time: u64,
    pub change_time: u64,
    pub access_time: u64,
    pub internal_flags: u64,
    pub nchildren_or_nlink: u32,
    pub default_protection_class: u32,
    pub write_generation_counter: u32,
    pub bsd_flags: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    pub pad1: u16,
    pub uncompressed_size: u64,
    pub name: Option<String>,
    pub dstream: Option<FsDstream>,
    pub sparse_bytes: Option<u64>,
    pub rdev: Option<u32>,
    pub document_id: Option<u32>,
    pub extra_xfields: Vec<XField>,
}

impl FsInodeVal {
    pub fn new_dir(parent_id: u64, oid: u64, mode: u16, name: &str, now_ns: u64) -> Self {
        Self {
            parent_id,
            private_id: oid,
            create_time: now_ns,
            mod_time: now_ns,
            change_time: now_ns,
            access_time: now_ns,
            internal_flags: INODE_NO_RSRC_FORK,
            nchildren_or_nlink: 0,
            default_protection_class: 0,
            write_generation_counter: 0,
            bsd_flags: 0,
            owner: 0,
            group: 0,
            mode: S_IFDIR | (mode & 0o7777),
            pad1: 0,
            uncompressed_size: 0,
            name: Some(String::from(name)),
            dstream: None,
            sparse_bytes: None,
            rdev: None,
            document_id: None,
            extra_xfields: Vec::new(),
        }
    }

    pub fn new_file(
        parent_id: u64,
        _oid: u64,
        private_id: u64,
        mode: u16,
        name: &str,
        dstream: Option<FsDstream>,
        now_ns: u64,
    ) -> Self {
        Self {
            parent_id,
            private_id,
            create_time: now_ns,
            mod_time: now_ns,
            change_time: now_ns,
            access_time: now_ns,
            internal_flags: INODE_NO_RSRC_FORK,
            nchildren_or_nlink: 1,
            default_protection_class: 0,
            write_generation_counter: 0,
            bsd_flags: 0,
            owner: 0,
            group: 0,
            mode: S_IFREG | (mode & 0o7777),
            pad1: 0,
            uncompressed_size: 0,
            name: Some(String::from(name)),
            dstream,
            sparse_bytes: None,
            rdev: None,
            document_id: None,
            extra_xfields: Vec::new(),
        }
    }

    pub fn new_symlink(parent_id: u64, oid: u64, mode: u16, name: &str, now_ns: u64) -> Self {
        Self {
            parent_id,
            private_id: oid,
            create_time: now_ns,
            mod_time: now_ns,
            change_time: now_ns,
            access_time: now_ns,
            internal_flags: INODE_NO_RSRC_FORK,
            nchildren_or_nlink: 1,
            default_protection_class: 0,
            write_generation_counter: 0,
            bsd_flags: 0,
            owner: 0,
            group: 0,
            mode: S_IFLNK | (mode & 0o7777),
            pad1: 0,
            uncompressed_size: 0,
            name: Some(String::from(name)),
            dstream: None,
            sparse_bytes: None,
            rdev: None,
            document_id: None,
            extra_xfields: Vec::new(),
        }
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        (self.bsd_flags & APFS_UF_COMPRESSED) != 0
    }

    #[inline]
    pub fn file_size(&self) -> u64 {
        if self.is_compressed() && self.uncompressed_size > 0 {
            return self.uncompressed_size;
        }
        self.dstream.map(|d| d.size).unwrap_or(0)
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    #[inline]
    pub fn is_regular(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    pub fn encode_key(oid: u64) -> Vec<u8> {
        pack_jkey_hdr(oid, APFS_TYPE_INODE).to_le_bytes().to_vec()
    }

    pub fn decode(val: &[u8]) -> Result<Self, ApfsError> {
        if val.len() < 92 {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut inode = Self {
            parent_id: rd_u64(val, 0x00)?,
            private_id: rd_u64(val, 0x08)?,
            create_time: rd_u64(val, 0x10)?,
            mod_time: rd_u64(val, 0x18)?,
            change_time: rd_u64(val, 0x20)?,
            access_time: rd_u64(val, 0x28)?,
            internal_flags: rd_u64(val, 0x30)?,
            nchildren_or_nlink: rd_u32(val, 0x38)?,
            default_protection_class: rd_u32(val, 0x3C)?,
            write_generation_counter: rd_u32(val, 0x40)?,
            bsd_flags: rd_u32(val, 0x44)?,
            owner: rd_u32(val, 0x48)?,
            group: rd_u32(val, 0x4C)?,
            mode: rd_u16(val, 0x50)?,
            pad1: rd_u16(val, 0x52)?,
            uncompressed_size: rd_u64(val, 0x54)?,
            name: None,
            dstream: None,
            sparse_bytes: None,
            rdev: None,
            document_id: None,
            extra_xfields: Vec::new(),
        };
        if val.len() > 92 {
            for xf in decode_xf_blob(&val[92..])? {
                match xf.x_type {
                    INO_EXT_TYPE_NAME => {
                        let s = trim_nul_utf8(&xf.data);
                        inode.name = Some(s);
                    }
                    INO_EXT_TYPE_DSTREAM if xf.data.len() >= 40 => {
                        inode.dstream = Some(FsDstream::decode(&xf.data)?);
                    }
                    INO_EXT_TYPE_SPARSE_BYTES if xf.data.len() >= 8 => {
                        inode.sparse_bytes = Some(rd_u64(&xf.data, 0)?);
                    }
                    INO_EXT_TYPE_RDEV if xf.data.len() >= 4 => {
                        inode.rdev = Some(rd_u32(&xf.data, 0)?);
                    }
                    INO_EXT_TYPE_DOCUMENT_ID if xf.data.len() >= 4 => {
                        inode.document_id = Some(rd_u32(&xf.data, 0)?);
                    }
                    _ => inode.extra_xfields.push(xf),
                }
            }
        }
        Ok(inode)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; 92];
        wr_u64(&mut out, 0x00, self.parent_id);
        wr_u64(&mut out, 0x08, self.private_id);
        wr_u64(&mut out, 0x10, self.create_time);
        wr_u64(&mut out, 0x18, self.mod_time);
        wr_u64(&mut out, 0x20, self.change_time);
        wr_u64(&mut out, 0x28, self.access_time);
        wr_u64(&mut out, 0x30, self.internal_flags);
        wr_u32(&mut out, 0x38, self.nchildren_or_nlink);
        wr_u32(&mut out, 0x3C, self.default_protection_class);
        wr_u32(&mut out, 0x40, self.write_generation_counter);
        wr_u32(&mut out, 0x44, self.bsd_flags);
        wr_u32(&mut out, 0x48, self.owner);
        wr_u32(&mut out, 0x4C, self.group);
        wr_u16(&mut out, 0x50, self.mode);
        wr_u16(&mut out, 0x52, self.pad1);
        wr_u64(&mut out, 0x54, self.uncompressed_size);

        let mut xfs: Vec<XField> = Vec::new();
        if let Some(doc_id) = self.document_id {
            xfs.push(XField {
                x_type: INO_EXT_TYPE_DOCUMENT_ID,
                x_flags: XF_DO_NOT_COPY,
                data: doc_id.to_le_bytes().to_vec(),
            });
        }
        if let Some(ref name) = self.name {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            xfs.push(XField {
                x_type: INO_EXT_TYPE_NAME,
                x_flags: XF_DO_NOT_COPY,
                data: bytes,
            });
        }
        if let Some(ds) = self.dstream {
            xfs.push(XField {
                x_type: INO_EXT_TYPE_DSTREAM,
                x_flags: XF_SYSTEM_FIELD,
                data: ds.encode(),
            });
        }
        if let Some(sb) = self.sparse_bytes {
            if sb > 0 {
                xfs.push(XField {
                    x_type: INO_EXT_TYPE_SPARSE_BYTES,
                    x_flags: XF_SYSTEM_FIELD | XF_CHILDREN_INHERIT,
                    data: sb.to_le_bytes().to_vec(),
                });
            }
        }
        if let Some(rdev) = self.rdev {
            xfs.push(XField {
                x_type: INO_EXT_TYPE_RDEV,
                x_flags: XF_SYSTEM_FIELD,
                data: rdev.to_le_bytes().to_vec(),
            });
        }
        xfs.extend(self.extra_xfields.iter().cloned());
        encode_xf_blob(&xfs, &mut out);
        out
    }
}

// ---------------------------------------------------------------------------
// Directory Record (`APFS_TYPE_DIR_REC = 9`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsDirRec {
    pub parent_id: u64,
    pub name: String,
    pub file_id: u64,
    pub date_added: u64,
    pub flags: u16,
    pub sibling_id: Option<u64>,
}

impl FsDirRec {
    pub fn encode_key(parent_id: u64, name: &str, hashed: bool, case_insensitive: bool) -> Vec<u8> {
        let mut key = Vec::with_capacity(13 + name.len());
        key.extend_from_slice(&pack_jkey_hdr(parent_id, APFS_TYPE_DIR_REC).to_le_bytes());
        if hashed {
            let nl = apfs_drec_name_len_and_hash(name, case_insensitive);
            key.extend_from_slice(&nl.to_le_bytes());
        } else {
            let len_with_nul = (name.len() + 1) as u16;
            key.extend_from_slice(&len_with_nul.to_le_bytes());
        }
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        key
    }

    pub fn decode(key: &[u8], val: &[u8], hashed: bool) -> Result<Self, ApfsError> {
        if key.len() < 10 || val.len() < 18 {
            return Err(ApfsError::InvalidImageSize);
        }
        let (parent_id, rt) = unpack_jkey_hdr(rd_u64(key, 0)?);
        if rt != APFS_TYPE_DIR_REC {
            return Err(ApfsError::CorruptBTree);
        }
        let name = if hashed {
            if key.len() < 12 {
                return Err(ApfsError::InvalidImageSize);
            }
            let nl = rd_u32(key, 8)?;
            let nlen = (nl & 0x3FF) as usize;
            let end = (12 + nlen).min(key.len());
            trim_nul_utf8(&key[12..end])
        } else {
            let nlen = rd_u16(key, 8)? as usize;
            let end = (10 + nlen).min(key.len());
            trim_nul_utf8(&key[10..end])
        };
        let file_id = rd_u64(val, 0)?;
        let date_added = rd_u64(val, 8)?;
        let flags = rd_u16(val, 16)?;
        let mut sibling_id = None;
        if val.len() > 18 {
            for xf in decode_xf_blob(&val[18..])? {
                if xf.x_type == DREC_EXT_TYPE_SIBLING_ID && xf.data.len() >= 8 {
                    sibling_id = Some(rd_u64(&xf.data, 0)?);
                }
            }
        }
        Ok(Self {
            parent_id,
            name,
            file_id,
            date_added,
            flags,
            sibling_id,
        })
    }

    pub fn encode_val(&self) -> Vec<u8> {
        let mut val = vec![0u8; 18];
        wr_u64(&mut val, 0, self.file_id);
        wr_u64(&mut val, 8, self.date_added);
        wr_u16(&mut val, 16, self.flags);
        if let Some(sid) = self.sibling_id {
            let xfs = [XField {
                x_type: DREC_EXT_TYPE_SIBLING_ID,
                x_flags: XF_DO_NOT_COPY,
                data: sid.to_le_bytes().to_vec(),
            }];
            encode_xf_blob(&xfs, &mut val);
        }
        val
    }
}

/// Convert POSIX `mode & S_IFMT` to APFS `j_drec_val_t.flags` (`DT_*`).
#[inline]
pub fn mode_to_dt(mode: u16) -> u16 {
    match mode & S_IFMT {
        S_IFDIR => DT_DIR,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFIFO => DT_FIFO,
        S_IFCHR => DT_CHR,
        S_IFBLK => DT_BLK,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// File Extent (`APFS_TYPE_FILE_EXTENT = 8`, 16B key, 24B val)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsFileExtent {
    pub private_id: u64,
    pub logical_addr: u64,
    pub length: u64,
    pub flags: u8,
    /// Physical block address (`0` denotes a sparse zero hole).
    pub phys_block_num: u64,
    pub crypto_id: u64,
}

impl FsFileExtent {
    pub fn encode_key(private_id: u64, logical_addr: u64) -> Vec<u8> {
        let mut k = vec![0u8; 16];
        wr_u64(&mut k, 0, pack_jkey_hdr(private_id, APFS_TYPE_FILE_EXTENT));
        wr_u64(&mut k, 8, logical_addr);
        k
    }

    pub fn encode_val(&self) -> Vec<u8> {
        let mut v = vec![0u8; 24];
        let lf = (self.length & FILE_EXTENT_LEN_MASK) | ((self.flags as u64) << 56);
        wr_u64(&mut v, 0, lf);
        wr_u64(&mut v, 8, self.phys_block_num);
        wr_u64(&mut v, 16, self.crypto_id);
        v
    }

    pub fn decode(key: &[u8], val: &[u8]) -> Result<Self, ApfsError> {
        if key.len() < 16 || val.len() < 24 {
            return Err(ApfsError::InvalidImageSize);
        }
        let (private_id, rt) = unpack_jkey_hdr(rd_u64(key, 0)?);
        if rt != APFS_TYPE_FILE_EXTENT {
            return Err(ApfsError::CorruptBTree);
        }
        let logical_addr = rd_u64(key, 8)?;
        let lf = rd_u64(val, 0)?;
        Ok(Self {
            private_id,
            logical_addr,
            length: lf & FILE_EXTENT_LEN_MASK,
            flags: (lf >> 56) as u8,
            phys_block_num: rd_u64(val, 8)?,
            crypto_id: rd_u64(val, 16)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Extended Attribute (`APFS_TYPE_XATTR = 4`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsXattrPayload {
    Inline(Vec<u8>),
    Dstream {
        xattr_obj_id: u64,
        dstream: FsDstream,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsXattr {
    pub oid: u64,
    pub name: String,
    pub flags: u16,
    pub payload: FsXattrPayload,
}

impl FsXattr {
    pub fn encode_key(oid: u64, name: &str) -> Vec<u8> {
        let mut k = Vec::with_capacity(11 + name.len());
        k.extend_from_slice(&pack_jkey_hdr(oid, APFS_TYPE_XATTR).to_le_bytes());
        k.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
        k.extend_from_slice(name.as_bytes());
        k.push(0);
        k
    }

    pub fn encode_val(&self) -> Vec<u8> {
        match &self.payload {
            FsXattrPayload::Inline(data) => {
                let mut v = Vec::with_capacity(4 + data.len());
                v.extend_from_slice(&self.flags.to_le_bytes());
                v.extend_from_slice(&(data.len() as u16).to_le_bytes());
                v.extend_from_slice(data);
                v
            }
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            } => {
                let mut v = Vec::with_capacity(52);
                v.extend_from_slice(&self.flags.to_le_bytes());
                v.extend_from_slice(&48u16.to_le_bytes());
                v.extend_from_slice(&xattr_obj_id.to_le_bytes());
                v.extend_from_slice(&dstream.encode());
                v
            }
        }
    }

    pub fn decode(key: &[u8], val: &[u8]) -> Result<Self, ApfsError> {
        if key.len() < 10 || val.len() < 4 {
            return Err(ApfsError::InvalidImageSize);
        }
        let (oid, rt) = unpack_jkey_hdr(rd_u64(key, 0)?);
        if rt != APFS_TYPE_XATTR {
            return Err(ApfsError::CorruptBTree);
        }
        let nlen = rd_u16(key, 8)? as usize;
        let end = (10 + nlen).min(key.len());
        let name = trim_nul_utf8(&key[10..end]);
        let flags = rd_u16(val, 0)?;
        let dlen = rd_u16(val, 2)? as usize;
        if 4 + dlen > val.len() {
            return Err(ApfsError::InvalidImageSize);
        }
        let body = &val[4..4 + dlen];
        let payload = if (flags & XATTR_DATA_STREAM) != 0 {
            if body.len() < 48 {
                return Err(ApfsError::InvalidImageSize);
            }
            let xattr_obj_id = rd_u64(body, 0)?;
            let dstream = FsDstream::decode(&body[8..48])?;
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            }
        } else {
            FsXattrPayload::Inline(body.to_vec())
        };
        Ok(Self {
            oid,
            name,
            flags,
            payload,
        })
    }

    /// Encode an Apple APFS symlink target as `com.apple.fs.symlink` xattr
    /// (`flags = XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED = 0x6`, NUL-terminated).
    pub fn new_symlink(oid: u64, target: &str) -> Self {
        let mut bytes = target.as_bytes().to_vec();
        bytes.push(0);
        Self {
            oid,
            name: String::from(APFS_SYMLINK_XATTR_NAME),
            flags: XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED,
            payload: FsXattrPayload::Inline(bytes),
        }
    }
}

// ---------------------------------------------------------------------------
// Data Stream Refcount (`APFS_TYPE_DSTREAM_ID = 6`) & Hardlinks (`5`, `12`)
// ---------------------------------------------------------------------------

pub fn encode_dstream_id_kv(private_id: u64, refcnt: u32) -> (Vec<u8>, Vec<u8>) {
    (
        pack_jkey_hdr(private_id, APFS_TYPE_DSTREAM_ID)
            .to_le_bytes()
            .to_vec(),
        refcnt.to_le_bytes().to_vec(),
    )
}

pub fn encode_sibling_link_kv(
    inode_oid: u64,
    sibling_id: u64,
    parent_id: u64,
    name: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 16];
    wr_u64(&mut k, 0, pack_jkey_hdr(inode_oid, APFS_TYPE_SIBLING_LINK));
    wr_u64(&mut k, 8, sibling_id);

    let mut v = Vec::with_capacity(11 + name.len());
    v.extend_from_slice(&parent_id.to_le_bytes());
    v.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    (k, v)
}

pub fn decode_sibling_link(key: &[u8], val: &[u8]) -> Result<(u64, u64, u64, String), ApfsError> {
    if key.len() < 16 || val.len() < 10 {
        return Err(ApfsError::InvalidImageSize);
    }
    let (inode_oid, _) = unpack_jkey_hdr(rd_u64(key, 0)?);
    let sibling_id = rd_u64(key, 8)?;
    let parent_id = rd_u64(val, 0)?;
    let nlen = rd_u16(val, 8)? as usize;
    let end = (10 + nlen).min(val.len());
    let name = trim_nul_utf8(&val[10..end]);
    Ok((inode_oid, sibling_id, parent_id, name))
}

pub fn encode_sibling_map_kv(sibling_id: u64, file_id: u64) -> (Vec<u8>, Vec<u8>) {
    (
        pack_jkey_hdr(sibling_id, APFS_TYPE_SIBLING_MAP)
            .to_le_bytes()
            .to_vec(),
        file_id.to_le_bytes().to_vec(),
    )
}

// ---------------------------------------------------------------------------
// Physical Extent Reference Tree (`extentref_tree`, `APFS_TYPE_EXTENT = 2`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysExtentRef {
    pub paddr: u64,
    pub block_count: u64,
    pub kind: u64,
    pub owning_obj_id: u64,
    pub refcnt: u32,
}

impl PhysExtentRef {
    pub fn encode_kv(&self) -> (Vec<u8>, Vec<u8>) {
        let k = pack_jkey_hdr(self.paddr, APFS_TYPE_EXTENT)
            .to_le_bytes()
            .to_vec();
        let mut v = vec![0u8; 20];
        let lk = (self.block_count & PEXT_LEN_MASK) | ((self.kind & 0xF) << OBJ_TYPE_SHIFT);
        wr_u64(&mut v, 0, lk);
        wr_u64(&mut v, 8, self.owning_obj_id);
        wr_u32(&mut v, 16, self.refcnt);
        (k, v)
    }

    pub fn decode(key: &[u8], val: &[u8]) -> Result<Self, ApfsError> {
        if key.len() < 8 || val.len() < 20 {
            return Err(ApfsError::InvalidImageSize);
        }
        let (paddr, _) = unpack_jkey_hdr(rd_u64(key, 0)?);
        let lk = rd_u64(val, 0)?;
        Ok(Self {
            paddr,
            block_count: lk & PEXT_LEN_MASK,
            kind: (lk >> OBJ_TYPE_SHIFT) & 0xF,
            owning_obj_id: rd_u64(val, 8)?,
            refcnt: rd_u32(val, 16)?,
        })
    }
}

/// Convert UTF-8 byte slice with optional trailing NUL(s) into a `String`.
pub fn trim_nul_utf8(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
