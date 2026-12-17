//! Native Apple APFS Directory, File Extent, Extended Attribute, Sibling Link & ExtentRef Record Codecs.
//!
//! Re-exported from `crate::native_fs_records` so all public and crate-internal paths remain identical.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::{apfs_drec_name_len_and_hash, rd_u16, rd_u32, rd_u64, wr_u16, wr_u32, wr_u64};
use crate::native_fs_records::{
    decode_xf_blob, encode_xf_blob, pack_jkey_hdr, trim_nul_utf8, unpack_jkey_hdr, FsDstream,
    XField,
};
use crate::ApfsError;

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
