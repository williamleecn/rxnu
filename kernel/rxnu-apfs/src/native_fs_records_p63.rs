#![forbid(unsafe_code)]
//! Native Apple APFS `j_inode_val_t` (`APFS_TYPE_INODE = 3`, 92B fixed + `xf_blob_t`)
//! Record Codec (extracted from `native_fs_records.rs`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{decode_xf_blob, encode_xf_blob, pack_jkey_hdr, trim_nul_utf8, FsDstream, XField};
use crate::consts::*;
use crate::hash::{rd_u16, rd_u32, rd_u64, wr_u16, wr_u32, wr_u64};
use crate::ApfsError;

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
