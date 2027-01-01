//! Streaming Data Stream Range Reads, Extended Attributes, Hardlinks & Catalog Export on `NativeApfsVolume`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_storage::BlockDevice;

use super::btree_scan_range_shared;
use crate::consts::*;
use crate::hash::{rd_u32, rd_u64};
use crate::native_btree::btree_collect_all;
use crate::native_fs_records::{
    cmp_fs_key, decode_sibling_link, trim_nul_utf8, unpack_jkey_hdr, FsDirRec, FsFileExtent,
    FsInodeVal, FsXattr, FsXattrPayload,
};
use crate::native_volume::NativeApfsVolume;
use crate::{ApfsCatalogEntry, ApfsError};

/// Immutable uncompressed APFS file extent snapshot allowing lock-free parallel `BlockDevice`
/// reads (`dyld_shared_cache`, `Assets.car`, frameworks, Mach-O binaries) without ever holding
/// `NativeApfsVolume`'s metadata spinlock during SATA/NVMe DMA!
#[derive(Clone)]
pub struct DirectImmutableExtents {
    device: Arc<dyn BlockDevice>,
    partition_start_lba: u64,
    block_size: usize,
    logical_size: u64,
    extents: Arc<[FsFileExtent]>,
}

impl DirectImmutableExtents {
    #[inline]
    fn pbn_to_lba(&self, pbn: u64) -> Result<u64, ApfsError> {
        let sectors_per_blk = (self.block_size / 512) as u64;
        let step = if sectors_per_blk == 0 {
            SECTORS_PER_APFS_BLOCK
        } else {
            sectors_per_blk
        };
        pbn.checked_mul(step)
            .and_then(|off| self.partition_start_lba.checked_add(off))
            .ok_or(ApfsError::InvalidImageSize)
    }

    pub fn read_range(&self, offset: u64, out: &mut [u8]) -> Result<usize, ApfsError> {
        if offset >= self.logical_size || out.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(out.len());
        out[..to_read].fill(0);
        let block_sz = self.block_size;
        let bs = block_sz as u64;
        let end_off = offset + to_read as u64;
        let first_idx = self
            .extents
            .partition_point(|ext| ext.logical_addr.saturating_add(ext.length) <= offset);
        let mut blk_buf: Option<Vec<u8>> = None;
        const MAX_BATCH_BLOCKS: usize = 16;

        for ext in &self.extents[first_idx..] {
            let ext_start = ext.logical_addr;
            if ext_start >= end_off {
                break;
            }
            let ext_end = ext.logical_addr.saturating_add(ext.length);
            if ext_end <= offset || ext.phys_block_num == 0 {
                continue;
            }
            let ov_start = offset.max(ext_start);
            let ov_end = end_off.min(ext_end);
            let mut cur = ov_start;
            while cur < ov_end {
                let rel_in_ext = cur - ext_start;
                let blk_idx = rel_in_ext / bs;
                let blk_off = (rel_in_ext % bs) as usize;
                let rem = (ov_end - cur) as usize;
                let dst_off = (cur - offset) as usize;
                if blk_off == 0 && rem >= block_sz {
                    let full_blocks = (rem / block_sz).min(MAX_BATCH_BLOCKS);
                    let batch_bytes = full_blocks * block_sz;
                    let lba = self.pbn_to_lba(ext.phys_block_num + blk_idx)?;
                    self.device
                        .read_sectors(lba, &mut out[dst_off..dst_off + batch_bytes])
                        .map_err(|_| ApfsError::IoError)?;
                    cur += batch_bytes as u64;
                } else {
                    let take = rem.min(block_sz - blk_off);
                    let scratch = blk_buf.get_or_insert_with(|| vec![0u8; block_sz]);
                    let lba = self.pbn_to_lba(ext.phys_block_num + blk_idx)?;
                    self.device
                        .read_sectors(lba, scratch)
                        .map_err(|_| ApfsError::IoError)?;
                    out[dst_off..dst_off + take]
                        .copy_from_slice(&scratch[blk_off..blk_off + take]);
                    cur += take as u64;
                }
            }
        }
        Ok(to_read)
    }
}

impl NativeApfsVolume {
    /// Returns a lock-free [`DirectImmutableExtents`] descriptor for an uncompressed regular
    /// file on a sealed/read-only volume, or `Ok(None)` if the inode is `UF_COMPRESSED`.
    pub fn snapshot_immutable_uncompressed_extents_shared(
        &self,
        oid: u64,
    ) -> Result<Option<DirectImmutableExtents>, ApfsError> {
        let ino = self.stat_oid_shared(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if ino.is_compressed() {
            return Ok(None);
        }
        let logical_size = ino.file_size();
        let extents = self.read_extents_cached(ino.private_id)?;
        Ok(Some(DirectImmutableExtents {
            device: Arc::clone(self.cache.device()),
            partition_start_lba: self.cache.partition_start_lba(),
            block_size: self.block_size(),
            logical_size,
            extents,
        }))
    }

    pub fn snapshot_immutable_uncompressed_extents(
        &mut self,
        oid: u64,
    ) -> Result<Option<DirectImmutableExtents>, ApfsError> {
        self.snapshot_immutable_uncompressed_extents_shared(oid)
    }

    /// Concurrent (`&self`) list of all `APFS_TYPE_FILE_EXTENT` extents belonging to `data_oid`.
    pub fn read_extents_shared(&self, data_oid: u64) -> Result<Vec<FsFileExtent>, ApfsError> {
        let rows = self.scan_fs_type_shared(data_oid, APFS_TYPE_FILE_EXTENT)?;
        let mut exts = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            exts.push(FsFileExtent::decode(&k, &v)?);
        }
        Ok(exts)
    }

    pub fn read_extents(&mut self, data_oid: u64) -> Result<Vec<FsFileExtent>, ApfsError> {
        self.read_extents_shared(data_oid)
    }

    /// Concurrent (`&self`) streaming byte range read from disk extents of `data_oid`.
    pub fn read_dstream_range_shared(
        &self,
        data_oid: u64,
        logical_size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if offset >= logical_size || out.is_empty() {
            return Ok(0);
        }
        let to_read = ((logical_size - offset) as usize).min(out.len());
        out[..to_read].fill(0);
        let block_sz = self.block_size();
        let bs = block_sz as u64;
        let end_off = offset + to_read as u64;
        let extents = self.read_extents_cached(data_oid)?;
        let first_idx =
            extents.partition_point(|ext| ext.logical_addr.saturating_add(ext.length) <= offset);
        let mut blk_buf: Option<Vec<u8>> = None;

        for ext in &extents[first_idx..] {
            let ext_start = ext.logical_addr;
            if ext_start >= end_off {
                break;
            }
            let ext_end = ext.logical_addr.saturating_add(ext.length);
            if ext_end <= offset || ext.phys_block_num == 0 {
                continue;
            }
            let ov_start = offset.max(ext_start);
            let ov_end = end_off.min(ext_end);
            let mut cur = ov_start;
            while cur < ov_end {
                let rel_in_ext = cur - ext_start;
                let blk_idx = rel_in_ext / bs;
                let blk_off = (rel_in_ext % bs) as usize;
                let rem = (ov_end - cur) as usize;
                let dst_off = (cur - offset) as usize;
                if blk_off == 0 && rem >= block_sz {
                    let full_blocks = rem / block_sz;
                    let batch_bytes = full_blocks * block_sz;
                    self.cache.read_blocks_uncached(
                        ext.phys_block_num + blk_idx,
                        &mut out[dst_off..dst_off + batch_bytes],
                    )?;
                    cur += batch_bytes as u64;
                } else {
                    let take = rem.min(block_sz - blk_off);
                    let scratch = blk_buf.get_or_insert_with(|| vec![0u8; block_sz]);
                    self.cache
                        .read_block_uncached(ext.phys_block_num + blk_idx, scratch)?;
                    out[dst_off..dst_off + take]
                        .copy_from_slice(&scratch[blk_off..blk_off + take]);
                    cur += take as u64;
                }
            }
        }
        Ok(to_read)
    }

    pub fn read_dstream_range(
        &mut self,
        data_oid: u64,
        logical_size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        self.read_dstream_range_shared(data_oid, logical_size, offset, out)
    }

    /// Concurrent (`&self`) streaming range read for an uncompressed regular file by OID.
    pub fn read_file_range_by_oid_shared(
        &self,
        oid: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        let ino = self.stat_oid_shared(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if ino.is_compressed() {
            return Err(ApfsError::InvalidImageSize);
        }
        let size = ino.file_size();
        self.read_dstream_range_shared(ino.private_id, size, offset, out)
    }

    /// Concurrent (`&self`) streaming range read for an uncompressed regular file by path.
    pub fn read_file_range_shared(
        &self,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, true)?;
        self.read_file_range_by_oid_shared(oid, offset, out)
    }

    /// Streaming range read for a regular file by OID (transparently decompressing `UF_COMPRESSED`
    /// `com.apple.decmpfs` files across Types `1`/`3`/`4`/`7`/`8`/`9`).
    pub fn read_file_range_by_oid(
        &mut self,
        oid: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(full) = self.decmpfs_cache.get_full(oid) {
            let off = offset as usize;
            if off >= full.len() {
                return Ok(0);
            }
            let take = (full.len() - off).min(out.len());
            out[..take].copy_from_slice(&full[off..off + take]);
            return Ok(take);
        }
        if let Some(table) = self.decmpfs_cache.get_table(oid) {
            return self.read_compressed_file_range_with_table(oid, &table, offset, out);
        }
        let ino = self.stat_oid_shared(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if ino.is_compressed() {
            return self.read_compressed_file_range(oid, &ino, offset, out);
        }
        let size = ino.file_size();
        self.read_dstream_range_shared(ino.private_id, size, offset, out)
    }

    /// Read an entire file by POSIX path (transparently decompressing `com.apple.decmpfs` files).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let (oid, ino) = self.stat_path(path)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        let raw_size = self.effective_file_size(oid, &ino);
        if raw_size > 256 * 1024 * 1024 {
            return Err(ApfsError::InvalidImageSize);
        }
        let size = raw_size as usize;
        let mut buf = vec![0u8; size];
        if size > 0 {
            let got = self.read_file_range_by_oid(oid, 0, &mut buf)?;
            buf.truncate(got);
        }
        Ok(buf)
    }

    /// Concurrent (`&self`) raw `FsXattr` lookup by OID.
    pub fn lookup_xattr_raw_by_oid_shared(
        &self,
        oid: u64,
        name: &str,
    ) -> Result<FsXattr, ApfsError> {
        let target_key = FsXattr::encode_key(oid, name);
        let mut matches = Vec::new();
        let hashed = self.hashed_drec;
        btree_scan_range_shared(
            &self.cache,
            self.root_tree_pbn,
            self.fs_addr(),
            &self.omap_cache,
            &|k| cmp_fs_key(k, &target_key, hashed),
            &mut matches,
        )?;
        let (k, v) = matches.first().ok_or(ApfsError::NotFound)?;
        FsXattr::decode(k, v)
    }

    pub fn lookup_xattr_raw_by_oid(&mut self, oid: u64, name: &str) -> Result<FsXattr, ApfsError> {
        self.lookup_xattr_raw_by_oid_shared(oid, name)
    }

    pub fn read_xattr_payload_range_shared(
        &self,
        payload: &FsXattrPayload,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        match payload {
            FsXattrPayload::Inline(data) => {
                let off = offset as usize;
                if off >= data.len() {
                    return Ok(0);
                }
                let take = (data.len() - off).min(out.len());
                out[..take].copy_from_slice(&data[off..off + take]);
                Ok(take)
            }
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            } => self.read_dstream_range_shared(*xattr_obj_id, dstream.size, offset, out),
        }
    }

    pub fn read_xattr_payload_range(
        &mut self,
        payload: &FsXattrPayload,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        self.read_xattr_payload_range_shared(payload, offset, out)
    }

    /// Concurrent (`&self`) extended attribute read by OID (inline and dstream xattrs).
    pub fn get_xattr_by_oid_shared(&self, oid: u64, name: &str) -> Result<Vec<u8>, ApfsError> {
        let xa = self.lookup_xattr_raw_by_oid_shared(oid, name)?;
        match xa.payload {
            FsXattrPayload::Inline(data) => Ok(data),
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            } => {
                const MAX_DIRECT_XATTR_READ: u64 = 16 * 1024 * 1024;
                if dstream.size > MAX_DIRECT_XATTR_READ {
                    return Err(ApfsError::InvalidImageSize);
                }
                let mut buf = vec![0u8; dstream.size as usize];
                if !buf.is_empty() {
                    let _ =
                        self.read_dstream_range_shared(xattr_obj_id, dstream.size, 0, &mut buf)?;
                }
                Ok(buf)
            }
        }
    }

    pub fn get_xattr_by_oid(&mut self, oid: u64, name: &str) -> Result<Vec<u8>, ApfsError> {
        self.get_xattr_by_oid_shared(oid, name)
    }

    /// Concurrent (`&self`) extended attribute read by path.
    pub fn get_xattr_shared(&self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, true)?;
        self.get_xattr_by_oid_shared(oid, name)
    }

    pub fn get_xattr(&mut self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        self.get_xattr_shared(path, name)
    }

    pub fn get_xattr_nofollow(&self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, false)?;
        self.get_xattr_by_oid_shared(oid, name)
    }

    /// Concurrent (`&self`) list of user extended attribute names on `oid`.
    pub fn list_xattrs_by_oid_shared(&self, oid: u64) -> Result<Vec<String>, ApfsError> {
        let rows = self.scan_fs_type_shared(oid, APFS_TYPE_XATTR)?;
        let mut names = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let xa = FsXattr::decode(&k, &v)?;
            if xa.name != APFS_SYMLINK_XATTR_NAME {
                names.push(xa.name);
            }
        }
        Ok(names)
    }

    pub fn list_xattrs_by_oid(&mut self, oid: u64) -> Result<Vec<String>, ApfsError> {
        self.list_xattrs_by_oid_shared(oid)
    }

    /// Concurrent (`&self`) list of user extended attribute names by path.
    pub fn list_xattrs_shared(&self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, true)?;
        self.list_xattrs_by_oid_shared(oid)
    }

    pub fn list_xattrs(&mut self, path: &str) -> Result<Vec<String>, ApfsError> {
        self.list_xattrs_shared(path)
    }

    pub fn list_xattrs_nofollow(&self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, false)?;
        self.list_xattrs_by_oid_shared(oid)
    }

    pub fn export_all_xattrs(&mut self) -> Result<Vec<(String, String, Vec<u8>)>, ApfsError> {
        let catalog = self.export_catalog_entries()?;
        let mut out = Vec::new();
        for entry in catalog {
            let (path, oid) = match entry {
                ApfsCatalogEntry::Directory { path, oid }
                | ApfsCatalogEntry::Symlink { path, oid, .. }
                | ApfsCatalogEntry::RegularFile { path, oid, .. } => (path, oid),
            };
            let names = self.list_xattrs_by_oid_shared(oid)?;
            for name in names {
                if let Ok(val) = self.get_xattr_by_oid_shared(oid, &name) {
                    out.push((path.clone(), name, val));
                }
            }
        }
        Ok(out)
    }

    pub fn list_hardlinks(&mut self, oid: u64) -> Result<Vec<(u64, u64, String)>, ApfsError> {
        let rows = self.scan_fs_type_shared(oid, APFS_TYPE_SIBLING_LINK)?;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let (_, sid, par, name) = decode_sibling_link(&k, &v)?;
            out.push((sid, par, name));
        }
        Ok(out)
    }

    pub fn dstream_refcnt(&mut self, private_id: u64) -> Result<u32, ApfsError> {
        let rows = self.scan_fs_type_shared(private_id, APFS_TYPE_DSTREAM_ID)?;
        if let Some((_, v)) = rows.first() {
            if v.len() >= 4 {
                return rd_u32(v, 0);
            }
        }
        Ok(1)
    }

    pub fn export_catalog_entries(&mut self) -> Result<Vec<ApfsCatalogEntry>, ApfsError> {
        let mut node_pbns = Vec::new();
        let mut all_kvs = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_collect_all(&mut self.cache, root_pbn, addr, &mut node_pbns, &mut all_kvs)?;

        let mut inodes: BTreeMap<u64, FsInodeVal> = BTreeMap::new();
        let mut children: BTreeMap<u64, Vec<FsDirRec>> = BTreeMap::new();
        let mut symlinks: BTreeMap<u64, String> = BTreeMap::new();

        for (k, v) in &all_kvs {
            if k.len() < 8 {
                continue;
            }
            let (id, rt) = unpack_jkey_hdr(rd_u64(k, 0)?);
            match rt {
                APFS_TYPE_INODE => {
                    if let Ok(ino) = FsInodeVal::decode(v) {
                        inodes.insert(id, ino);
                    }
                }
                APFS_TYPE_DIR_REC => {
                    if let Ok(drec) = FsDirRec::decode(k, v, self.hashed_drec) {
                        children.entry(drec.parent_id).or_default().push(drec);
                    }
                }
                APFS_TYPE_XATTR => {
                    if let Ok(xa) = FsXattr::decode(k, v) {
                        if xa.name == APFS_SYMLINK_XATTR_NAME {
                            if let FsXattrPayload::Inline(data) = xa.payload {
                                symlinks.insert(id, trim_nul_utf8(&data));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        let mut stack: Vec<(u64, String)> = vec![(APFS_ROOT_DIR_OID, String::from("/"))];
        while let Some((dir_oid, dir_path)) = stack.pop() {
            if let Some(entries) = children.get(&dir_oid) {
                for drec in entries {
                    let full_path = if dir_path == "/" {
                        let mut p = String::from("/");
                        p.push_str(&drec.name);
                        p
                    } else {
                        let mut p = dir_path.clone();
                        p.push('/');
                        p.push_str(&drec.name);
                        p
                    };
                    let Some(ino) = inodes.get(&drec.file_id) else {
                        continue;
                    };
                    if ino.is_dir() {
                        out.push(ApfsCatalogEntry::Directory {
                            path: full_path.clone(),
                            oid: drec.file_id,
                        });
                        stack.push((drec.file_id, full_path));
                    } else if ino.is_symlink() {
                        let target = symlinks.get(&drec.file_id).cloned().unwrap_or_default();
                        out.push(ApfsCatalogEntry::Symlink {
                            path: full_path,
                            oid: drec.file_id,
                            target,
                        });
                    } else {
                        out.push(ApfsCatalogEntry::RegularFile {
                            path: full_path,
                            oid: drec.file_id,
                            mode: ino.mode,
                            size_bytes: ino.file_size(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }
}
