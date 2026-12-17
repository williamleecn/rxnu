//! Native Apple APFS Streaming On-Demand FS B-Tree Read, Path Resolution & Xattr Queries.
//!
//! Extracted from `native_volume.rs` to keep every module compact while preserving
//! 100% of `NativeApfsVolume`'s public & crate-internal inherent API.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::consts::*;
use crate::hash::{apfs_drec_hash22, apfs_names_equal, rd_u32, rd_u64};
use crate::native_btree::{btree_collect_all, btree_scan_range};
use crate::native_fs_records::{
    decode_sibling_link, trim_nul_utf8, unpack_jkey_hdr, FsDirRec, FsFileExtent, FsInodeVal,
    FsXattr, FsXattrPayload,
};
use crate::native_volume::{ApfsDirEntry, ApfsNodeInfo, ApfsNodeKind, NativeApfsVolume};
use crate::{ApfsCatalogEntry, ApfsError};

impl NativeApfsVolume {
    // -----------------------------------------------------------------------
    // Streaming On-Demand FS Tree Queries (Zero Full-Tree / Full-Disk Load)
    // -----------------------------------------------------------------------

    /// Stream all FS tree records sharing `(obj_id, rec_type)`.
    pub(crate) fn scan_fs_type(
        &mut self,
        obj_id: u64,
        rec_type: u8,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ApfsError> {
        let mut out = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_scan_range(
            &mut self.cache,
            root_pbn,
            addr,
            &|k| {
                if k.len() < 8 {
                    return Ordering::Less;
                }
                let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
                let (id, rt) = unpack_jkey_hdr(hdr);
                (id, rt).cmp(&(obj_id, rec_type))
            },
            &mut out,
        )?;
        Ok(out)
    }

    /// Look up a single child entry `name` inside directory `parent_oid` in `O(log N)` B-Tree steps.
    pub fn lookup_child(&mut self, parent_oid: u64, name: &str) -> Result<FsDirRec, ApfsError> {
        let mut matches = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        let hashed = self.hashed_drec;
        let ci = self.case_insensitive;

        if hashed {
            let target_hash = apfs_drec_hash22(name, ci);
            btree_scan_range(
                &mut self.cache,
                root_pbn,
                addr,
                &|k| {
                    if k.len() < 8 {
                        return Ordering::Less;
                    }
                    let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
                    let (id, rt) = unpack_jkey_hdr(hdr);
                    match (id, rt).cmp(&(parent_oid, APFS_TYPE_DIR_REC)) {
                        Ordering::Equal => {
                            if k.len() < 12 {
                                return Ordering::Less;
                            }
                            let nl = u32::from_le_bytes([k[8], k[9], k[10], k[11]]);
                            (nl >> 10).cmp(&target_hash)
                        }
                        ord => ord,
                    }
                },
                &mut matches,
            )?;
        } else {
            matches = self.scan_fs_type(parent_oid, APFS_TYPE_DIR_REC)?;
        }

        for (k, v) in matches {
            let drec = FsDirRec::decode(&k, &v, hashed)?;
            if apfs_names_equal(&drec.name, name, ci) {
                return Ok(drec);
            }
        }
        Err(ApfsError::NotFound)
    }

    /// Read inode metadata (`APFS_TYPE_INODE`) by OID.
    pub fn stat_oid(&mut self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_INODE)?;
        let (_, val) = rows.first().ok_or(ApfsError::NotFound)?;
        FsInodeVal::decode(val)
    }

    /// List all directory entries under `dir_oid`.
    pub fn readdir_oid(&mut self, dir_oid: u64) -> Result<Vec<FsDirRec>, ApfsError> {
        let rows = self.scan_fs_type(dir_oid, APFS_TYPE_DIR_REC)?;
        let hashed = self.hashed_drec;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            out.push(FsDirRec::decode(&k, &v, hashed)?);
        }
        Ok(out)
    }

    /// Read symlink target string from Apple spec `com.apple.fs.symlink` xattr.
    pub fn read_symlink_oid(&mut self, oid: u64) -> Result<String, ApfsError> {
        let raw = self.get_xattr_by_oid(oid, APFS_SYMLINK_XATTR_NAME)?;
        Ok(trim_nul_utf8(&raw))
    }

    /// Resolve an absolute or relative POSIX path to `(canonical_path, inode_oid)`.
    /// Follows intermediate symlinks automatically; follows the final component's
    /// symlink iff `follow_final` is `true`.
    pub fn resolve_path_with_canon(
        &mut self,
        path: &str,
        follow_final: bool,
    ) -> Result<(String, u64), ApfsError> {
        self.resolve_path_oid_depth(path, follow_final, 0)
    }

    /// Resolve an absolute or relative POSIX path to its inode OID.
    /// Follows intermediate symlinks automatically; follows the final component's
    /// symlink iff `follow_final` is `true`.
    pub fn resolve_path_oid(&mut self, path: &str, follow_final: bool) -> Result<u64, ApfsError> {
        self.resolve_path_oid_depth(path, follow_final, 0)
            .map(|(_, oid)| oid)
    }

    fn resolve_path_oid_depth(
        &mut self,
        path: &str,
        follow_final: bool,
        depth: usize,
    ) -> Result<(String, u64), ApfsError> {
        if depth > 40 {
            return Err(ApfsError::InvalidPath);
        }
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.is_empty() {
            return Ok((String::from("/"), APFS_ROOT_DIR_OID));
        }
        let mut cur_oid = APFS_ROOT_DIR_OID;
        let mut resolved_stack: Vec<String> = Vec::new();

        for (idx, &comp) in parts.iter().enumerate() {
            if comp == ".." {
                resolved_stack.pop();
                if cur_oid != APFS_ROOT_DIR_OID {
                    let ino = self.stat_oid(cur_oid)?;
                    cur_oid = if ino.parent_id == APFS_ROOT_DIR_PARENT_OID {
                        APFS_ROOT_DIR_OID
                    } else {
                        ino.parent_id
                    };
                }
                continue;
            }
            let drec = self.lookup_child(cur_oid, comp)?;
            let is_last = idx + 1 == parts.len();
            let is_symlink = (drec.flags & DREC_TYPE_MASK) == DT_LNK;
            if is_symlink && (!is_last || follow_final) {
                let target = self.read_symlink_oid(drec.file_id)?;
                let mut next_path = if target.starts_with('/') {
                    target
                } else {
                    let mut p = String::from("/");
                    for s in &resolved_stack {
                        p.push_str(s);
                        p.push('/');
                    }
                    p.push_str(&target);
                    p
                };
                if !is_last {
                    for rem in &parts[idx + 1..] {
                        next_path.push('/');
                        next_path.push_str(rem);
                    }
                }
                return self.resolve_path_oid_depth(&next_path, follow_final, depth + 1);
            }
            resolved_stack.push(drec.name);
            cur_oid = drec.file_id;
        }
        let canon = if resolved_stack.is_empty() {
            String::from("/")
        } else {
            let mut p = String::new();
            for s in &resolved_stack {
                p.push('/');
                p.push_str(s);
            }
            p
        };
        Ok((canon, cur_oid))
    }

    /// Cached lazy path lookup returning `(canonical_path, ApfsNodeInfo)` for VFS mounts.
    /// Caches both positive and `NotFound` results up to `PATH_CACHE_CAPACITY`.
    pub fn lookup_path(
        &mut self,
        path: &str,
        follow_leaf: bool,
    ) -> Result<(String, ApfsNodeInfo), ApfsError> {
        let key = (follow_leaf, String::from(path));
        if let Some(cached) = self.path_cache.get(&key) {
            return cached.clone().ok_or(ApfsError::NotFound);
        }
        let resolved = match self.resolve_path_with_canon(path, follow_leaf) {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                if self.path_cache.len() >= PATH_CACHE_CAPACITY {
                    if let Some(first) = self.path_cache.keys().next().cloned() {
                        self.path_cache.remove(&first);
                    }
                }
                self.path_cache.insert(key, None);
                return Err(ApfsError::NotFound);
            }
            Err(e) => return Err(e),
        };
        let (canon, oid) = resolved;
        let ino = self.stat_oid(oid)?;
        let mtime_unix = (ino.mod_time / 1_000_000_000) as i64;
        let (size, kind) = if ino.is_dir() {
            (0, ApfsNodeKind::Directory)
        } else if ino.is_symlink() {
            let target = self.read_symlink_oid(oid).unwrap_or_default();
            (target.len() as u64, ApfsNodeKind::Symlink { target })
        } else {
            let eff_sz = self.effective_file_size(oid, &ino);
            (
                eff_sz,
                ApfsNodeKind::RegularFile {
                    is_compressed: ino.is_compressed(),
                },
            )
        };
        let info = ApfsNodeInfo {
            oid,
            mode: ino.mode,
            size,
            mtime_unix,
            bsd_flags: ino.bsd_flags,
            kind,
        };
        if self.path_cache.len() >= PATH_CACHE_CAPACITY {
            if let Some(first) = self.path_cache.keys().next().cloned() {
                self.path_cache.remove(&first);
            }
        }
        self.path_cache.insert(key, Some((canon.clone(), info.clone())));
        Ok((canon, info))
    }

    /// Cached lazy `readdir` returning `Arc<[ApfsDirEntry]>` without stat'ing each child inode.
    pub fn readdir_entries(&mut self, path: &str) -> Result<Arc<[ApfsDirEntry]>, ApfsError> {
        let (_, info) = self.lookup_path(path, true)?;
        if !matches!(info.kind, ApfsNodeKind::Directory) {
            return Err(ApfsError::NotADirectory);
        }
        if let Some(cached) = self.dir_cache.get(&info.oid) {
            return Ok(Arc::clone(cached));
        }
        let drecs = self.readdir_oid(info.oid)?;
        let entries: Vec<ApfsDirEntry> = drecs
            .into_iter()
            .map(|d| ApfsDirEntry {
                name: d.name,
                oid: d.file_id,
                dtype: (d.flags & DREC_TYPE_MASK) as u8,
            })
            .collect();
        let arc_entries: Arc<[ApfsDirEntry]> = Arc::from(entries);
        if self.dir_cache.len() >= DIR_CACHE_CAPACITY {
            if let Some(&first) = self.dir_cache.keys().next() {
                self.dir_cache.remove(&first);
            }
        }
        self.dir_cache.insert(info.oid, Arc::clone(&arc_entries));
        Ok(arc_entries)
    }

    /// Reconstructs the POSIX path of `oid` by walking `FsInodeVal.parent_id` + `INO_EXT_TYPE_NAME`.
    pub fn resolve_oid_to_path(&mut self, oid: u64) -> Result<Option<String>, ApfsError> {
        if oid == APFS_ROOT_DIR_OID {
            return Ok(Some(String::from("/")));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = oid;
        for _ in 0..64 {
            if cur == APFS_ROOT_DIR_OID {
                break;
            }
            let ino = match self.stat_oid(cur) {
                Ok(v) => v,
                Err(ApfsError::NotFound) => return Ok(None),
                Err(e) => return Err(e),
            };
            let Some(name) = ino.name else {
                return Ok(None);
            };
            parts.push(name);
            if ino.parent_id == APFS_ROOT_DIR_PARENT_OID || ino.parent_id == cur {
                break;
            }
            cur = ino.parent_id;
        }
        if parts.is_empty() {
            return Ok(None);
        }
        parts.reverse();
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(&p);
        }
        Ok(Some(out))
    }

    pub fn stat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let ino = self.stat_oid(oid)?;
        Ok((oid, ino))
    }

    pub fn lstat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        let ino = self.stat_oid(oid)?;
        Ok((oid, ino))
    }

    pub fn readdir(&mut self, path: &str) -> Result<Vec<FsDirRec>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let ino = self.stat_oid(oid)?;
        if !ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        self.readdir_oid(oid)
    }

    pub fn read_symlink(&mut self, path: &str) -> Result<String, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.read_symlink_oid(oid)
    }

    /// List all `APFS_TYPE_FILE_EXTENT` extents belonging to `private_id` (or `xattr_obj_id`).
    pub fn read_extents(&mut self, data_oid: u64) -> Result<Vec<FsFileExtent>, ApfsError> {
        let rows = self.scan_fs_type(data_oid, APFS_TYPE_FILE_EXTENT)?;
        let mut exts = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            exts.push(FsFileExtent::decode(&k, &v)?);
        }
        Ok(exts)
    }

    /// Cached list of all `APFS_TYPE_FILE_EXTENT` extents belonging to `data_oid`.
    fn read_extents_cached(&mut self, data_oid: u64) -> Result<Arc<[FsFileExtent]>, ApfsError> {
        if let Some(hit) = self.extent_cache.get(&data_oid) {
            return Ok(Arc::clone(hit));
        }
        let exts = self.read_extents(data_oid)?;
        let arc_exts: Arc<[FsFileExtent]> = Arc::from(exts);
        if self.extent_cache.len() >= EXTENT_CACHE_CAPACITY {
            if let Some(&first) = self.extent_cache.keys().next() {
                self.extent_cache.remove(&first);
            }
        }
        self.extent_cache.insert(data_oid, Arc::clone(&arc_exts));
        Ok(arc_exts)
    }

    /// Stream bytes `[offset .. offset + out.len())` directly from disk extents of `data_oid`
    /// clamped to `logical_size`. Fills sparse holes (`phys_block_num == 0`) with zeros and
    /// batches contiguous aligned 4 KiB blocks in `<= 64 KiB` DMA requests.
    pub fn read_dstream_range(
        &mut self,
        data_oid: u64,
        logical_size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if offset >= logical_size || out.is_empty() {
            return Ok(0);
        }
        let to_read = ((logical_size - offset) as usize).min(out.len());
        // Pre-zero so sparse holes / unmapped regions automatically read as 0.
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
            if ext_end <= offset {
                continue;
            }
            if ext.phys_block_num == 0 {
                // Sparse hole: already zero-filled.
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

    /// Streaming range read for a regular file by OID (transparently decompressing `UF_COMPRESSED`
    /// `com.apple.decmpfs` files across Types `1`/`3`/`4`/`7`/`8`/`9`!).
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
        let ino = self.stat_oid(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if ino.is_compressed() {
            return self.read_compressed_file_range(oid, &ino, offset, out);
        }
        let size = ino.file_size();
        self.read_dstream_range(ino.private_id, size, offset, out)
    }

    /// Read an entire file by POSIX path (transparently decompressing `com.apple.decmpfs` files).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let (oid, ino) = self.stat_path(path)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        let size = self.effective_file_size(oid, &ino) as usize;
        let mut buf = vec![0u8; size];
        if size > 0 {
            let got = self.read_file_range_by_oid(oid, 0, &mut buf)?;
            buf.truncate(got);
        }
        Ok(buf)
    }

    /// Look up raw `FsXattr` metadata by OID without eagerly reading a `Dstream` payload.
    pub fn lookup_xattr_raw_by_oid(&mut self, oid: u64, name: &str) -> Result<FsXattr, ApfsError> {
        let target_key = FsXattr::encode_key(oid, name);
        let mut matches = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_scan_range(
            &mut self.cache,
            root_pbn,
            addr,
            &|k| crate::native_fs_records::cmp_fs_key(k, &target_key, self.hashed_drec),
            &mut matches,
        )?;
        let (k, v) = matches.first().ok_or(ApfsError::NotFound)?;
        FsXattr::decode(k, v)
    }

    /// Stream bytes `[offset .. offset + out.len())` from either an inline or dstream xattr payload.
    pub fn read_xattr_payload_range(
        &mut self,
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
            } => self.read_dstream_range(*xattr_obj_id, dstream.size, offset, out),
        }
    }

    /// Read an extended attribute by OID (transparently handling both inline and external dstream xattrs).
    pub fn get_xattr_by_oid(&mut self, oid: u64, name: &str) -> Result<Vec<u8>, ApfsError> {
        let xa = self.lookup_xattr_raw_by_oid(oid, name)?;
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
                    let _ = self.read_dstream_range(xattr_obj_id, dstream.size, 0, &mut buf)?;
                }
                Ok(buf)
            }
        }
    }

    pub fn get_xattr(&mut self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        self.get_xattr_by_oid(oid, name)
    }

    pub fn get_xattr_nofollow(&mut self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.get_xattr_by_oid(oid, name)
    }

    /// List all user extended attribute names on `oid` (omitting internal `com.apple.fs.symlink`).
    pub fn list_xattrs_by_oid(&mut self, oid: u64) -> Result<Vec<String>, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_XATTR)?;
        let mut names = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let xa = FsXattr::decode(&k, &v)?;
            if xa.name != APFS_SYMLINK_XATTR_NAME {
                names.push(xa.name);
            }
        }
        Ok(names)
    }

    pub fn list_xattrs(&mut self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        self.list_xattrs_by_oid(oid)
    }

    pub fn list_xattrs_nofollow(&mut self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.list_xattrs_by_oid(oid)
    }

    /// Export all user extended attributes `(rel_path, attr_name, value)` across the volume
    /// (excluding internal `com.apple.fs.symlink`) for VFS hydration on cold mount.
    pub fn export_all_xattrs(&mut self) -> Result<Vec<(String, String, Vec<u8>)>, ApfsError> {
        let catalog = self.export_catalog_entries()?;
        let mut out = Vec::new();
        for entry in catalog {
            let (path, oid) = match entry {
                ApfsCatalogEntry::Directory { path, oid }
                | ApfsCatalogEntry::Symlink { path, oid, .. }
                | ApfsCatalogEntry::RegularFile { path, oid, .. } => (path, oid),
            };
            let names = self.list_xattrs_by_oid(oid)?;
            for name in names {
                if let Ok(val) = self.get_xattr_by_oid(oid, &name) {
                    out.push((path.clone(), name, val));
                }
            }
        }
        Ok(out)
    }

    /// List hardlink sibling records `(sibling_id, parent_id, name)` for `oid`.
    pub fn list_hardlinks(&mut self, oid: u64) -> Result<Vec<(u64, u64, String)>, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_SIBLING_LINK)?;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let (_, sid, par, name) = decode_sibling_link(&k, &v)?;
            out.push((sid, par, name));
        }
        Ok(out)
    }

    /// Look up `DSTREAM_ID` refcount for `private_id` (defaults to `1` if omitted).
    pub fn dstream_refcnt(&mut self, private_id: u64) -> Result<u32, ApfsError> {
        let rows = self.scan_fs_type(private_id, APFS_TYPE_DSTREAM_ID)?;
        if let Some((_, v)) = rows.first() {
            if v.len() >= 4 {
                return rd_u32(v, 0);
            }
        }
        Ok(1)
    }

    /// Walk only the FS tree metadata (ZERO file data reads!) to export a flat catalog
    /// compatible with RXNU's VFS lazy-backed directory tree hydration.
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

    /// Helper: split POSIX path into `(parent_oid, leaf_name)`.
    pub(crate) fn split_parent_and_name(&mut self, path: &str) -> Result<(u64, String), ApfsError> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(ApfsError::InvalidPath);
        }
        let (parent_str, leaf) = match trimmed.rfind('/') {
            Some(0) => ("/", &trimmed[1..]),
            Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
            None => ("/", trimmed),
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(ApfsError::InvalidPath);
        }
        let parent_oid = self.resolve_path_oid(parent_str, true)?;
        let parent_ino = self.stat_oid(parent_oid)?;
        if !parent_ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        Ok((parent_oid, String::from(leaf)))
    }
}
