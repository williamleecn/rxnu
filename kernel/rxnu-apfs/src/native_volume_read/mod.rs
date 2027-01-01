//! Native Apple APFS Streaming On-Demand FS B-Tree Read, Path Resolution & Xattr Queries.
//!
//! Provides 100% concurrent `&self` shared read operations backed by `NativeApfsVolume`'s
//! 16-shard 64B-aligned `IrqRwLock` block and metadata caches, while preserving all existing
//! `&mut self` method signatures as thin delegating wrappers for full caller compatibility.

mod extents_xattrs;
pub use extents_xattrs::DirectImmutableExtents;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{apfs_drec_hash22, apfs_names_equal, rd_u64};
use crate::native_btree::{ChildAddressing, NativeBTreeNode, OmapVal};
use crate::native_fs_records::{trim_nul_utf8, unpack_jkey_hdr, FsDirRec, FsInodeVal};
use crate::native_volume::{ApfsDirEntry, ApfsNodeInfo, ApfsNodeKind, NativeApfsVolume};
use crate::native_volume_cache::{shard_idx_str, shard_idx_u64, ShardedMetaCache};
use crate::ApfsError;

/// Shared (`&self`) multi-level Apple OMAP B-Tree lookup over the 16-shard block cache.
pub(crate) fn omap_lookup_shared(
    cache: &StreamingBlockCache,
    omap_tree_pbn: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<Option<OmapVal>, ApfsError> {
    let mut cur_pbn = omap_tree_pbn;
    let mut fixed_k = 16usize;
    let mut fixed_v = 16usize;

    for _depth in 0..16 {
        let (blk, verified) = cache.read_block_arc(cur_pbn)?;
        let node = NativeBTreeNode::parse(&blk, cur_pbn, !verified)?;
        if !verified {
            cache.mark_verified(cur_pbn);
        }
        if let Some(info) = node.info {
            if info.bt_key_size != 0 {
                fixed_k = info.bt_key_size as usize;
            }
            if info.bt_val_size != 0 {
                fixed_v = info.bt_val_size as usize;
            }
        }
        if node.btn_nkeys == 0 {
            return Ok(None);
        }
        let mut lo = 0u32;
        let mut hi = node.btn_nkeys;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
            if k.len() < 16 {
                return Err(ApfsError::CorruptBTree);
            }
            let oid = rd_u64(k, 0)?;
            let xid = rd_u64(k, 8)?;
            if (oid, xid) <= (target_oid, max_xid) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return Ok(None);
        }
        let (k, v) = node.entry(lo - 1, fixed_k, fixed_v)?;
        let oid = rd_u64(k, 0)?;
        if node.is_leaf() {
            if oid != target_oid || v.len() < 16 {
                return Ok(None);
            }
            let flags = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            let size = u32::from_le_bytes([v[4], v[5], v[6], v[7]]);
            let paddr = rd_u64(v, 8)?;
            return Ok(if paddr == 0 {
                None
            } else {
                Some(OmapVal { flags, size, paddr })
            });
        }
        if v.len() < 8 {
            return Err(ApfsError::CorruptBTree);
        }
        cur_pbn = rd_u64(v, 0)?;
    }
    Err(ApfsError::CorruptBTree)
}

/// Shared (`&self`) streaming B-Tree range scan backed by 16-shard block and OMAP caches.
pub(crate) fn btree_scan_range_shared<F>(
    cache: &StreamingBlockCache,
    root_pbn: u64,
    addr: ChildAddressing,
    omap_cache: &ShardedMetaCache<u64, u64>,
    key_cmp: &F,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError>
where
    F: Fn(&[u8]) -> Ordering,
{
    btree_scan_node_shared(cache, root_pbn, addr, omap_cache, 0, 0, 0, key_cmp, out)
}

#[allow(clippy::too_many_arguments)]
fn btree_scan_node_shared<F>(
    cache: &StreamingBlockCache,
    pbn: u64,
    addr: ChildAddressing,
    omap_cache: &ShardedMetaCache<u64, u64>,
    mut fixed_k: usize,
    mut fixed_v: usize,
    depth: usize,
    key_cmp: &F,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError>
where
    F: Fn(&[u8]) -> Ordering,
{
    if depth >= 16 {
        return Err(ApfsError::CorruptBTree);
    }
    let (blk, verified) = cache.read_block_arc(pbn)?;
    let node = NativeBTreeNode::parse(&blk, pbn, !verified)?;
    if !verified {
        cache.mark_verified(pbn);
    }
    if let Some(info) = node.info {
        fixed_k = info.bt_key_size as usize;
        fixed_v = info.bt_val_size as usize;
    }
    if node.btn_nkeys == 0 {
        return Ok(());
    }
    let mut lo = 0u32;
    let mut hi = node.btn_nkeys;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
        if key_cmp(k) == Ordering::Less {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if node.is_leaf() {
        for i in lo..node.btn_nkeys {
            let (k, v) = node.entry(i, fixed_k, fixed_v)?;
            match key_cmp(k) {
                Ordering::Less => continue,
                Ordering::Equal => out.push((k.to_vec(), v.to_vec())),
                Ordering::Greater => break,
            }
        }
        return Ok(());
    }
    let start_idx = lo.saturating_sub(1);
    let mut child_ids = Vec::new();
    for i in start_idx..node.btn_nkeys {
        let (k, v) = node.entry(i, fixed_k, fixed_v)?;
        if key_cmp(k) == Ordering::Greater {
            break;
        }
        if v.len() < 8 {
            return Err(ApfsError::CorruptBTree);
        }
        child_ids.push(rd_u64(v, 0)?);
    }
    for cid in child_ids {
        let child_pbn = match addr {
            ChildAddressing::Physical => cid,
            ChildAddressing::Virtual {
                omap_tree_pbn,
                max_xid,
            } => {
                let sidx = shard_idx_u64(cid);
                if let Some(hit_pbn) = omap_cache.get_cloned(sidx, &cid) {
                    hit_pbn
                } else {
                    let paddr = omap_lookup_shared(cache, omap_tree_pbn, cid, max_xid)?
                        .ok_or(ApfsError::CorruptBTree)?
                        .paddr;
                    omap_cache.insert(sidx, cid, paddr);
                    paddr
                }
            }
        };
        btree_scan_node_shared(
            cache,
            child_pbn,
            addr,
            omap_cache,
            fixed_k,
            fixed_v,
            depth + 1,
            key_cmp,
            out,
        )?;
    }
    Ok(())
}

impl NativeApfsVolume {
    /// Concurrent (`&self`) stream of all FS tree records sharing `(obj_id, rec_type)`.
    pub(crate) fn scan_fs_type_shared(
        &self,
        obj_id: u64,
        rec_type: u8,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ApfsError> {
        let mut out = Vec::new();
        btree_scan_range_shared(
            &self.cache,
            self.root_tree_pbn,
            self.fs_addr(),
            &self.omap_cache,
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

    /// Concurrent (`&self`) child lookup inside directory `parent_oid` in `O(log N)` steps.
    pub fn lookup_child_shared(&self, parent_oid: u64, name: &str) -> Result<FsDirRec, ApfsError> {
        if let Some(cached) = self.lookup_cached_dentry(parent_oid, name) {
            return cached;
        }
        let mut matches = Vec::new();
        let hashed = self.hashed_drec;
        let ci = self.case_insensitive;

        if hashed {
            let target_hash = apfs_drec_hash22(name, ci);
            btree_scan_range_shared(
                &self.cache,
                self.root_tree_pbn,
                self.fs_addr(),
                &self.omap_cache,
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
            matches = self.scan_fs_type_shared(parent_oid, APFS_TYPE_DIR_REC)?;
        }

        for (k, v) in matches {
            let drec = FsDirRec::decode(&k, &v, hashed)?;
            if apfs_names_equal(&drec.name, name, ci) {
                self.store_cached_dentry_hit(parent_oid, &drec);
                return Ok(drec);
            }
        }
        self.store_cached_dentry_miss(parent_oid, name);
        Err(ApfsError::NotFound)
    }

    pub fn lookup_child(&mut self, parent_oid: u64, name: &str) -> Result<FsDirRec, ApfsError> {
        self.lookup_child_shared(parent_oid, name)
    }

    /// Concurrent (`&self`) inode metadata (`APFS_TYPE_INODE`) read by OID.
    pub fn stat_oid_shared(&self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        if let Some(ino) = self.lookup_cached_inode(oid) {
            return Ok(ino);
        }
        let rows = self.scan_fs_type_shared(oid, APFS_TYPE_INODE)?;
        let (_, val) = rows.first().ok_or(ApfsError::NotFound)?;
        let ino = FsInodeVal::decode(val)?;
        self.store_cached_inode(oid, &ino);
        Ok(ino)
    }

    pub fn stat_oid(&mut self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        self.stat_oid_shared(oid)
    }

    /// Concurrent (`&self`) directory listing under `dir_oid`.
    pub fn readdir_oid_shared(&self, dir_oid: u64) -> Result<Vec<FsDirRec>, ApfsError> {
        let rows = self.scan_fs_type_shared(dir_oid, APFS_TYPE_DIR_REC)?;
        let hashed = self.hashed_drec;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            out.push(FsDirRec::decode(&k, &v, hashed)?);
        }
        self.seed_dentry_cache_from_drecs(dir_oid, &out);
        Ok(out)
    }

    pub fn readdir_oid(&mut self, dir_oid: u64) -> Result<Vec<FsDirRec>, ApfsError> {
        self.readdir_oid_shared(dir_oid)
    }

    /// Concurrent (`&self`) symlink target read from `com.apple.fs.symlink` xattr.
    pub fn read_symlink_oid_shared(&self, oid: u64) -> Result<String, ApfsError> {
        let raw = self.get_xattr_by_oid_shared(oid, APFS_SYMLINK_XATTR_NAME)?;
        Ok(trim_nul_utf8(&raw))
    }

    pub fn read_symlink_oid(&mut self, oid: u64) -> Result<String, ApfsError> {
        self.read_symlink_oid_shared(oid)
    }

    pub fn resolve_path_with_canon_shared(
        &self,
        path: &str,
        follow_final: bool,
    ) -> Result<(String, u64), ApfsError> {
        self.resolve_path_oid_depth_shared(path, follow_final, 0)
    }

    pub fn resolve_path_with_canon(
        &mut self,
        path: &str,
        follow_final: bool,
    ) -> Result<(String, u64), ApfsError> {
        self.resolve_path_with_canon_shared(path, follow_final)
    }

    pub fn resolve_path_oid_shared(
        &self,
        path: &str,
        follow_final: bool,
    ) -> Result<u64, ApfsError> {
        self.resolve_path_oid_depth_shared(path, follow_final, 0)
            .map(|(_, oid)| oid)
    }

    pub fn resolve_path_oid(&mut self, path: &str, follow_final: bool) -> Result<u64, ApfsError> {
        self.resolve_path_oid_shared(path, follow_final)
    }

    fn resolve_path_oid_depth_shared(
        &self,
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
                    let ino = self.stat_oid_shared(cur_oid)?;
                    cur_oid = if ino.parent_id == APFS_ROOT_DIR_PARENT_OID {
                        APFS_ROOT_DIR_OID
                    } else {
                        ino.parent_id
                    };
                }
                continue;
            }
            let drec = self.lookup_child_shared(cur_oid, comp)?;
            let is_last = idx + 1 == parts.len();
            let is_symlink = (drec.flags & DREC_TYPE_MASK) == DT_LNK;
            if is_symlink && (!is_last || follow_final) {
                let target = self.read_symlink_oid_shared(drec.file_id)?;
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
                return self.resolve_path_oid_depth_shared(&next_path, follow_final, depth + 1);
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

    #[inline]
    fn effective_file_size_shared(&self, oid: u64, ino: &FsInodeVal) -> u64 {
        if !ino.is_compressed() {
            return ino.dstream.map(|d| d.size).unwrap_or(0);
        }
        if ino.uncompressed_size > 0 {
            return ino.uncompressed_size;
        }
        if let Ok(raw) = self.get_xattr_by_oid_shared(oid, APFS_DECMPFS_XATTR_NAME) {
            if let Ok(hdr) = crate::decmpfs::parse_decmpfs_header(&raw) {
                return hdr.uncompressed_size;
            }
        }
        ino.dstream.map(|d| d.size).unwrap_or(0)
    }

    /// Concurrent (`&self`) cached lazy path lookup returning `(canonical_path, ApfsNodeInfo)`.
    pub fn lookup_path_shared(
        &self,
        path: &str,
        follow_leaf: bool,
    ) -> Result<(String, ApfsNodeInfo), ApfsError> {
        if let Some(cached) = self.lookup_cached_path(path, follow_leaf) {
            return cached.ok_or(ApfsError::NotFound);
        }
        let resolved = match self.resolve_path_with_canon_shared(path, follow_leaf) {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                self.store_cached_path_miss(path, follow_leaf);
                return Err(ApfsError::NotFound);
            }
            Err(e) => return Err(e),
        };
        let (canon, oid) = resolved;
        let ino = self.stat_oid_shared(oid)?;
        let mtime_unix = (ino.mod_time / 1_000_000_000) as i64;
        let (size, kind) = if ino.is_dir() {
            (0, ApfsNodeKind::Directory)
        } else if ino.is_symlink() {
            let target = self.read_symlink_oid_shared(oid).unwrap_or_default();
            (target.len() as u64, ApfsNodeKind::Symlink { target })
        } else {
            let eff_sz = self.effective_file_size_shared(oid, &ino);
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
        self.store_cached_path_hit(path, follow_leaf, &canon, &info);
        Ok((canon, info))
    }

    pub fn lookup_path(
        &mut self,
        path: &str,
        follow_leaf: bool,
    ) -> Result<(String, ApfsNodeInfo), ApfsError> {
        self.lookup_path_shared(path, follow_leaf)
    }

    /// Concurrent (`&self`) cached lazy `readdir` returning `Arc<[ApfsDirEntry]>`.
    pub fn readdir_entries_shared(&self, path: &str) -> Result<Arc<[ApfsDirEntry]>, ApfsError> {
        let (_, info) = self.lookup_path_shared(path, true)?;
        if !matches!(info.kind, ApfsNodeKind::Directory) {
            return Err(ApfsError::NotADirectory);
        }
        let sidx = shard_idx_u64(info.oid);
        if let Some(cached) = self.dir_cache.get_cloned(sidx, &info.oid) {
            return Ok(cached);
        }
        let drecs = self.readdir_oid_shared(info.oid)?;
        let entries: Vec<ApfsDirEntry> = drecs
            .into_iter()
            .map(|d| ApfsDirEntry {
                name: d.name,
                oid: d.file_id,
                dtype: (d.flags & DREC_TYPE_MASK) as u8,
            })
            .collect();
        let arc_entries: Arc<[ApfsDirEntry]> = Arc::from(entries);
        self.dir_cache
            .insert(sidx, info.oid, Arc::clone(&arc_entries));
        Ok(arc_entries)
    }

    pub fn readdir_entries(&mut self, path: &str) -> Result<Arc<[ApfsDirEntry]>, ApfsError> {
        self.readdir_entries_shared(path)
    }

    /// Concurrent (`&self`) alias for `readdir_entries_shared`.
    #[inline]
    pub fn list_dir_shared(&self, path: &str) -> Result<Arc<[ApfsDirEntry]>, ApfsError> {
        self.readdir_entries_shared(path)
    }

    /// Concurrent (`&self`) alias for `lookup_path_shared(path, true)`.
    #[inline]
    pub fn stat_shared(&self, path: &str) -> Result<(String, ApfsNodeInfo), ApfsError> {
        self.lookup_path_shared(path, true)
    }

    /// Concurrent (`&self`) reconstruction of the POSIX path of `oid`.
    pub fn resolve_oid_to_path_shared(&self, oid: u64) -> Result<Option<String>, ApfsError> {
        if oid == APFS_ROOT_DIR_OID {
            return Ok(Some(String::from("/")));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = oid;
        for _ in 0..64 {
            if cur == APFS_ROOT_DIR_OID {
                break;
            }
            let ino = match self.stat_oid_shared(cur) {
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

    pub fn resolve_oid_to_path(&mut self, oid: u64) -> Result<Option<String>, ApfsError> {
        self.resolve_oid_to_path_shared(oid)
    }

    pub fn stat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid_shared(path, true)?;
        let ino = self.stat_oid_shared(oid)?;
        Ok((oid, ino))
    }

    pub fn lstat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid_shared(path, false)?;
        let ino = self.stat_oid_shared(oid)?;
        Ok((oid, ino))
    }

    pub fn readdir(&mut self, path: &str) -> Result<Vec<FsDirRec>, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, true)?;
        let ino = self.stat_oid_shared(oid)?;
        if !ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        self.readdir_oid_shared(oid)
    }

    pub fn read_symlink(&mut self, path: &str) -> Result<String, ApfsError> {
        let oid = self.resolve_path_oid_shared(path, false)?;
        self.read_symlink_oid_shared(oid)
    }

    pub(crate) fn split_parent_and_name(&self, path: &str) -> Result<(u64, String), ApfsError> {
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
        let parent_oid = self.resolve_path_oid_shared(parent_str, true)?;
        let parent_ino = self.stat_oid_shared(parent_oid)?;
        if !parent_ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        Ok((parent_oid, String::from(leaf)))
    }
}

#[allow(dead_code)]
#[inline]
pub(crate) fn _keep_shard_idx_str_used(s: &str) -> usize {
    shard_idx_str(s)
}
