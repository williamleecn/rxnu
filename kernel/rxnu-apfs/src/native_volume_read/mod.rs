//! Native Apple APFS Streaming On-Demand FS B-Tree Read, Path Resolution & Xattr Queries.
//!
//! Extracted from `native_volume.rs` to keep every module compact while preserving
//! 100% of `NativeApfsVolume`'s public & crate-internal inherent API.

mod extents_xattrs;
pub use extents_xattrs::DirectImmutableExtents;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::consts::*;
use crate::hash::{apfs_drec_hash22, apfs_names_equal};
use crate::native_btree::btree_scan_range_cached;
use crate::native_fs_records::{trim_nul_utf8, unpack_jkey_hdr, FsDirRec, FsInodeVal};
use crate::native_volume::{ApfsDirEntry, ApfsNodeInfo, ApfsNodeKind, NativeApfsVolume};
use crate::ApfsError;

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
        btree_scan_range_cached(
            &mut self.cache,
            root_pbn,
            addr,
            Some(&mut self.omap_cache),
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
        if let Some(cached) = self.lookup_cached_dentry(parent_oid, name) {
            return cached;
        }
        let mut matches = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        let hashed = self.hashed_drec;
        let ci = self.case_insensitive;

        if hashed {
            let target_hash = apfs_drec_hash22(name, ci);
            btree_scan_range_cached(
                &mut self.cache,
                root_pbn,
                addr,
                Some(&mut self.omap_cache),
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
                self.store_cached_dentry_hit(parent_oid, &drec);
                return Ok(drec);
            }
        }
        self.store_cached_dentry_miss(parent_oid, name);
        Err(ApfsError::NotFound)
    }

    /// Read inode metadata (`APFS_TYPE_INODE`) by OID.
    pub fn stat_oid(&mut self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        if let Some(ino) = self.lookup_cached_inode(oid) {
            return Ok(ino);
        }
        let rows = self.scan_fs_type(oid, APFS_TYPE_INODE)?;
        let (_, val) = rows.first().ok_or(ApfsError::NotFound)?;
        let ino = FsInodeVal::decode(val)?;
        self.store_cached_inode(oid, &ino);
        Ok(ino)
    }

    /// List all directory entries under `dir_oid`.
    pub fn readdir_oid(&mut self, dir_oid: u64) -> Result<Vec<FsDirRec>, ApfsError> {
        let rows = self.scan_fs_type(dir_oid, APFS_TYPE_DIR_REC)?;
        let hashed = self.hashed_drec;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            out.push(FsDirRec::decode(&k, &v, hashed)?);
        }
        self.seed_dentry_cache_from_drecs(dir_oid, &out);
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
                self.store_cached_path_miss(path, follow_leaf);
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
        self.store_cached_path_hit(path, follow_leaf, &canon, &info);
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
