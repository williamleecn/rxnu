//! Stage M48 (`v8.3.0`) — Full POSIX Copy-on-Write (`CoW`, `xid -> xid + 1`) APFS Transaction Engine:
//! - Live `format_on_block_device` (`APFS_VOL_ROLE_DATA` / `"Macintosh HD - Data"`)
//! - Crash-consistent CoW `mkdir`, `rmdir`, `symlink`, `unlink` (regular + symlink), `rename` (files, symlinks & directory subtrees),
//!   `write_file_with_mode`, and extended attributes (`APFS_TYPE_XATTR`: `set_xattr`, `remove_xattr`, `get_xattr`, `list_xattrs`).

use super::*;

impl ApfsVolume {
    /// Formats a fresh Fletcher-64 signed height-2 APFS container (`xid = 1`) directly onto `dev`,
    /// initializing root directory `oid = 2` (`0o040755`) and `volume_role` (`APFS_VOL_ROLE_DATA`).
    pub fn format_on_block_device(
        dev: &dyn BlockDevice,
        volume_name: &str,
        role: u16,
    ) -> Result<Self, ApfsError> {
        let total_secs = dev.total_sectors();
        let cap_blocks = total_secs / SECTORS_PER_APFS_BLOCK;
        if cap_blocks < 20 {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut inodes = BTreeMap::new();
        inodes.insert(
            APFS_ROOT_DIR_OID,
            ApfsInode {
                oid: APFS_ROOT_DIR_OID,
                parent_id: 1,
                mode: S_IFDIR | 0o755,
                size_bytes: 0,
            },
        );
        let mut vol = Self {
            blocks: vec![0u8; 8 * APFS_BLOCK_SIZE],
            block_count: cap_blocks,
            used_blocks: 1,
            btree_height: 2,
            next_oid: 64,
            volume_name: String::from(volume_name),
            volume_role: role,
            xid: 0,
            inodes,
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            xattrs: BTreeMap::new(),
            reclaimed_pool: Vec::new(),
            meta_reclaimed_pool: Vec::new(),
            active_meta_blocks: Vec::new(),
            reclaimed_blocks_total: 0,
            reused_blocks_total: 0,
        };
        let mut alloc_cursor = 1u64;
        vol.commit_metadata_tree_cow(1, &mut alloc_cursor, Vec::new(), Vec::new(), Some(dev))?;
        Ok(vol)
    }

    fn ensure_parent_dir_chain_locked(&mut self, comps: &[&str]) -> Result<u64, ApfsError> {
        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in comps {
            let key = (cur_dir, String::from(dname));
            if let Some(&existing) = self.dir_entries.get(&key) {
                let ino = self.inodes.get(&existing).ok_or(ApfsError::CorruptBTree)?;
                if (ino.mode & S_IFMT) != S_IFDIR {
                    return Err(ApfsError::NotADirectory);
                }
                cur_dir = existing;
            } else {
                let d_oid = self.next_oid;
                self.next_oid += 1;
                self.dir_entries.insert(key, d_oid);
                self.inodes.insert(
                    d_oid,
                    ApfsInode {
                        oid: d_oid,
                        parent_id: cur_dir,
                        mode: S_IFDIR | 0o755,
                        size_bytes: 0,
                    },
                );
                cur_dir = d_oid;
            }
        }
        Ok(cur_dir)
    }

    fn resolve_parent_and_leaf<'a>(&self, path: &'a str) -> Result<(u64, &'a str), ApfsError> {
        let comps: Vec<&'a str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Err(ApfsError::NotFound);
        }
        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in &comps[..comps.len() - 1] {
            let ino = self.inodes.get(&cur_dir).ok_or(ApfsError::NotFound)?;
            if (ino.mode & S_IFMT) != S_IFDIR {
                return Err(ApfsError::NotADirectory);
            }
            cur_dir = *self
                .dir_entries
                .get(&(cur_dir, String::from(dname)))
                .ok_or(ApfsError::NotFound)?;
        }
        let parent_ino = self.inodes.get(&cur_dir).ok_or(ApfsError::NotFound)?;
        if (parent_ino.mode & S_IFMT) != S_IFDIR {
            return Err(ApfsError::NotADirectory);
        }
        Ok((cur_dir, comps[comps.len() - 1]))
    }

    fn check_meta_space(&self, extra_data_blocks: u64) -> Result<(), ApfsError> {
        let meta_est = 12u64 + ((self.inodes.len() + self.dir_entries.len() + self.xattrs.len()) as u64 / 32);
        let meta_fresh = meta_est.saturating_sub(self.meta_reclaimed_pool.len() as u64);
        let data_fresh = extra_data_blocks.saturating_sub(self.reclaimed_pool.len() as u64);
        if self.used_blocks + meta_fresh + data_fresh > self.block_count {
            return Err(ApfsError::NoSpace);
        }
        Ok(())
    }

    /// Commits a crash-consistent CoW file create/overwrite transaction with explicit POSIX permission bits.
    pub fn commit_write_file_with_mode_cow(
        &mut self,
        path: &str,
        mode_perm: u16,
        data: Vec<u8>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Err(ApfsError::NotARegularFile);
        }
        let data_blks = if data.is_empty() {
            0usize
        } else {
            (data.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE
        };
        self.check_meta_space(data_blks as u64)?;

        let cur_dir = self.ensure_parent_dir_chain_locked(&comps[..comps.len() - 1])?;
        let fname = String::from(comps[comps.len() - 1]);
        let (file_oid, effective_perm) = if let Some(&oid) = self.dir_entries.get(&(cur_dir, fname.clone())) {
            let existing = self.inodes.get(&oid).ok_or(ApfsError::CorruptBTree)?;
            if (existing.mode & S_IFMT) == S_IFDIR {
                return Err(ApfsError::IsADirectory);
            }
            let perm = if mode_perm != 0 {
                mode_perm & 0o7777
            } else {
                existing.mode & 0o7777
            };
            (oid, perm)
        } else {
            let oid = self.next_oid;
            self.next_oid += 1;
            self.dir_entries.insert((cur_dir, fname), oid);
            let perm = if mode_perm != 0 { mode_perm & 0o7777 } else { 0o644 };
            (oid, perm)
        };

        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        let mut dirty_blocks: Vec<(u64, [u8; APFS_BLOCK_SIZE])> = Vec::new();

        self.symlinks.remove(&file_oid);
        let pending_reclaim = self
            .extents
            .remove(&file_oid)
            .map(|old| Self::collect_extent_blocks(&old))
            .unwrap_or_default();

        if data_blks > 0 {
            let mut new_exts = Vec::with_capacity(data_blks);
            for i in 0..data_blks {
                let blk_pa = self.alloc_cow_block(&mut alloc_cursor)?;
                let mut dblk = [0u8; APFS_BLOCK_SIZE];
                let s = i * APFS_BLOCK_SIZE;
                let e = (s + APFS_BLOCK_SIZE).min(data.len());
                dblk[..e - s].copy_from_slice(&data[s..e]);
                dirty_blocks.push((blk_pa, dblk));
                new_exts.push(FileExtent {
                    logical_off: (i * APFS_BLOCK_SIZE) as u64,
                    length_bytes: APFS_BLOCK_SIZE as u64,
                    phys_block: blk_pa,
                });
            }
            self.extents.insert(file_oid, new_exts);
        }

        self.inodes.insert(
            file_oid,
            ApfsInode {
                oid: file_oid,
                parent_id: cur_dir,
                mode: S_IFREG | effective_perm,
                size_bytes: data.len() as u64,
            },
        );

        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            dirty_blocks,
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_mkdir_cow(
        &mut self,
        path: &str,
        mode_perm: u16,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Ok(self.xid);
        }
        self.check_meta_space(0)?;
        let cur_dir = self.ensure_parent_dir_chain_locked(&comps[..comps.len() - 1])?;
        let dname = String::from(comps[comps.len() - 1]);
        if let Some(&existing) = self.dir_entries.get(&(cur_dir, dname.clone())) {
            let ino = self.inodes.get(&existing).ok_or(ApfsError::CorruptBTree)?;
            if (ino.mode & S_IFMT) == S_IFDIR {
                return Ok(self.xid);
            }
            return Err(ApfsError::AlreadyExists);
        }
        let d_oid = self.next_oid;
        self.next_oid += 1;
        let perm = if mode_perm != 0 { mode_perm & 0o7777 } else { 0o755 };
        self.dir_entries.insert((cur_dir, dname), d_oid);
        self.inodes.insert(
            d_oid,
            ApfsInode {
                oid: d_oid,
                parent_id: cur_dir,
                mode: S_IFDIR | perm,
                size_bytes: 0,
            },
        );
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn commit_rmdir_cow(
        &mut self,
        path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let (parent_oid, leaf_name) = self.resolve_parent_and_leaf(path)?;
        let dir_oid = *self
            .dir_entries
            .get(&(parent_oid, String::from(leaf_name)))
            .ok_or(ApfsError::NotFound)?;
        let ino = self.inodes.get(&dir_oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) != S_IFDIR {
            return Err(ApfsError::NotADirectory);
        }
        if self.dir_entries.keys().any(|(p, _)| *p == dir_oid) {
            return Err(ApfsError::DirectoryNotEmpty);
        }
        self.check_meta_space(0)?;
        self.dir_entries.remove(&(parent_oid, String::from(leaf_name)));
        self.inodes.remove(&dir_oid);
        self.xattrs.retain(|(oid, _), _| *oid != dir_oid);
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn commit_symlink_cow(
        &mut self,
        path: &str,
        target: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Err(ApfsError::AlreadyExists);
        }
        self.check_meta_space(0)?;
        let cur_dir = self.ensure_parent_dir_chain_locked(&comps[..comps.len() - 1])?;
        let lname = String::from(comps[comps.len() - 1]);
        let mut pending_reclaim = Vec::new();
        let sym_oid = if let Some(&oid) = self.dir_entries.get(&(cur_dir, lname.clone())) {
            let ino = self.inodes.get(&oid).ok_or(ApfsError::CorruptBTree)?;
            if (ino.mode & S_IFMT) == S_IFDIR {
                return Err(ApfsError::IsADirectory);
            }
            if let Some(old) = self.extents.remove(&oid) {
                pending_reclaim = Self::collect_extent_blocks(&old);
            }
            oid
        } else {
            let oid = self.next_oid;
            self.next_oid += 1;
            self.dir_entries.insert((cur_dir, lname), oid);
            oid
        };
        self.inodes.insert(
            sym_oid,
            ApfsInode {
                oid: sym_oid,
                parent_id: cur_dir,
                mode: S_IFLNK | 0o777,
                size_bytes: target.len() as u64,
            },
        );
        self.symlinks.insert(sym_oid, String::from(target));
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_unlink_any_cow(
        &mut self,
        path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let (parent_oid, leaf_name) = self.resolve_parent_and_leaf(path)?;
        let entry_oid = *self
            .dir_entries
            .get(&(parent_oid, String::from(leaf_name)))
            .ok_or(ApfsError::NotFound)?;
        let ino = self.inodes.get(&entry_oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) == S_IFDIR {
            return Err(ApfsError::IsADirectory);
        }
        self.check_meta_space(0)?;
        self.dir_entries.remove(&(parent_oid, String::from(leaf_name)));
        self.inodes.remove(&entry_oid);
        self.symlinks.remove(&entry_oid);
        self.xattrs.retain(|(oid, _), _| *oid != entry_oid);
        let pending_reclaim = self
            .extents
            .remove(&entry_oid)
            .map(|old| Self::collect_extent_blocks(&old))
            .unwrap_or_default();
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_rename_cow(
        &mut self,
        old_path: &str,
        new_path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let (old_parent, old_leaf) = self.resolve_parent_and_leaf(old_path)?;
        let src_oid = *self
            .dir_entries
            .get(&(old_parent, String::from(old_leaf)))
            .ok_or(ApfsError::NotFound)?;

        let new_comps: Vec<&str> = new_path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if new_comps.is_empty() {
            return Err(ApfsError::AlreadyExists);
        }
        self.check_meta_space(0)?;
        let new_parent = self.ensure_parent_dir_chain_locked(&new_comps[..new_comps.len() - 1])?;
        let new_leaf = String::from(new_comps[new_comps.len() - 1]);

        if old_parent == new_parent && old_leaf == new_leaf {
            return Ok(self.xid);
        }

        let mut pending_reclaim = Vec::new();
        if let Some(&dst_oid) = self.dir_entries.get(&(new_parent, new_leaf.clone())) {
            let dst_ino = self.inodes.get(&dst_oid).ok_or(ApfsError::CorruptBTree)?;
            if (dst_ino.mode & S_IFMT) == S_IFDIR {
                if self.dir_entries.keys().any(|(p, _)| *p == dst_oid) {
                    return Err(ApfsError::DirectoryNotEmpty);
                }
            }
            self.dir_entries.remove(&(new_parent, new_leaf.clone()));
            self.inodes.remove(&dst_oid);
            self.symlinks.remove(&dst_oid);
            self.xattrs.retain(|(oid, _), _| *oid != dst_oid);
            if let Some(old_ext) = self.extents.remove(&dst_oid) {
                pending_reclaim = Self::collect_extent_blocks(&old_ext);
            }
        }

        self.dir_entries.remove(&(old_parent, String::from(old_leaf)));
        self.dir_entries.insert((new_parent, new_leaf), src_oid);
        if let Some(ino) = self.inodes.get_mut(&src_oid) {
            ino.parent_id = new_parent;
        }

        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_set_xattr_cow(
        &mut self,
        path: &str,
        attr_name: &str,
        value: Vec<u8>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        if attr_name.is_empty() || attr_name.len() > 128 || value.len() > 2048 {
            return Err(ApfsError::NoSpace);
        }
        self.check_meta_space(0)?;
        self.xattrs.insert((oid, String::from(attr_name)), value);
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn commit_remove_xattr_cow(
        &mut self,
        path: &str,
        attr_name: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        if self.xattrs.remove(&(oid, String::from(attr_name))).is_none() {
            return Err(ApfsError::NotFound);
        }
        self.check_meta_space(0)?;
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn get_xattr(&self, path: &str, attr_name: &str) -> Result<Option<Vec<u8>>, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        Ok(self.xattrs.get(&(oid, String::from(attr_name))).cloned())
    }

    pub fn list_xattrs(&self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        let mut names = Vec::new();
        for ((k_oid, name), _) in &self.xattrs {
            if *k_oid == oid {
                names.push(name.clone());
            }
        }
        Ok(names)
    }

    pub fn export_all_xattrs(&self) -> Result<Vec<(String, String, Vec<u8>)>, ApfsError> {
        let mut oid_paths = BTreeMap::new();
        oid_paths.insert(APFS_ROOT_DIR_OID, String::from("/"));
        for entry in self.export_catalog_entries()? {
            match entry {
                ApfsCatalogEntry::Directory { path, oid }
                | ApfsCatalogEntry::Symlink { path, oid, .. }
                | ApfsCatalogEntry::RegularFile { path, oid, .. } => {
                    oid_paths.insert(oid, path);
                }
            }
        }
        let mut out = Vec::new();
        for ((oid, name), val) in &self.xattrs {
            if let Some(p) = oid_paths.get(oid) {
                out.push((p.clone(), name.clone(), val.clone()));
            }
        }
        Ok(out)
    }
}
