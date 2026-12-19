#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`) — Full POSIX Copy-on-Write (`CoW`, `xid -> xid + 1`) APFS Transaction Engine:
//! - Live `format_on_block_device` (`APFS_VOL_ROLE_DATA` / `"Macintosh HD - Data"`)
//! - Crash-consistent CoW `mkdir`, `rmdir`, `symlink`, `unlink` (regular + symlink), `rename`,
//!   `write_file_with_mode`, and extended attributes (`APFS_TYPE_XATTR`).

#[path = "cow_ops_p64.rs"]
mod cow_ops_p64;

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

    pub(super) fn ensure_parent_dir_chain_locked(&mut self, comps: &[&str]) -> Result<u64, ApfsError> {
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

    pub(super) fn resolve_parent_and_leaf<'a>(&self, path: &'a str) -> Result<(u64, &'a str), ApfsError> {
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

    pub(super) fn check_meta_space(&self, extra_data_blocks: u64) -> Result<(), ApfsError> {
        let meta_est =
            12u64 + ((self.inodes.len() + self.dir_entries.len() + self.xattrs.len()) as u64 / 32);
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
        let (file_oid, effective_perm) =
            if let Some(&oid) = self.dir_entries.get(&(cur_dir, fname.clone())) {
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
}
