#![forbid(unsafe_code)]

//! Legacy `RXNU-APFS-Lite` (`ApfsVolume`) Metadata Accessors, Path Lookup, Catalog Export & File Readers.

use super::*;

impl ApfsVolume {
    fn get_raw_data_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        let start = (paddr as usize).saturating_mul(APFS_BLOCK_SIZE);
        if paddr >= self.block_count || start.saturating_add(APFS_BLOCK_SIZE) > self.blocks.len() {
            return Err(ApfsError::InvalidImageSize);
        }
        Ok(&self.blocks[start..start + APFS_BLOCK_SIZE])
    }

    #[inline]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    #[inline]
    pub const fn transaction_xid(&self) -> u64 {
        self.xid
    }

    #[inline]
    pub const fn btree_height(&self) -> u16 {
        self.btree_height
    }

    #[inline]
    pub const fn total_blocks(&self) -> u64 {
        self.block_count
    }

    #[inline]
    pub const fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.block_count
            .saturating_sub(self.used_blocks)
            .saturating_add(self.reclaimed_pool.len() as u64)
            .saturating_add(self.meta_reclaimed_pool.len() as u64)
    }

    #[inline]
    pub fn inode_count(&self) -> u64 {
        self.inodes.len() as u64
    }

    #[inline]
    pub const fn volume_role(&self) -> u16 {
        self.volume_role
    }

    #[inline]
    pub fn set_volume_role(&mut self, role: u16) {
        self.volume_role = role;
    }

    #[inline]
    pub fn space_manager_stats(&self) -> (usize, u64, u64) {
        (
            self.reclaimed_pool.len(),
            self.reclaimed_blocks_total,
            self.reused_blocks_total,
        )
    }

    pub fn stat_path(&self, path: &str) -> Result<&ApfsInode, ApfsError> {
        let mut cur_oid = APFS_ROOT_DIR_OID;
        for comp in path.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            let dir_inode = self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)?;
            if (dir_inode.mode & S_IFMT) != S_IFDIR {
                return Err(ApfsError::NotADirectory);
            }
            cur_oid = *self
                .dir_entries
                .get(&(cur_oid, String::from(comp)))
                .ok_or(ApfsError::NotFound)?;
        }
        self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)
    }

    pub fn read_symlink(&self, path: &str) -> Result<String, ApfsError> {
        let inode = self.stat_path(path)?;
        if (inode.mode & S_IFMT) != S_IFLNK {
            return Err(ApfsError::NotASymlink);
        }
        self.symlinks
            .get(&inode.oid)
            .cloned()
            .ok_or(ApfsError::NotFound)
    }

    pub fn export_catalog_entries(&self) -> Result<Vec<ApfsCatalogEntry>, ApfsError> {
        let mut out = Vec::new();
        collect_catalog_recursive(
            APFS_ROOT_DIR_OID,
            "",
            &self.inodes,
            &self.dir_entries,
            &self.symlinks,
            &mut out,
        )?;
        Ok(out)
    }

    pub fn list_directory(&self, path: &str) -> Result<Vec<(String, u64, u16)>, ApfsError> {
        let dir_ino = self.stat_path(path)?;
        if (dir_ino.mode & S_IFMT) != S_IFDIR {
            return Err(ApfsError::NotADirectory);
        }
        let dir_oid = dir_ino.oid;
        let mut entries = Vec::new();
        for ((parent_oid, name), &child_oid) in &self.dir_entries {
            if *parent_oid == dir_oid {
                if let Some(c_ino) = self.inodes.get(&child_oid) {
                    entries.push((name.clone(), child_oid, c_ino.mode));
                }
            }
        }
        Ok(entries)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let inode = self.stat_path(path)?;
        if (inode.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }
        let total_size = inode.size_bytes as usize;
        if total_size == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; total_size];
        if let Some(ext_list) = self.extents.get(&inode.oid) {
            for ext in ext_list {
                let blocks =
                    ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                for b_idx in 0..blocks {
                    let dst_off = (ext.logical_off as usize) + b_idx * APFS_BLOCK_SIZE;
                    if dst_off >= total_size {
                        break;
                    }
                    let blk = self.get_raw_data_block(ext.phys_block + (b_idx as u64))?;
                    let copy_len = (total_size - dst_off).min(APFS_BLOCK_SIZE);
                    out[dst_off..dst_off + copy_len].copy_from_slice(&blk[..copy_len]);
                }
            }
        }
        Ok(out)
    }

    pub fn export_all_files(&self) -> Result<Vec<(String, Vec<u8>)>, ApfsError> {
        let mut results = Vec::new();
        self.walk_export(APFS_ROOT_DIR_OID, "", &mut results)?;
        Ok(results)
    }

    fn walk_export(
        &self,
        dir_oid: u64,
        prefix: &str,
        out: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<(), ApfsError> {
        for ((parent, name), &child_oid) in &self.dir_entries {
            if *parent != dir_oid {
                continue;
            }
            let full_path = alloc::format!("{}/{}", prefix, name);
            let inode = self.inodes.get(&child_oid).ok_or(ApfsError::NotFound)?;
            if (inode.mode & S_IFMT) == S_IFDIR {
                self.walk_export(child_oid, &full_path, out)?;
            } else if (inode.mode & S_IFMT) == S_IFREG {
                let data = self.read_file(&full_path)?;
                out.push((full_path, data));
            }
        }
        Ok(())
    }
}
