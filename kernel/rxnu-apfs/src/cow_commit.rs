//! Legacy `RXNU-APFS-Lite` (`ApfsVolume`) Copy-on-Write Block Allocator & Metadata Tree Commit Engine.

use super::*;

impl ApfsVolume {
    pub(crate) fn alloc_cow_block(&mut self, cursor: &mut u64) -> Result<u64, ApfsError> {
        if let Some(reused_pa) = self.reclaimed_pool.pop() {
            self.reused_blocks_total += 1;
            return Ok(reused_pa);
        }
        if *cursor >= self.block_count {
            return Err(ApfsError::NoSpace);
        }
        let pa = *cursor;
        *cursor += 1;
        Ok(pa)
    }

    pub(crate) fn alloc_cow_meta_block(&mut self, cursor: &mut u64) -> Result<u64, ApfsError> {
        if let Some(reused_pa) = self.reclaimed_pool.pop() {
            self.reused_blocks_total += 1;
            return Ok(reused_pa);
        }
        if let Some(reused_meta_pa) = self.meta_reclaimed_pool.pop() {
            return Ok(reused_meta_pa);
        }
        if *cursor >= self.block_count {
            return Err(ApfsError::NoSpace);
        }
        let pa = *cursor;
        *cursor += 1;
        Ok(pa)
    }

    pub(crate) fn collect_extent_blocks(ext_list: &[FileExtent]) -> Vec<u64> {
        let mut out = Vec::new();
        for ext in ext_list {
            let blks = ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
            for i in 0..blks {
                out.push(ext.phys_block + (i as u64));
            }
        }
        out
    }

    pub(crate) fn commit_metadata_tree_cow(
        &mut self,
        new_xid: u64,
        alloc_cursor: &mut u64,
        mut dirty_blocks: Vec<(u64, [u8; APFS_BLOCK_SIZE])>,
        pending_reclaim: Vec<u64>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let mut inode_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(self.inodes.len());
        for ino in self.inodes.values() {
            let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
            let mut v = [0u8; 26];
            v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
            v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
            v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
            v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
            inode_recs.push((hdr.to_le_bytes().to_vec(), v.to_vec()));
        }

        let mut other_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for ((parent_oid, name), &child_oid) in &self.dir_entries {
            let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
            let mut k = Vec::with_capacity(9 + name.len());
            k.extend_from_slice(&hdr.to_le_bytes());
            k.extend_from_slice(name.as_bytes());
            k.push(0);
            other_recs.push((k, child_oid.to_le_bytes().to_vec()));
        }
        for ((x_oid, attr_name), val) in &self.xattrs {
            let hdr = *x_oid | ((APFS_TYPE_XATTR as u64) << 60);
            let mut k = Vec::with_capacity(9 + attr_name.len());
            k.extend_from_slice(&hdr.to_le_bytes());
            k.extend_from_slice(attr_name.as_bytes());
            k.push(0);
            other_recs.push((k, val.clone()));
        }
        for (&s_oid, target) in &self.symlinks {
            let hdr = s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
            let mut v = Vec::with_capacity(target.len() + 1);
            v.extend_from_slice(target.as_bytes());
            v.push(0);
            other_recs.push((hdr.to_le_bytes().to_vec(), v));
        }
        for (&f_oid, ext_list) in &self.extents {
            for ext in ext_list {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                other_recs.push((k.to_vec(), v.to_vec()));
            }
        }

        let inode_leaves = pack_records_into_leaves(&inode_recs);
        let other_leaves = pack_records_into_leaves(&other_recs);

        let mut new_meta_blocks: Vec<u64> = Vec::with_capacity(12);
        let mut root_idx = [0u8; APFS_BLOCK_SIZE];
        let mut cur_r = 56usize;
        let mut nk_r = 0u32;

        for (first_k, mut leaf_blk) in inode_leaves {
            let leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
            new_meta_blocks.push(leaf_pa);
            write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
            dirty_blocks.push((leaf_pa, leaf_blk));
        }
        if !other_recs.is_empty() {
            for (first_k, mut leaf_blk) in other_leaves {
                let leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
                new_meta_blocks.push(leaf_pa);
                write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
                push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
                dirty_blocks.push((leaf_pa, leaf_blk));
            }
        } else {
            let unused_leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
            new_meta_blocks.push(unused_leaf_pa);
            let mut empty_leaf = [0u8; APFS_BLOCK_SIZE];
            empty_leaf[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
            write_obj_header_and_sign(&mut empty_leaf, unused_leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            dirty_blocks.push((unused_leaf_pa, empty_leaf));
        }

        let root_idx_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.push(root_idx_pa);
        root_idx[32..34].copy_from_slice(&BTNODE_ROOT.to_le_bytes());
        root_idx[34..36].copy_from_slice(&1u16.to_le_bytes());
        root_idx[36..40].copy_from_slice(&nk_r.to_le_bytes());
        write_obj_header_and_sign(&mut root_idx, 0x402, new_xid, OBJECT_TYPE_BTREE);
        dirty_blocks.push((root_idx_pa, root_idx));

        let vol_omap_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let vol_omap_tree_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let apsb_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.extend_from_slice(&[vol_omap_pa, vol_omap_tree_pa, apsb_pa]);

        let mut vol_omap = [0u8; APFS_BLOCK_SIZE];
        vol_omap[48..56].copy_from_slice(&vol_omap_tree_pa.to_le_bytes());
        write_obj_header_and_sign(&mut vol_omap, vol_omap_pa, new_xid, OBJECT_TYPE_OMAP);

        let mut vol_omap_tree = [0u8; APFS_BLOCK_SIZE];
        vol_omap_tree[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        vol_omap_tree[36..40].copy_from_slice(&1u32.to_le_bytes());
        vol_omap_tree[56..64].copy_from_slice(&0x402u64.to_le_bytes());
        vol_omap_tree[64..72].copy_from_slice(&new_xid.to_le_bytes());
        vol_omap_tree[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        vol_omap_tree[80..88].copy_from_slice(&root_idx_pa.to_le_bytes());
        write_obj_header_and_sign(&mut vol_omap_tree, vol_omap_tree_pa, new_xid, OBJECT_TYPE_BTREE);

        let mut apsb = [0u8; APFS_BLOCK_SIZE];
        apsb[32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
        apsb[128..136].copy_from_slice(&vol_omap_pa.to_le_bytes());
        apsb[136..144].copy_from_slice(&0x402u64.to_le_bytes());
        apsb[APSB_ROLE_OFFSET..APSB_ROLE_OFFSET + 2].copy_from_slice(&self.volume_role.to_le_bytes());
        apsb[LEGACY_APSB_ROLE_OFFSET..LEGACY_APSB_ROLE_OFFSET + 2]
            .copy_from_slice(&self.volume_role.to_le_bytes());
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        apsb[704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut apsb, 0x400, new_xid, OBJECT_TYPE_FS);

        dirty_blocks.push((vol_omap_pa, vol_omap));
        dirty_blocks.push((vol_omap_tree_pa, vol_omap_tree));
        dirty_blocks.push((apsb_pa, apsb));

        let nx_omap_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let nx_omap_tree_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.extend_from_slice(&[nx_omap_pa, nx_omap_tree_pa]);

        let mut nx_omap = [0u8; APFS_BLOCK_SIZE];
        nx_omap[48..56].copy_from_slice(&nx_omap_tree_pa.to_le_bytes());
        write_obj_header_and_sign(&mut nx_omap, nx_omap_pa, new_xid, OBJECT_TYPE_OMAP);

        let mut nx_omap_tree = [0u8; APFS_BLOCK_SIZE];
        nx_omap_tree[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        nx_omap_tree[36..40].copy_from_slice(&1u32.to_le_bytes());
        nx_omap_tree[56..64].copy_from_slice(&0x400u64.to_le_bytes());
        nx_omap_tree[64..72].copy_from_slice(&new_xid.to_le_bytes());
        nx_omap_tree[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        nx_omap_tree[80..88].copy_from_slice(&apsb_pa.to_le_bytes());
        write_obj_header_and_sign(&mut nx_omap_tree, nx_omap_tree_pa, new_xid, OBJECT_TYPE_BTREE);

        dirty_blocks.push((nx_omap_pa, nx_omap));
        dirty_blocks.push((nx_omap_tree_pa, nx_omap_tree));

        let high_water = (*alloc_cursor).max(self.used_blocks);
        let mut nxsb = [0u8; APFS_BLOCK_SIZE];
        nxsb[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        nxsb[36..40].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        nxsb[40..48].copy_from_slice(&high_water.to_le_bytes());
        nxsb[160..168].copy_from_slice(&nx_omap_pa.to_le_bytes());
        nxsb[184..192].copy_from_slice(&0x400u64.to_le_bytes());
        write_obj_header_and_sign(&mut nxsb, 1, new_xid, OBJECT_TYPE_NX_SUPERBLOCK);

        for &(pa, ref blk) in &dirty_blocks {
            let off = (pa as usize) * APFS_BLOCK_SIZE;
            if off + APFS_BLOCK_SIZE > self.blocks.len() {
                self.blocks.resize(off + APFS_BLOCK_SIZE, 0);
            }
            self.blocks[off..off + APFS_BLOCK_SIZE].copy_from_slice(blk);
            if let Some(dev) = target_dev {
                dev.write_sectors(pa * SECTORS_PER_APFS_BLOCK, blk)
                    .map_err(|_| ApfsError::IoError)?;
            }
        }
        if let Some(dev) = target_dev {
            dev.flush().map_err(|_| ApfsError::IoError)?;
            dev.write_sectors(0, &nxsb).map_err(|_| ApfsError::IoError)?;
            dev.flush().map_err(|_| ApfsError::IoError)?;
        }
        self.blocks[0..APFS_BLOCK_SIZE].copy_from_slice(&nxsb);
        self.xid = new_xid;
        self.used_blocks = high_water;
        self.btree_height = 2;

        let prev_meta = core::mem::replace(&mut self.active_meta_blocks, new_meta_blocks);
        if !prev_meta.is_empty() {
            self.meta_reclaimed_pool.extend(prev_meta);
        }
        if !pending_reclaim.is_empty() {
            self.reclaimed_blocks_total += pending_reclaim.len() as u64;
            self.reclaimed_pool.extend(pending_reclaim);
        }

        Ok(new_xid)
    }

    pub fn commit_write_file_cow(
        &mut self,
        path: &str,
        data: Vec<u8>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(ApfsError::NotARegularFile);
        }

        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in &comps[..comps.len() - 1] {
            let key = (cur_dir, String::from(dname));
            if let Some(&existing) = self.dir_entries.get(&key) {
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

        let fname = String::from(comps[comps.len() - 1]);
        let file_oid = if let Some(&oid) = self.dir_entries.get(&(cur_dir, fname.clone())) {
            oid
        } else {
            let oid = self.next_oid;
            self.next_oid += 1;
            self.dir_entries.insert((cur_dir, fname), oid);
            oid
        };

        let data_blks = if data.is_empty() {
            0usize
        } else {
            (data.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE
        };

        let total_pool = (self.reclaimed_pool.len() + self.meta_reclaimed_pool.len()) as u64;
        let fresh_needed = ((data_blks as u64) + 8).saturating_sub(total_pool);
        if self.used_blocks + fresh_needed > self.block_count {
            return Err(ApfsError::NoSpace);
        }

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
            let mut new_exts = Vec::new();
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
                mode: S_IFREG | 0o644,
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

    pub fn commit_unlink_file_cow(
        &mut self,
        path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(ApfsError::NotFound);
        }

        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in &comps[..comps.len() - 1] {
            cur_dir = *self
                .dir_entries
                .get(&(cur_dir, String::from(dname)))
                .ok_or(ApfsError::NotFound)?;
        }
        let fname = String::from(comps[comps.len() - 1]);
        let file_oid = *self
            .dir_entries
            .get(&(cur_dir, fname.clone()))
            .ok_or(ApfsError::NotFound)?;

        let ino = self.inodes.get(&file_oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }

        let total_pool = (self.reclaimed_pool.len() + self.meta_reclaimed_pool.len()) as u64;
        let fresh_needed = 8u64.saturating_sub(total_pool);
        if self.used_blocks + fresh_needed > self.block_count {
            return Err(ApfsError::NoSpace);
        }

        self.dir_entries.remove(&(cur_dir, fname));
        self.inodes.remove(&file_oid);
        let pending_reclaim = self
            .extents
            .remove(&file_oid)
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
}
