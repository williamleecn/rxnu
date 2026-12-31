#![forbid(unsafe_code)]

//! HFS+ Allocation Block Cluster Read-Ahead (`64 KiB`), Extents Overflow Fork Reader,
//! Cached B-Tree Node Loader, and Catalog Record -> `HfsNodeInfo` Mapper.

use super::*;
use crate::btree::{btree_lookup_catalog, btree_lookup_overflow_extents};
use alloc::format;

impl HfsPlusVolume {
    /// Reads `alloc_block` with opportunistic `run_blocks` (`1..=16`, up to `64 KiB`) contiguous SG-DMA cluster read-ahead!
    fn read_alloc_block_cluster(&self, alloc_block: u32, run_blocks: u32) -> HfsResult<Arc<[u8]>> {
        if let Some(hit) = self.block_cache.lock().get(alloc_block) {
            return Ok(hit);
        }
        if alloc_block >= self.total_blocks {
            return Err(HfsError::Storage(StorageError::OutOfBounds));
        }
        let max_avail = self.total_blocks - alloc_block;
        let cluster = run_blocks.clamp(1, MAX_CLUSTER_READAHEAD_BLOCKS).min(max_avail) as usize;
        let bsz = self.block_size;
        let lba = (alloc_block as u64) * self.sectors_per_block;
        let mut buf = vec![0u8; cluster * bsz];
        self.dev.read_sectors(lba, &mut buf)?;

        let first_arc: Arc<[u8]> = Arc::from(&buf[0..bsz]);
        {
            let mut cache = self.block_cache.lock();
            cache.insert(alloc_block, Arc::clone(&first_arc));
            for idx in 1..cluster {
                let slice_arc: Arc<[u8]> = Arc::from(&buf[idx * bsz..(idx + 1) * bsz]);
                cache.insert(alloc_block + (idx as u32), slice_arc);
            }
        }
        Ok(first_arc)
    }

    /// Returns `(physical_alloc_block, remaining_contiguous_blocks_in_extent)` for `file_block_idx`.
    fn resolve_file_alloc_run(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &HfsForkData,
        file_block_idx: u32,
    ) -> HfsResult<(u32, u32)> {
        let mut cursor = 0u32;
        for ext in &fork.extents {
            if ext.block_count == 0 {
                break;
            }
            let end_cur = cursor.checked_add(ext.block_count).ok_or(HfsError::CorruptBTree)?;
            if file_block_idx < end_cur {
                let off = file_block_idx - cursor;
                let phys = ext.start_block.checked_add(off).ok_or(HfsError::CorruptBTree)?;
                return Ok((phys, ext.block_count - off));
            }
            cursor = end_cur;
        }
        let Some(ref ext_hdr) = self.extents_bt else {
            return Err(HfsError::CorruptBTree);
        };
        if cnid == CNID_EXTENTS_FILE {
            return Err(HfsError::CorruptBTree);
        }
        while cursor <= file_block_idx {
            let Some(ov_exts) = btree_lookup_overflow_extents(
                ext_hdr,
                |node_num| {
                    self.read_btree_node(CNID_EXTENTS_FILE, &self.extents_fork, ext_hdr, node_num)
                },
                cnid,
                fork_type,
                cursor,
            )?
            else {
                return Err(HfsError::CorruptBTree);
            };
            let mut progressed = false;
            for ext in &ov_exts {
                if ext.block_count == 0 {
                    break;
                }
                progressed = true;
                let end_cur = cursor.checked_add(ext.block_count).ok_or(HfsError::CorruptBTree)?;
                if file_block_idx < end_cur {
                    let off = file_block_idx - cursor;
                    let phys = ext.start_block.checked_add(off).ok_or(HfsError::CorruptBTree)?;
                    return Ok((phys, ext.block_count - off));
                }
                cursor = end_cur;
            }
            if !progressed {
                break;
            }
        }
        Err(HfsError::CorruptBTree)
    }

    /// Reads up to `dst.len()` bytes starting at `offset` from `fork` (clamped to `fork.logical_size`).
    pub fn read_fork_range(
        &self,
        cnid: u32,
        fork: &HfsForkData,
        offset: u64,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        self.read_fork_range_typed(cnid, FORK_TYPE_DATA, fork, offset, dst)
    }

    pub fn read_fork_range_typed(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &HfsForkData,
        offset: u64,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        if offset >= fork.logical_size || dst.is_empty() {
            return Ok(0);
        }
        let max_avail = (fork.logical_size - offset).min(dst.len() as u64) as usize;
        let bsz = self.block_size;
        let total_fork_blks = ((fork.logical_size + (bsz as u64) - 1) / (bsz as u64)) as u32;
        let mut copied = 0usize;

        while copied < max_avail {
            let cur_off = offset + (copied as u64);
            let file_blk = (cur_off / (bsz as u64)) as u32;
            let in_blk_off = (cur_off % (bsz as u64)) as usize;
            let chunk = (bsz - in_blk_off).min(max_avail - copied);

            let (alloc_blk, ext_rem) =
                self.resolve_file_alloc_run(cnid, fork_type, fork, file_blk)?;
            let fork_rem = total_fork_blks.saturating_sub(file_blk).max(1);
            let run = ext_rem.min(fork_rem).min(MAX_CLUSTER_READAHEAD_BLOCKS);
            let blk = self.read_alloc_block_cluster(alloc_blk, run)?;
            dst[copied..copied + chunk].copy_from_slice(&blk[in_blk_off..in_blk_off + chunk]);
            copied += chunk;
        }
        Ok(copied)
    }

    pub(crate) fn read_btree_node(
        &self,
        cnid: u32,
        fork: &HfsForkData,
        hdr: &BtHeader,
        node_num: u32,
    ) -> HfsResult<Arc<[u8]>> {
        if hdr.total_nodes > 0 && node_num >= hdr.total_nodes {
            return Err(HfsError::CorruptBTree);
        }
        if let Some(hit) = self.btree_cache.lock().get((cnid, node_num)) {
            return Ok(hit);
        }
        let byte_off = (node_num as u64) * (hdr.node_size as u64);
        let mut buf = vec![0u8; hdr.node_size];
        let n = self.read_fork_range(cnid, fork, byte_off, &mut buf)?;
        if n != hdr.node_size {
            return Err(HfsError::CorruptBTree);
        }
        let arc_node: Arc<[u8]> = Arc::from(buf);
        self.btree_cache.lock().insert((cnid, node_num), Arc::clone(&arc_node));
        Ok(arc_node)
    }

    pub(crate) fn lookup_catalog_raw(
        &self,
        parent_cnid: u32,
        name_u16: &[u16],
    ) -> HfsResult<Option<(String, HfsCatalogRecord)>> {
        btree_lookup_catalog(
            &self.catalog_bt,
            |node_num| {
                self.read_btree_node(
                    CNID_CATALOG_FILE,
                    &self.catalog_fork,
                    &self.catalog_bt,
                    node_num,
                )
            },
            parent_cnid,
            name_u16,
        )
    }

    pub(crate) fn lookup_dentry_cached(
        &self,
        parent_cnid: u32,
        seg: &str,
    ) -> HfsResult<Option<(String, HfsNodeInfo)>> {
        if let Some(cached) = self.dentry_cache.lock().get(parent_cnid, seg) {
            return Ok(cached);
        }
        let u16_seg = utf8_component_to_hfs_utf16(seg);
        let res = match self.lookup_catalog_raw(parent_cnid, &u16_seg)? {
            Some((disk_name, rec)) => {
                let node = self.record_to_node_info(rec)?;
                Some((disk_name, node))
            }
            None => None,
        };
        self.dentry_cache.lock().insert(parent_cnid, String::from(seg), res.clone());
        Ok(res)
    }

    pub(crate) fn record_to_node_info(&self, mut rec: HfsCatalogRecord) -> HfsResult<HfsNodeInfo> {
        if let HfsCatalogRecord::File {
            inode_or_special,
            finder_type,
            finder_creator,
            ..
        } = rec
        {
            if finder_type == HARD_LINK_FILE_TYPE
                && finder_creator == HARD_LINK_CREATOR
                && inode_or_special != 0
            {
                let target_name = format!("iNode{}", inode_or_special);
                let u16_name = utf8_component_to_hfs_utf16(&target_name);
                let mut found = None;
                for dir_opt in [self.private_file_dir_cnid, self.private_meta_dir_cnid] {
                    if let Some(pdir) = dir_opt {
                        if let Some((_, resolved_rec)) = self.lookup_catalog_raw(pdir, &u16_name)? {
                            found = Some(resolved_rec);
                            break;
                        }
                    }
                }
                if let Some(resolved_rec) = found {
                    if matches!(
                        resolved_rec,
                        HfsCatalogRecord::File {
                            finder_type: HARD_LINK_FILE_TYPE,
                            finder_creator: HARD_LINK_CREATOR,
                            ..
                        }
                    ) {
                        return Err(HfsError::CorruptBTree);
                    }
                    rec = resolved_rec;
                }
            }
        }

        match rec {
            HfsCatalogRecord::Folder {
                cnid,
                valence,
                uid,
                gid,
                mode,
                mtime_hfs,
            } => Ok(HfsNodeInfo {
                cnid,
                mode,
                uid,
                gid,
                size: 0,
                mtime_unix: (mtime_hfs as i64).saturating_sub(2_082_844_800).max(0),
                kind: HfsNodeKind::Directory { valence },
            }),
            HfsCatalogRecord::File {
                cnid,
                uid,
                gid,
                mode,
                bsd_user_flags,
                mtime_hfs,
                data_fork,
                resource_fork,
                ..
            } => {
                let mtime_unix = (mtime_hfs as i64).saturating_sub(2_082_844_800).max(0);
                if (mode & S_IFMT) == S_IFLNK {
                    let len = (data_fork.logical_size as usize).min(4096);
                    let mut raw = vec![0u8; len];
                    let n = self.read_fork_range(cnid, &data_fork, 0, &mut raw)?;
                    let target = String::from_utf8_lossy(&raw[..n]).into_owned();
                    Ok(HfsNodeInfo {
                        cnid,
                        mode,
                        uid,
                        gid,
                        size: target.len() as u64,
                        mtime_unix,
                        kind: HfsNodeKind::Symlink { target },
                    })
                } else {
                    let decmpfs_opt = if (bsd_user_flags & xattr_decmpfs::UF_COMPRESSED) != 0 {
                        self.probe_decmpfs_header(cnid)
                    } else {
                        None
                    };
                    let (eff_size, is_decmpfs) = match decmpfs_opt {
                        Some((_, uncomp_sz)) => (uncomp_sz, true),
                        None => (data_fork.logical_size, false),
                    };
                    Ok(HfsNodeInfo {
                        cnid,
                        mode,
                        uid,
                        gid,
                        size: eff_size,
                        mtime_unix,
                        kind: HfsNodeKind::RegularFile {
                            data_fork,
                            resource_fork,
                            is_decmpfs,
                        },
                    })
                }
            }
            HfsCatalogRecord::Thread { .. } => Err(HfsError::NotFound),
        }
    }
}
