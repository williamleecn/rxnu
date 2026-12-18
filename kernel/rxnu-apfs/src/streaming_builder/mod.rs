//! Demand-Paged `ApfsStreamingVolume` & Multi-Level `ApfsImageBuilder`.

mod image_builder;

pub use image_builder::ApfsImageBuilder;

use super::*;

struct LruBlockSlot {
    paddr: u64,
    last_tick: u64,
    data: Box<[u8; APFS_BLOCK_SIZE]>,
}

/// Zero-full-volume-RAM-copy Streaming APFS driver backed by a fixed 128-slot (512 KiB) 4KiB LRU Block Cache!
pub struct ApfsStreamingVolume {
    dev: Arc<dyn BlockDevice>,
    total_blocks: u64,
    volume_name: String,
    xid: u64,
    inodes: BTreeMap<u64, ApfsInode>,
    dir_entries: BTreeMap<(u64, String), u64>,
    extents: BTreeMap<u64, Vec<FileExtent>>,
    symlinks: BTreeMap<u64, String>,
    lru: Vec<LruBlockSlot>,
    clock: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
}

impl ApfsStreamingVolume {
    pub fn open_streaming(dev: Arc<dyn BlockDevice>) -> Result<Self, ApfsError> {
        let total_secs = dev.total_sectors();
        if total_secs < SECTORS_PER_APFS_BLOCK {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut s = Self {
            total_blocks: total_secs / SECTORS_PER_APFS_BLOCK,
            dev,
            volume_name: String::new(),
            xid: 0,
            inodes: BTreeMap::new(),
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            lru: Vec::with_capacity(STREAMING_LRU_CAPACITY_BLOCKS),
            clock: 0,
            cache_hits: 0,
            cache_misses: 0,
            cache_evictions: 0,
        };

        let nxsb = s.read_verified_meta_block(0)?;
        if read_u32(&nxsb, 32)? != NX_MAGIC {
            return Err(ApfsError::BadContainerMagic);
        }
        let xid = read_u64(&nxsb, 16)?;
        let nx_omap_pa = read_u64(&nxsb, 160)?;
        let fs0_oid = read_u64(&nxsb, 184)?;
        let apsb_pa = s.lookup_omap_streaming(nx_omap_pa, fs0_oid)?;
        let apsb = s.read_verified_meta_block(apsb_pa)?;
        if read_u32(&apsb, 32)? != APFS_MAGIC {
            return Err(ApfsError::BadVolumeMagic);
        }
        let vol_omap_pa = read_u64(&apsb, 128)?;
        let root_tree_oid = read_u64(&apsb, 136)?;
        let raw_name = &apsb[704..960];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
        s.volume_name =
            String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFSVolume"));
        s.xid = xid;

        let root_tree_pa = s.lookup_omap_streaming(vol_omap_pa, root_tree_oid)?;
        s.walk_btree_streaming(root_tree_pa, 0)?;
        Ok(s)
    }

    fn read_block_lru_ref(&mut self, paddr: u64) -> Result<&[u8; APFS_BLOCK_SIZE], ApfsError> {
        if paddr >= self.total_blocks {
            return Err(ApfsError::InvalidImageSize);
        }
        self.clock += 1;
        if let Some(idx) = self.lru.iter().position(|e| e.paddr == paddr) {
            self.lru[idx].last_tick = self.clock;
            self.cache_hits += 1;
            return Ok(&self.lru[idx].data);
        }
        self.cache_misses += 1;
        let mut boxed_buf: Box<[u8; APFS_BLOCK_SIZE]> =
            vec![0u8; APFS_BLOCK_SIZE].into_boxed_slice().try_into().unwrap();
        self.dev
            .read_sectors(paddr * SECTORS_PER_APFS_BLOCK, &mut boxed_buf[..])
            .map_err(|_| ApfsError::IoError)?;
        if self.lru.len() >= STREAMING_LRU_CAPACITY_BLOCKS {
            let evict_idx = self
                .lru
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_tick)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.lru[evict_idx] = LruBlockSlot {
                paddr,
                last_tick: self.clock,
                data: boxed_buf,
            };
            self.cache_evictions += 1;
            Ok(&self.lru[evict_idx].data)
        } else {
            self.lru.push(LruBlockSlot {
                paddr,
                last_tick: self.clock,
                data: boxed_buf,
            });
            let last = self.lru.len() - 1;
            Ok(&self.lru[last].data)
        }
    }

    fn read_verified_meta_block(&mut self, paddr: u64) -> Result<Vec<u8>, ApfsError> {
        let blk = self.read_block_lru_ref(paddr)?;
        if read_u64(blk, 0)? != fletcher64_apfs(&blk[8..]) {
            return Err(ApfsError::ChecksumMismatch { block: paddr });
        }
        Ok(blk.to_vec())
    }

    fn lookup_omap_streaming(&mut self, omap_pa: u64, target_oid: u64) -> Result<u64, ApfsError> {
        let omap_blk = self.read_verified_meta_block(omap_pa)?;
        let tree_pa = read_u64(&omap_blk, 48)?;
        let btree_blk = self.read_verified_meta_block(tree_pa)?;
        let nkeys = read_u32(&btree_blk, 36)? as usize;
        let mut off = 56usize;
        let mut best: Option<(u64, u64)> = None;
        for _ in 0..nkeys {
            if off + 32 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let oid = read_u64(&btree_blk, off)?;
            let xid = read_u64(&btree_blk, off + 8)?;
            let pa = read_u64(&btree_blk, off + 24)?;
            if oid == target_oid && best.map_or(true, |(bx, _)| xid >= bx) {
                best = Some((xid, pa));
            }
            off += 32;
        }
        best.map(|(_, pa)| pa)
            .ok_or(ApfsError::ObjectNotFound { oid: target_oid })
    }

    fn walk_btree_streaming(&mut self, node_pa: u64, depth: u16) -> Result<(), ApfsError> {
        if depth > 8 {
            return Err(ApfsError::CorruptBTree);
        }
        let blk = self.read_verified_meta_block(node_pa)?;
        let flags = read_u16(&blk, 32)?;
        let nkeys = read_u32(&blk, 36)? as usize;
        if (flags & BTNODE_LEAF) == 0 {
            let mut pos = 56usize;
            for _ in 0..nkeys {
                let kl = read_u16(&blk, pos)? as usize;
                let vl = read_u16(&blk, pos + 2)? as usize;
                pos += 4;
                if kl < 8 || vl < 8 || pos + kl + vl > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let child_pa = read_u64(&blk, pos + kl)?;
                pos += kl + vl;
                self.walk_btree_streaming(child_pa, depth + 1)?;
            }
            return Ok(());
        }
        let mut pos = 56usize;
        for _ in 0..nkeys {
            let kl = read_u16(&blk, pos)? as usize;
            let vl = read_u16(&blk, pos + 2)? as usize;
            pos += 4;
            if kl < 8 || pos + kl + vl > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &blk[pos..pos + kl];
            let val = &blk[pos + kl..pos + kl + vl];
            pos += kl + vl;
            let hdr = read_u64(key, 0)?;
            let oid = hdr & 0x0FFF_FFFF_FFFF_FFFF;
            let rtype = (hdr >> 60) as u8;
            match rtype {
                APFS_TYPE_INODE if val.len() >= 26 => {
                    self.inodes.insert(
                        oid,
                        ApfsInode {
                            oid,
                            parent_id: read_u64(val, 0)?,
                            mode: read_u16(val, 16)?,
                            size_bytes: read_u64(val, 18)?,
                        },
                    );
                }
                APFS_TYPE_DIR_REC if key.len() >= 10 && val.len() >= 8 => {
                    let raw = &key[8..];
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let name = String::from(
                        core::str::from_utf8(&raw[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.dir_entries.insert((oid, name), read_u64(val, 0)?);
                }
                APFS_TYPE_FILE_EXTENT if key.len() >= 16 && val.len() >= 16 => {
                    self.extents.entry(oid).or_default().push(FileExtent {
                        logical_off: read_u64(key, 8)?,
                        length_bytes: read_u64(val, 0)?,
                        phys_block: read_u64(val, 8)?,
                    });
                }
                APFS_TYPE_SYMLINK_TARGET => {
                    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    let target = String::from(
                        core::str::from_utf8(&val[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.symlinks.insert(oid, target);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    pub const fn transaction_xid(&self) -> u64 {
        self.xid
    }

    pub const fn cached_block_count(&self) -> usize {
        self.lru.len()
    }

    pub fn inode_count(&self) -> usize {
        self.inodes.len()
    }

    pub fn symlink_count(&self) -> usize {
        self.symlinks.len()
    }

    /// Exports every directory, symbolic link, and `(path, oid, mode, size_bytes)` regular file
    /// descriptor from the in-memory B-Tree catalog without reading a single file data block!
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

    /// Direct `O(log N)` streaming read of `[offset .. offset + dst.len()]` by `oid` through the LRU block cache!
    pub fn stream_read_oid_range(
        &mut self,
        oid: u64,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        let ino = self.inodes.get(&oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }
        let fsize = ino.size_bytes as usize;
        if offset >= fsize || dst.is_empty() {
            return Ok(0);
        }
        let want = (fsize - offset).min(dst.len());
        dst[..want].fill(0);
        let ext_clone = self.extents.get(&oid).cloned().unwrap_or_default();
        for ext in ext_clone {
            let ext_start = ext.logical_off as usize;
            let ext_end = ext_start + (ext.length_bytes as usize);
            let req_end = offset + want;
            if ext_end <= offset || ext_start >= req_end {
                continue;
            }
            let ov_start = offset.max(ext_start);
            let ov_end = req_end.min(ext_end);
            let mut pos = ov_start;
            while pos < ov_end {
                let rel = pos - ext_start;
                let blk_idx = rel / APFS_BLOCK_SIZE;
                let blk_off = rel % APFS_BLOCK_SIZE;
                let take = (ov_end - pos).min(APFS_BLOCK_SIZE - blk_off);
                let blk = self.read_block_lru_ref(ext.phys_block + (blk_idx as u64))?;
                let dst_pos = pos - offset;
                dst[dst_pos..dst_pos + take].copy_from_slice(&blk[blk_off..blk_off + take]);
                pos += take;
            }
        }
        Ok(want)
    }

    /// Streams `[offset .. offset + dst.len()]` of `path` on demand through the LRU block cache!
    pub fn stream_read_range(
        &mut self,
        path: &str,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        let mut cur_oid = APFS_ROOT_DIR_OID;
        for comp in path.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            cur_oid = *self
                .dir_entries
                .get(&(cur_oid, String::from(comp)))
                .ok_or(ApfsError::NotFound)?;
        }
        self.stream_read_oid_range(cur_oid, offset, dst)
    }
}
