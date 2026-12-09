//! Demand-Paged `ApfsStreamingVolume` & Multi-Level `ApfsImageBuilder`.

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

enum BuilderItem {
    Dir {
        path: String,
    },
    File {
        path: String,
        mode: u16,
        data: Vec<u8>,
    },
    Symlink {
        path: String,
        target: String,
    },
}

pub struct ApfsImageBuilder {
    volume_name: String,
    xid: u64,
    multilevel_btree: bool,
    items: Vec<BuilderItem>,
}

impl ApfsImageBuilder {
    pub fn new(volume_name: &str, xid: u64) -> Self {
        Self {
            volume_name: String::from(volume_name),
            xid,
            multilevel_btree: false,
            items: Vec::new(),
        }
    }

    pub fn new_multilevel(volume_name: &str, xid: u64) -> Self {
        Self {
            volume_name: String::from(volume_name),
            xid,
            multilevel_btree: true,
            items: Vec::new(),
        }
    }

    pub fn add_dir(&mut self, path: &str) {
        self.items.push(BuilderItem::Dir {
            path: String::from(path),
        });
    }

    pub fn add_file(&mut self, path: &str, data: Vec<u8>) {
        self.add_file_with_mode(path, 0o755, data);
    }

    pub fn add_file_with_mode(&mut self, path: &str, perm_bits: u16, data: Vec<u8>) {
        self.items.push(BuilderItem::File {
            path: String::from(path),
            mode: S_IFREG | (perm_bits & 0o7777),
            data,
        });
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) {
        self.items.push(BuilderItem::Symlink {
            path: String::from(path),
            target: String::from(target),
        });
    }

    fn ensure_parent_chain(
        comps: &[&str],
        dirs: &mut BTreeMap<(u64, String), u64>,
        inodes: &mut Vec<ApfsInode>,
        next_oid: &mut u64,
    ) -> u64 {
        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dir_name in comps {
            let key = (cur_dir, String::from(dir_name));
            cur_dir = if let Some(&existing) = dirs.get(&key) {
                existing
            } else {
                let d_oid = *next_oid;
                *next_oid += 1;
                dirs.insert(key, d_oid);
                inodes.push(ApfsInode {
                    oid: d_oid,
                    parent_id: cur_dir,
                    mode: S_IFDIR | 0o755,
                    size_bytes: 0,
                });
                d_oid
            };
        }
        cur_dir
    }

    pub fn build(self) -> Vec<u8> {
        let mut data_blocks: Vec<[u8; APFS_BLOCK_SIZE]> = Vec::new();
        let mut next_oid: u64 = 16;
        let mut dirs: BTreeMap<(u64, String), u64> = BTreeMap::new();
        let mut inodes: Vec<ApfsInode> = vec![ApfsInode {
            oid: APFS_ROOT_DIR_OID,
            parent_id: 1,
            mode: S_IFDIR | 0o755,
            size_bytes: 0,
        }];
        let mut symlinks: Vec<(u64, String)> = Vec::new();
        // `(file_oid, data_block_rel_index, num_blks)` — shifted by `meta_blocks` once leaf count is known!
        let mut raw_extents: Vec<(u64, u64, u64)> = Vec::new();

        for item in self.items {
            match item {
                BuilderItem::Dir { path } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if !comps.is_empty() {
                        let _ = Self::ensure_parent_chain(&comps, &mut dirs, &mut inodes, &mut next_oid);
                    }
                }
                BuilderItem::Symlink { path, target } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if comps.is_empty() {
                        continue;
                    }
                    let cur_dir = Self::ensure_parent_chain(
                        &comps[..comps.len() - 1],
                        &mut dirs,
                        &mut inodes,
                        &mut next_oid,
                    );
                    let link_name = comps[comps.len() - 1];
                    let s_oid = next_oid;
                    next_oid += 1;
                    dirs.insert((cur_dir, String::from(link_name)), s_oid);
                    inodes.push(ApfsInode {
                        oid: s_oid,
                        parent_id: cur_dir,
                        mode: S_IFLNK | 0o777,
                        size_bytes: target.len() as u64,
                    });
                    symlinks.push((s_oid, target));
                }
                BuilderItem::File { path, mode, data } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if comps.is_empty() {
                        continue;
                    }
                    let cur_dir = Self::ensure_parent_chain(
                        &comps[..comps.len() - 1],
                        &mut dirs,
                        &mut inodes,
                        &mut next_oid,
                    );
                    let file_name = comps[comps.len() - 1];
                    let f_oid = next_oid;
                    next_oid += 1;
                    dirs.insert((cur_dir, String::from(file_name)), f_oid);
                    inodes.push(ApfsInode {
                        oid: f_oid,
                        parent_id: cur_dir,
                        mode,
                        size_bytes: data.len() as u64,
                    });

                    if !data.is_empty() {
                        let rel_start = data_blocks.len() as u64;
                        let num_blks = (data.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                        for i in 0..num_blks {
                            let mut dblk = [0u8; APFS_BLOCK_SIZE];
                            let s = i * APFS_BLOCK_SIZE;
                            let e = (s + APFS_BLOCK_SIZE).min(data.len());
                            dblk[..e - s].copy_from_slice(&data[s..e]);
                            data_blocks.push(dblk);
                        }
                        raw_extents.push((f_oid, rel_start, num_blks as u64));
                    }
                }
            }
        }

        // Compute exact number of leaf blocks required (`num_inode_leaves` + `num_other_leaves`).
        // For small volumes (`<= ~100` inodes), `num_inode_leaves == 1` and `num_other_leaves == 1`,
        // preserving exact `meta_blocks = 9` compatibility with Stage M7..M21!
        let meta_blocks: usize = if self.multilevel_btree {
            let inode_rec_sizes: Vec<usize> = vec![4 + 8 + 26; inodes.len()];
            let mut other_rec_sizes: Vec<usize> =
                Vec::with_capacity(dirs.len() + symlinks.len() + raw_extents.len());
            for ((_, name), _) in &dirs {
                other_rec_sizes.push(4 + (9 + name.len()) + 8);
            }
            for (_, target) in &symlinks {
                other_rec_sizes.push(4 + 8 + (target.len() + 1));
            }
            for _ in &raw_extents {
                other_rec_sizes.push(4 + 16 + 16);
            }
            let n_ino_leaves = count_leaves_for_record_sizes(&inode_rec_sizes);
            let n_other_leaves = count_leaves_for_record_sizes(&other_rec_sizes);
            7 + n_ino_leaves + n_other_leaves
        } else {
            7
        };

        let extents: Vec<(u64, FileExtent)> = raw_extents
            .into_iter()
            .map(|(f_oid, rel_start, num_blks)| {
                (
                    f_oid,
                    FileExtent {
                        logical_off: 0,
                        length_bytes: num_blks * (APFS_BLOCK_SIZE as u64),
                        phys_block: (meta_blocks as u64) + rel_start,
                    },
                )
            })
            .collect();

        let total_blocks = meta_blocks + data_blocks.len();
        let mut flat = vec![0u8; total_blocks * APFS_BLOCK_SIZE];
        let write_blk = |flat_buf: &mut [u8], idx: usize, blk: &[u8; APFS_BLOCK_SIZE]| {
            let off = idx * APFS_BLOCK_SIZE;
            flat_buf[off..off + APFS_BLOCK_SIZE].copy_from_slice(blk);
        };

        let mut b0 = [0u8; APFS_BLOCK_SIZE];
        b0[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        b0[36..40].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b0[40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
        b0[160..168].copy_from_slice(&1u64.to_le_bytes());
        b0[184..192].copy_from_slice(&0x400u64.to_le_bytes());
        write_obj_header_and_sign(&mut b0, 1, self.xid, OBJECT_TYPE_NX_SUPERBLOCK);
        write_blk(&mut flat, 0, &b0);

        let mut b1 = [0u8; APFS_BLOCK_SIZE];
        b1[48..56].copy_from_slice(&2u64.to_le_bytes());
        write_obj_header_and_sign(&mut b1, 2, self.xid, OBJECT_TYPE_OMAP);
        write_blk(&mut flat, 1, &b1);

        let mut b2 = [0u8; APFS_BLOCK_SIZE];
        b2[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        b2[36..40].copy_from_slice(&1u32.to_le_bytes());
        b2[56..64].copy_from_slice(&0x400u64.to_le_bytes());
        b2[64..72].copy_from_slice(&self.xid.to_le_bytes());
        b2[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b2[80..88].copy_from_slice(&3u64.to_le_bytes());
        write_obj_header_and_sign(&mut b2, 3, self.xid, OBJECT_TYPE_BTREE);
        write_blk(&mut flat, 2, &b2);

        let mut b3 = [0u8; APFS_BLOCK_SIZE];
        b3[32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
        b3[128..136].copy_from_slice(&4u64.to_le_bytes());
        b3[136..144].copy_from_slice(&0x402u64.to_le_bytes());
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        b3[704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut b3, 0x400, self.xid, OBJECT_TYPE_FS);
        write_blk(&mut flat, 3, &b3);

        let mut b4 = [0u8; APFS_BLOCK_SIZE];
        b4[48..56].copy_from_slice(&5u64.to_le_bytes());
        write_obj_header_and_sign(&mut b4, 4, self.xid, OBJECT_TYPE_OMAP);
        write_blk(&mut flat, 4, &b4);

        let mut b5 = [0u8; APFS_BLOCK_SIZE];
        b5[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        b5[36..40].copy_from_slice(&1u32.to_le_bytes());
        b5[56..64].copy_from_slice(&0x402u64.to_le_bytes());
        b5[64..72].copy_from_slice(&self.xid.to_le_bytes());
        b5[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b5[80..88].copy_from_slice(&6u64.to_le_bytes());
        write_obj_header_and_sign(&mut b5, 5, self.xid, OBJECT_TYPE_BTREE);
        write_blk(&mut flat, 5, &b5);

        if self.multilevel_btree {
            let mut inode_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(inodes.len());
            for ino in &inodes {
                let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
                let mut v = [0u8; 26];
                v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
                v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
                v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
                v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
                inode_recs.push((hdr.to_le_bytes().to_vec(), v.to_vec()));
            }

            let mut other_recs: Vec<(Vec<u8>, Vec<u8>)> =
                Vec::with_capacity(dirs.len() + symlinks.len() + extents.len());
            for ((parent_oid, name), &child_oid) in &dirs {
                let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
                let mut k = Vec::with_capacity(9 + name.len());
                k.extend_from_slice(&hdr.to_le_bytes());
                k.extend_from_slice(name.as_bytes());
                k.push(0);
                other_recs.push((k, child_oid.to_le_bytes().to_vec()));
            }
            for (s_oid, target) in &symlinks {
                let hdr = *s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
                let mut v = Vec::with_capacity(target.len() + 1);
                v.extend_from_slice(target.as_bytes());
                v.push(0);
                other_recs.push((hdr.to_le_bytes().to_vec(), v));
            }
            for &(f_oid, ext) in &extents {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                other_recs.push((k.to_vec(), v.to_vec()));
            }

            let inode_leaves = pack_records_into_leaves(&inode_recs);
            let other_leaves = pack_records_into_leaves(&other_recs);
            assert_eq!(
                7 + inode_leaves.len() + other_leaves.len(),
                meta_blocks,
                "leaf block count must match precomputed meta_blocks"
            );

            let mut b6 = [0u8; APFS_BLOCK_SIZE];
            let mut cur6 = 56usize;
            let mut nk6 = 0u32;
            let mut next_leaf_pa = 7usize;

            for (first_k, mut leaf_blk) in inode_leaves.into_iter().chain(other_leaves.into_iter())
            {
                let paddr = next_leaf_pa as u64;
                next_leaf_pa += 1;
                write_obj_header_and_sign(
                    &mut leaf_blk,
                    paddr,
                    self.xid,
                    OBJECT_TYPE_BTREE_NODE,
                );
                write_blk(&mut flat, paddr as usize, &leaf_blk);
                push_kv_record(&mut b6, &mut cur6, &mut nk6, &first_k, &paddr.to_le_bytes())
                    .expect("root B-Tree index block holds up to 202 leaf pointers");
            }

            b6[32..34].copy_from_slice(&BTNODE_ROOT.to_le_bytes());
            b6[34..36].copy_from_slice(&1u16.to_le_bytes());
            b6[36..40].copy_from_slice(&nk6.to_le_bytes());
            write_obj_header_and_sign(&mut b6, 0x402, self.xid, OBJECT_TYPE_BTREE);
            write_blk(&mut flat, 6, &b6);
        } else {
            let mut b6 = [0u8; APFS_BLOCK_SIZE];
            let mut cursor = 56usize;
            let mut nkeys = 0u32;
            for ino in &inodes {
                let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
                let k = hdr.to_le_bytes();
                let mut v = [0u8; 26];
                v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
                v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
                v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
                v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            for ((parent_oid, name), &child_oid) in &dirs {
                let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
                let mut k = Vec::with_capacity(9 + name.len());
                k.extend_from_slice(&hdr.to_le_bytes());
                k.extend_from_slice(name.as_bytes());
                k.push(0);
                let v = child_oid.to_le_bytes();
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            for (s_oid, target) in &symlinks {
                let hdr = *s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
                let mut v = Vec::with_capacity(target.len() + 1);
                v.extend_from_slice(target.as_bytes());
                v.push(0);
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &hdr.to_le_bytes(), &v).unwrap();
            }
            for &(f_oid, ext) in &extents {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            b6[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
            b6[36..40].copy_from_slice(&nkeys.to_le_bytes());
            write_obj_header_and_sign(&mut b6, 0x402, self.xid, OBJECT_TYPE_BTREE);
            write_blk(&mut flat, 6, &b6);
        }

        for (i, dblk) in data_blocks.iter().enumerate() {
            write_blk(&mut flat, meta_blocks + i, dblk);
        }
        flat
    }
}
