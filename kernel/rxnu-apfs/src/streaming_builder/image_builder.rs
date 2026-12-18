//! Multi-Level `ApfsImageBuilder` for RXNU-APFS-Lite Container Construction.

use crate::*;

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
