#![forbid(unsafe_code)]

//! Public POSIX & Apple APFS Copy-on-Write Data Stream & Directory Creation Operations on `NativeApfsVolume`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

mod namespace_xattr;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::native_cow::rebuild_file_extents_and_dstream;
use crate::native_fs_records::{mode_to_dt, FsDirRec, FsDstream, FsFileExtent, FsInodeVal};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

impl NativeApfsVolume {
    /// Ensure all intermediate parent directories of `path` exist on disk (no-op if already present).
    pub fn ensure_parent_dirs_cow(&mut self, path: &str) -> Result<(), ApfsError> {
        let trimmed = path.trim_end_matches('/');
        let Some(pos) = trimmed.rfind('/') else {
            return Ok(());
        };
        if pos == 0 {
            return Ok(());
        }
        let parent = &trimmed[..pos];
        if self.resolve_path_oid(parent, true).is_ok() {
            return Ok(());
        }
        let _ = self.mkdir_all_cow(parent, 0o755)?;
        Ok(())
    }

    pub fn write_file_cow(&mut self, path: &str, data: &[u8], mode: u16) -> Result<u64, ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let mut tx = self.begin_tx()?;
        let bs_u64 = self.block_size() as u64;

        let oid = if let Some((_, existing_drec)) = tx.find_drec(parent_oid, &name) {
            let oid = existing_drec.file_id;
            let mut ino = tx.get_inode(oid)?;
            if ino.is_dir() {
                return Err(ApfsError::IsADirectory);
            }
            // If cloned (`refcnt > 1`), break sharing by allocating a brand-new `private_id`.
            let old_priv = ino.private_id;
            let refcnt = tx.count_inodes_sharing_private_id(old_priv);
            let new_priv = if refcnt > 1 {
                ino.internal_flags &= !INODE_WAS_CLONED;
                tx.alloc_oid()
            } else {
                tx.release_extents(old_priv, bs_u64);
                old_priv
            };
            ino.private_id = new_priv;
            ino.mode = S_IFREG | (mode & 0o7777);
            ino.mod_time = tx.now_ns;
            ino.change_time = tx.now_ns;
            ino.sparse_bytes = None;
            ino.internal_flags &= !INODE_IS_SPARSE;
            if data.is_empty() {
                ino.dstream = None;
            } else {
                let (exts, alloced) = self.write_new_data_extents(new_priv, 0, data)?;
                for e in exts {
                    tx.entries.push((
                        FsFileExtent::encode_key(e.private_id, e.logical_addr),
                        e.encode_val(),
                    ));
                }
                ino.dstream = Some(FsDstream {
                    size: data.len() as u64,
                    alloced_size: alloced,
                    default_crypto_id: 0,
                    total_bytes_written: data.len() as u64,
                    total_bytes_read: 0,
                });
            }
            tx.put_inode(oid, &ino);
            oid
        } else {
            let oid = tx.alloc_oid();
            let dstream = if data.is_empty() {
                None
            } else {
                let (exts, alloced) = self.write_new_data_extents(oid, 0, data)?;
                for e in exts {
                    tx.entries.push((
                        FsFileExtent::encode_key(e.private_id, e.logical_addr),
                        e.encode_val(),
                    ));
                }
                Some(FsDstream {
                    size: data.len() as u64,
                    alloced_size: alloced,
                    default_crypto_id: 0,
                    total_bytes_written: data.len() as u64,
                    total_bytes_read: 0,
                })
            };
            let ino = FsInodeVal::new_file(parent_oid, oid, oid, mode, &name, dstream, tx.now_ns);
            tx.put_inode(oid, &ino);
            let drec = FsDirRec {
                parent_id: parent_oid,
                name: name.clone(),
                file_id: oid,
                date_added: tx.now_ns,
                flags: mode_to_dt(S_IFREG),
                sibling_id: None,
            };
            tx.entries.push((
                FsDirRec::encode_key(parent_oid, &name, tx.hashed_drec, tx.case_insensitive),
                drec.encode_val(),
            ));
            tx.refresh_dir_meta(parent_oid)?;
            oid
        };

        self.commit_tx(tx)?;
        Ok(oid)
    }

    /// POSIX `pwrite`: write `data` at byte `offset` into `path` (creating the file if absent,
    /// preserving untouched blocks via CoW, and inserting explicit sparse hole extents when
    /// `offset` skips past existing allocated blocks!).
    pub fn pwrite_file_cow(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        create_mode: u16,
    ) -> Result<usize, ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let bs = self.block_size();
        let bs_u64 = bs as u64;

        let mut tx = self.begin_tx()?;
        let (oid, mut ino, created) = if let Some((_, drec)) = tx.find_drec(parent_oid, &name) {
            let ino = tx.get_inode(drec.file_id)?;
            if ino.is_dir() {
                return Err(ApfsError::IsADirectory);
            }
            (drec.file_id, ino, false)
        } else {
            let oid = tx.alloc_oid();
            let ino = FsInodeVal::new_file(parent_oid, oid, oid, create_mode, &name, None, tx.now_ns);
            (oid, ino, true)
        };

        let old_size = ino.file_size();
        let old_priv = ino.private_id;
        let is_shared = !created && tx.count_inodes_sharing_private_id(old_priv) > 1;
        let target_priv = if is_shared {
            ino.internal_flags &= !INODE_WAS_CLONED;
            tx.alloc_oid()
        } else {
            old_priv
        };

        // Build per-block map of existing physical blocks (`logical_blk_idx -> pbn`, `0` = hole).
        let old_exts = if created {
            Vec::new()
        } else {
            tx.collect_extents(old_priv)
        };
        let mut blk_map: BTreeMap<u64, u64> = BTreeMap::new();
        for e in &old_exts {
            let first_blk = e.logical_addr / bs_u64;
            let cnt = e.length / bs_u64;
            for i in 0..cnt {
                let pbn = if e.phys_block_num == 0 {
                    0
                } else {
                    e.phys_block_num + i
                };
                if pbn != 0 {
                    blk_map.insert(first_blk + i, pbn);
                }
            }
        }

        // If breaking a CoW clone, duplicate untouched blocks so the clone keeps its own physical blocks.
        if is_shared {
            let mut copy_buf = vec![0u8; bs];
            let orig_entries: Vec<(u64, u64)> = blk_map.iter().map(|(&k, &v)| (k, v)).collect();
            for (l_blk, orig_pbn) in orig_entries {
                let byte_start = l_blk * bs_u64;
                let byte_end = byte_start + bs_u64;
                let write_end = offset.checked_add(data.len() as u64).ok_or(ApfsError::InvalidImageSize)?;
                if offset <= byte_start && write_end >= byte_end {
                    blk_map.remove(&l_blk);
                    continue;
                }
                self.cache.read_block_uncached(orig_pbn, &mut copy_buf)?;
                let fresh_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
                self.cache.write_block_uncached(fresh_pbn, &copy_buf)?;
                blk_map.insert(l_blk, fresh_pbn);
            }
        }

        // Apply CoW writes only to the blocks touched by `[offset .. offset + data.len())`.
        let mut cur_off = offset;
        let mut src_pos = 0usize;
        let mut blk_buf = vec![0u8; bs];
        while src_pos < data.len() {
            let l_blk = cur_off / bs_u64;
            let in_blk = (cur_off % bs_u64) as usize;
            let take = (bs - in_blk).min(data.len() - src_pos);
            blk_buf.fill(0);
            if take < bs {
                if let Some(&existing_pbn) = blk_map.get(&l_blk) {
                    if existing_pbn != 0 {
                        self.cache.read_block_uncached(existing_pbn, &mut blk_buf)?;
                    }
                }
            }
            blk_buf[in_blk..in_blk + take].copy_from_slice(&data[src_pos..src_pos + take]);
            let new_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
            self.cache.write_block_uncached(new_pbn, &blk_buf)?;
            if let Some(old_pbn) = blk_map.insert(l_blk, new_pbn) {
                if old_pbn != 0 && !is_shared {
                    tx.freed_data_ranges.push((old_pbn, 1));
                }
            }
            cur_off += take as u64;
            src_pos += take;
        }

        let end_off = offset.checked_add(data.len() as u64).ok_or(ApfsError::InvalidImageSize)?;
        let new_size = old_size.max(end_off);
        if !is_shared {
            tx.remove_all_of(old_priv, APFS_TYPE_FILE_EXTENT);
        }
        ino.private_id = target_priv;
        ino.mod_time = tx.now_ns;
        ino.change_time = tx.now_ns;

        rebuild_file_extents_and_dstream(&mut tx, &mut ino, target_priv, new_size, &blk_map, bs_u64);
        tx.put_inode(oid, &ino);

        if created {
            let drec = FsDirRec {
                parent_id: parent_oid,
                name: name.clone(),
                file_id: oid,
                date_added: tx.now_ns,
                flags: mode_to_dt(S_IFREG),
                sibling_id: None,
            };
            tx.entries.push((
                FsDirRec::encode_key(parent_oid, &name, tx.hashed_drec, tx.case_insensitive),
                drec.encode_val(),
            ));
            tx.refresh_dir_meta(parent_oid)?;
        }

        self.commit_tx(tx)?;
        Ok(data.len())
    }

    /// POSIX `truncate`: shrink or grow a regular file to `new_size` bytes via CoW.
    pub fn truncate_cow(&mut self, path: &str, new_size: u64) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let bs = self.block_size();
        let bs_u64 = bs as u64;
        let mut tx = self.begin_tx()?;
        let mut ino = tx.get_inode(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        let old_priv = ino.private_id;
        let is_shared = tx.count_inodes_sharing_private_id(old_priv) > 1;
        let target_priv = if is_shared {
            ino.internal_flags &= !INODE_WAS_CLONED;
            tx.alloc_oid()
        } else {
            old_priv
        };

        let old_exts = tx.collect_extents(old_priv);
        let keep_blks = if new_size == 0 {
            0
        } else {
            (new_size + bs_u64 - 1) / bs_u64
        };

        let mut blk_map: BTreeMap<u64, u64> = BTreeMap::new();
        let mut copy_buf = vec![0u8; bs];
        for e in &old_exts {
            let first_blk = e.logical_addr / bs_u64;
            let cnt = e.length / bs_u64;
            for i in 0..cnt {
                let l_blk = first_blk + i;
                let pbn = if e.phys_block_num == 0 {
                    0
                } else {
                    e.phys_block_num + i
                };
                if pbn == 0 {
                    continue;
                }
                if l_blk >= keep_blks {
                    if !is_shared {
                        tx.freed_data_ranges.push((pbn, 1));
                    }
                    continue;
                }
                let is_partial_tail = (l_blk + 1) * bs_u64 > new_size;
                if is_partial_tail || is_shared {
                    self.cache.read_block_uncached(pbn, &mut copy_buf)?;
                    if is_partial_tail {
                        let valid = (new_size - l_blk * bs_u64) as usize;
                        copy_buf[valid..].fill(0);
                    }
                    let fresh_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
                    self.cache.write_block_uncached(fresh_pbn, &copy_buf)?;
                    if !is_shared {
                        tx.freed_data_ranges.push((pbn, 1));
                    }
                    blk_map.insert(l_blk, fresh_pbn);
                } else {
                    blk_map.insert(l_blk, pbn);
                }
            }
        }

        if !is_shared {
            tx.remove_all_of(old_priv, APFS_TYPE_FILE_EXTENT);
        }
        ino.private_id = target_priv;
        ino.mod_time = tx.now_ns;
        ino.change_time = tx.now_ns;
        rebuild_file_extents_and_dstream(&mut tx, &mut ino, target_priv, new_size, &blk_map, bs_u64);
        tx.put_inode(oid, &ino);
        self.commit_tx(tx)
    }

    /// Create a single directory at `path`.
    pub fn mkdir_cow(&mut self, path: &str, mode: u16) -> Result<u64, ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let mut tx = self.begin_tx()?;
        if tx.find_drec(parent_oid, &name).is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        let oid = tx.alloc_oid();
        let ino = FsInodeVal::new_dir(parent_oid, oid, mode, &name, tx.now_ns);
        tx.put_inode(oid, &ino);
        let drec = FsDirRec {
            parent_id: parent_oid,
            name: name.clone(),
            file_id: oid,
            date_added: tx.now_ns,
            flags: mode_to_dt(S_IFDIR),
            sibling_id: None,
        };
        tx.entries.push((
            FsDirRec::encode_key(parent_oid, &name, tx.hashed_drec, tx.case_insensitive),
            drec.encode_val(),
        ));
        tx.refresh_dir_meta(parent_oid)?;
        self.commit_tx(tx)?;
        Ok(oid)
    }

    /// Recursively create directory path (`mkdir -p`).
    pub fn mkdir_all_cow(&mut self, path: &str, mode: u16) -> Result<u64, ApfsError> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut cur = String::new();
        let mut last_oid = APFS_ROOT_DIR_OID;
        for p in parts {
            cur.push('/');
            cur.push_str(p);
            match self.resolve_path_oid(&cur, true) {
                Ok(oid) => {
                    let ino = self.stat_oid(oid)?;
                    if !ino.is_dir() {
                        return Err(ApfsError::NotADirectory);
                    }
                    last_oid = oid;
                }
                Err(ApfsError::NotFound) => {
                    last_oid = self.mkdir_cow(&cur, mode)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(last_oid)
    }
}
