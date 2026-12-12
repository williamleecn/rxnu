//! Public POSIX & Apple APFS Copy-on-Write Mutation Operations on `NativeApfsVolume`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::{apfs_names_equal, rd_u64};
use crate::native_cow::{free_all_xattrs, rebuild_file_extents_and_dstream};
use crate::native_fs_records::{
    decode_sibling_link, encode_sibling_link_kv, encode_sibling_map_kv, mode_to_dt,
    unpack_jkey_hdr, FsDirRec, FsDstream, FsFileExtent, FsInodeVal, FsXattr, FsXattrPayload,
};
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
                // Skip full-block overwrite region (will be written fresh below).
                if offset <= byte_start && offset + (data.len() as u64) >= byte_end {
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

        let new_size = old_size.max(offset + data.len() as u64);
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

    /// Remove an empty directory at `path`.
    pub fn rmdir_cow(&mut self, path: &str) -> Result<(), ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let mut tx = self.begin_tx()?;
        let (idx, drec) = tx.find_drec(parent_oid, &name).ok_or(ApfsError::NotFound)?;
        let oid = drec.file_id;
        if oid == APFS_ROOT_DIR_OID || oid == APFS_PRIVATE_DIR_OID {
            return Err(ApfsError::InvalidPath);
        }
        let ino = tx.get_inode(oid)?;
        if !ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        if tx.count_children(oid) > 0 {
            return Err(ApfsError::DirectoryNotEmpty);
        }
        tx.entries.remove(idx);
        free_all_xattrs(&mut tx, oid, self.block_size() as u64);
        tx.remove_exact_key(&FsInodeVal::encode_key(oid));
        tx.refresh_dir_meta(parent_oid)?;
        self.commit_tx(tx)
    }

    /// Create an Apple-spec symbolic link (`S_IFLNK` inode + `com.apple.fs.symlink` xattr).
    pub fn symlink_cow(&mut self, path: &str, target: &str) -> Result<u64, ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let mut tx = self.begin_tx()?;
        if tx.find_drec(parent_oid, &name).is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        let oid = tx.alloc_oid();
        let ino = FsInodeVal::new_symlink(parent_oid, oid, 0o755, &name, tx.now_ns);
        tx.put_inode(oid, &ino);
        let sym_xa = FsXattr::new_symlink(oid, target);
        tx.entries.push((
            FsXattr::encode_key(oid, APFS_SYMLINK_XATTR_NAME),
            sym_xa.encode_val(),
        ));
        let drec = FsDirRec {
            parent_id: parent_oid,
            name: name.clone(),
            file_id: oid,
            date_added: tx.now_ns,
            flags: mode_to_dt(S_IFLNK),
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

    /// Create a spec-compliant Apple APFS hardlink (`DREC_EXT_TYPE_SIBLING_ID`,
    /// `APFS_TYPE_SIBLING_LINK (5)`, `APFS_TYPE_SIBLING_MAP (12)`).
    pub fn link_cow(&mut self, existing_path: &str, new_path: &str) -> Result<u64, ApfsError> {
        let (src_parent_oid, src_name) = self.split_parent_and_name(existing_path)?;
        let (dst_parent_oid, dst_name) = self.split_parent_and_name(new_path)?;
        let mut tx = self.begin_tx()?;
        if tx.find_drec(dst_parent_oid, &dst_name).is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        let (src_idx, mut src_drec) = tx
            .find_drec(src_parent_oid, &src_name)
            .ok_or(ApfsError::NotFound)?;
        let oid = src_drec.file_id;
        let mut ino = tx.get_inode(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }

        // If this is the first hardlink (`nlink == 1` & no sibling_id yet), upgrade existing drec.
        if src_drec.sibling_id.is_none() {
            let sid1 = tx.alloc_oid();
            src_drec.sibling_id = Some(sid1);
            tx.entries[src_idx].1 = src_drec.encode_val();
            tx.entries
                .push(encode_sibling_link_kv(oid, sid1, src_parent_oid, &src_drec.name));
            tx.entries.push(encode_sibling_map_kv(sid1, oid));
        }

        let sid2 = tx.alloc_oid();
        let new_drec = FsDirRec {
            parent_id: dst_parent_oid,
            name: dst_name.clone(),
            file_id: oid,
            date_added: tx.now_ns,
            flags: mode_to_dt(ino.mode),
            sibling_id: Some(sid2),
        };
        tx.entries.push((
            FsDirRec::encode_key(dst_parent_oid, &dst_name, tx.hashed_drec, tx.case_insensitive),
            new_drec.encode_val(),
        ));
        tx.entries
            .push(encode_sibling_link_kv(oid, sid2, dst_parent_oid, &dst_name));
        tx.entries.push(encode_sibling_map_kv(sid2, oid));

        ino.nchildren_or_nlink = ino.nchildren_or_nlink.saturating_add(1);
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);
        tx.refresh_dir_meta(dst_parent_oid)?;
        self.commit_tx(tx)?;
        Ok(oid)
    }

    /// True zero-copy Apple APFS CoW `clonefile`: creates a new independent inode sharing
    /// `src`'s `private_id` data stream (incrementing `DSTREAM_ID` refcnt; zero data blocks copied!).
    pub fn clonefile_cow(&mut self, src_path: &str, dst_path: &str) -> Result<u64, ApfsError> {
        let src_oid = self.resolve_path_oid(src_path, true)?;
        let (dst_parent_oid, dst_name) = self.split_parent_and_name(dst_path)?;
        let mut tx = self.begin_tx()?;
        if tx.find_drec(dst_parent_oid, &dst_name).is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        let mut src_ino = tx.get_inode(src_oid)?;
        if !src_ino.is_regular() {
            return Err(ApfsError::InvalidPath);
        }
        let dst_oid = tx.alloc_oid();
        let shared_priv = if src_ino.dstream.is_some() {
            src_ino.internal_flags |= INODE_WAS_CLONED | INODE_WAS_EVER_CLONED;
            tx.put_inode(src_oid, &src_ino);
            src_ino.private_id
        } else {
            dst_oid
        };

        let mut dst_ino = FsInodeVal::new_file(
            dst_parent_oid,
            dst_oid,
            shared_priv,
            src_ino.mode,
            &dst_name,
            src_ino.dstream,
            tx.now_ns,
        );
        dst_ino.sparse_bytes = src_ino.sparse_bytes;
        if dst_ino.sparse_bytes.unwrap_or(0) > 0 {
            dst_ino.internal_flags |= INODE_IS_SPARSE;
        }
        if src_ino.dstream.is_some() {
            dst_ino.internal_flags |= INODE_WAS_CLONED | INODE_WAS_EVER_CLONED;
        }
        tx.put_inode(dst_oid, &dst_ino);
        let drec = FsDirRec {
            parent_id: dst_parent_oid,
            name: dst_name.clone(),
            file_id: dst_oid,
            date_added: tx.now_ns,
            flags: mode_to_dt(S_IFREG),
            sibling_id: None,
        };
        tx.entries.push((
            FsDirRec::encode_key(dst_parent_oid, &dst_name, tx.hashed_drec, tx.case_insensitive),
            drec.encode_val(),
        ));
        tx.refresh_dir_meta(dst_parent_oid)?;
        self.commit_tx(tx)?;
        Ok(dst_oid)
    }

    /// Unlink a regular file, symlink, or hardlink; reclaims Spaceman blocks iff both
    /// `nlink` and `DSTREAM_ID` clone refcnt reach 0.
    pub fn unlink_cow(&mut self, path: &str) -> Result<(), ApfsError> {
        let (parent_oid, name) = self.split_parent_and_name(path)?;
        let mut tx = self.begin_tx()?;
        let (idx, drec) = tx.find_drec(parent_oid, &name).ok_or(ApfsError::NotFound)?;
        let oid = drec.file_id;
        let mut ino = tx.get_inode(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        tx.entries.remove(idx);

        // Remove this hardlink's sibling link/map if present.
        if let Some(sid) = drec.sibling_id {
            let (sl_k, _) = encode_sibling_link_kv(oid, sid, 0, "");
            let (sm_k, _) = encode_sibling_map_kv(sid, 0);
            tx.remove_exact_key(&sl_k);
            tx.remove_exact_key(&sm_k);
        }

        if ino.nchildren_or_nlink > 1 {
            ino.nchildren_or_nlink -= 1;
            ino.change_time = tx.now_ns;
            // If primary parent/name belonged to the removed link, re-anchor to a surviving sibling.
            if ino.parent_id == parent_oid
                && ino
                    .name
                    .as_deref()
                    .map(|n| apfs_names_equal(n, &name, tx.case_insensitive))
                    .unwrap_or(false)
            {
                let mut replacement: Option<(u64, String)> = None;
                for (k, v) in &tx.entries {
                    if k.len() >= 16 {
                        let (id, rt) = unpack_jkey_hdr(rd_u64(k, 0)?);
                        if id == oid && rt == APFS_TYPE_SIBLING_LINK {
                            if let Ok((_, _, par, sname)) = decode_sibling_link(k, v) {
                                replacement = Some((par, sname));
                                break;
                            }
                        }
                    }
                }
                if let Some((par, sname)) = replacement {
                    ino.parent_id = par;
                    ino.name = Some(sname);
                }
            }
            tx.put_inode(oid, &ino);
        } else {
            // Last link to inode: destroy inode, xattrs, and (if last clone) data extents!
            let bs_u64 = self.block_size() as u64;
            let priv_id = ino.private_id;
            let refcnt = tx.count_inodes_sharing_private_id(priv_id);
            free_all_xattrs(&mut tx, oid, bs_u64);
            tx.remove_all_of(oid, APFS_TYPE_SIBLING_LINK);
            tx.remove_exact_key(&FsInodeVal::encode_key(oid));
            if ino.dstream.is_some() && refcnt <= 1 {
                tx.release_extents(priv_id, bs_u64);
            }
        }

        tx.refresh_dir_meta(parent_oid)?;
        self.commit_tx(tx)
    }

    /// Atomic POSIX `rename` within or across directories (replacing an existing non-directory target).
    pub fn rename_cow(&mut self, src_path: &str, dst_path: &str) -> Result<(), ApfsError> {
        let (src_parent, src_name) = self.split_parent_and_name(src_path)?;
        let (dst_parent, dst_name) = self.split_parent_and_name(dst_path)?;
        if src_parent == dst_parent && apfs_names_equal(&src_name, &dst_name, self.case_insensitive) {
            return Ok(());
        }
        let mut tx = self.begin_tx()?;
        let (src_idx, src_drec) = tx
            .find_drec(src_parent, &src_name)
            .ok_or(ApfsError::NotFound)?;
        let oid = src_drec.file_id;
        let bs_u64 = self.block_size() as u64;

        // If destination already exists, atomically unlink/replace it (non-directory or empty dir).
        if let Some((dst_idx, dst_drec)) = tx.find_drec(dst_parent, &dst_name) {
            if dst_drec.file_id != oid {
                let dst_ino = tx.get_inode(dst_drec.file_id)?;
                if dst_ino.is_dir() && tx.count_children(dst_drec.file_id) > 0 {
                    return Err(ApfsError::DirectoryNotEmpty);
                }
                tx.entries.remove(dst_idx);
                if let Some(sid) = dst_drec.sibling_id {
                    let (sl_k, _) = encode_sibling_link_kv(dst_drec.file_id, sid, 0, "");
                    let (sm_k, _) = encode_sibling_map_kv(sid, 0);
                    tx.remove_exact_key(&sl_k);
                    tx.remove_exact_key(&sm_k);
                }
                if dst_ino.nchildren_or_nlink > 1 {
                    let mut updated = dst_ino;
                    updated.nchildren_or_nlink -= 1;
                    tx.put_inode(dst_drec.file_id, &updated);
                } else {
                    let priv_id = dst_ino.private_id;
                    let refcnt = tx.count_inodes_sharing_private_id(priv_id);
                    free_all_xattrs(&mut tx, dst_drec.file_id, bs_u64);
                    tx.remove_exact_key(&FsInodeVal::encode_key(dst_drec.file_id));
                    if dst_ino.dstream.is_some() && refcnt <= 1 {
                        tx.release_extents(priv_id, bs_u64);
                    }
                }
            }
        }

        // Re-locate `src_drec` (index might have shifted if `dst_idx < src_idx`).
        let (cur_src_idx, mut moved_drec) = tx
            .find_drec(src_parent, &src_name)
            .unwrap_or((src_idx, src_drec));
        tx.entries.remove(cur_src_idx);

        moved_drec.parent_id = dst_parent;
        moved_drec.name = dst_name.clone();
        tx.entries.push((
            FsDirRec::encode_key(dst_parent, &dst_name, tx.hashed_drec, tx.case_insensitive),
            moved_drec.encode_val(),
        ));

        if let Some(sid) = moved_drec.sibling_id {
            let (sl_k, sl_v) = encode_sibling_link_kv(oid, sid, dst_parent, &dst_name);
            tx.upsert_exact_key(sl_k, sl_v);
        }

        let mut ino = tx.get_inode(oid)?;
        if ino.parent_id == src_parent {
            ino.parent_id = dst_parent;
            ino.name = Some(dst_name);
        }
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);

        tx.refresh_dir_meta(src_parent)?;
        if dst_parent != src_parent {
            tx.refresh_dir_meta(dst_parent)?;
        }
        self.commit_tx(tx)
    }

    /// Set an extended attribute on `path` (`<= 3804B` inline, `> 3804B` external `XATTR_DATA_STREAM`).
    pub fn set_xattr_cow(&mut self, path: &str, name: &str, value: &[u8]) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let bs_u64 = self.block_size() as u64;
        let mut tx = self.begin_tx()?;

        // Release previous external dstream xattr extents if overwriting one.
        let key = FsXattr::encode_key(oid, name);
        let old_dstream_oid = tx
            .entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(k, v)| FsXattr::decode(k, v).ok())
            .and_then(|xa| match xa.payload {
                FsXattrPayload::Dstream { xattr_obj_id, .. } => Some(xattr_obj_id),
                FsXattrPayload::Inline(_) => None,
            });
        if let Some(old_xoid) = old_dstream_oid {
            tx.release_extents(old_xoid, bs_u64);
        }

        let xa = if value.len() <= XATTR_MAX_EMBEDDED_SIZE {
            FsXattr {
                oid,
                name: String::from(name),
                flags: XATTR_DATA_EMBEDDED,
                payload: FsXattrPayload::Inline(value.to_vec()),
            }
        } else {
            let xattr_obj_id = tx.alloc_oid();
            let (exts, alloced) = self.write_new_data_extents(xattr_obj_id, 0, value)?;
            for e in exts {
                tx.entries.push((
                    FsFileExtent::encode_key(e.private_id, e.logical_addr),
                    e.encode_val(),
                ));
            }
            FsXattr {
                oid,
                name: String::from(name),
                flags: XATTR_DATA_STREAM,
                payload: FsXattrPayload::Dstream {
                    xattr_obj_id,
                    dstream: FsDstream {
                        size: value.len() as u64,
                        alloced_size: alloced,
                        default_crypto_id: 0,
                        total_bytes_written: value.len() as u64,
                        total_bytes_read: 0,
                    },
                },
            }
        };
        tx.upsert_exact_key(key, xa.encode_val());
        let mut ino = tx.get_inode(oid)?;
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);
        self.commit_tx(tx)
    }

    /// Remove an extended attribute from `path`, freeing external dstream blocks if any.
    pub fn remove_xattr_cow(&mut self, path: &str, name: &str) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let bs_u64 = self.block_size() as u64;
        let mut tx = self.begin_tx()?;
        let key = FsXattr::encode_key(oid, name);
        let existing = tx
            .entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(k, v)| FsXattr::decode(k, v).ok())
            .ok_or(ApfsError::NotFound)?;
        if let FsXattrPayload::Dstream { xattr_obj_id, .. } = existing.payload {
            tx.release_extents(xattr_obj_id, bs_u64);
        }
        tx.remove_exact_key(&key);
        self.commit_tx(tx)
    }

    /// Update POSIX permission bits (`mode & 0o7777`) on `path`.
    pub fn chmod_cow(&mut self, path: &str, mode: u16) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let mut tx = self.begin_tx()?;
        let mut ino = tx.get_inode(oid)?;
        ino.mode = (ino.mode & S_IFMT) | (mode & 0o7777);
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);
        self.commit_tx(tx)
    }
}

// ---------------------------------------------------------------------------
// Extent Coalescing & Xattr Cleanup Helpers
