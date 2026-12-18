//! Native Apple APFS Crash-Consistent Copy-on-Write (CoW) Write Engine.
//!
//! Implements full POSIX & Apple APFS mutations directly on `NativeApfsVolume`:
//! - `write_file_cow`, `pwrite_file_cow` (with sparse holes), `truncate_cow`
//! - `mkdir_cow`, `mkdir_all_cow`, `rmdir_cow`
//! - `symlink_cow` (`com.apple.fs.symlink` xattr)
//! - `link_cow` (Apple APFS hardlinks: `DREC_EXT_TYPE_SIBLING_ID`, `SIBLING_LINK`, `SIBLING_MAP`)
//! - `clonefile_cow` (zero-copy CoW clone sharing `private_id` & incrementing `DSTREAM_ID` refcnt)
//! - `unlink_cow` (hardlink-aware & clone-refcnt-aware Spaceman block reclamation)
//! - `rename_cow`, `chmod_cow`
//! - `set_xattr_cow` (inline `<= 3804B` & external `XATTR_DATA_STREAM` for `> 3804B`), `remove_xattr_cow`
//!
//! Every commit allocates fresh blocks BEFORE releasing superseded blocks, updates
//! `extentref_tree`, `vol_omap`, `APSB`, `nx_omap`, Spaceman bitmaps/CIBs, and advances
//! the APFS Checkpoint Descriptor Ring (`xp_data`, `xp_desc`, Block 0 `NXSB`) with
//! explicit `flush()` barriers.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

mod commit;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::apfs_names_equal;
use crate::native_fs_records::{
    encode_dstream_id_kv, unpack_jkey_hdr, FsDirRec, FsDstream, FsFileExtent, FsInodeVal, FsXattr,
    FsXattrPayload,
};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

/// In-memory mutable snapshot of FS metadata records for a single atomic CoW transaction.
/// Note: NO file payload data is held in this struct — file data lives exclusively on `BlockDevice`.
pub(crate) struct FsTxState {
    pub(crate) entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) old_fs_node_pbns: Vec<u64>,
    pub(crate) freed_data_ranges: Vec<(u64, u64)>,
    pub(crate) next_obj_id: u64,
    pub(crate) next_doc_id: u32,
    pub(crate) hashed_drec: bool,
    pub(crate) case_insensitive: bool,
    pub(crate) now_ns: u64,
}

impl FsTxState {
    pub(crate) fn alloc_oid(&mut self) -> u64 {
        let oid = self.next_obj_id.max(APFS_MIN_USER_INO_NUM);
        self.next_obj_id = oid + 1;
        oid
    }

    pub(crate) fn get_inode(&self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        let key = FsInodeVal::encode_key(oid);
        for (k, v) in &self.entries {
            if *k == key {
                return FsInodeVal::decode(v);
            }
        }
        Err(ApfsError::NotFound)
    }

    pub(crate) fn put_inode(&mut self, oid: u64, ino: &FsInodeVal) {
        let key = FsInodeVal::encode_key(oid);
        let val = ino.encode();
        self.upsert_exact_key(key, val);
    }

    pub(crate) fn upsert_exact_key(&mut self, key: Vec<u8>, val: Vec<u8>) {
        for (k, v) in &mut self.entries {
            if *k == key {
                *v = val;
                return;
            }
        }
        self.entries.push((key, val));
    }

    pub(crate) fn remove_exact_key(&mut self, key: &[u8]) {
        self.entries.retain(|(k, _)| k.as_slice() != key);
    }

    pub(crate) fn remove_all_of(&mut self, oid: u64, rec_type: u8) {
        self.entries.retain(|(k, _)| {
            if k.len() < 8 {
                return true;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            let (id, rt) = unpack_jkey_hdr(hdr);
            !(id == oid && rt == rec_type)
        });
    }

    pub(crate) fn find_drec(&self, parent_oid: u64, name: &str) -> Option<(usize, FsDirRec)> {
        for (idx, (k, v)) in self.entries.iter().enumerate() {
            if k.len() < 8 {
                continue;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            let (id, rt) = unpack_jkey_hdr(hdr);
            if id == parent_oid && rt == APFS_TYPE_DIR_REC {
                if let Ok(drec) = FsDirRec::decode(k, v, self.hashed_drec) {
                    if apfs_names_equal(&drec.name, name, self.case_insensitive) {
                        return Some((idx, drec));
                    }
                }
            }
        }
        None
    }

    pub(crate) fn count_children(&self, dir_oid: u64) -> u32 {
        let mut cnt = 0u32;
        for (k, _) in &self.entries {
            if k.len() < 8 {
                continue;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            let (id, rt) = unpack_jkey_hdr(hdr);
            if id == dir_oid && rt == APFS_TYPE_DIR_REC {
                cnt = cnt.saturating_add(1);
            }
        }
        cnt
    }

    pub(crate) fn collect_extents(&self, data_oid: u64) -> Vec<FsFileExtent> {
        let mut out = Vec::new();
        for (k, v) in &self.entries {
            if k.len() < 16 {
                continue;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            let (id, rt) = unpack_jkey_hdr(hdr);
            if id == data_oid && rt == APFS_TYPE_FILE_EXTENT {
                if let Ok(e) = FsFileExtent::decode(k, v) {
                    out.push(e);
                }
            }
        }
        out.sort_by_key(|e| e.logical_addr);
        out
    }

    pub(crate) fn count_inodes_sharing_private_id(&self, private_id: u64) -> u32 {
        let mut cnt = 0u32;
        for (k, v) in &self.entries {
            if k.len() < 8 {
                continue;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            let (_, rt) = unpack_jkey_hdr(hdr);
            if rt == APFS_TYPE_INODE {
                if let Ok(ino) = FsInodeVal::decode(v) {
                    if ino.private_id == private_id && ino.dstream.is_some() {
                        cnt = cnt.saturating_add(1);
                    }
                }
            }
        }
        cnt
    }

    /// Recompute `APFS_TYPE_DSTREAM_ID` records cleanly from all live inodes that own a `FsDstream`.
    pub(crate) fn sync_dstream_refcnts(&mut self) {
        self.entries.retain(|(k, _)| {
            if k.len() < 8 {
                return true;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            unpack_jkey_hdr(hdr).1 != APFS_TYPE_DSTREAM_ID
        });
        let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
        for (k, v) in &self.entries {
            if k.len() < 8 {
                continue;
            }
            let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
            if unpack_jkey_hdr(hdr).1 == APFS_TYPE_INODE {
                if let Ok(ino) = FsInodeVal::decode(v) {
                    if ino.dstream.is_some() {
                        *counts.entry(ino.private_id).or_insert(0) += 1;
                    }
                }
            }
        }
        for (priv_id, rc) in counts {
            let (k, v) = encode_dstream_id_kv(priv_id, rc);
            self.entries.push((k, v));
        }
    }

    /// Mark all non-zero physical blocks of `data_oid` for freeing at commit and remove its extents.
    pub(crate) fn release_extents(&mut self, data_oid: u64, block_size: u64) {
        let exts = self.collect_extents(data_oid);
        for e in exts {
            if e.phys_block_num != 0 && e.length > 0 {
                let blks = (e.length + block_size - 1) / block_size;
                self.freed_data_ranges.push((e.phys_block_num, blks));
            }
        }
        self.remove_all_of(data_oid, APFS_TYPE_FILE_EXTENT);
    }

    /// Update a directory's `nchildren` and timestamps after adding/removing a child.
    pub(crate) fn refresh_dir_meta(&mut self, dir_oid: u64) -> Result<(), ApfsError> {
        let mut ino = self.get_inode(dir_oid)?;
        ino.nchildren_or_nlink = self.count_children(dir_oid);
        ino.mod_time = self.now_ns;
        ino.change_time = self.now_ns;
        self.put_inode(dir_oid, &ino);
        Ok(())
    }
}

impl NativeApfsVolume {
    /// Write `data` into freshly allocated Spaceman blocks and return the created `FsFileExtent`s.
    pub(crate) fn write_new_data_extents(
        &mut self,
        data_oid: u64,
        logical_start: u64,
        data: &[u8],
    ) -> Result<(Vec<FsFileExtent>, u64), ApfsError> {
        if data.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let bs = self.block_size();
        let total_blks = ((data.len() + bs - 1) / bs) as u64;
        let mut extents = Vec::new();
        let mut written_blks = 0u64;
        let mut blk_buf = vec![0u8; bs];

        // Try allocating as a single contiguous run first; fall back to chunked runs if fragmented.
        let mut remaining = total_blks;
        while remaining > 0 {
            let mut try_len = remaining;
            let start_pbn = loop {
                if let Ok(p) = self.spaceman.alloc_main_contiguous(&mut self.cache, try_len) {
                    break p;
                }
                if try_len == 1 {
                    return Err(ApfsError::NoSpace);
                }
                try_len = (try_len / 2).max(1);
            };
            for i in 0..try_len {
                let byte_off = ((written_blks + i) as usize) * bs;
                let end = (byte_off + bs).min(data.len());
                blk_buf.fill(0);
                blk_buf[..end - byte_off].copy_from_slice(&data[byte_off..end]);
                self.cache.write_block_uncached(start_pbn + i, &blk_buf)?;
            }
            extents.push(FsFileExtent {
                private_id: data_oid,
                logical_addr: logical_start + written_blks * (bs as u64),
                length: try_len * (bs as u64),
                flags: 0,
                phys_block_num: start_pbn,
                crypto_id: 0,
            });
            written_blks += try_len;
            remaining -= try_len;
        }
        Ok((extents, total_blks * (bs as u64)))
    }
}

/// Coalesce a sparse/dense `logical_blk -> pbn` map into Apple APFS `FILE_EXTENT` records
/// (emitting explicit `phys_block_num = 0` extents for sparse holes and setting `sparse_bytes`).
pub(crate) fn rebuild_file_extents_and_dstream(
    tx: &mut FsTxState,
    ino: &mut FsInodeVal,
    data_oid: u64,
    new_size: u64,
    blk_map: &BTreeMap<u64, u64>,
    bs_u64: u64,
) {
    if new_size == 0 {
        ino.dstream = None;
        ino.sparse_bytes = None;
        ino.internal_flags &= !INODE_IS_SPARSE;
        return;
    }

    let total_logical_blks = (new_size + bs_u64 - 1) / bs_u64;
    let mut sparse_bytes = 0u64;
    let mut cur_blk = 0u64;

    while cur_blk < total_logical_blks {
        if let Some(&start_pbn) = blk_map.get(&cur_blk) {
            let mut run = 1u64;
            while cur_blk + run < total_logical_blks
                && blk_map.get(&(cur_blk + run)) == Some(&(start_pbn + run))
            {
                run += 1;
            }
            let ext = FsFileExtent {
                private_id: data_oid,
                logical_addr: cur_blk * bs_u64,
                length: run * bs_u64,
                flags: 0,
                phys_block_num: start_pbn,
                crypto_id: 0,
            };
            tx.entries.push((
                FsFileExtent::encode_key(data_oid, ext.logical_addr),
                ext.encode_val(),
            ));
            cur_blk += run;
        } else {
            let mut hole_run = 1u64;
            while cur_blk + hole_run < total_logical_blks
                && !blk_map.contains_key(&(cur_blk + hole_run))
            {
                hole_run += 1;
            }
            let hole_bytes = hole_run * bs_u64;
            sparse_bytes += hole_bytes;
            let ext = FsFileExtent {
                private_id: data_oid,
                logical_addr: cur_blk * bs_u64,
                length: hole_bytes,
                flags: 0,
                phys_block_num: 0,
                crypto_id: 0,
            };
            tx.entries.push((
                FsFileExtent::encode_key(data_oid, ext.logical_addr),
                ext.encode_val(),
            ));
            cur_blk += hole_run;
        }
    }

    let alloced_size = total_logical_blks * bs_u64;
    ino.dstream = Some(FsDstream {
        size: new_size,
        alloced_size,
        default_crypto_id: 0,
        total_bytes_written: new_size,
        total_bytes_read: 0,
    });
    if sparse_bytes > 0 {
        ino.sparse_bytes = Some(sparse_bytes);
        ino.internal_flags |= INODE_IS_SPARSE;
    } else {
        ino.sparse_bytes = None;
        ino.internal_flags &= !INODE_IS_SPARSE;
    }
}

pub(crate) fn free_all_xattrs(tx: &mut FsTxState, oid: u64, bs_u64: u64) {
    let mut xattr_dstreams = Vec::new();
    for (k, v) in &tx.entries {
        if k.len() < 8 {
            continue;
        }
        let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
        let (id, rt) = unpack_jkey_hdr(hdr);
        if id == oid && rt == APFS_TYPE_XATTR {
            if let Ok(xa) = FsXattr::decode(k, v) {
                if let FsXattrPayload::Dstream { xattr_obj_id, .. } = xa.payload {
                    xattr_dstreams.push(xattr_obj_id);
                }
            }
        }
    }
    for xoid in xattr_dstreams {
        tx.release_extents(xoid, bs_u64);
    }
    tx.remove_all_of(oid, APFS_TYPE_XATTR);
}
