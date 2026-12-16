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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::{apfs_names_equal, rd_u64};
use crate::native_btree::{
    btree_collect_all, build_native_btree, build_omap_header_block, omap_collect_nodes_and_entries,
    BTreeBuildSpec, ChildAddressing,
};
use crate::native_fs_records::{
    cmp_extentref_key, cmp_fs_key, encode_dstream_id_kv, unpack_jkey_hdr, FsDirRec,
    FsDstream, FsFileExtent, FsInodeVal, FsXattr, FsXattrPayload, PhysExtentRef,
};
use crate::native_spaceman::{build_apsb_block, encode_omap_kv, ApsbParams};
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
    /// Begin a CoW metadata transaction (verifying the volume is not sealed/read-only).
    pub(crate) fn begin_tx(&mut self) -> Result<FsTxState, ApfsError> {
        if self.is_sealed() {
            return Err(ApfsError::ReadOnly);
        }
        let mut old_fs_node_pbns = Vec::new();
        let mut entries = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_collect_all(
            &mut self.cache,
            root_pbn,
            addr,
            &mut old_fs_node_pbns,
            &mut entries,
        )?;
        let now_ns = self.apsb.last_mod_time.max(1_760_000_000_000_000_000) + 1_000_000;
        Ok(FsTxState {
            entries,
            old_fs_node_pbns,
            freed_data_ranges: Vec::new(),
            next_obj_id: self.apsb.next_obj_id.max(APFS_MIN_USER_INO_NUM),
            next_doc_id: self.apsb.next_doc_id.max(3),
            hashed_drec: self.hashed_drec,
            case_insensitive: self.case_insensitive,
            now_ns,
        })
    }

    /// Commit an `FsTxState` atomically via Copy-on-Write (`xid -> xid + 1`).
    pub(crate) fn commit_tx(&mut self, mut tx: FsTxState) -> Result<(), ApfsError> {
        let bs = self.block_size();
        let bs_u64 = bs as u64;
        let new_xid = self.nxsb.xid + 1;

        // 1. Synchronize DSTREAM_ID refcounts & sort FS tree records with exact Apple key order.
        tx.sync_dstream_refcnts();
        let hashed = tx.hashed_drec;
        tx.entries.sort_by(|a, b| cmp_fs_key(&a.0, &b.0, hashed));

        // 2. Derive exact APSB counters and `extentref_tree` entries directly from live FS records.
        let mut num_files = 0u64;
        let mut num_dirs = 0u64;
        let mut num_symlinks = 0u64;
        let mut num_other = 0u64;
        let mut raw_extents: Vec<(u64, u64, u64)> = Vec::new(); // (paddr, blks, owner)

        for (k, v) in &tx.entries {
            if k.len() < 8 {
                continue;
            }
            let (id, rt) = unpack_jkey_hdr(rd_u64(k, 0)?);
            match rt {
                APFS_TYPE_INODE => {
                    if id >= APFS_MIN_USER_INO_NUM {
                        if let Ok(ino) = FsInodeVal::decode(v) {
                            match ino.mode & S_IFMT {
                                S_IFREG => num_files += 1,
                                S_IFDIR => num_dirs += 1,
                                S_IFLNK => num_symlinks += 1,
                                _ => num_other += 1,
                            }
                        }
                    }
                }
                APFS_TYPE_FILE_EXTENT => {
                    if let Ok(ext) = FsFileExtent::decode(k, v) {
                        if ext.phys_block_num != 0 && ext.length > 0 {
                            let blks = (ext.length + bs_u64 - 1) / bs_u64;
                            raw_extents.push((ext.phys_block_num, blks, ext.private_id));
                        }
                    }
                }
                _ => {}
            }
        }

        // Merge contiguous extentref entries sharing the same owner (matching Apple `apfs.kext`).
        raw_extents.sort_by_key(|&(paddr, _, _)| paddr);
        let mut merged_extrefs: Vec<PhysExtentRef> = Vec::new();
        let mut total_live_data_blocks = 0u64;
        for (paddr, blks, owner) in raw_extents {
            total_live_data_blocks += blks;
            if let Some(last) = merged_extrefs.last_mut() {
                if last.paddr + last.block_count == paddr && last.owning_obj_id == owner {
                    last.block_count += blks;
                    continue;
                }
            }
            merged_extrefs.push(PhysExtentRef {
                paddr,
                block_count: blks,
                kind: APFS_KIND_NEW,
                owning_obj_id: owner,
                refcnt: 1,
            });
        }
        let mut extref_kvs: Vec<(Vec<u8>, Vec<u8>)> =
            merged_extrefs.iter().map(|e| e.encode_kv()).collect();
        extref_kvs.sort_by(|a, b| cmp_extentref_key(&a.0, &b.0));

        // 3. Collect old metadata block addresses to reclaim AFTER new CoW blocks are allocated.
        let mut old_meta_pbns: Vec<u64> = tx.old_fs_node_pbns;

        // Old ExtentRef tree nodes
        let mut old_extref_entries = Vec::new();
        btree_collect_all(
            &mut self.cache,
            self.apsb.extentref_tree_oid,
            ChildAddressing::Physical,
            &mut old_meta_pbns,
            &mut old_extref_entries,
        )?;

        // Old Volume OMAP header + nodes
        let mut old_vol_omap_entries = Vec::new();
        omap_collect_nodes_and_entries(
            &mut self.cache,
            self.apsb.omap_oid,
            &mut old_meta_pbns,
            &mut old_vol_omap_entries,
        )?;

        // Old APSB
        old_meta_pbns.push(self.apsb.pbn);

        // Old Container OMAP header + nodes (preserve any other volumes' OMAP entries!)
        let mut old_nx_omap_entries = Vec::new();
        omap_collect_nodes_and_entries(
            &mut self.cache,
            self.nxsb.omap_oid,
            &mut old_meta_pbns,
            &mut old_nx_omap_entries,
        )?;

        // Count SnapMeta tree nodes (kept unchanged across non-snapshot commits)
        let mut snap_meta_pbns = Vec::new();
        let mut snap_meta_entries = Vec::new();
        btree_collect_all(
            &mut self.cache,
            self.apsb.snap_meta_tree_oid,
            ChildAddressing::Physical,
            &mut snap_meta_pbns,
            &mut snap_meta_entries,
        )?;
        let snap_meta_node_count = snap_meta_pbns.len() as u64;

        // 4. Allocate & build NEW CoW FS B-Tree (virtual OIDs mapped via new vol_omap).
        let fs_spec = BTreeBuildSpec {
            block_size: bs,
            fixed_kv: false,
            key_size: 0,
            val_size: 0,
            bt_flags: BTREE_KV_NONALIGNED | BTREE_SEQUENTIAL_INSERT,
            root_obj_type: OBJECT_TYPE_BTREE_VIRT,
            node_obj_type: OBJECT_TYPE_BTREE_NODE,
            obj_subtype: OBJ_TYPE_FSTREE,
            xid: new_xid,
        };
        let root_tree_oid = self.apsb.root_tree_oid;
        let mut next_nx_oid = self.nxsb.next_oid.max(1030);
        let (_, new_root_pbn, new_fs_nodes) = build_native_btree(&tx.entries, fs_spec, |is_root| {
            let pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
            let oid = if is_root {
                root_tree_oid
            } else {
                let o = next_nx_oid;
                next_nx_oid += 1;
                o
            };
            Ok((oid, pbn))
        })?;
        for n in &new_fs_nodes {
            self.cache.write_block(n.pbn, &n.block)?;
        }

        // 5. Allocate & build NEW CoW ExtentRef B-Tree (physical).
        let extref_spec = BTreeBuildSpec {
            block_size: bs,
            fixed_kv: false,
            key_size: 0,
            val_size: 0,
            bt_flags: BTREE_KV_NONALIGNED | BTREE_PHYSICAL | BTREE_SEQUENTIAL_INSERT,
            root_obj_type: OBJECT_TYPE_BTREE_PHYS,
            node_obj_type: OBJECT_TYPE_BTREE_NODE_PHYS,
            obj_subtype: OBJ_TYPE_BLOCKREFTREE,
            xid: new_xid,
        };
        let (_, new_extref_pbn, new_extref_nodes) =
            build_native_btree(&extref_kvs, extref_spec, |_| {
                let pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
                Ok((pbn, pbn))
            })?;
        for n in &new_extref_nodes {
            self.cache.write_block(n.pbn, &n.block)?;
        }

        // 6. Allocate & build NEW Volume OMAP B-Tree & OMAP Header.
        let mut vol_omap_kvs: Vec<(Vec<u8>, Vec<u8>)> = new_fs_nodes
            .iter()
            .map(|n| encode_omap_kv(n.oid, new_xid, n.pbn, bs as u32))
            .collect();
        vol_omap_kvs.sort_by(|a, b| {
            let ka = (
                u64::from_le_bytes([a.0[0], a.0[1], a.0[2], a.0[3], a.0[4], a.0[5], a.0[6], a.0[7]]),
                u64::from_le_bytes([a.0[8], a.0[9], a.0[10], a.0[11], a.0[12], a.0[13], a.0[14], a.0[15]]),
            );
            let kb = (
                u64::from_le_bytes([b.0[0], b.0[1], b.0[2], b.0[3], b.0[4], b.0[5], b.0[6], b.0[7]]),
                u64::from_le_bytes([b.0[8], b.0[9], b.0[10], b.0[11], b.0[12], b.0[13], b.0[14], b.0[15]]),
            );
            ka.cmp(&kb)
        });

        let omap_spec = BTreeBuildSpec {
            block_size: bs,
            fixed_kv: true,
            key_size: 16,
            val_size: 16,
            bt_flags: BTREE_PHYSICAL | BTREE_SEQUENTIAL_INSERT,
            root_obj_type: OBJECT_TYPE_BTREE_PHYS,
            node_obj_type: OBJECT_TYPE_BTREE_NODE_PHYS,
            obj_subtype: OBJ_TYPE_OMAP,
            xid: new_xid,
        };
        let (_, new_vol_omap_tree_pbn, new_vol_omap_nodes) =
            build_native_btree(&vol_omap_kvs, omap_spec, |_| {
                let pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
                Ok((pbn, pbn))
            })?;
        for n in &new_vol_omap_nodes {
            self.cache.write_block(n.pbn, &n.block)?;
        }
        let new_vol_omap_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
        let vol_omap_hdr =
            build_omap_header_block(bs, new_vol_omap_pbn, new_xid, new_vol_omap_tree_pbn, 0);
        self.cache.write_block(new_vol_omap_pbn, &vol_omap_hdr)?;

        // 7. Allocate & write NEW Volume Superblock (`APSB`).
        let vol_meta_blocks = 1u64
            + new_vol_omap_nodes.len() as u64
            + new_fs_nodes.len() as u64
            + new_extref_nodes.len() as u64
            + snap_meta_node_count;
        let fs_alloc_count = total_live_data_blocks + vol_meta_blocks;
        let freed_data_blocks: u64 = tx.freed_data_ranges.iter().map(|&(_, c)| c).sum();
        let new_total_freed = self.apsb.total_blocks_freed.saturating_add(freed_data_blocks);
        let new_total_alloced = total_live_data_blocks.saturating_add(new_total_freed);

        let new_apsb_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
        let apsb_blk = build_apsb_block(&ApsbParams {
            oid: self.apsb.oid,
            xid: new_xid,
            fs_index: self.apsb.fs_index,
            features: self.apsb.features,
            ro_compat_features: self.apsb.ro_compat_features,
            incompat_features: self.apsb.incompat_features,
            fs_alloc_count,
            omap_oid: new_vol_omap_pbn,
            root_tree_oid: self.apsb.root_tree_oid,
            extentref_tree_oid: new_extref_pbn,
            snap_meta_tree_oid: self.apsb.snap_meta_tree_oid,
            next_obj_id: tx.next_obj_id,
            num_files,
            num_directories: num_dirs,
            num_symlinks,
            num_other,
            total_blocks_alloced: new_total_alloced,
            total_blocks_freed: new_total_freed,
            vol_uuid: self.apsb.vol_uuid,
            create_time: self.apsb.create_time,
            last_mod_time: tx.now_ns,
            formatted_by_xid: self.apsb.formatted_by_xid,
            volname: &self.apsb.volname,
            next_doc_id: tx.next_doc_id,
            role: self.apsb.role,
            vol_group_id: self.apsb.vol_group_id,
        });
        self.cache.write_block(new_apsb_pbn, &apsb_blk)?;

        // 8. Allocate & write NEW Container OMAP Tree & OMAP Header.
        let mut nx_omap_map: BTreeMap<u64, (u64, u64, u32)> = BTreeMap::new();
        for (oid, xid, val) in old_nx_omap_entries {
            if (val.flags & OMAP_VAL_DELETED) == 0 {
                nx_omap_map.insert(oid, (xid, val.paddr, val.size));
            }
        }
        nx_omap_map.insert(self.apsb.oid, (new_xid, new_apsb_pbn, bs as u32));
        let mut nx_omap_kvs: Vec<(Vec<u8>, Vec<u8>)> = nx_omap_map
            .into_iter()
            .map(|(oid, (xid, paddr, size))| encode_omap_kv(oid, xid, paddr, size))
            .collect();
        nx_omap_kvs.sort_by(|a, b| {
            let ka = (
                u64::from_le_bytes([a.0[0], a.0[1], a.0[2], a.0[3], a.0[4], a.0[5], a.0[6], a.0[7]]),
                u64::from_le_bytes([a.0[8], a.0[9], a.0[10], a.0[11], a.0[12], a.0[13], a.0[14], a.0[15]]),
            );
            let kb = (
                u64::from_le_bytes([b.0[0], b.0[1], b.0[2], b.0[3], b.0[4], b.0[5], b.0[6], b.0[7]]),
                u64::from_le_bytes([b.0[8], b.0[9], b.0[10], b.0[11], b.0[12], b.0[13], b.0[14], b.0[15]]),
            );
            ka.cmp(&kb)
        });

        let (_, new_nx_omap_tree_pbn, new_nx_omap_nodes) =
            build_native_btree(&nx_omap_kvs, omap_spec, |_| {
                let pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
                Ok((pbn, pbn))
            })?;
        for n in &new_nx_omap_nodes {
            self.cache.write_block(n.pbn, &n.block)?;
        }
        let new_nx_omap_pbn = self.spaceman.alloc_main_block(&mut self.cache)?;
        let nx_omap_hdr = build_omap_header_block(
            bs,
            new_nx_omap_pbn,
            new_xid,
            new_nx_omap_tree_pbn,
            OMAP_MANUALLY_MANAGED,
        );
        self.cache.write_block(new_nx_omap_pbn, &nx_omap_hdr)?;

        // 9. Reclaim superseded metadata & freed data blocks in the new checkpoint's CoW bitmap.
        let mut unique_old_meta: BTreeSet<u64> = BTreeSet::new();
        for pbn in old_meta_pbns {
            unique_old_meta.insert(pbn);
        }
        for pbn in unique_old_meta {
            self.spaceman.free_main_blocks(&mut self.cache, pbn, 1)?;
            self.reclaimed_blocks += 1;
        }
        for (pbn, blks) in tx.freed_data_ranges {
            self.spaceman.free_main_blocks(&mut self.cache, pbn, blks)?;
            self.reclaimed_blocks += blks;
        }

        // 10. Advance Checkpoint Ring (`xp_data`, `xp_desc`, Block 0 `NXSB`) with flush barriers.
        self.nxsb.xid = new_xid;
        self.nxsb.next_oid = next_nx_oid;
        self.nxsb.omap_oid = new_nx_omap_pbn;
        self.spaceman
            .commit_checkpoint(&mut self.cache, &mut self.nxsb)?;

        // 11. Refresh in-memory pointers.
        self.nx_omap_tree_pbn = new_nx_omap_tree_pbn;
        self.vol_omap_tree_pbn = new_vol_omap_tree_pbn;
        self.root_tree_pbn = new_root_pbn;
        self.invalidate_read_caches();
        self.apsb.pbn = new_apsb_pbn;
        self.apsb.xid = new_xid;
        self.apsb.omap_oid = new_vol_omap_pbn;
        self.apsb.extentref_tree_oid = new_extref_pbn;
        self.apsb.fs_alloc_count = fs_alloc_count;
        self.apsb.next_obj_id = tx.next_obj_id;
        self.apsb.next_doc_id = tx.next_doc_id;
        self.apsb.num_files = num_files;
        self.apsb.num_directories = num_dirs;
        self.apsb.num_symlinks = num_symlinks;
        self.apsb.num_other = num_other;
        self.apsb.total_blocks_alloced = new_total_alloced;
        self.apsb.total_blocks_freed = new_total_freed;
        self.apsb.last_mod_time = tx.now_ns;
        self.cow_commits += 1;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Block Allocation Helper for Data Payloads
    // -----------------------------------------------------------------------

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

// ---------------------------------------------------------------------------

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
