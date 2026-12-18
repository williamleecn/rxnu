//! Atomic Copy-on-Write (`xid -> xid + 1`) Transaction Begin & Checkpoint Commit Engine.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::rd_u64;
use crate::native_btree::{
    btree_collect_all, build_native_btree, build_omap_header_block, omap_collect_nodes_and_entries,
    BTreeBuildSpec, ChildAddressing,
};
use crate::native_fs_records::{
    cmp_extentref_key, cmp_fs_key, unpack_jkey_hdr, FsFileExtent, FsInodeVal, PhysExtentRef,
};
use crate::native_spaceman::{build_apsb_block, encode_omap_kv, ApsbParams};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

use super::FsTxState;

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
}
