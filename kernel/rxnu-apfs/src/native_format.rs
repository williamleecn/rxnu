#![forbid(unsafe_code)]

//! Apple-Spec Native APFS Container Formatter (`format_native_apfs_container`).
//!
//! Implements Apple's exact `nx_calculate_metadata_parameters` layout verified clean by
//! macOS `/sbin/fsck_apfs -n -s -W` and mountable by `hdiutil attach`.

#[path = "native_format_blocks.rs"]
mod native_format_blocks;
#[path = "native_format_p64.rs"]
mod native_format_p64;

pub use native_format_blocks::{build_apsb_block, encode_omap_kv, ApsbParams};
use native_format_blocks::make_deterministic_uuid;
use native_format_p64::{
    calc_nx_metadata_params, init_spaceman_and_commit_checkpoint, InitialCheckpointSpec,
};

use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::drec_mode_from_incompat;
use crate::native_btree::{build_native_btree, build_omap_header_block, BTreeBuildSpec};
use crate::native_fs_records::{cmp_fs_key, mode_to_dt, FsDirRec, FsInodeVal};
use crate::ApfsError;

/// Format a clean, 100% Apple-spec APFS Container with 1 Volume (`volume_name`, `role`)
/// directly onto `cache`'s backing `BlockDevice`.
///
/// Verified clean by macOS `/sbin/fsck_apfs -n` and mountable by `hdiutil attach`.
pub fn format_native_apfs_container(
    cache: &mut StreamingBlockCache,
    total_blocks: u64,
    volume_name: &str,
    role: u16,
    case_insensitive: bool,
) -> Result<(), ApfsError> {
    if total_blocks < MIN_NATIVE_APFS_BLOCKS {
        return Err(ApfsError::NoSpace);
    }
    let bs = APFS_BLOCK_SIZE;
    let xid = 1u64;
    let now_ns: u64 = 1_760_000_000_000_000_000;

    let params = calc_nx_metadata_params(bs as u32, total_blocks);
    let xp_desc_blocks = params.xp_desc_blocks;
    let xp_data_blocks = params.xp_data_blocks;
    let xp_desc_base: u64 = 1;
    let xp_data_base: u64 = xp_desc_base + xp_desc_blocks as u64;
    let ip_bm_base: u64 = xp_data_base + xp_data_blocks as u64;
    let ip_base: u64 = ip_bm_base + params.ip_bm_block_count as u64;

    let first_data_pbn = ip_base + params.ip_block_count;
    if first_data_pbn + 16 > total_blocks {
        return Err(ApfsError::NoSpace);
    }

    // Zero the checkpoint descriptor area so stale checkpoints from any prior format are ignored.
    let zero_blk = vec![0u8; bs];
    for i in 0..xp_desc_blocks as u64 {
        cache.write_block(xp_desc_base + i, &zero_blk)?;
    }

    // Fixed initial OIDs (matching Apple `newfs_apfs` conventions)
    let sm_oid = 1024u64;
    let reaper_oid = 1025u64;
    let vol0_fs_oid = 1026u64;
    let sfq_ip_oid = 1027u64;
    let vol0_root_tree_oid = 1028u64;
    let sfq_main_oid = 1029u64;
    let nx_next_oid = 1030u64;

    let vol_incompat = if case_insensitive {
        APFS_INCOMPAT_CASE_INSENSITIVE
    } else {
        APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
    };
    let (hashed, ci) = drec_mode_from_incompat(vol_incompat);

    // Build initial Volume 0 FS Root Tree (`oid=1` -> `root(2)` & `private-dir(3)`, plus inodes 2 & 3).
    let mut fs_entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            FsDirRec::encode_key(APFS_ROOT_DIR_PARENT_OID, "private-dir", hashed, ci),
            FsDirRec {
                parent_id: APFS_ROOT_DIR_PARENT_OID,
                name: alloc::string::String::from("private-dir"),
                file_id: APFS_PRIVATE_DIR_OID,
                date_added: now_ns,
                flags: mode_to_dt(S_IFDIR),
                sibling_id: None,
            }
            .encode_val(),
        ),
        (
            FsDirRec::encode_key(APFS_ROOT_DIR_PARENT_OID, "root", hashed, ci),
            FsDirRec {
                parent_id: APFS_ROOT_DIR_PARENT_OID,
                name: alloc::string::String::from("root"),
                file_id: APFS_ROOT_DIR_OID,
                date_added: now_ns,
                flags: mode_to_dt(S_IFDIR),
                sibling_id: None,
            }
            .encode_val(),
        ),
        (
            FsInodeVal::encode_key(APFS_ROOT_DIR_OID),
            FsInodeVal::new_dir(
                APFS_ROOT_DIR_PARENT_OID,
                APFS_ROOT_DIR_OID,
                0o755,
                "root",
                now_ns,
            )
            .encode(),
        ),
        (
            FsInodeVal::encode_key(APFS_PRIVATE_DIR_OID),
            FsInodeVal::new_dir(
                APFS_ROOT_DIR_PARENT_OID,
                APFS_PRIVATE_DIR_OID,
                0o644,
                "private-dir",
                now_ns,
            )
            .encode(),
        ),
    ];
    fs_entries.sort_by(|a, b| cmp_fs_key(&a.0, &b.0, hashed));

    let vol0_root_tree_pbn = first_data_pbn;
    let vol0_extentref_pbn = first_data_pbn + 1;
    let vol0_snapmeta_pbn = first_data_pbn + 2;
    let vol0_omap_tree_pbn = first_data_pbn + 3;
    let vol0_omap_pbn = first_data_pbn + 4;
    let vol0_apsb_pbn = first_data_pbn + 5;
    let nx_omap_tree_pbn = first_data_pbn + 6;
    let nx_omap_pbn = first_data_pbn + 7;
    let meta_end_pbn = first_data_pbn + 8;

    let fs_spec = BTreeBuildSpec {
        block_size: bs,
        fixed_kv: false,
        key_size: 0,
        val_size: 0,
        bt_flags: BTREE_KV_NONALIGNED | BTREE_SEQUENTIAL_INSERT,
        root_obj_type: OBJECT_TYPE_BTREE_VIRT,
        node_obj_type: OBJECT_TYPE_BTREE_NODE,
        obj_subtype: OBJ_TYPE_FSTREE,
        xid,
    };
    let (_, _, fs_nodes) =
        build_native_btree(&fs_entries, fs_spec, |_| Ok((vol0_root_tree_oid, vol0_root_tree_pbn)))?;
    for n in &fs_nodes {
        cache.write_block(n.pbn, &n.block)?;
    }

    let empty_extref_spec = BTreeBuildSpec {
        block_size: bs,
        fixed_kv: false,
        key_size: 0,
        val_size: 0,
        bt_flags: BTREE_KV_NONALIGNED | BTREE_PHYSICAL | BTREE_SEQUENTIAL_INSERT,
        root_obj_type: OBJECT_TYPE_BTREE_PHYS,
        node_obj_type: OBJECT_TYPE_BTREE_NODE_PHYS,
        obj_subtype: OBJ_TYPE_BLOCKREFTREE,
        xid,
    };
    let (_, _, extref_nodes) = build_native_btree(&[], empty_extref_spec, |_| {
        Ok((vol0_extentref_pbn, vol0_extentref_pbn))
    })?;
    cache.write_block(vol0_extentref_pbn, &extref_nodes[0].block)?;

    let empty_snap_spec = BTreeBuildSpec {
        obj_subtype: OBJ_TYPE_SNAPMETATREE,
        ..empty_extref_spec
    };
    let (_, _, snap_nodes) = build_native_btree(&[], empty_snap_spec, |_| {
        Ok((vol0_snapmeta_pbn, vol0_snapmeta_pbn))
    })?;
    cache.write_block(vol0_snapmeta_pbn, &snap_nodes[0].block)?;

    let omap_spec = BTreeBuildSpec {
        block_size: bs,
        fixed_kv: true,
        key_size: 16,
        val_size: 16,
        bt_flags: BTREE_PHYSICAL | BTREE_SEQUENTIAL_INSERT,
        root_obj_type: OBJECT_TYPE_BTREE_PHYS,
        node_obj_type: OBJECT_TYPE_BTREE_NODE_PHYS,
        obj_subtype: OBJ_TYPE_OMAP,
        xid,
    };
    let vol_omap_entries = vec![encode_omap_kv(vol0_root_tree_oid, xid, vol0_root_tree_pbn, bs as u32)];
    let (_, _, vol_omap_nodes) = build_native_btree(&vol_omap_entries, omap_spec, |_| {
        Ok((vol0_omap_tree_pbn, vol0_omap_tree_pbn))
    })?;
    cache.write_block(vol0_omap_tree_pbn, &vol_omap_nodes[0].block)?;
    let vol_omap_hdr = build_omap_header_block(bs, vol0_omap_pbn, xid, vol0_omap_tree_pbn, 0);
    cache.write_block(vol0_omap_pbn, &vol_omap_hdr)?;

    let vol_uuid = make_deterministic_uuid(0x5258_4E55_564F_4C30, total_blocks ^ (role as u64));
    let apsb_blk = build_apsb_block(&ApsbParams {
        oid: vol0_fs_oid,
        xid,
        fs_index: 0,
        features: APFS_FEATURE_HARDLINK_MAP_RECORDS,
        ro_compat_features: 0,
        incompat_features: vol_incompat,
        fs_alloc_count: 5,
        omap_oid: vol0_omap_pbn,
        root_tree_oid: vol0_root_tree_oid,
        extentref_tree_oid: vol0_extentref_pbn,
        snap_meta_tree_oid: vol0_snapmeta_pbn,
        next_obj_id: APFS_MIN_USER_INO_NUM,
        num_files: 0,
        num_directories: 0,
        num_symlinks: 0,
        num_other: 0,
        total_blocks_alloced: 0,
        total_blocks_freed: 0,
        vol_uuid,
        create_time: now_ns,
        last_mod_time: now_ns,
        formatted_by_xid: xid,
        volname: volume_name,
        next_doc_id: 3,
        role,
        vol_group_id: [0u8; 16],
    });
    cache.write_block(vol0_apsb_pbn, &apsb_blk)?;

    let nx_omap_entries = vec![encode_omap_kv(vol0_fs_oid, xid, vol0_apsb_pbn, bs as u32)];
    let (_, _, nx_omap_nodes) = build_native_btree(&nx_omap_entries, omap_spec, |_| {
        Ok((nx_omap_tree_pbn, nx_omap_tree_pbn))
    })?;
    cache.write_block(nx_omap_tree_pbn, &nx_omap_nodes[0].block)?;
    let nx_omap_hdr = build_omap_header_block(
        bs,
        nx_omap_pbn,
        xid,
        nx_omap_tree_pbn,
        OMAP_MANUALLY_MANAGED,
    );
    cache.write_block(nx_omap_pbn, &nx_omap_hdr)?;

    init_spaceman_and_commit_checkpoint(
        cache,
        &InitialCheckpointSpec {
            total_blocks,
            xid,
            xp_desc_base,
            xp_data_base,
            ip_bm_base,
            ip_base,
            meta_end_pbn,
            sm_oid,
            reaper_oid,
            vol0_fs_oid,
            sfq_ip_oid,
            sfq_main_oid,
            nx_next_oid,
            nx_omap_pbn,
            params,
        },
    )
}
