//! Apple-Spec Native APFS Container Formatter (`format_native_apfs_container`) & Block Builders.
//!
//! Implements Apple's exact `nx_calculate_metadata_parameters` layout verified clean by
//! macOS `/sbin/fsck_apfs -n -s -W` and mountable by `hdiutil attach`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{drec_mode_from_incompat, fletcher64_apfs, sign_obj_block, wr_u16, wr_u32, wr_u64};
use crate::native_btree::{build_native_btree, build_omap_header_block, BTreeBuildSpec};
use crate::native_checkpoint::NxSuperblock;
use crate::native_fs_records::{cmp_fs_key, mode_to_dt, FsDirRec, FsInodeVal};
use crate::native_spaceman::{build_cib_block, ChunkState, NativeSpaceman};
use crate::ApfsError;

// ---------------------------------------------------------------------------
// Apple Spec Native APFS Container Formatter
// ---------------------------------------------------------------------------

/// Exact Apple `nx_calculate_metadata_parameters` (verified against macOS `apfs.kext`).
#[derive(Debug, Clone, Copy)]
struct NxMetaParams {
    main_chunks: usize,
    main_cibs: usize,
    ip_block_count: u64,
    ip_bm_size_blocks: u32,
    ip_bm_block_count: u32,
    sfq_ip_node_limit: u16,
    sfq_main_node_limit: u16,
    fs_blocks_est: u64,
    max_file_systems: u32,
    xp_desc_blocks: u32,
    xp_data_blocks: u32,
}

fn calc_nx_metadata_params(block_size: u32, block_count: u64) -> NxMetaParams {
    let bs = block_size as u64;
    let bpc = bs * 8;
    let payload = bs - 0x28;
    let chunks_per_cib = payload >> 5;
    let cibs_per_cab = payload >> 3;

    let main_chunks = (block_count + bpc - 1) / bpc;
    let main_cibs = (main_chunks + chunks_per_cib - 1) / chunks_per_cib;
    let main_cabs_raw = (main_cibs + cibs_per_cab - 1) / cibs_per_cab;
    let main_cabs = if main_cabs_raw == 1 { 0 } else { main_cabs_raw };

    let ip_block_count = (main_chunks + main_cibs + main_cabs) * 3;
    let ip_bits_rounded = ip_block_count + 0x3F;
    let ip_bm_size_blocks = (bs + ((ip_bits_rounded >> 3) & !7u64) - 1) / bs;
    let ip_bm_block_count = if ip_bm_size_blocks < 0x1000 {
        ip_bm_size_blocks << 4
    } else {
        0xFFFE
    };

    let main_addr_entries = if main_cabs == 0 { main_cibs } else { main_cabs_raw };
    let sm_phys_raw = ((ip_bm_block_count * 2 + 6) & !7u64)
        + ((ip_bm_size_blocks * 2 + 6) & !7u64)
        + (ip_bm_size_blocks * 8)
        + (main_addr_entries * 8)
        + 0x9D8;
    let sm_phys_size = ((sm_phys_raw + bs - 1) / bs) * bs;

    let toc_slots = ((block_size - 0x60) as u32) / 0x1C;
    let toc_bytes = (toc_slots * 4 + 0x1C) & !0x1Fu32;
    let fq_entries_per_node = ((block_size - toc_bytes - 0x60) as u64) / 0x30;
    let max_fq_nodes = (0x20_0000u64) / bs;

    let (main_round, main_shift) = if block_count >= 0x4_0000 {
        if block_count < 0x10_0000 {
            (0x1Fu64, 5u32)
        } else {
            (0x0Fu64, 4u32)
        }
    } else {
        (0x3Fu64, 6u32)
    };
    let mut main_fq_nodes =
        (fq_entries_per_node + ((block_count + main_round) >> main_shift) - 1) / fq_entries_per_node;
    if main_fq_nodes >= max_fq_nodes {
        main_fq_nodes = max_fq_nodes;
    }
    if main_fq_nodes == 2 {
        main_fq_nodes = 3;
    }

    let ip_fq_entries = if block_count < 0x4_0000 {
        ip_bits_rounded >> 6
    } else if block_count < 0x10_0000 {
        (ip_block_count + 0x1F) >> 5
    } else {
        (ip_block_count + 0x0F) >> 4
    };
    let mut ip_fq_nodes = (fq_entries_per_node - 1 + ip_fq_entries) / fq_entries_per_node;
    if ip_fq_nodes >= max_fq_nodes {
        ip_fq_nodes = max_fq_nodes;
    }
    if ip_fq_nodes == 2 {
        ip_fq_nodes = 3;
    }

    let sm_blocks = sm_phys_size / bs;
    let sm_extra_blocks = sm_blocks.saturating_sub(1);
    let fs_blocks_est = main_fq_nodes.min(8);

    let total_bytes = block_count.saturating_mul(bs);
    let computed_fs = ((total_bytes >> 29) + 1) - if (total_bytes & 0x1FFF_FFFF) == 0 { 1 } else { 0 };
    let max_fs = (computed_fs.clamp(1, NX_MAX_FILE_SYSTEMS as u64)) as u32;

    let fs_total_est = fs_blocks_est * (max_fs as u64);
    let fixed_cp_blocks = main_fq_nodes + sm_blocks + ip_fq_nodes + sm_extra_blocks;
    let cpm_max = payload / 40;
    let cpm_blocks = (fixed_cp_blocks + fs_total_est * 8 + cpm_max + 1) / cpm_max;
    let xp_desc_blocks = (cpm_blocks * 4 + 4) as u32;
    let xp_data_blocks = ((fixed_cp_blocks + fs_total_est * 8 + 2) * 4) as u32;

    NxMetaParams {
        main_chunks: main_chunks as usize,
        main_cibs: main_cibs as usize,
        ip_block_count,
        ip_bm_size_blocks: ip_bm_size_blocks as u32,
        ip_bm_block_count: ip_bm_block_count as u32,
        sfq_ip_node_limit: ip_fq_nodes as u16,
        sfq_main_node_limit: main_fq_nodes as u16,
        fs_blocks_est,
        max_file_systems: max_fs,
        xp_desc_blocks,
        xp_data_blocks,
    }
}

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
    let ip_bm_block_count = params.ip_bm_block_count;
    let ip_base: u64 = ip_bm_base + ip_bm_block_count as u64;

    let chunk_count = params.main_chunks;
    let cib_count = params.main_cibs;
    let ip_block_count = params.ip_block_count;
    let first_data_pbn = ip_base + ip_block_count;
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

    // Allocate initial metadata blocks sequentially from `first_data_pbn`.
    let vol0_root_tree_pbn = first_data_pbn;
    let vol0_extentref_pbn = first_data_pbn + 1;
    let vol0_snapmeta_pbn = first_data_pbn + 2;
    let vol0_omap_tree_pbn = first_data_pbn + 3;
    let vol0_omap_pbn = first_data_pbn + 4;
    let vol0_apsb_pbn = first_data_pbn + 5;
    let nx_omap_tree_pbn = first_data_pbn + 6;
    let nx_omap_pbn = first_data_pbn + 7;
    let meta_end_pbn = first_data_pbn + 8;

    // 1. Write Volume 0 FS Root Tree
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

    // 2. Write empty ExtentRef Tree & SnapMeta Tree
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
    let (_, _, extref_nodes) =
        build_native_btree(&[], empty_extref_spec, |_| Ok((vol0_extentref_pbn, vol0_extentref_pbn)))?;
    cache.write_block(vol0_extentref_pbn, &extref_nodes[0].block)?;

    let empty_snap_spec = BTreeBuildSpec {
        obj_subtype: OBJ_TYPE_SNAPMETATREE,
        ..empty_extref_spec
    };
    let (_, _, snap_nodes) =
        build_native_btree(&[], empty_snap_spec, |_| Ok((vol0_snapmeta_pbn, vol0_snapmeta_pbn)))?;
    cache.write_block(vol0_snapmeta_pbn, &snap_nodes[0].block)?;

    // 3. Write Volume 0 OMAP Tree & OMAP Header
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
    let (_, _, vol_omap_nodes) =
        build_native_btree(&vol_omap_entries, omap_spec, |_| Ok((vol0_omap_tree_pbn, vol0_omap_tree_pbn)))?;
    cache.write_block(vol0_omap_tree_pbn, &vol_omap_nodes[0].block)?;
    let vol_omap_hdr = build_omap_header_block(bs, vol0_omap_pbn, xid, vol0_omap_tree_pbn, 0);
    cache.write_block(vol0_omap_pbn, &vol_omap_hdr)?;

    // 4. Write Volume 0 Superblock (`apfs_superblock_t`)
    let vol_uuid = make_deterministic_uuid(0x5258_4E55_564F_4C30, total_blocks ^ (role as u64));
    let apsb_blk = build_apsb_block(&ApsbParams {
        oid: vol0_fs_oid,
        xid,
        fs_index: 0,
        features: APFS_FEATURE_HARDLINK_MAP_RECORDS,
        ro_compat_features: 0,
        incompat_features: vol_incompat,
        fs_alloc_count: 5, // vol_omap + vol_omap_tree + root_tree + extref + snapmeta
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

    // 5. Write Container OMAP Tree & OMAP Header
    let nx_omap_entries = vec![encode_omap_kv(vol0_fs_oid, xid, vol0_apsb_pbn, bs as u32)];
    let (_, _, nx_omap_nodes) =
        build_native_btree(&nx_omap_entries, omap_spec, |_| Ok((nx_omap_tree_pbn, nx_omap_tree_pbn)))?;
    cache.write_block(nx_omap_tree_pbn, &nx_omap_nodes[0].block)?;
    let nx_omap_hdr = build_omap_header_block(
        bs,
        nx_omap_pbn,
        xid,
        nx_omap_tree_pbn,
        OMAP_MANUALLY_MANAGED,
    );
    cache.write_block(nx_omap_pbn, &nx_omap_hdr)?;

    // 6. Initialize Spaceman Chunks, Chunk Bitmaps, CIBs, and IP Bitmap
    let mut ip_bitmap = vec![0u8; bs];
    let mut ip_cursor = 0usize;
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut total_free = 0u64;

    for c_idx in 0..chunk_count {
        let start = (c_idx as u64) * (SM_BLOCKS_PER_CHUNK as u64);
        let blk_cnt = (total_blocks - start).min(SM_BLOCKS_PER_CHUNK as u64) as u32;
        let mut bm = vec![0u8; bs];
        let mut used = 0u32;
        if start < meta_end_pbn {
            let mark_end = (meta_end_pbn - start).min(blk_cnt as u64) as usize;
            for bit in 0..mark_end {
                bm[bit / 8] |= 1u8 << (bit % 8);
                used += 1;
            }
        }
        let free_cnt = blk_cnt - used;
        total_free += free_cnt as u64;

        let bm_pbn = ip_base + ip_cursor as u64;
        ip_bitmap[ip_cursor / 8] |= 1u8 << (ip_cursor % 8);
        ip_cursor += 1;
        cache.write_block(bm_pbn, &bm)?;

        chunks.push(ChunkState {
            ci_xid: xid,
            ci_addr: start,
            ci_block_count: blk_cnt,
            ci_free_count: free_cnt,
            ci_bitmap_addr: bm_pbn,
            bitmap: Some(bm),
            dirty: false,
        });
    }

    let mut cib_addrs = Vec::with_capacity(cib_count);
    let cpc = SM_CHUNKS_PER_CIB as usize;
    for cib_idx in 0..cib_count {
        let cib_pbn = ip_base + ip_cursor as u64;
        ip_bitmap[ip_cursor / 8] |= 1u8 << (ip_cursor % 8);
        ip_cursor += 1;
        let s = cib_idx * cpc;
        let e = (s + cpc).min(chunks.len());
        let cib_blk = build_cib_block(bs, cib_pbn, xid, cib_idx as u32, &chunks[s..e]);
        cache.write_block(cib_pbn, &cib_blk)?;
        cib_addrs.push(cib_pbn);
    }

    // Build free-next linked list for IP bitmap ring (slot 0 active, 1..15 free)
    let mut ip_bm_free_next = vec![SM_IP_BM_FREE_SENTINEL; ip_bm_block_count as usize];
    for slot in 1..(ip_bm_block_count as usize - 1) {
        ip_bm_free_next[slot] = (slot + 1) as u16;
    }

    let mut spaceman = NativeSpaceman {
        sm_oid,
        block_size: bs as u32,
        blocks_per_chunk: SM_BLOCKS_PER_CHUNK,
        chunks_per_cib: SM_CHUNKS_PER_CIB,
        cibs_per_cab: SM_CIBS_PER_CAB,
        main_block_count: total_blocks,
        main_free_count: total_free,
        sm_flags: SM_FLAG_VERSIONED,
        ip_bm_tx_multiplier: SM_IP_BM_TX_MULTIPLIER,
        ip_block_count,
        ip_bm_size_in_blocks: params.ip_bm_size_blocks,
        ip_bm_block_count,
        ip_bm_base,
        ip_base,
        sfq_ip_oid,
        sfq_main_oid,
        sfq_ip_node_limit: params.sfq_ip_node_limit,
        sfq_main_node_limit: params.sfq_main_node_limit,
        ip_bm_cur_slot: 0,
        ip_bm_free_head: 1,
        ip_bm_free_tail: (ip_bm_block_count - 1) as u16,
        ip_bm_free_next,
        ip_bitmap,
        cib_addrs,
        chunks,
    };

    // Write initial IP bitmap at slot 0 (commit_checkpoint will NOT rotate if we set initial directly,
    // so emit checkpoint #1 directly here with cur_slot = 0 cleanly!).
    cache.write_block(ip_bm_base, &spaceman.ip_bitmap)?;

    let mut nxsb = NxSuperblock {
        xid,
        block_size: bs as u32,
        block_count: total_blocks,
        features: 0,
        ro_compat_features: 0,
        incompat_features: NX_INCOMPAT_VERSION2,
        uuid: make_deterministic_uuid(0x5258_4E55_4E58_5342, total_blocks),
        next_oid: nx_next_oid,
        next_xid: xid + 1,
        xp_desc_blocks,
        xp_data_blocks,
        xp_desc_base,
        xp_data_base,
        xp_desc_next: 0,
        xp_data_next: 0,
        xp_desc_index: 0,
        xp_desc_len: 2,
        xp_data_index: 0,
        xp_data_len: 4,
        spaceman_oid: sm_oid,
        omap_oid: nx_omap_pbn,
        reaper_oid,
        max_file_systems: params.max_file_systems,
        fs_oids: vec![vol0_fs_oid],
        ephemeral_info: [
            (params.fs_blocks_est << 32) | (4u64 << 16) | NX_EPH_INFO_VERSION_1,
            0,
            0,
            0,
        ],
        highest_apfs_version: 2_317_061_002_000_000,
    };

    // Emit initial checkpoint #1 into xp_data[0..4], xp_desc[0..2], and Block 0.
    spaceman.commit_checkpoint(cache, &mut nxsb)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helper Block Builders (`APSB`, `CIB`, `CPM`, `Reaper`, `SFQ`, `OMAP KV`)
// ---------------------------------------------------------------------------

pub struct ApsbParams<'a> {
    pub oid: u64,
    pub xid: u64,
    pub fs_index: u32,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub fs_alloc_count: u64,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub next_obj_id: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub num_other: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub vol_uuid: [u8; 16],
    pub create_time: u64,
    pub last_mod_time: u64,
    pub formatted_by_xid: u64,
    pub volname: &'a str,
    pub next_doc_id: u32,
    pub role: u16,
    pub vol_group_id: [u8; 16],
}

pub fn build_apsb_block(p: &ApsbParams<'_>) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BLOCK_SIZE];
    wr_u32(&mut blk, 0x20, APFS_MAGIC);
    wr_u32(&mut blk, 0x24, p.fs_index);
    wr_u64(&mut blk, 0x28, p.features);
    wr_u64(&mut blk, 0x30, p.ro_compat_features);
    wr_u64(&mut blk, 0x38, p.incompat_features);
    wr_u64(&mut blk, 0x40, p.last_mod_time); // unmount_time
    wr_u64(&mut blk, 0x58, p.fs_alloc_count);

    // wrapped_meta_crypto_state_t (+0x60..+0x74, unencrypted class F = 6)
    wr_u16(&mut blk, 0x60, 5); // major_version
    wr_u16(&mut blk, 0x62, 0); // minor_version
    wr_u32(&mut blk, 0x64, 0); // cpflags
    wr_u32(&mut blk, 0x68, 6); // persistent_class (PROTECTION_CLASS_F / unencrypted)
    wr_u32(&mut blk, 0x6C, 0x1843_0065); // key_os_version
    wr_u16(&mut blk, 0x70, 1); // key_revision

    wr_u32(&mut blk, 0x74, OBJECT_TYPE_BTREE_VIRT);
    wr_u32(&mut blk, 0x78, OBJECT_TYPE_BTREE_PHYS);
    wr_u32(&mut blk, 0x7C, OBJECT_TYPE_BTREE_PHYS);
    wr_u64(&mut blk, 0x80, p.omap_oid);
    wr_u64(&mut blk, 0x88, p.root_tree_oid);
    wr_u64(&mut blk, 0x90, p.extentref_tree_oid);
    wr_u64(&mut blk, 0x98, p.snap_meta_tree_oid);
    wr_u64(&mut blk, 0xB0, p.next_obj_id);
    wr_u64(&mut blk, 0xB8, p.num_files);
    wr_u64(&mut blk, 0xC0, p.num_directories);
    wr_u64(&mut blk, 0xC8, p.num_symlinks);
    wr_u64(&mut blk, 0xD0, p.num_other);
    wr_u64(&mut blk, 0xD8, 0); // num_snapshots
    wr_u64(&mut blk, 0xE0, p.total_blocks_alloced);
    wr_u64(&mut blk, 0xE8, p.total_blocks_freed);

    blk[0xF0..0x100].copy_from_slice(&p.vol_uuid);
    wr_u64(&mut blk, 0x100, p.last_mod_time);
    wr_u64(&mut blk, 0x108, APFS_FS_UNENCRYPTED);

    let fmt_id = b"rxnu-apfs (1.0)";
    blk[0x110..0x110 + fmt_id.len()].copy_from_slice(fmt_id);
    wr_u64(&mut blk, 0x130, p.create_time);
    wr_u64(&mut blk, 0x138, p.formatted_by_xid);

    blk[0x140..0x140 + fmt_id.len()].copy_from_slice(fmt_id);
    wr_u64(&mut blk, 0x160, p.last_mod_time);
    wr_u64(&mut blk, 0x168, p.xid);

    let name_bytes = p.volname.as_bytes();
    let n = name_bytes.len().min(APSB_VOLNAME_LEN - 1);
    blk[APSB_VOLNAME_OFFSET..APSB_VOLNAME_OFFSET + n].copy_from_slice(&name_bytes[..n]);
    wr_u32(&mut blk, 0x3C0, p.next_doc_id);
    wr_u16(&mut blk, APSB_ROLE_OFFSET, p.role);
    blk[0x3F0..0x400].copy_from_slice(&p.vol_group_id);

    sign_obj_block(&mut blk, p.oid, p.xid, OBJECT_TYPE_FS, 0);
    blk
}

pub fn encode_omap_kv(oid: u64, xid: u64, paddr: u64, size: u32) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 16];
    wr_u64(&mut k, 0, oid);
    wr_u64(&mut k, 8, xid);
    let mut v = vec![0u8; 16];
    wr_u32(&mut v, 0, 0); // flags
    wr_u32(&mut v, 4, size);
    wr_u64(&mut v, 8, paddr);
    (k, v)
}


fn make_deterministic_uuid(seed_hi: u64, seed_lo: u64) -> [u8; 16] {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&seed_hi.to_le_bytes());
    raw[8..16].copy_from_slice(&seed_lo.to_le_bytes());
    raw[16..24].copy_from_slice(&(seed_hi ^ 0xA5A5_5A5A_1234_5678).to_le_bytes());
    raw[24..32].copy_from_slice(&(seed_lo.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    let h1 = fletcher64_apfs(&raw);
    let h2 = fletcher64_apfs(&raw[4..]);
    let mut u = [0u8; 16];
    u[0..8].copy_from_slice(&h1.to_le_bytes());
    u[8..16].copy_from_slice(&h2.to_le_bytes());
    // RFC 4122 v4 UUID bits
    u[6] = (u[6] & 0x0F) | 0x40;
    u[8] = (u[8] & 0x3F) | 0x80;
    u
}
