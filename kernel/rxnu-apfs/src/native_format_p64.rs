#![forbid(unsafe_code)]

//! Extracted Apple `nx_calculate_metadata_parameters` Geometry Calculator & Initial Spaceman /
//! `NxSuperblock` Checkpoint Emitter (`Phase LXIV`).

use alloc::vec;
use alloc::vec::Vec;

use super::native_format_blocks::make_deterministic_uuid;
use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::native_checkpoint::NxSuperblock;
use crate::native_spaceman::{build_cib_block, ChunkState, NativeSpaceman};
use crate::ApfsError;

/// Exact Apple `nx_calculate_metadata_parameters` (verified against macOS `apfs.kext`).
#[derive(Debug, Clone, Copy)]
pub(super) struct NxMetaParams {
    pub main_chunks: usize,
    pub main_cibs: usize,
    pub ip_block_count: u64,
    pub ip_bm_size_blocks: u32,
    pub ip_bm_block_count: u32,
    pub sfq_ip_node_limit: u16,
    pub sfq_main_node_limit: u16,
    pub fs_blocks_est: u64,
    pub max_file_systems: u32,
    pub xp_desc_blocks: u32,
    pub xp_data_blocks: u32,
}

pub(super) struct InitialCheckpointSpec {
    pub total_blocks: u64,
    pub xid: u64,
    pub xp_desc_base: u64,
    pub xp_data_base: u64,
    pub ip_bm_base: u64,
    pub ip_base: u64,
    pub meta_end_pbn: u64,
    pub sm_oid: u64,
    pub reaper_oid: u64,
    pub vol0_fs_oid: u64,
    pub sfq_ip_oid: u64,
    pub sfq_main_oid: u64,
    pub nx_next_oid: u64,
    pub nx_omap_pbn: u64,
    pub params: NxMetaParams,
}

pub(super) fn calc_nx_metadata_params(block_size: u32, block_count: u64) -> NxMetaParams {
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
    let computed_fs =
        ((total_bytes >> 29) + 1) - if (total_bytes & 0x1FFF_FFFF) == 0 { 1 } else { 0 };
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

pub(super) fn init_spaceman_and_commit_checkpoint(
    cache: &mut StreamingBlockCache,
    spec: &InitialCheckpointSpec,
) -> Result<(), ApfsError> {
    let bs = APFS_BLOCK_SIZE;
    let params = spec.params;
    let mut ip_bitmap = vec![0u8; bs];
    let mut ip_cursor = 0usize;
    let mut chunks = Vec::with_capacity(params.main_chunks);
    let mut total_free = 0u64;

    for c_idx in 0..params.main_chunks {
        let start = (c_idx as u64) * (SM_BLOCKS_PER_CHUNK as u64);
        let blk_cnt = (spec.total_blocks - start).min(SM_BLOCKS_PER_CHUNK as u64) as u32;
        let mut bm = vec![0u8; bs];
        let mut used = 0u32;
        if start < spec.meta_end_pbn {
            let mark_end = (spec.meta_end_pbn - start).min(blk_cnt as u64) as usize;
            for bit in 0..mark_end {
                bm[bit / 8] |= 1u8 << (bit % 8);
                used += 1;
            }
        }
        let free_cnt = blk_cnt - used;
        total_free += free_cnt as u64;

        let bm_pbn = spec.ip_base + ip_cursor as u64;
        ip_bitmap[ip_cursor / 8] |= 1u8 << (ip_cursor % 8);
        ip_cursor += 1;
        cache.write_block(bm_pbn, &bm)?;

        chunks.push(ChunkState {
            ci_xid: spec.xid,
            ci_addr: start,
            ci_block_count: blk_cnt,
            ci_free_count: free_cnt,
            ci_bitmap_addr: bm_pbn,
            bitmap: Some(bm),
            dirty: false,
        });
    }

    let mut cib_addrs = Vec::with_capacity(params.main_cibs);
    let cpc = SM_CHUNKS_PER_CIB as usize;
    for cib_idx in 0..params.main_cibs {
        let cib_pbn = spec.ip_base + ip_cursor as u64;
        ip_bitmap[ip_cursor / 8] |= 1u8 << (ip_cursor % 8);
        ip_cursor += 1;
        let s = cib_idx * cpc;
        let e = (s + cpc).min(chunks.len());
        let cib_blk = build_cib_block(bs, cib_pbn, spec.xid, cib_idx as u32, &chunks[s..e]);
        cache.write_block(cib_pbn, &cib_blk)?;
        cib_addrs.push(cib_pbn);
    }

    let ip_bm_block_count = params.ip_bm_block_count;
    let mut ip_bm_free_next = vec![SM_IP_BM_FREE_SENTINEL; ip_bm_block_count as usize];
    for slot in 1..(ip_bm_block_count as usize - 1) {
        ip_bm_free_next[slot] = (slot + 1) as u16;
    }

    let mut spaceman = NativeSpaceman {
        sm_oid: spec.sm_oid,
        block_size: bs as u32,
        blocks_per_chunk: SM_BLOCKS_PER_CHUNK,
        chunks_per_cib: SM_CHUNKS_PER_CIB,
        cibs_per_cab: SM_CIBS_PER_CAB,
        main_block_count: spec.total_blocks,
        main_free_count: total_free,
        sm_flags: SM_FLAG_VERSIONED,
        ip_bm_tx_multiplier: SM_IP_BM_TX_MULTIPLIER,
        ip_block_count: params.ip_block_count,
        ip_bm_size_in_blocks: params.ip_bm_size_blocks,
        ip_bm_block_count,
        ip_bm_base: spec.ip_bm_base,
        ip_base: spec.ip_base,
        sfq_ip_oid: spec.sfq_ip_oid,
        sfq_main_oid: spec.sfq_main_oid,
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

    cache.write_block(spec.ip_bm_base, &spaceman.ip_bitmap)?;

    let mut nxsb = NxSuperblock {
        xid: spec.xid,
        block_size: bs as u32,
        block_count: spec.total_blocks,
        features: 0,
        ro_compat_features: 0,
        incompat_features: NX_INCOMPAT_VERSION2,
        uuid: make_deterministic_uuid(0x5258_4E55_4E58_5342, spec.total_blocks),
        next_oid: spec.nx_next_oid,
        next_xid: spec.xid + 1,
        xp_desc_blocks: params.xp_desc_blocks,
        xp_data_blocks: params.xp_data_blocks,
        xp_desc_base: spec.xp_desc_base,
        xp_data_base: spec.xp_data_base,
        xp_desc_next: 0,
        xp_data_next: 0,
        xp_desc_index: 0,
        xp_desc_len: 2,
        xp_data_index: 0,
        xp_data_len: 4,
        spaceman_oid: spec.sm_oid,
        omap_oid: spec.nx_omap_pbn,
        reaper_oid: spec.reaper_oid,
        max_file_systems: params.max_file_systems,
        fs_oids: vec![spec.vol0_fs_oid],
        ephemeral_info: [
            (params.fs_blocks_est << 32) | (4u64 << 16) | NX_EPH_INFO_VERSION_1,
            0,
            0,
            0,
        ],
        highest_apfs_version: 2_317_061_002_000_000,
    };

    spaceman.commit_checkpoint(cache, &mut nxsb)?;
    Ok(())
}
