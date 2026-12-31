#![forbid(unsafe_code)]

//! Native Apple APFS Spaceman CoW Checkpoint Commit & `spaceman_phys_t` / CIB / Reaper / SFQ Block Builders.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{sign_obj_block, wr_u16, wr_u32, wr_u64};
use crate::native_btree::{build_native_btree, BTreeBuildSpec};
use crate::native_checkpoint::{build_checkpoint_map_block, CheckpointMapping, NxSuperblock};
use crate::ApfsError;

use super::{ChunkState, NativeSpaceman};

impl NativeSpaceman {
    /// Flush all dirty chunk bitmaps + CIBs via CoW in the Internal Pool, rotate the
    /// IP bitmap slot, and emit a complete crash-consistent APFS checkpoint (`xp_data`,
    /// `xp_desc`, and Block 0 `NXSB`) with `flush()` barriers.
    pub fn commit_checkpoint(
        &mut self,
        cache: &mut StreamingBlockCache,
        nxsb: &mut NxSuperblock,
    ) -> Result<(), ApfsError> {
        let xid = nxsb.xid;
        let bs = self.block_size as usize;

        // 1. CoW-write every dirty main chunk bitmap to a fresh IP block, freeing the previous IP block.
        let mut dirty_cibs = vec![false; self.cib_addrs.len()];
        let cpc = self.chunks_per_cib as usize;
        if cpc == 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut old_ip_blocks: Vec<u64> = Vec::new();

        for c_idx in 0..self.chunks.len() {
            if !self.chunks[c_idx].dirty {
                continue;
            }
            let new_bm_pbn = self.alloc_ip_block()?;
            let old_bm_pbn = self.chunks[c_idx].ci_bitmap_addr;
            if let Some(ref bm) = self.chunks[c_idx].bitmap {
                cache.write_block(new_bm_pbn, bm)?;
            }
            self.chunks[c_idx].ci_bitmap_addr = new_bm_pbn;
            self.chunks[c_idx].ci_xid = xid;
            self.chunks[c_idx].dirty = false;
            if old_bm_pbn != 0 {
                old_ip_blocks.push(old_bm_pbn);
            }
            let cib_idx = c_idx / cpc;
            if cib_idx < dirty_cibs.len() {
                dirty_cibs[cib_idx] = true;
            }
        }

        // 2. CoW-write every dirty CIB to a fresh IP block.
        for cib_idx in 0..self.cib_addrs.len() {
            if !dirty_cibs[cib_idx] {
                continue;
            }
            let new_cib_pbn = self.alloc_ip_block()?;
            let old_cib_pbn = self.cib_addrs[cib_idx];
            let start_c = cib_idx * cpc;
            let end_c = (start_c + cpc).min(self.chunks.len());
            let cib_blk = build_cib_block(bs, new_cib_pbn, xid, cib_idx as u32, &self.chunks[start_c..end_c]);
            cache.write_block(new_cib_pbn, &cib_blk)?;
            self.cib_addrs[cib_idx] = new_cib_pbn;
            if old_cib_pbn != 0 {
                old_ip_blocks.push(old_cib_pbn);
            }
        }

        // Release replaced IP blocks in the new checkpoint's IP bitmap (the previous
        // checkpoint still references its own previous IP bitmap slot until commit).
        for pbn in old_ip_blocks {
            self.free_ip_block(pbn);
        }

        // 3. Rotate IP bitmap slot (ring of `ip_bm_block_count` blocks) & write new IP bitmap.
        if self.ip_bm_block_count > 1 && !self.ip_bm_free_next.is_empty() {
            let old_slot = self.ip_bm_cur_slot;
            let new_slot = self.ip_bm_free_head;
            if (new_slot as usize) < self.ip_bm_free_next.len()
                && (old_slot as usize) < self.ip_bm_free_next.len()
            {
                let next_head = self.ip_bm_free_next[new_slot as usize];
                self.ip_bm_free_next[new_slot as usize] = SM_IP_BM_FREE_SENTINEL;
                if (self.ip_bm_free_tail as usize) < self.ip_bm_free_next.len() {
                    self.ip_bm_free_next[self.ip_bm_free_tail as usize] = old_slot;
                }
                self.ip_bm_free_next[old_slot as usize] = SM_IP_BM_FREE_SENTINEL;
                self.ip_bm_free_tail = old_slot;
                self.ip_bm_free_head = next_head;
                self.ip_bm_cur_slot = new_slot;
            }
        }
        cache.write_block(self.ip_bm_base + self.ip_bm_cur_slot as u64, &self.ip_bitmap)?;

        // 4. Write 4 ephemeral checkpoint-data blocks into `xp_data` ring:
        //    [Spaceman, Reaper, SFQ_IP (empty), SFQ_MAIN (empty)].
        let xp_data_cap = (nxsb.xp_data_blocks & !NX_XP_DESC_IS_BTREE_FLAG) as usize;
        if xp_data_cap < 4 {
            return Err(ApfsError::InvalidImageSize);
        }
        let xp_data_idx = (nxsb.xp_data_next as usize) % xp_data_cap;
        let sm_pbn = nxsb.xp_data_base + ((xp_data_idx) % xp_data_cap) as u64;
        let reap_pbn = nxsb.xp_data_base + ((xp_data_idx + 1) % xp_data_cap) as u64;
        let sfq_ip_pbn = nxsb.xp_data_base + ((xp_data_idx + 2) % xp_data_cap) as u64;
        let sfq_main_pbn = nxsb.xp_data_base + ((xp_data_idx + 3) % xp_data_cap) as u64;

        let sm_blk = self.encode_spaceman_block(xid);
        let reap_blk = build_empty_reaper_block(bs, nxsb.reaper_oid, xid);
        let sfq_ip_blk = build_empty_sfq_block(bs, self.sfq_ip_oid, xid)?;
        let sfq_main_blk = build_empty_sfq_block(bs, self.sfq_main_oid, xid)?;

        cache.write_block(sm_pbn, &sm_blk)?;
        cache.write_block(reap_pbn, &reap_blk)?;
        cache.write_block(sfq_ip_pbn, &sfq_ip_blk)?;
        cache.write_block(sfq_main_pbn, &sfq_main_blk)?;

        // 5. Advance `xp_desc` ring (2 blocks: `checkpoint_map_phys_t` + `nx_superblock_t`).
        let xp_desc_cap = (nxsb.xp_desc_blocks & !NX_XP_DESC_IS_BTREE_FLAG) as usize;
        if xp_desc_cap < 2 {
            return Err(ApfsError::InvalidImageSize);
        }
        let xp_desc_idx = (nxsb.xp_desc_next as usize) % xp_desc_cap;
        let cpm_pbn = nxsb.xp_desc_base + ((xp_desc_idx) % xp_desc_cap) as u64;
        let sb_pbn = nxsb.xp_desc_base + ((xp_desc_idx + 1) % xp_desc_cap) as u64;

        let mappings = [
            CheckpointMapping {
                cpm_type: OBJECT_TYPE_SPACEMAN,
                cpm_subtype: 0,
                cpm_size: self.block_size,
                cpm_fs_oid: 0,
                cpm_oid: self.sm_oid,
                cpm_paddr: sm_pbn,
            },
            CheckpointMapping {
                cpm_type: OBJECT_TYPE_NX_REAPER,
                cpm_subtype: 0,
                cpm_size: self.block_size,
                cpm_fs_oid: 0,
                cpm_oid: nxsb.reaper_oid,
                cpm_paddr: reap_pbn,
            },
            CheckpointMapping {
                cpm_type: OBJECT_TYPE_BTREE,
                cpm_subtype: OBJ_TYPE_SPACEMAN_FREE_QUEUE,
                cpm_size: self.block_size,
                cpm_fs_oid: 0,
                cpm_oid: self.sfq_ip_oid,
                cpm_paddr: sfq_ip_pbn,
            },
            CheckpointMapping {
                cpm_type: OBJECT_TYPE_BTREE,
                cpm_subtype: OBJ_TYPE_SPACEMAN_FREE_QUEUE,
                cpm_size: self.block_size,
                cpm_fs_oid: 0,
                cpm_oid: self.sfq_main_oid,
                cpm_paddr: sfq_main_pbn,
            },
        ];
        let cpm_blk = build_checkpoint_map_block(bs, cpm_pbn, xid, &mappings);
        cache.write_block(cpm_pbn, &cpm_blk)?;

        nxsb.xp_data_index = xp_data_idx as u32;
        nxsb.xp_data_len = 4;
        nxsb.xp_data_next = ((xp_data_idx + 4) % xp_data_cap) as u32;
        nxsb.xp_desc_index = xp_desc_idx as u32;
        nxsb.xp_desc_len = 2;
        nxsb.xp_desc_next = ((xp_desc_idx + 2) % xp_desc_cap) as u32;
        nxsb.next_xid = xid + 1;

        let nxsb_blk = nxsb.encode();
        cache.write_block(sb_pbn, &nxsb_blk)?;
        // Barrier #1: ensure checkpoint ring & all metadata/data are durable before Block 0 copy.
        cache.flush()?;
        // Update Block 0 mirror `NXSB` so cold boot / external tools see latest xid immediately.
        cache.write_block(0, &nxsb_blk)?;
        cache.flush()?;
        Ok(())
    }

    fn encode_spaceman_block(&self, xid: u64) -> Vec<u8> {
        let bs = self.block_size as usize;
        let mut blk = vec![0u8; bs];
        wr_u32(&mut blk, 0x20, self.block_size);
        wr_u32(&mut blk, 0x24, self.blocks_per_chunk);
        wr_u32(&mut blk, 0x28, self.chunks_per_cib);
        wr_u32(&mut blk, 0x2C, self.cibs_per_cab);

        let ip_xid_off = SM_STRUCT_SIZE as usize; // 0x9D8
        let ip_bm_off = ip_xid_off + 8; // 0x9E0
        let ip_free_next_off = ip_bm_off + 8; // 0x9E8
        let free_next_bytes = ((self.ip_bm_block_count as usize * 2) + 7) & !7;
        let main_addr_off = ip_free_next_off + free_next_bytes; // 0xA08 for 16 slots
        let tier2_addr_off = main_addr_off + self.cib_addrs.len() * 8;

        // SD_MAIN at +0x30
        wr_u64(&mut blk, 0x30, self.main_block_count);
        wr_u64(&mut blk, 0x38, self.chunks.len() as u64);
        wr_u32(&mut blk, 0x40, self.cib_addrs.len() as u32);
        wr_u32(&mut blk, 0x44, 0); // cab_count = 0 (inline CIB addresses fit up to ~191 CIBs = 3 TB)
        wr_u64(&mut blk, 0x48, self.main_free_count);
        wr_u32(&mut blk, 0x50, main_addr_off as u32);

        // SD_TIER2 at +0x60 (unused)
        wr_u32(&mut blk, 0x80, tier2_addr_off as u32);

        wr_u32(&mut blk, 0x90, self.sm_flags);
        wr_u32(&mut blk, 0x94, self.ip_bm_tx_multiplier);
        wr_u64(&mut blk, 0x98, self.ip_block_count);
        wr_u32(&mut blk, 0xA0, self.ip_bm_size_in_blocks);
        wr_u32(&mut blk, 0xA4, self.ip_bm_block_count);
        wr_u64(&mut blk, 0xA8, self.ip_bm_base);
        wr_u64(&mut blk, 0xB0, self.ip_base);

        // SFQ_IP (+0xC8): empty queue
        wr_u64(&mut blk, 0xC8, 0);
        wr_u64(&mut blk, 0xD0, self.sfq_ip_oid);
        wr_u64(&mut blk, 0xD8, 0);
        wr_u16(&mut blk, 0xE0, self.sfq_ip_node_limit);

        // SFQ_MAIN (+0xF0): empty queue
        wr_u64(&mut blk, 0xF0, 0);
        wr_u64(&mut blk, 0xF8, self.sfq_main_oid);
        wr_u64(&mut blk, 0x100, 0);
        wr_u16(&mut blk, 0x108, self.sfq_main_node_limit);

        // IP bitmap ring header (+0x140..+0x158)
        wr_u16(&mut blk, 0x140, self.ip_bm_free_head);
        wr_u16(&mut blk, 0x142, self.ip_bm_free_tail);
        wr_u32(&mut blk, 0x144, ip_xid_off as u32);
        wr_u32(&mut blk, 0x148, ip_bm_off as u32);
        wr_u32(&mut blk, 0x14C, ip_free_next_off as u32);
        wr_u32(&mut blk, 0x150, SM_VERSION);
        wr_u32(&mut blk, 0x154, SM_STRUCT_SIZE);

        // Dynamic tail after sm_datazone (0x9D8..)
        if ip_xid_off + 8 <= bs {
            wr_u64(&mut blk, ip_xid_off, xid);
        }
        if ip_bm_off + 2 <= bs {
            wr_u16(&mut blk, ip_bm_off, self.ip_bm_cur_slot);
        }
        for (i, &nxt) in self.ip_bm_free_next.iter().enumerate() {
            if ip_free_next_off + i * 2 + 2 <= bs {
                wr_u16(&mut blk, ip_free_next_off + i * 2, nxt);
            }
        }
        for (i, &cib_pbn) in self.cib_addrs.iter().enumerate() {
            if main_addr_off + i * 8 + 8 <= bs {
                wr_u64(&mut blk, main_addr_off + i * 8, cib_pbn);
            }
        }

        sign_obj_block(&mut blk, self.sm_oid, xid, OBJECT_TYPE_SPACEMAN, 0);
        blk
    }
}


pub(crate) fn build_cib_block(
    bs: usize,
    cib_pbn: u64,
    xid: u64,
    cib_index: u32,
    chunks: &[ChunkState],
) -> Vec<u8> {
    let mut blk = vec![0u8; bs];
    wr_u32(&mut blk, 0x20, cib_index);
    wr_u32(&mut blk, 0x24, chunks.len() as u32);
    for (i, ch) in chunks.iter().enumerate() {
        let off = 0x28 + i * 32;
        wr_u64(&mut blk, off, ch.ci_xid);
        wr_u64(&mut blk, off + 8, ch.ci_addr);
        wr_u32(&mut blk, off + 16, ch.ci_block_count);
        wr_u32(&mut blk, off + 20, ch.ci_free_count);
        wr_u64(&mut blk, off + 24, ch.ci_bitmap_addr);
    }
    sign_obj_block(&mut blk, cib_pbn, xid, OBJECT_TYPE_SPACEMAN_CIB, 0);
    blk
}


fn build_empty_reaper_block(bs: usize, reaper_oid: u64, xid: u64) -> Vec<u8> {
    let mut blk = vec![0u8; bs];
    wr_u64(&mut blk, 0x20, 1); // nr_next_reap_id = 1
    wr_u32(&mut blk, 0x40, 1); // nr_flags = NR_BHM_FLAG (1)
    wr_u32(&mut blk, 0x6C, NX_REAPER_STATE_BUF_SIZE);
    sign_obj_block(&mut blk, reaper_oid, xid, OBJECT_TYPE_NX_REAPER, 0);
    blk
}

fn build_empty_sfq_block(bs: usize, sfq_oid: u64, xid: u64) -> Result<Vec<u8>, ApfsError> {
    let spec = BTreeBuildSpec {
        block_size: bs,
        fixed_kv: true,
        key_size: 16,
        val_size: 8,
        bt_flags: BTREE_EPHEMERAL | BTREE_ALLOW_GHOSTS | BTREE_SEQUENTIAL_INSERT,
        root_obj_type: OBJECT_TYPE_BTREE,
        node_obj_type: OBJECT_TYPE_BTREE_NODE,
        obj_subtype: OBJ_TYPE_SPACEMAN_FREE_QUEUE,
        xid,
    };
    let (_, _, nodes) = build_native_btree(&[], spec, |_| Ok((sfq_oid, 0)))?;
    Ok(nodes.into_iter().next().ok_or(ApfsError::CorruptBTree)?.block)
}
