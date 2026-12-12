//! Native Apple APFS Spaceman (`spaceman_phys_t`, CAB, CIB, Lazy Chunk Bitmaps & Checkpoints).
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{rd_u16, rd_u32, rd_u64, sign_obj_block, verify_obj_checksum, wr_u16, wr_u32, wr_u64};
use crate::native_btree::{build_native_btree, BTreeBuildSpec};
pub use crate::native_checkpoint::{
    is_native_apfs_block0, scan_latest_checkpoint, CheckpointMapping, CheckpointState, NxSuperblock,
};
use crate::native_checkpoint::build_checkpoint_map_block;
pub use crate::native_format::{
    build_apsb_block, encode_omap_kv, format_native_apfs_container, ApsbParams,
};
use crate::ApfsError;

// ---------------------------------------------------------------------------
// Native Apple Spaceman (`spaceman_phys_t`, CAB, CIB, Chunk Bitmaps)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ChunkState {
    pub ci_xid: u64,
    pub ci_addr: u64,
    pub ci_block_count: u32,
    pub ci_free_count: u32,
    pub ci_bitmap_addr: u64,
    /// Lazy-loaded 4 KiB raw bitmap block (`bit == 1` allocated, `0` free).
    pub bitmap: Option<Vec<u8>>,
    pub dirty: bool,
}

#[derive(Debug, Clone)]
pub struct NativeSpaceman {
    pub sm_oid: u64,
    pub block_size: u32,
    pub blocks_per_chunk: u32,
    pub chunks_per_cib: u32,
    pub cibs_per_cab: u32,
    pub main_block_count: u64,
    pub main_free_count: u64,
    pub sm_flags: u32,
    pub ip_bm_tx_multiplier: u32,
    pub ip_block_count: u64,
    pub ip_bm_size_in_blocks: u32,
    pub ip_bm_block_count: u32,
    pub ip_bm_base: u64,
    pub ip_base: u64,
    pub sfq_ip_oid: u64,
    pub sfq_main_oid: u64,
    pub sfq_ip_node_limit: u16,
    pub sfq_main_node_limit: u16,
    pub ip_bm_cur_slot: u16,
    pub ip_bm_free_head: u16,
    pub ip_bm_free_tail: u16,
    pub ip_bm_free_next: Vec<u16>,
    /// Current internal-pool allocation bitmap (`ip_block_count` bits, relative to `ip_base`).
    pub ip_bitmap: Vec<u8>,
    /// Physical addresses of all CIBs for `SD_MAIN`.
    pub cib_addrs: Vec<u64>,
    /// Per-chunk allocation metadata & lazy-loaded bitmaps.
    pub chunks: Vec<ChunkState>,
}

impl NativeSpaceman {
    /// Load Spaceman metadata (CABs, CIBs, IP bitmap) from a valid checkpoint.
    /// Does NOT preload main chunk bitmaps (loaded lazily on first allocation/free!).
    pub fn load(
        cache: &mut StreamingBlockCache,
        ckpt: &CheckpointState,
    ) -> Result<Self, ApfsError> {
        let sm_pbn = ckpt
            .ephemeral_map
            .get(&ckpt.nxsb.spaceman_oid)
            .ok_or(ApfsError::BadContainerMagic)?
            .cpm_paddr;
        let blk = cache.read_block_owned(sm_pbn)?;
        verify_obj_checksum(&blk, sm_pbn)?;
        if (rd_u32(&blk, 0x18)? & OBJECT_TYPE_MASK) != OBJ_TYPE_SPACEMAN {
            return Err(ApfsError::BadContainerMagic);
        }

        let block_size = rd_u32(&blk, 0x20)?;
        let blocks_per_chunk = rd_u32(&blk, 0x24)?;
        let chunks_per_cib = rd_u32(&blk, 0x28)?;
        let cibs_per_cab = rd_u32(&blk, 0x2C)?;

        // SD_MAIN at +0x30 (48 bytes)
        let main_block_count = rd_u64(&blk, 0x30)?;
        let _main_chunk_count = rd_u64(&blk, 0x38)?;
        let main_cib_count = rd_u32(&blk, 0x40)? as usize;
        let main_cab_count = rd_u32(&blk, 0x44)? as usize;
        let main_free_count = rd_u64(&blk, 0x48)?;
        let main_addr_offset = rd_u32(&blk, 0x50)? as usize;

        let sm_flags = rd_u32(&blk, 0x90)?;
        let ip_bm_tx_multiplier = rd_u32(&blk, 0x94)?;
        let ip_block_count = rd_u64(&blk, 0x98)?;
        let ip_bm_size_in_blocks = rd_u32(&blk, 0xA0)?;
        let ip_bm_block_count = rd_u32(&blk, 0xA4)?;
        let ip_bm_base = rd_u64(&blk, 0xA8)?;
        let ip_base = rd_u64(&blk, 0xB0)?;

        let sfq_ip_oid = rd_u64(&blk, 0xD0)?;
        let sfq_ip_node_limit = rd_u16(&blk, 0xE0)?;
        let sfq_main_oid = rd_u64(&blk, 0xF8)?;
        let sfq_main_node_limit = rd_u16(&blk, 0x108)?;

        let ip_bm_free_head = rd_u16(&blk, 0x140)?;
        let ip_bm_free_tail = rd_u16(&blk, 0x142)?;
        let ip_bitmap_offset = rd_u32(&blk, 0x148)? as usize;
        let ip_bm_free_next_offset = rd_u32(&blk, 0x14C)? as usize;

        let ip_bm_cur_slot = if ip_bitmap_offset + 2 <= blk.len() {
            rd_u16(&blk, ip_bitmap_offset)?
        } else {
            0
        };
        let mut ip_bm_free_next = Vec::with_capacity(ip_bm_block_count as usize);
        for i in 0..(ip_bm_block_count as usize) {
            let off = ip_bm_free_next_offset + i * 2;
            let val = if off + 2 <= blk.len() {
                rd_u16(&blk, off)?
            } else {
                SM_IP_BM_FREE_SENTINEL
            };
            ip_bm_free_next.push(val);
        }

        // Read current IP bitmap block (OBJ_NOHEADER raw 4 KiB bitmap)
        let ip_bitmap = if ip_bm_base != 0 && ip_bm_block_count > 0 {
            let slot_pbn = ip_bm_base + (ip_bm_cur_slot as u64);
            cache.read_block_owned(slot_pbn)?
        } else {
            vec![0u8; block_size as usize]
        };

        // Resolve CIB addresses (direct inline table when cab_count == 0, or via CAB blocks)
        let mut cib_addrs = Vec::with_capacity(main_cib_count);
        if main_cab_count == 0 {
            for i in 0..main_cib_count {
                let off = main_addr_offset + i * 8;
                cib_addrs.push(rd_u64(&blk, off)?);
            }
        } else {
            for cab_idx in 0..main_cab_count {
                let cab_pbn = rd_u64(&blk, main_addr_offset + cab_idx * 8)?;
                let cab_blk = cache.read_block_owned(cab_pbn)?;
                verify_obj_checksum(&cab_blk, cab_pbn)?;
                let cnt = rd_u32(&cab_blk, 0x24)? as usize;
                for j in 0..cnt {
                    cib_addrs.push(rd_u64(&cab_blk, 0x28 + j * 8)?);
                }
            }
        }

        // Parse each CIB into ChunkState list (bitmaps remain lazy = None)
        let mut chunks = Vec::new();
        for &cib_pbn in &cib_addrs {
            let cib_blk = cache.read_block_owned(cib_pbn)?;
            verify_obj_checksum(&cib_blk, cib_pbn)?;
            if (rd_u32(&cib_blk, 0x18)? & OBJECT_TYPE_MASK) != OBJ_TYPE_SPACEMAN_CIB {
                return Err(ApfsError::BadContainerMagic);
            }
            let cnt = rd_u32(&cib_blk, 0x24)? as usize;
            for j in 0..cnt {
                let off = 0x28 + j * 32;
                chunks.push(ChunkState {
                    ci_xid: rd_u64(&cib_blk, off)?,
                    ci_addr: rd_u64(&cib_blk, off + 8)?,
                    ci_block_count: rd_u32(&cib_blk, off + 16)?,
                    ci_free_count: rd_u32(&cib_blk, off + 20)?,
                    ci_bitmap_addr: rd_u64(&cib_blk, off + 24)?,
                    bitmap: None,
                    dirty: false,
                });
            }
        }

        Ok(Self {
            sm_oid: ckpt.nxsb.spaceman_oid,
            block_size,
            blocks_per_chunk,
            chunks_per_cib,
            cibs_per_cab,
            main_block_count,
            main_free_count,
            sm_flags,
            ip_bm_tx_multiplier,
            ip_block_count,
            ip_bm_size_in_blocks,
            ip_bm_block_count,
            ip_bm_base,
            ip_base,
            sfq_ip_oid,
            sfq_main_oid,
            sfq_ip_node_limit,
            sfq_main_node_limit,
            ip_bm_cur_slot,
            ip_bm_free_head,
            ip_bm_free_tail,
            ip_bm_free_next,
            ip_bitmap,
            cib_addrs,
            chunks,
        })
    }

    /// Ensure chunk `c_idx`'s 4 KiB bitmap is loaded in memory.
    fn ensure_chunk_bitmap(
        &mut self,
        cache: &mut StreamingBlockCache,
        c_idx: usize,
    ) -> Result<(), ApfsError> {
        let ch = self.chunks.get_mut(c_idx).ok_or(ApfsError::InvalidImageSize)?;
        if ch.bitmap.is_some() {
            return Ok(());
        }
        let bm = if ch.ci_bitmap_addr != 0 {
            cache.read_block_owned(ch.ci_bitmap_addr)?
        } else {
            // Uninitialized all-free chunk
            vec![0u8; self.block_size as usize]
        };
        ch.bitmap = Some(bm);
        Ok(())
    }

    /// Allocate `count` contiguous free blocks from `SD_MAIN` via the Spaceman chunk bitmaps.
    pub fn alloc_main_contiguous(
        &mut self,
        cache: &mut StreamingBlockCache,
        count: u64,
    ) -> Result<u64, ApfsError> {
        if count == 0 || count > self.main_free_count {
            return Err(ApfsError::NoSpace);
        }
        let count_usize = count as usize;
        for c_idx in 0..self.chunks.len() {
            if (self.chunks[c_idx].ci_free_count as u64) < count {
                continue;
            }
            self.ensure_chunk_bitmap(cache, c_idx)?;
            let ch = &mut self.chunks[c_idx];
            let bm = ch.bitmap.as_mut().ok_or(ApfsError::NoSpace)?;
            let limit = ch.ci_block_count as usize;
            let mut run_start = 0usize;
            let mut run_len = 0usize;
            for bit in 0..limit {
                let used = (bm[bit / 8] & (1u8 << (bit % 8))) != 0;
                if !used {
                    if run_len == 0 {
                        run_start = bit;
                    }
                    run_len += 1;
                    if run_len == count_usize {
                        for b in run_start..run_start + count_usize {
                            bm[b / 8] |= 1u8 << (b % 8);
                        }
                        ch.ci_free_count = ch.ci_free_count.saturating_sub(count as u32);
                        ch.dirty = true;
                        let pbn = ch.ci_addr + (run_start as u64);
                        self.main_free_count = self.main_free_count.saturating_sub(count);
                        return Ok(pbn);
                    }
                } else {
                    run_len = 0;
                }
            }
        }
        Err(ApfsError::NoSpace)
    }

    /// Allocate a single free block from `SD_MAIN`.
    #[inline]
    pub fn alloc_main_block(&mut self, cache: &mut StreamingBlockCache) -> Result<u64, ApfsError> {
        self.alloc_main_contiguous(cache, 1)
    }

    /// Free `count` contiguous blocks starting at `pbn` in `SD_MAIN`.
    pub fn free_main_blocks(
        &mut self,
        cache: &mut StreamingBlockCache,
        pbn: u64,
        count: u64,
    ) -> Result<(), ApfsError> {
        let min_allocatable = self.ip_base + self.ip_block_count;
        for off in 0..count {
            let blk_pbn = pbn + off;
            if blk_pbn < min_allocatable || blk_pbn >= self.main_block_count {
                continue;
            }
            let c_idx = (blk_pbn / (self.blocks_per_chunk as u64)) as usize;
            if c_idx >= self.chunks.len() {
                continue;
            }
            self.ensure_chunk_bitmap(cache, c_idx)?;
            let ch = &mut self.chunks[c_idx];
            let bit = (blk_pbn - ch.ci_addr) as usize;
            if bit >= ch.ci_block_count as usize {
                continue;
            }
            let bm = ch.bitmap.as_mut().ok_or(ApfsError::InvalidImageSize)?;
            let mask = 1u8 << (bit % 8);
            if (bm[bit / 8] & mask) != 0 {
                bm[bit / 8] &= !mask;
                ch.ci_free_count = ch.ci_free_count.saturating_add(1);
                ch.dirty = true;
                self.main_free_count = self.main_free_count.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Allocate 1 free block inside the Spaceman Internal Pool (`ip_base .. +ip_block_count`).
    fn alloc_ip_block(&mut self) -> Result<u64, ApfsError> {
        let limit = self.ip_block_count as usize;
        for bit in 0..limit {
            let mask = 1u8 << (bit % 8);
            if (self.ip_bitmap[bit / 8] & mask) == 0 {
                self.ip_bitmap[bit / 8] |= mask;
                return Ok(self.ip_base + bit as u64);
            }
        }
        Err(ApfsError::NoSpace)
    }

    /// Free 1 block inside the Spaceman Internal Pool.
    fn free_ip_block(&mut self, pbn: u64) {
        if pbn < self.ip_base || pbn >= self.ip_base + self.ip_block_count {
            return;
        }
        let bit = (pbn - self.ip_base) as usize;
        self.ip_bitmap[bit / 8] &= !(1u8 << (bit % 8));
    }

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
            if (new_slot as usize) < self.ip_bm_free_next.len() {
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
        wr_u64(&mut blk, ip_xid_off, xid);
        wr_u16(&mut blk, ip_bm_off, self.ip_bm_cur_slot);
        for (i, &nxt) in self.ip_bm_free_next.iter().enumerate() {
            wr_u16(&mut blk, ip_free_next_off + i * 2, nxt);
        }
        for (i, &cib_pbn) in self.cib_addrs.iter().enumerate() {
            wr_u64(&mut blk, main_addr_off + i * 8, cib_pbn);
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

