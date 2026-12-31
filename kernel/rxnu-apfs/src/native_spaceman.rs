#![forbid(unsafe_code)]

//! Native Apple APFS Spaceman (`spaceman_phys_t`, CAB, CIB & Lazy Chunk Bitmap Allocator).

#[path = "native_spaceman_ckpt.rs"]
mod native_spaceman_ckpt;
pub(crate) use native_spaceman_ckpt::build_cib_block;

use alloc::vec;
use alloc::vec::Vec;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{rd_u16, rd_u32, rd_u64, verify_obj_checksum};
pub use crate::native_checkpoint::{
    is_native_apfs_block0, scan_latest_checkpoint, CheckpointMapping, CheckpointState, NxSuperblock,
};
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
        if blocks_per_chunk == 0 || chunks_per_cib == 0 {
            return Err(ApfsError::InvalidImageSize);
        }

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
        if self.blocks_per_chunk == 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let min_allocatable = self.ip_base.saturating_add(self.ip_block_count);
        for off in 0..count {
            let Some(blk_pbn) = pbn.checked_add(off) else { break };
            if blk_pbn < min_allocatable || blk_pbn >= self.main_block_count {
                continue;
            }
            let c_idx = (blk_pbn / (self.blocks_per_chunk as u64)) as usize;
            if c_idx >= self.chunks.len() {
                continue;
            }
            self.ensure_chunk_bitmap(cache, c_idx)?;
            let ch = &mut self.chunks[c_idx];
            let Some(bit_u64) = blk_pbn.checked_sub(ch.ci_addr) else {
                continue;
            };
            let bit = bit_u64 as usize;
            if bit >= ch.ci_block_count as usize {
                continue;
            }
            let bm = ch.bitmap.as_mut().ok_or(ApfsError::InvalidImageSize)?;
            if bit / 8 >= bm.len() {
                continue;
            }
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
    pub(super) fn alloc_ip_block(&mut self) -> Result<u64, ApfsError> {
        let limit = (self.ip_block_count as usize).min(self.ip_bitmap.len().saturating_mul(8));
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
    pub(super) fn free_ip_block(&mut self, pbn: u64) {
        if pbn < self.ip_base || pbn >= self.ip_base.saturating_add(self.ip_block_count) {
            return;
        }
        let bit = (pbn - self.ip_base) as usize;
        if bit / 8 < self.ip_bitmap.len() {
            self.ip_bitmap[bit / 8] &= !(1u8 << (bit % 8));
        }
    }
}
