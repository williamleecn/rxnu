//! Bounded True-LRU Streaming Block Cache over `rxnu_storage::BlockDevice`.
//!
//! Guarantees zero full-disk RAM preload: only recently accessed 4 KiB APFS
//! metadata blocks stay resident in memory as reference-counted `Arc<[u8]>`
//! slices with verified-once Fletcher-64 tracking (`verified: bool`) and
//! `O(log N)` stamp-indexed LRU eviction (`lru: BTreeMap<u64, u64>`).
//! Works in `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_storage::BlockDevice;

use crate::consts::{APFS_BLOCK_SIZE, DEFAULT_BLOCK_CACHE_CAPACITY, SECTORS_PER_APFS_BLOCK};
use crate::ApfsError;

struct CachedBlock {
    stamp: u64,
    verified: bool,
    data: Arc<[u8]>,
}

/// Bounded `O(log N)` true-LRU cache of 4 KiB APFS blocks backed directly by a `BlockDevice`.
pub struct StreamingBlockCache {
    device: Arc<dyn BlockDevice>,
    partition_start_lba: u64,
    block_size: usize,
    capacity: usize,
    readahead_blocks: usize,
    tick: u64,
    entries: BTreeMap<u64, CachedBlock>,
    lru: BTreeMap<u64, u64>,
    hits: u64,
    misses: u64,
    writes: u64,
    readahead_prefetched: u64,
}

impl StreamingBlockCache {
    /// Create a new streaming cache starting at `partition_start_lba` (512B sectors).
    pub fn new(
        device: Arc<dyn BlockDevice>,
        partition_start_lba: u64,
        block_size: usize,
        capacity: usize,
    ) -> Self {
        Self {
            device,
            partition_start_lba,
            block_size: if block_size == 0 {
                APFS_BLOCK_SIZE
            } else {
                block_size
            },
            capacity: capacity.max(16),
            readahead_blocks: 1,
            tick: 0,
            entries: BTreeMap::new(),
            lru: BTreeMap::new(),
            hits: 0,
            misses: 0,
            writes: 0,
            readahead_prefetched: 0,
        }
    }

    /// Create with default bounded capacity (`DEFAULT_BLOCK_CACHE_CAPACITY` = 512 blocks = 2 MiB).
    pub fn with_default_capacity(device: Arc<dyn BlockDevice>, partition_start_lba: u64) -> Self {
        Self::new(
            device,
            partition_start_lba,
            APFS_BLOCK_SIZE,
            DEFAULT_BLOCK_CACHE_CAPACITY,
        )
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    #[inline]
    fn next_stamp(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Resize the bounded metadata block LRU cache capacity (clamped to `>= 16`).
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(16);
        while self.entries.len() > self.capacity {
            if let Some((&oldest_stamp, &oldest_pbn)) = self.lru.iter().next() {
                self.lru.remove(&oldest_stamp);
                self.entries.remove(&oldest_pbn);
            } else {
                break;
            }
        }
    }

    /// Configure contiguous metadata readahead depth on cold cache misses (`1` = disabled,
    /// `8` = `32 KiB` single-command prefetch; clamped to `1..=16`).
    #[inline]
    pub fn set_readahead_blocks(&mut self, blocks: usize) {
        self.readahead_blocks = blocks.clamp(1, 16);
    }

    #[inline]
    pub fn readahead_blocks(&self) -> usize {
        self.readahead_blocks
    }

    #[inline]
    pub fn readahead_prefetched_blocks(&self) -> u64 {
        self.readahead_prefetched
    }

    #[inline]
    pub fn partition_start_lba(&self) -> u64 {
        self.partition_start_lba
    }

    #[inline]
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.device
    }

    #[inline]
    pub fn cached_block_count(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn cache_hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn cache_misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub fn total_block_writes(&self) -> u64 {
        self.writes
    }

    /// Convert APFS physical block address (`pbn`) to 512-byte sector LBA.
    #[inline]
    fn pbn_to_lba(&self, pbn: u64) -> Result<u64, ApfsError> {
        let sectors_per_blk = (self.block_size / 512) as u64;
        let step = if sectors_per_blk == 0 {
            SECTORS_PER_APFS_BLOCK
        } else {
            sectors_per_blk
        };
        pbn.checked_mul(step)
            .and_then(|off| self.partition_start_lba.checked_add(off))
            .ok_or(ApfsError::InvalidImageSize)
    }

    /// Evict least-recently-used entry in `O(log N)` if at capacity.
    fn evict_if_full(&mut self) {
        while self.entries.len() >= self.capacity {
            if let Some((&oldest_stamp, &oldest_pbn)) = self.lru.iter().next() {
                self.lru.remove(&oldest_stamp);
                self.entries.remove(&oldest_pbn);
            } else {
                break;
            }
        }
    }

    /// Read a physical APFS block as a zero-clone `(Arc<[u8]>, already_verified)` pair.
    /// Avoids `4 KiB` heap copies and allows callers to skip repeated Fletcher-64 verification
    /// once `mark_verified(pbn)` has recorded a valid checksum for the resident block.
    pub fn read_block_arc(&mut self, pbn: u64) -> Result<(Arc<[u8]>, bool), ApfsError> {
        if let Some(old_stamp) = self.entries.get(&pbn).map(|e| e.stamp) {
            let now = self.next_stamp();
            self.hits += 1;
            self.lru.remove(&old_stamp);
            self.lru.insert(now, pbn);
            let entry = self.entries.get_mut(&pbn).ok_or(ApfsError::IoError)?;
            entry.stamp = now;
            return Ok((Arc::clone(&entry.data), entry.verified));
        }

        self.misses += 1;
        let lba = self.pbn_to_lba(pbn)?;

        // Optional contiguous metadata readahead: fetch `2..=readahead_blocks` adjacent uncached
        // blocks in ONE storage command (`<= 64 KiB` scatter-gather DMA) and populate the LRU
        // without clobbering any already-resident (potentially Fletcher-64 verified) blocks.
        let ra_limit = self.readahead_blocks.min(self.capacity / 2);
        if ra_limit > 1 {
            let sectors_per_blk = ((self.block_size / 512) as u64).max(1);
            let total_sectors = self.device.total_sectors();
            let max_by_dev = if total_sectors > lba {
                ((total_sectors - lba) / sectors_per_blk) as usize
            } else {
                1
            };
            let max_want = ra_limit.min(max_by_dev);
            let mut want = 1usize;
            while want < max_want {
                let next_pbn = match pbn.checked_add(want as u64) {
                    Some(v) => v,
                    None => break,
                };
                if self.entries.contains_key(&next_pbn) {
                    break;
                }
                want += 1;
            }
            if want > 1 {
                let bs = self.block_size;
                let mut batch = vec![0u8; want * bs];
                if self.device.read_sectors(lba, &mut batch).is_ok() {
                    // Insert speculative tail blocks first with older stamps so the requested
                    // block `pbn` receives the freshest LRU stamp and can never be evicted by
                    // its own readahead window.
                    for k in 1..want {
                        let tail_pbn = pbn + k as u64;
                        let off = k * bs;
                        let tail_arc: Arc<[u8]> = Arc::from(&batch[off..off + bs]);
                        self.evict_if_full();
                        let tail_stamp = self.next_stamp();
                        self.lru.insert(tail_stamp, tail_pbn);
                        self.entries.insert(
                            tail_pbn,
                            CachedBlock {
                                stamp: tail_stamp,
                                verified: false,
                                data: tail_arc,
                            },
                        );
                    }
                    self.readahead_prefetched += (want - 1) as u64;

                    let req_arc: Arc<[u8]> = Arc::from(&batch[0..bs]);
                    self.evict_if_full();
                    let req_stamp = self.next_stamp();
                    self.lru.insert(req_stamp, pbn);
                    self.entries.insert(
                        pbn,
                        CachedBlock {
                            stamp: req_stamp,
                            verified: false,
                            data: Arc::clone(&req_arc),
                        },
                    );
                    return Ok((req_arc, false));
                }
            }
        }

        let mut buf = vec![0u8; self.block_size];
        self.device
            .read_sectors(lba, &mut buf)
            .map_err(|_| ApfsError::IoError)?;
        self.evict_if_full();
        let now = self.next_stamp();
        let arc_data: Arc<[u8]> = Arc::from(buf);
        self.lru.insert(now, pbn);
        self.entries.insert(
            pbn,
            CachedBlock {
                stamp: now,
                verified: false,
                data: Arc::clone(&arc_data),
            },
        );
        Ok((arc_data, false))
    }

    /// Mark resident block `pbn` as Fletcher-64 checksum-verified in RAM.
    #[inline]
    pub fn mark_verified(&mut self, pbn: u64) {
        if let Some(entry) = self.entries.get_mut(&pbn) {
            entry.verified = true;
        }
    }

    /// Read a physical APFS block through the bounded LRU cache.
    pub fn read_block(&mut self, pbn: u64) -> Result<&[u8], ApfsError> {
        let _ = self.read_block_arc(pbn)?;
        Ok(&self.entries.get(&pbn).ok_or(ApfsError::IoError)?.data)
    }

    /// Read a physical APFS block into a newly owned `Vec<u8>`.
    pub fn read_block_owned(&mut self, pbn: u64) -> Result<Vec<u8>, ApfsError> {
        let (arc, _) = self.read_block_arc(pbn)?;
        Ok(arc.to_vec())
    }

    /// Read a physical APFS block directly from the device without polluting the metadata cache
    /// (ideal for streaming large sequential file data reads).
    pub fn read_block_uncached(&self, pbn: u64, out: &mut [u8]) -> Result<(), ApfsError> {
        if out.len() != self.block_size {
            return Err(ApfsError::InvalidImageSize);
        }
        if let Some(cached) = self.entries.get(&pbn) {
            out.copy_from_slice(&cached.data);
            return Ok(());
        }
        let lba = self.pbn_to_lba(pbn)?;
        self.device
            .read_sectors(lba, out)
            .map_err(|_| ApfsError::IoError)
    }

    /// Batch-read `n` contiguous full APFS blocks (`out.len() == n * block_size`) directly from
    /// the device in `<= 64 KiB` DMA chunks, overlaying any dirty/cached blocks for coherency.
    pub fn read_blocks_uncached(&self, start_pbn: u64, out: &mut [u8]) -> Result<(), ApfsError> {
        if out.is_empty() {
            return Ok(());
        }
        if self.block_size == 0 || (out.len() % self.block_size) != 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let total_blocks = out.len() / self.block_size;
        const MAX_BATCH_BLOCKS: usize = 16; // 64 KiB (128 sectors) per AHCI DMA request
        let mut done = 0usize;
        while done < total_blocks {
            let take = (total_blocks - done).min(MAX_BATCH_BLOCKS);
            let cur_pbn = start_pbn
                .checked_add(done as u64)
                .ok_or(ApfsError::InvalidImageSize)?;
            let lba = self.pbn_to_lba(cur_pbn)?;
            let byte_start = done * self.block_size;
            let byte_end = byte_start + take * self.block_size;
            self.device
                .read_sectors(lba, &mut out[byte_start..byte_end])
                .map_err(|_| ApfsError::IoError)?;
            if !self.entries.is_empty() {
                for b in 0..take {
                    let pbn = cur_pbn + b as u64;
                    if let Some(cached) = self.entries.get(&pbn) {
                        let dst_off = byte_start + b * self.block_size;
                        out[dst_off..dst_off + self.block_size].copy_from_slice(&cached.data);
                    }
                }
            }
            done += take;
        }
        Ok(())
    }

    /// Write a single physical APFS block synchronously to the backing device and update cache.
    pub fn write_block(&mut self, pbn: u64, data: &[u8]) -> Result<(), ApfsError> {
        if data.len() != self.block_size {
            return Err(ApfsError::InvalidImageSize);
        }
        let lba = self.pbn_to_lba(pbn)?;
        self.device
            .write_sectors(lba, data)
            .map_err(|_| ApfsError::IoError)?;
        self.writes += 1;
        let now = self.next_stamp();
        let arc_data: Arc<[u8]> = Arc::from(data);
        if let Some(old_stamp) = self.entries.get(&pbn).map(|e| e.stamp) {
            self.lru.remove(&old_stamp);
            self.lru.insert(now, pbn);
            if let Some(entry) = self.entries.get_mut(&pbn) {
                entry.stamp = now;
                entry.verified = false;
                entry.data = arc_data;
            }
        } else {
            self.evict_if_full();
            self.lru.insert(now, pbn);
            self.entries.insert(
                pbn,
                CachedBlock {
                    stamp: now,
                    verified: false,
                    data: arc_data,
                },
            );
        }
        Ok(())
    }

    /// Write a data block directly to the device without inserting it into the metadata LRU cache
    /// (if already cached, updates the cached copy for coherency).
    pub fn write_block_uncached(&mut self, pbn: u64, data: &[u8]) -> Result<(), ApfsError> {
        if data.len() != self.block_size {
            return Err(ApfsError::InvalidImageSize);
        }
        let lba = self.pbn_to_lba(pbn)?;
        self.device
            .write_sectors(lba, data)
            .map_err(|_| ApfsError::IoError)?;
        self.writes += 1;
        if let Some(old_stamp) = self.entries.get(&pbn).map(|e| e.stamp) {
            let now = self.next_stamp();
            self.lru.remove(&old_stamp);
            self.lru.insert(now, pbn);
            if let Some(entry) = self.entries.get_mut(&pbn) {
                entry.stamp = now;
                entry.verified = false;
                entry.data = Arc::from(data);
            }
        }
        Ok(())
    }

    /// Issue a storage flush barrier to guarantee prior writes reached stable media.
    pub fn flush(&self) -> Result<(), ApfsError> {
        self.device.flush().map_err(|_| ApfsError::IoError)
    }

    /// Invalidate a single block or clear the entire cache.
    pub fn invalidate(&mut self, pbn: u64) {
        if let Some(removed) = self.entries.remove(&pbn) {
            self.lru.remove(&removed.stamp);
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
    }
}
