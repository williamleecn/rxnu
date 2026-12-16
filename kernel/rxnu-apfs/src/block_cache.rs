//! Bounded LRU Streaming Block Cache over `rxnu_storage::BlockDevice`.
//!
//! Guarantees zero full-disk RAM preload: only recently accessed 4 KiB APFS
//! blocks (typically 256–512 blocks = 1–2 MiB) stay resident in memory.
//! Works in `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_storage::BlockDevice;

use crate::consts::{APFS_BLOCK_SIZE, DEFAULT_BLOCK_CACHE_CAPACITY, SECTORS_PER_APFS_BLOCK};
use crate::ApfsError;

/// Bounded LRU cache of 4 KiB APFS blocks backed directly by a `BlockDevice`.
pub struct StreamingBlockCache {
    device: Arc<dyn BlockDevice>,
    partition_start_lba: u64,
    block_size: usize,
    capacity: usize,
    tick: u64,
    entries: BTreeMap<u64, (u64, Vec<u8>)>,
    hits: u64,
    misses: u64,
    writes: u64,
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
            tick: 0,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            writes: 0,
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

    /// Resize the bounded metadata block LRU cache capacity (clamped to `>= 16`).
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(16);
        while self.entries.len() > self.capacity {
            if let Some((&oldest_pbn, _)) = self.entries.iter().min_by_key(|(_, (ts, _))| *ts) {
                self.entries.remove(&oldest_pbn);
            } else {
                break;
            }
        }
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

    /// Evict least-recently-used entry if at capacity.
    fn evict_if_full(&mut self) {
        if self.entries.len() < self.capacity {
            return;
        }
        if let Some((&oldest_pbn, _)) = self.entries.iter().min_by_key(|(_, (ts, _))| *ts) {
            self.entries.remove(&oldest_pbn);
        }
    }

    /// Read a physical APFS block through the bounded LRU cache.
    pub fn read_block(&mut self, pbn: u64) -> Result<&[u8], ApfsError> {
        self.tick = self.tick.wrapping_add(1);
        let now = self.tick;
        if self.entries.contains_key(&pbn) {
            self.hits += 1;
            let entry = self.entries.get_mut(&pbn).ok_or(ApfsError::IoError)?;
            entry.0 = now;
            return Ok(entry.1.as_slice());
        }

        self.misses += 1;
        let lba = self.pbn_to_lba(pbn)?;
        let mut buf = vec![0u8; self.block_size];
        self.device
            .read_sectors(lba, &mut buf)
            .map_err(|_| ApfsError::IoError)?;
        self.evict_if_full();
        self.entries.insert(pbn, (now, buf));
        Ok(self.entries.get(&pbn).ok_or(ApfsError::IoError)?.1.as_slice())
    }

    /// Read a physical APFS block into a newly owned `Vec<u8>`.
    pub fn read_block_owned(&mut self, pbn: u64) -> Result<Vec<u8>, ApfsError> {
        Ok(self.read_block(pbn)?.to_vec())
    }

    /// Read a physical APFS block directly from the device without polluting the metadata cache
    /// (ideal for streaming large sequential file data reads).
    pub fn read_block_uncached(&self, pbn: u64, out: &mut [u8]) -> Result<(), ApfsError> {
        if out.len() != self.block_size {
            return Err(ApfsError::InvalidImageSize);
        }
        if let Some((_, cached)) = self.entries.get(&pbn) {
            out.copy_from_slice(cached);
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
                    if let Some((_, cached)) = self.entries.get(&pbn) {
                        let dst_off = byte_start + b * self.block_size;
                        out[dst_off..dst_off + self.block_size].copy_from_slice(cached);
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
        self.tick = self.tick.wrapping_add(1);
        let now = self.tick;
        if let Some(entry) = self.entries.get_mut(&pbn) {
            entry.0 = now;
            entry.1.copy_from_slice(data);
        } else {
            self.evict_if_full();
            self.entries.insert(pbn, (now, data.to_vec()));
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
        if let Some(entry) = self.entries.get_mut(&pbn) {
            self.tick = self.tick.wrapping_add(1);
            entry.0 = self.tick;
            entry.1.copy_from_slice(data);
        }
        Ok(())
    }

    /// Issue a storage flush barrier to guarantee prior writes reached stable media.
    pub fn flush(&self) -> Result<(), ApfsError> {
        self.device.flush().map_err(|_| ApfsError::IoError)
    }

    /// Invalidate a single block or clear the entire cache.
    pub fn invalidate(&mut self, pbn: u64) {
        self.entries.remove(&pbn);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}
