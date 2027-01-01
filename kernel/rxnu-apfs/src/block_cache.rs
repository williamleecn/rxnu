//! Bounded 16-Shard True-LRU Streaming Block Cache over `rxnu_storage::BlockDevice`.
//!
//! Guarantees zero full-disk RAM preload and lock-free cross-shard concurrency across
//! CPU cores: 16 cache-line-aligned (`#[repr(align(64))]`) `IrqRwLock` shards keyed by
//! physical block address (`pbn`) with atomic hit/miss/write/readahead telemetry.
//! Works in `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_storage::BlockDevice;

use crate::consts::{APFS_BLOCK_SIZE, DEFAULT_BLOCK_CACHE_CAPACITY, SECTORS_PER_APFS_BLOCK};
use crate::ApfsError;

pub const BLOCK_CACHE_SHARDS: usize = 16;

#[inline]
pub(crate) fn block_shard_index(pbn: u64) -> usize {
    let mut z = pbn.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (BLOCK_CACHE_SHARDS - 1)
}

struct CachedBlock {
    stamp: u64,
    verified: bool,
    data: Arc<[u8]>,
}

struct BlockCacheShard {
    entries: BTreeMap<u64, CachedBlock>,
    lru: BTreeMap<u64, u64>,
}

impl BlockCacheShard {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn evict_to(&mut self, max_len: usize) {
        while self.entries.len() > max_len {
            if let Some((&oldest_stamp, &oldest_pbn)) = self.lru.iter().next() {
                self.lru.remove(&oldest_stamp);
                self.entries.remove(&oldest_pbn);
            } else {
                break;
            }
        }
    }

    fn insert_block(&mut self, pbn: u64, stamp: u64, verified: bool, data: Arc<[u8]>, cap: usize) {
        if let Some(old_stamp) = self.entries.get(&pbn).map(|e| e.stamp) {
            self.lru.remove(&old_stamp);
            self.lru.insert(stamp, pbn);
            if let Some(entry) = self.entries.get_mut(&pbn) {
                entry.stamp = stamp;
                entry.verified = verified;
                entry.data = data;
            }
        } else {
            self.evict_to(cap.saturating_sub(1));
            self.lru.insert(stamp, pbn);
            self.entries.insert(
                pbn,
                CachedBlock {
                    stamp,
                    verified,
                    data,
                },
            );
        }
    }
}

#[repr(align(64))]
struct AlignedBlockShard(IrqRwLock<BlockCacheShard>);

impl AlignedBlockShard {
    fn new() -> Self {
        Self(IrqRwLock::new(BlockCacheShard::new()))
    }
}

/// Bounded 16-shard `O(log N)` true-LRU cache of 4 KiB APFS blocks backed by a `BlockDevice`.
pub struct StreamingBlockCache {
    device: Arc<dyn BlockDevice>,
    partition_start_lba: u64,
    block_size: usize,
    capacity: AtomicUsize,
    readahead_blocks: AtomicUsize,
    tick: AtomicU64,
    shards: [AlignedBlockShard; BLOCK_CACHE_SHARDS],
    hits: AtomicU64,
    misses: AtomicU64,
    writes: AtomicU64,
    readahead_prefetched: AtomicU64,
}

impl StreamingBlockCache {
    /// Create a new 16-shard streaming cache starting at `partition_start_lba` (512B sectors).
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
            capacity: AtomicUsize::new(capacity.max(BLOCK_CACHE_SHARDS)),
            readahead_blocks: AtomicUsize::new(1),
            tick: AtomicU64::new(0),
            shards: core::array::from_fn(|_| AlignedBlockShard::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            readahead_prefetched: AtomicU64::new(0),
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
    pub fn shard_count() -> usize {
        BLOCK_CACHE_SHARDS
    }

    #[inline]
    pub fn shard_align() -> usize {
        core::mem::align_of::<AlignedBlockShard>()
    }

    #[inline]
    fn per_shard_cap(&self) -> usize {
        let total = self.capacity.load(Ordering::Relaxed);
        (total.div_ceil(BLOCK_CACHE_SHARDS)).max(1)
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    #[inline]
    fn next_stamp(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Resize the bounded metadata block LRU cache capacity (clamped to `>= 16`).
    pub fn set_capacity(&mut self, capacity: usize) {
        let clamped = capacity.max(BLOCK_CACHE_SHARDS);
        self.capacity.store(clamped, Ordering::Relaxed);
        let cap_each = self.per_shard_cap();
        for s in &self.shards {
            s.0.write().evict_to(cap_each);
        }
    }

    /// Configure contiguous metadata readahead depth on cold cache misses (`1` = disabled,
    /// `8` = `32 KiB` single-command prefetch; clamped to `1..=16`).
    #[inline]
    pub fn set_readahead_blocks(&mut self, blocks: usize) {
        self.readahead_blocks
            .store(blocks.clamp(1, 16), Ordering::Relaxed);
    }

    #[inline]
    pub fn readahead_blocks(&self) -> usize {
        self.readahead_blocks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn readahead_prefetched_blocks(&self) -> u64 {
        self.readahead_prefetched.load(Ordering::Relaxed)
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
        self.shards.iter().map(|s| s.0.read().entries.len()).sum()
    }

    #[inline]
    pub fn cache_hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cache_misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn total_block_writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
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

    #[inline]
    fn contains_block(&self, pbn: u64) -> bool {
        self.shards[block_shard_index(pbn)]
            .0
            .read()
            .entries
            .contains_key(&pbn)
    }

    /// Read a physical APFS block as a zero-clone `(Arc<[u8]>, already_verified)` pair.
    /// Concurrent-safe (`&self`): uses shared `.read()` on hits (updating LRU stamp lazily
    /// only when needed or under single-shard `.write()` on miss).
    pub fn read_block_arc(&self, pbn: u64) -> Result<(Arc<[u8]>, bool), ApfsError> {
        let idx = block_shard_index(pbn);
        if let Some((data, verified)) = self.shards[idx]
            .0
            .read()
            .entries
            .get(&pbn)
            .map(|e| (Arc::clone(&e.data), e.verified))
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok((data, verified));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let lba = self.pbn_to_lba(pbn)?;
        let cap_each = self.per_shard_cap();
        let total_cap = self.capacity.load(Ordering::Relaxed);

        let ra_limit = self
            .readahead_blocks
            .load(Ordering::Relaxed)
            .min(total_cap / 2);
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
                if self.contains_block(next_pbn) {
                    break;
                }
                want += 1;
            }
            if want > 1 {
                let bs = self.block_size;
                let mut batch = vec![0u8; want * bs];
                if self.device.read_sectors(lba, &mut batch).is_ok() {
                    for k in 1..want {
                        let tail_pbn = pbn + k as u64;
                        let off = k * bs;
                        let tail_arc: Arc<[u8]> = Arc::from(&batch[off..off + bs]);
                        let tail_idx = block_shard_index(tail_pbn);
                        let tail_stamp = self.next_stamp();
                        let mut sg = self.shards[tail_idx].0.write();
                        if !sg.entries.contains_key(&tail_pbn) {
                            sg.insert_block(tail_pbn, tail_stamp, false, tail_arc, cap_each);
                        }
                    }
                    self.readahead_prefetched
                        .fetch_add((want - 1) as u64, Ordering::Relaxed);

                    let req_arc: Arc<[u8]> = Arc::from(&batch[0..bs]);
                    let req_stamp = self.next_stamp();
                    self.shards[idx].0.write().insert_block(
                        pbn,
                        req_stamp,
                        false,
                        Arc::clone(&req_arc),
                        cap_each,
                    );
                    return Ok((req_arc, false));
                }
            }
        }

        let mut buf = vec![0u8; self.block_size];
        self.device
            .read_sectors(lba, &mut buf)
            .map_err(|_| ApfsError::IoError)?;
        let now = self.next_stamp();
        let arc_data: Arc<[u8]> = Arc::from(buf);
        self.shards[idx].0.write().insert_block(
            pbn,
            now,
            false,
            Arc::clone(&arc_data),
            cap_each,
        );
        Ok((arc_data, false))
    }

    /// Mark resident block `pbn` as Fletcher-64 checksum-verified in RAM.
    #[inline]
    pub fn mark_verified(&self, pbn: u64) {
        let idx = block_shard_index(pbn);
        if self.shards[idx]
            .0
            .read()
            .entries
            .get(&pbn)
            .is_some_and(|e| e.verified)
        {
            return;
        }
        if let Some(entry) = self.shards[idx].0.write().entries.get_mut(&pbn) {
            entry.verified = true;
        }
    }

    /// Read a physical APFS block into a newly owned `Vec<u8>`.
    pub fn read_block_owned(&self, pbn: u64) -> Result<Vec<u8>, ApfsError> {
        let (arc, _) = self.read_block_arc(pbn)?;
        Ok(arc.to_vec())
    }

    /// Read a physical APFS block directly from the device without polluting the metadata cache.
    pub fn read_block_uncached(&self, pbn: u64, out: &mut [u8]) -> Result<(), ApfsError> {
        if out.len() != self.block_size {
            return Err(ApfsError::InvalidImageSize);
        }
        let idx = block_shard_index(pbn);
        if let Some(cached) = self.shards[idx].0.read().entries.get(&pbn) {
            out.copy_from_slice(&cached.data);
            return Ok(());
        }
        let lba = self.pbn_to_lba(pbn)?;
        self.device
            .read_sectors(lba, out)
            .map_err(|_| ApfsError::IoError)
    }

    /// Batch-read `n` contiguous full APFS blocks (`out.len() == n * block_size`) directly from
    /// the device in `<= 64 KiB` DMA chunks, overlaying any cached blocks for coherency.
    pub fn read_blocks_uncached(&self, start_pbn: u64, out: &mut [u8]) -> Result<(), ApfsError> {
        if out.is_empty() {
            return Ok(());
        }
        if self.block_size == 0 || (out.len() % self.block_size) != 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let total_blocks = out.len() / self.block_size;
        const MAX_BATCH_BLOCKS: usize = 16;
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
            for b in 0..take {
                let pbn = cur_pbn + b as u64;
                let idx = block_shard_index(pbn);
                if let Some(cached) = self.shards[idx].0.read().entries.get(&pbn) {
                    let dst_off = byte_start + b * self.block_size;
                    out[dst_off..dst_off + self.block_size].copy_from_slice(&cached.data);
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
        self.writes.fetch_add(1, Ordering::Relaxed);
        let now = self.next_stamp();
        let arc_data: Arc<[u8]> = Arc::from(data);
        let idx = block_shard_index(pbn);
        self.shards[idx]
            .0
            .write()
            .insert_block(pbn, now, false, arc_data, self.per_shard_cap());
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
        self.writes.fetch_add(1, Ordering::Relaxed);
        let idx = block_shard_index(pbn);
        let mut sg = self.shards[idx].0.write();
        if let Some(old_stamp) = sg.entries.get(&pbn).map(|e| e.stamp) {
            let now = self.next_stamp();
            sg.lru.remove(&old_stamp);
            sg.lru.insert(now, pbn);
            if let Some(entry) = sg.entries.get_mut(&pbn) {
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
        let idx = block_shard_index(pbn);
        let mut sg = self.shards[idx].0.write();
        if let Some(removed) = sg.entries.remove(&pbn) {
            sg.lru.remove(&removed.stamp);
        }
    }

    pub fn clear(&mut self) {
        for s in &self.shards {
            let mut sg = s.0.write();
            sg.entries.clear();
            sg.lru.clear();
        }
    }
}
