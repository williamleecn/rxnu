#![forbid(unsafe_code)]

//! 64-Shard `ShardedFilePageCache` wrapper for `GLOBAL_FILE_PAGE_CACHE`.
//!
//! Splits the global file page cache into `64` independent `IrqRwLock<SharedFilePageCache>`
//! shards keyed by `(file_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ page_idx) as usize & 63`,
//! bounding per-shard Clock-LRU scans to `MAX_CLOCK_SCAN_PER_SHARD = 16_384` iterations under
//! `IF=0` while preserving 100% API compatibility with existing callers.

use super::{
    CachedClusterSlot, CachedPageEntry, PageCacheKey, SharedFilePageCache,
    effective_global_page_cache_limit, FAULT_READAHEAD_CLUSTER_PAGES,
};
use alloc::vec::Vec;
use core::ops::RangeBounds;
use rxnu_hal::mm::{PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard};

pub(in crate::vm) const NUM_PAGE_CACHE_SHARDS: usize = 64;
pub(in crate::vm) const MAX_CLOCK_SCAN_PER_SHARD: usize = 16_384;

#[inline]
pub(in crate::vm) fn page_cache_shard_index(file_id: u64, page_idx: u64) -> usize {
    (file_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ page_idx) as usize & (NUM_PAGE_CACHE_SHARDS - 1)
}

#[inline]
pub(in crate::vm) fn shard_index_for_key(key: &PageCacheKey) -> usize {
    page_cache_shard_index(key.0, key.1 / (PAGE_SIZE as u64))
}

#[inline]
pub(in crate::vm) fn per_shard_page_cache_limit() -> usize {
    (effective_global_page_cache_limit() / NUM_PAGE_CACHE_SHARDS).max(1)
}

pub(in crate::vm) struct ShardedEntriesView<'a> {
    guards: Vec<IrqRwReadGuard<'a, SharedFilePageCache>>,
}

impl<'a> Drop for ShardedEntriesView<'a> {
    fn drop(&mut self) {
        // Restore IRQ flags in strict LIFO order (reverse of lock acquisition `0..64`).
        while let Some(g) = self.guards.pop() {
            drop(g);
        }
    }
}

impl<'a> ShardedEntriesView<'a> {
    #[inline]
    pub(in crate::vm) fn get(&self, key: &PageCacheKey) -> Option<&CachedPageEntry> {
        let s = shard_index_for_key(key);
        self.guards[s].entries.get(key)
    }

    pub(in crate::vm) fn range<'b, R>(
        &'b self,
        bounds: R,
    ) -> impl Iterator<Item = (&'b PageCacheKey, &'b CachedPageEntry)> + 'b
    where
        R: RangeBounds<PageCacheKey> + Clone + 'b,
    {
        self.guards
            .iter()
            .flat_map(move |g| g.entries.range(bounds.clone()))
    }
}

pub(in crate::vm) struct ShardedPageCacheReadGuard<'a> {
    pub(in crate::vm) entries: ShardedEntriesView<'a>,
}

impl<'a> ShardedPageCacheReadGuard<'a> {
    #[inline]
    pub(in crate::vm) fn lookup_hw_slot_ro(&self, key: &PageCacheKey) -> Option<CachedClusterSlot> {
        self.entries.guards[shard_index_for_key(key)].lookup_hw_slot_ro(key)
    }

    #[inline]
    pub(in crate::vm) fn lookup_sim_slot_ro(&self, key: &PageCacheKey) -> Option<CachedClusterSlot> {
        self.entries.guards[shard_index_for_key(key)].lookup_sim_slot_ro(key)
    }
}

pub(in crate::vm) struct ShardedPageCacheWriteGuard<'a> {
    cache: &'a ShardedFilePageCache,
}

impl<'a> ShardedPageCacheWriteGuard<'a> {
    #[inline]
    pub(in crate::vm) fn lookup_hw_slot(
        &mut self,
        key: &PageCacheKey,
        pin: bool,
    ) -> Option<CachedClusterSlot> {
        self.cache.shard_for_key(key).write().lookup_hw_slot(key, pin)
    }

    #[inline]
    pub(in crate::vm) fn lookup_sim_slot(
        &mut self,
        key: &PageCacheKey,
        pin: bool,
    ) -> Option<CachedClusterSlot> {
        self.cache.shard_for_key(key).write().lookup_sim_slot(key, pin)
    }

    #[inline]
    pub(in crate::vm) fn insert_or_get_hw_slot(
        &mut self,
        key: PageCacheKey,
        frame: PhysFrame,
        pin: bool,
        is_eof: bool,
        is_immut: bool,
    ) -> CachedClusterSlot {
        self.cache
            .shard_for_key(&key)
            .write()
            .insert_or_get_hw_slot(key, frame, pin, is_eof, is_immut)
    }

    #[inline]
    pub(in crate::vm) fn insert_or_get_sim_slot(
        &mut self,
        key: PageCacheKey,
        new_bytes: &alloc::sync::Arc<[u8; PAGE_SIZE]>,
        pin: bool,
        is_eof: bool,
        is_immut: bool,
    ) -> CachedClusterSlot {
        self.cache
            .shard_for_key(&key)
            .write()
            .insert_or_get_sim_slot(key, new_bytes, pin, is_eof, is_immut)
    }

    pub(in crate::vm) fn insert_hw_cluster_batch(
        &mut self,
        is_immut: bool,
        items: Vec<(PageCacheKey, PhysFrame, bool, usize)>,
        slots: &mut [Option<CachedClusterSlot>; FAULT_READAHEAD_CLUSTER_PAGES],
    ) {
        if items.is_empty() {
            return;
        }
        // Pre-allocate shard buckets outside any write lock so each shard lock is held briefly.
        let mut buckets: Vec<(usize, Vec<(PageCacheKey, PhysFrame, bool, usize)>)> = Vec::new();
        for item in items {
            let s = shard_index_for_key(&item.0);
            if let Some((_, vec)) = buckets.iter_mut().find(|(idx, _)| *idx == s) {
                vec.push(item);
            } else {
                let mut vec = Vec::with_capacity(1);
                vec.push(item);
                buckets.push((s, vec));
            }
        }
        // Acquire at most one shard write lock at a time in canonical ascending shard order.
        buckets.sort_unstable_by_key(|(idx, _)| *idx);
        for (s, shard_items) in buckets {
            self.cache.shards[s]
                .write()
                .insert_hw_cluster_batch(is_immut, shard_items, slots);
        }
    }
}

pub(in crate::vm) struct ShardedFilePageCache {
    shards: [IrqRwLock<SharedFilePageCache>; NUM_PAGE_CACHE_SHARDS],
}

impl ShardedFilePageCache {
    pub(in crate::vm) const fn new() -> Self {
        Self {
            shards: [const { IrqRwLock::new(SharedFilePageCache::new()) }; NUM_PAGE_CACHE_SHARDS],
        }
    }

    #[inline]
    pub(in crate::vm) fn shard(&self, file_id: u64, file_page_offset: u64) -> &IrqRwLock<SharedFilePageCache> {
        &self.shards[page_cache_shard_index(file_id, file_page_offset / (PAGE_SIZE as u64))]
    }

    #[inline]
    pub(in crate::vm) fn shard_for_key(&self, key: &PageCacheKey) -> &IrqRwLock<SharedFilePageCache> {
        &self.shards[shard_index_for_key(key)]
    }

    #[inline]
    pub(in crate::vm) fn shards(&self) -> &[IrqRwLock<SharedFilePageCache>; NUM_PAGE_CACHE_SHARDS] {
        &self.shards
    }

    pub(in crate::vm) fn read(&self) -> ShardedPageCacheReadGuard<'_> {
        let mut guards = Vec::with_capacity(NUM_PAGE_CACHE_SHARDS);
        for shard in &self.shards {
            guards.push(shard.read());
        }
        ShardedPageCacheReadGuard {
            entries: ShardedEntriesView { guards },
        }
    }

    #[inline]
    pub(in crate::vm) fn write(&self) -> ShardedPageCacheWriteGuard<'_> {
        ShardedPageCacheWriteGuard { cache: self }
    }

    pub(in crate::vm) fn invalidate_file(&self, cache_id: u64) {
        if cache_id == 0 {
            return;
        }
        let mut keys: Vec<PageCacheKey> = Vec::new();
        for shard in &self.shards {
            keys.clear();
            let mut g = shard.write();
            keys.extend(
                g.entries
                    .range((cache_id, 0, 0)..=(cache_id, u64::MAX, u16::MAX))
                    .map(|(&k, _)| k),
            );
            if keys.is_empty() {
                continue;
            }
            for k in &keys {
                g.entries.remove(k);
            }
            g.clock_ring.retain(|&(cid, _, _)| cid != cache_id);
            if g.clock_hand >= g.clock_ring.len() {
                g.clock_hand = 0;
            }
        }
    }

    pub(in crate::vm) fn reclaim_idle(&self, max_reclaim: usize) -> usize {
        if max_reclaim == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        for shard in &self.shards {
            if reclaimed >= max_reclaim {
                break;
            }
            let mut g = shard.write();
            while reclaimed < max_reclaim {
                if !g.evict_one_clock_lru(true) {
                    break;
                }
                reclaimed += 1;
            }
        }
        reclaimed
    }

    pub(in crate::vm) fn trim_to(&self, target_max: usize) -> usize {
        let base = target_max / NUM_PAGE_CACHE_SHARDS;
        let rem = target_max % NUM_PAGE_CACHE_SHARDS;
        let mut evicted = 0usize;
        for (idx, shard) in self.shards.iter().enumerate() {
            let shard_target = base + usize::from(idx < rem);
            let mut g = shard.write();
            while g.entries.len() > shard_target {
                if !g.evict_one_clock_lru(true) && !g.evict_one_clock_lru(false) {
                    break;
                }
                evicted += 1;
            }
        }
        evicted
    }
}
