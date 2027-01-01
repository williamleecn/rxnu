#![forbid(unsafe_code)]

//! `DecmpfsChunkLruCache`, `DecmpfsScratchPool`, and `DecmpfsLruCache` for HFS+ `com.apple.decmpfs`.

use crate::consts::{
    DECMPFS_CACHE_MAX_BYTES, DECMPFS_CHUNK_CACHE_MAX_BYTES, DECMPFS_CHUNK_SIZE,
    DECMPFS_SCRATCH_POOL_CAPACITY,
};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Byte-budgeted (`128 MiB`) `decmpfs` `64 KiB`-chunk cache keyed by `(cnid, chunk_idx)` with an
/// `O(1)` `mru_fast` slot for consecutive `4 KiB` sub-chunk page-ins plus `O(log N)` true-LRU eviction.
pub struct DecmpfsChunkLruCache {
    mru_fast: Option<((u32, u32), Arc<[u8]>)>,
    chunks: BTreeMap<(u32, u32), (u64, Arc<[u8]>)>,
    lru_order: BTreeMap<u64, (u32, u32)>,
    next_stamp: u64,
    max_bytes: usize,
    total_bytes: usize,
    pub(crate) hits: u64,
    pub(crate) misses: u64,
}

impl Default for DecmpfsChunkLruCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DecmpfsChunkLruCache {
    pub fn new() -> Self {
        Self::with_max_bytes(DECMPFS_CHUNK_CACHE_MAX_BYTES)
    }

    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            mru_fast: None,
            chunks: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            next_stamp: 0,
            max_bytes,
            total_bytes: 0,
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[inline]
    pub fn peek(&self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        if let Some((fast_key, ref fast_arc)) = self.mru_fast {
            if fast_key == key {
                return Some(Arc::clone(fast_arc));
            }
        }
        self.chunks.get(&key).map(|(_, data)| Arc::clone(data))
    }

    #[inline]
    pub fn stats(&self) -> (usize, usize, u64, u64) {
        (self.chunks.len(), self.total_bytes, self.hits, self.misses)
    }

    pub fn clear(&mut self) {
        self.mru_fast = None;
        self.chunks.clear();
        self.lru_order.clear();
        self.total_bytes = 0;
    }

    #[inline]
    pub fn get(&mut self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        if let Some((fast_key, ref fast_arc)) = self.mru_fast {
            if fast_key == key {
                self.hits += 1;
                return Some(Arc::clone(fast_arc));
            }
        }
        if let Some((stamp_ref, data_ref)) = self.chunks.get_mut(&key) {
            self.hits += 1;
            let data = Arc::clone(data_ref);
            let old_stamp = *stamp_ref;
            self.next_stamp += 1;
            let fresh_stamp = self.next_stamp;
            self.lru_order.remove(&old_stamp);
            *stamp_ref = fresh_stamp;
            self.lru_order.insert(fresh_stamp, key);
            self.mru_fast = Some((key, Arc::clone(&data)));
            Some(data)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: (u32, u32), data: Arc<[u8]>) {
        if let Some((stamp_ref, data_ref)) = self.chunks.get_mut(&key) {
            let old_stamp = *stamp_ref;
            self.next_stamp += 1;
            let fresh_stamp = self.next_stamp;
            self.lru_order.remove(&old_stamp);
            *stamp_ref = fresh_stamp;
            self.lru_order.insert(fresh_stamp, key);
            self.mru_fast = Some((key, Arc::clone(data_ref)));
            return;
        }
        self.misses += 1;
        let sz = data.len();
        if sz > self.max_bytes {
            return;
        }
        while self.total_bytes.saturating_add(sz) > self.max_bytes {
            let Some((&oldest_stamp, &evict_key)) = self.lru_order.iter().next() else {
                self.total_bytes = 0;
                self.mru_fast = None;
                break;
            };
            self.lru_order.remove(&oldest_stamp);
            if self
                .mru_fast
                .as_ref()
                .map_or(false, |(k, _)| *k == evict_key)
            {
                self.mru_fast = None;
            }
            if let Some((_, old)) = self.chunks.remove(&evict_key) {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            }
        }
        self.next_stamp += 1;
        let stamp = self.next_stamp;
        self.total_bytes = self.total_bytes.saturating_add(sz);
        self.lru_order.insert(stamp, key);
        self.mru_fast = Some((key, Arc::clone(&data)));
        self.chunks.insert(key, (stamp, data));
    }
}

/// Bounded (`DECMPFS_SCRATCH_POOL_CAPACITY = 4`) pool of `(compressed, decompressed)` `64 KiB`
/// scratch buffers eliminating per-chunk `128 KiB` heap allocation churn during lazy page-ins.
pub struct DecmpfsScratchPool {
    pool: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Default for DecmpfsScratchPool {
    fn default() -> Self {
        Self::new()
    }
}

impl DecmpfsScratchPool {
    pub fn new() -> Self {
        Self {
            pool: Vec::with_capacity(DECMPFS_SCRATCH_POOL_CAPACITY),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.pool.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pool.is_empty()
    }

    pub fn take(&mut self) -> (Vec<u8>, Vec<u8>) {
        if let Some((mut comp, mut decomp)) = self.pool.pop() {
            comp.clear();
            decomp.clear();
            if comp.capacity() < DECMPFS_CHUNK_SIZE + 64 {
                comp.reserve(DECMPFS_CHUNK_SIZE + 64);
            }
            if decomp.capacity() < DECMPFS_CHUNK_SIZE {
                decomp.reserve(DECMPFS_CHUNK_SIZE);
            }
            (comp, decomp)
        } else {
            (
                Vec::with_capacity(DECMPFS_CHUNK_SIZE + 64),
                Vec::with_capacity(DECMPFS_CHUNK_SIZE),
            )
        }
    }

    pub fn put(&mut self, mut comp: Vec<u8>, mut decomp: Vec<u8>) {
        if self.pool.len() < DECMPFS_SCRATCH_POOL_CAPACITY {
            comp.clear();
            decomp.clear();
            self.pool.push((comp, decomp));
        }
    }
}

pub(crate) struct DecmpfsLruCache {
    max_bytes: usize,
    order: VecDeque<u32>,
    files: BTreeMap<u32, Arc<[u8]>>,
    total_bytes: usize,
    pub(crate) hits: u64,
    pub(crate) misses: u64,
}

impl DecmpfsLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_max_bytes(DECMPFS_CACHE_MAX_BYTES)
    }

    pub(crate) fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(DECMPFS_CHUNK_SIZE),
            order: VecDeque::new(),
            files: BTreeMap::new(),
            total_bytes: 0,
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.files.len()
    }

    #[inline]
    pub(crate) fn peek(&self, cnid: u32) -> Option<Arc<[u8]>> {
        self.files.get(&cnid).cloned()
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        (self.files.len(), self.total_bytes, self.hits, self.misses)
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn get(&mut self, cnid: u32) -> Option<Arc<[u8]>> {
        if let Some(b) = self.files.get(&cnid).cloned() {
            self.hits += 1;
            if self.order.back().copied() != Some(cnid) {
                if let Some(pos) = self.order.iter().position(|&x| x == cnid) {
                    self.order.remove(pos);
                    self.order.push_back(cnid);
                }
            }
            Some(b)
        } else {
            None
        }
    }

    pub(crate) fn insert(&mut self, cnid: u32, data: Arc<[u8]>) -> bool {
        if self.files.contains_key(&cnid) {
            return true;
        }
        self.misses += 1;
        let sz = data.len();
        if sz > self.max_bytes / 2 {
            return !self.files.is_empty();
        }
        while self.total_bytes.saturating_add(sz) > self.max_bytes {
            let Some(evict) = self.order.pop_front() else {
                self.total_bytes = 0;
                break;
            };
            if let Some(old) = self.files.remove(&evict) {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(sz);
        self.order.push_back(cnid);
        self.files.insert(cnid, data);
        true
    }
}
