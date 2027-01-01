#![forbid(unsafe_code)]

//! 16-Shard 64-Byte Cache-Line-Aligned `IrqRwLock` Volume Caches for `HfsPlusVolume`.
//!
//! Eliminates single-lock serialization across concurrent HFS+ `.dmg`/`.img` (`DiskImages2`)
//! readers by partitioning every metadata, block, directory, and `decmpfs` cache into
//! `HFSPLUS_CACHE_SHARDS` (16) `#[repr(align(64))]` `IrqRwLock` shards hashed with
//! SplitMix64 / FNV-1a, paired with `total_entries: AtomicUsize` zero-lock empty fast-paths.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::cache::{
    BlockLruCache, BTreeNodeLruCache, DecmpfsChunkLruCache, DecmpfsLruCache, DecmpfsScratchPool,
    DentryLruCache, DirLruCache, PathLruCache,
};
use crate::consts::{
    BLOCK_CACHE_CAPACITY, BTREE_NODE_CACHE_CAPACITY, DECMPFS_CACHE_MAX_BYTES, DECMPFS_CHUNK_SIZE,
    DECMPFS_RSRC_TABLE_CACHE_MAX_ENTRIES, DENTRY_CACHE_CAPACITY, DIR_CACHE_CAPACITY,
    NEGATIVE_PATH_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::xattr_decmpfs::DecmpfsCodec;
use crate::{HfsDirEntry, HfsNodeInfo};

/// Number of cache-line-aligned shards per `HfsPlusVolume` cache.
pub const HFSPLUS_CACHE_SHARDS: usize = 16;

/// SplitMix64 shard selector for 64-bit integer keys (`block_num`, `cnid`, etc.).
#[inline]
pub fn shard_idx_u64(key: u64) -> usize {
    let mut z = key.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (HFSPLUS_CACHE_SHARDS - 1)
}

/// SplitMix64 shard selector for paired 32-bit keys (`(cnid, node_num)`, `(cnid, chunk_idx)`).
#[inline]
pub fn shard_idx_pair_u32(a: u32, b: u32) -> usize {
    shard_idx_u64(((a as u64) << 32) | (b as u64))
}

/// FNV-1a 64-bit shard selector for string keys (`path`).
#[inline]
pub fn shard_idx_str(s: &str) -> usize {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    shard_idx_u64(h)
}

/// FNV-1a + SplitMix64 shard selector for `(parent_cnid, folded_name)`.
#[inline]
pub fn shard_idx_parent_name(parent_cnid: u32, name: &str) -> usize {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325 ^ (parent_cnid as u64);
    h = h.wrapping_mul(0x0100_0000_01B3);
    for &b in name.as_bytes() {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    shard_idx_u64(h)
}

#[repr(align(64))]
pub(crate) struct AlignedCacheShard<T>(pub(crate) IrqRwLock<T>);

impl<T> AlignedCacheShard<T> {
    #[inline]
    pub(crate) const fn new(inner: T) -> Self {
        Self(IrqRwLock::new(inner))
    }

    #[inline]
    pub(crate) fn addr(&self) -> usize {
        self as *const Self as usize
    }
}

#[repr(align(64))]
pub(crate) struct AlignedRwShard<T>(pub(crate) IrqRwLock<T>);

impl<T> AlignedRwShard<T> {
    #[inline]
    pub(crate) const fn new(inner: T) -> Self {
        Self(IrqRwLock::new(inner))
    }

    #[inline]
    pub(crate) fn addr(&self) -> usize {
        self as *const Self as usize
    }
}

#[inline]
fn track_len_delta(counter: &AtomicUsize, before: usize, after: usize) {
    if after > before {
        counter.fetch_add(after - before, Ordering::Release);
    } else if after < before {
        counter.fetch_sub(before - after, Ordering::Release);
    }
}

/// Runtime shard alignment and address snapshot for `HfsPlusVolume`'s 9 sharded caches.
#[derive(Debug, Clone, Copy)]
pub struct HfsPlusCacheShardLayout {
    pub align: usize,
    pub block_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub btree_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub dentry_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub path_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub dir_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub decmpfs_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub decmpfs_chunk_cache: [usize; HFSPLUS_CACHE_SHARDS],
    pub decmpfs_scratch: [usize; HFSPLUS_CACHE_SHARDS],
    pub decmpfs_rsrc_index: [usize; HFSPLUS_CACHE_SHARDS],
}

pub(crate) struct ShardedBlockCache {
    total_entries: AtomicUsize,
    shards: [AlignedCacheShard<BlockLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedBlockCache {
    pub(crate) fn new() -> Self {
        let per_shard = BLOCK_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(BlockLruCache::with_capacity(per_shard))
            }),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.total_entries.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(crate) fn get(&self, blk: u32) -> Option<Arc<[u8]>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[shard_idx_u64(blk as u64)].0.read().get(blk)
    }

    #[inline]
    pub(crate) fn insert(&self, blk: u32, data: Arc<[u8]>) {
        let mut g = self.shards[shard_idx_u64(blk as u64)].0.write();
        let before = g.len();
        g.insert(blk, data);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedBTreeNodeCache {
    total_entries: AtomicUsize,
    shards: [AlignedCacheShard<BTreeNodeLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedBTreeNodeCache {
    pub(crate) fn new() -> Self {
        let per_shard = BTREE_NODE_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(BTreeNodeLruCache::with_capacity(per_shard))
            }),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.total_entries.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(crate) fn get(&self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[shard_idx_pair_u32(key.0, key.1)].0.read().get(key)
    }

    #[inline]
    pub(crate) fn insert(&self, key: (u32, u32), data: Arc<[u8]>) {
        let mut g = self.shards[shard_idx_pair_u32(key.0, key.1)].0.write();
        let before = g.len();
        g.insert(key, data);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedDentryCache {
    total_entries: AtomicUsize,
    shards: [AlignedCacheShard<DentryLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDentryCache {
    pub(crate) fn new() -> Self {
        let per_shard = DENTRY_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(DentryLruCache::with_capacity(per_shard))
            }),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.total_entries.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(crate) fn get(&self, parent: u32, seg: &str) -> Option<Option<(String, HfsNodeInfo)>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[shard_idx_parent_name(parent, seg)]
            .0
            .read()
            .get(parent, seg)
    }

    #[inline]
    pub(crate) fn insert(&self, parent: u32, seg: String, val: Option<(String, HfsNodeInfo)>) {
        let idx = shard_idx_parent_name(parent, &seg);
        let mut g = self.shards[idx].0.write();
        let before = g.len();
        g.insert(parent, seg, val);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedPathCache {
    total_entries: AtomicUsize,
    empty_misses: AtomicU64,
    shards: [AlignedCacheShard<PathLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedPathCache {
    pub(crate) fn new() -> Self {
        let pos_cap = PATH_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        let neg_cap = NEGATIVE_PATH_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            empty_misses: AtomicU64::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(PathLruCache::with_capacity(pos_cap, neg_cap))
            }),
        }
    }

    #[inline]
    pub(crate) fn get(&self, follow_leaf: bool, path: &str) -> Option<Option<(String, HfsNodeInfo)>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            self.empty_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.shards[shard_idx_str(path)]
            .0
            .read()
            .get(follow_leaf, path)
    }

    #[inline]
    pub(crate) fn insert(&self, follow_leaf: bool, path: String, val: Option<(String, HfsNodeInfo)>) {
        let idx = shard_idx_str(&path);
        let mut g = self.shards[idx].0.write();
        let before = g.len();
        g.insert(follow_leaf, path, val);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn insert_negative_both(&self, path: &str, follow_leaf: bool, also_other: bool) {
        let idx = shard_idx_str(path);
        let mut g = self.shards[idx].0.write();
        let before = g.len();
        g.insert(follow_leaf, String::from(path), None);
        if also_other {
            g.insert(!follow_leaf, String::from(path), None);
        }
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64, u64) {
        let em = self.empty_misses.load(Ordering::Relaxed);
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return (0, 0, 0, 0, em);
        }
        let mut pos_len = 0usize;
        let mut neg_len = 0usize;
        let mut pos_hits = 0u64;
        let mut neg_hits = 0u64;
        let mut misses = em;
        for s in &self.shards {
            let (pl, nl, ph, nh, m) = s.0.read().stats();
            pos_len += pl;
            neg_len += nl;
            pos_hits += ph;
            neg_hits += nh;
            misses += m;
        }
        (pos_len, neg_len, pos_hits, neg_hits, misses)
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedDirCache {
    total_entries: AtomicUsize,
    shards: [AlignedCacheShard<DirLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDirCache {
    pub(crate) fn new() -> Self {
        let per_shard = DIR_CACHE_CAPACITY.div_ceil(HFSPLUS_CACHE_SHARDS).max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(DirLruCache::with_capacity(per_shard))
            }),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.total_entries.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn get(&self, dir_cnid: u32) -> Option<Arc<[HfsDirEntry]>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[shard_idx_u64(dir_cnid as u64)].0.read().get(dir_cnid)
    }

    #[inline]
    pub(crate) fn insert(&self, dir_cnid: u32, entries: Arc<[HfsDirEntry]>) {
        let mut g = self.shards[shard_idx_u64(dir_cnid as u64)].0.write();
        let before = g.len();
        g.insert(dir_cnid, entries);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedDecmpfsCache {
    total_entries: AtomicUsize,
    read_hits: AtomicU64,
    shards: [AlignedCacheShard<DecmpfsLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDecmpfsCache {
    pub(crate) fn new() -> Self {
        let per_shard_bytes = DECMPFS_CACHE_MAX_BYTES
            .div_ceil(HFSPLUS_CACHE_SHARDS)
            .max(4 * DECMPFS_CHUNK_SIZE);
        Self {
            total_entries: AtomicUsize::new(0),
            read_hits: AtomicU64::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(DecmpfsLruCache::with_max_bytes(per_shard_bytes))
            }),
        }
    }

    #[inline]
    pub(crate) fn get(&self, cnid: u32) -> Option<Arc<[u8]>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        let hit = self.shards[shard_idx_u64(cnid as u64)].0.read().peek(cnid);
        if hit.is_some() {
            self.read_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    #[inline]
    pub(crate) fn insert(&self, cnid: u32, data: Arc<[u8]>) -> bool {
        let mut g = self.shards[shard_idx_u64(cnid as u64)].0.write();
        let before = g.len();
        let ok = g.insert(cnid, data);
        track_len_delta(&self.total_entries, before, g.len());
        ok
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return (0, 0, 0, 0);
        }
        let mut files = 0usize;
        let mut bytes = 0usize;
        let mut hits = self.read_hits.load(Ordering::Relaxed);
        let mut misses = 0u64;
        for s in &self.shards {
            let (f, b, h, m) = s.0.read().stats();
            files += f;
            bytes += b;
            hits += h;
            misses += m;
        }
        (files, bytes, hits, misses)
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedDecmpfsChunkCache {
    total_entries: AtomicUsize,
    read_hits: AtomicU64,
    shards: [AlignedCacheShard<DecmpfsChunkLruCache>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDecmpfsChunkCache {
    pub(crate) fn new(total_max_bytes: usize) -> Self {
        let per_shard_bytes = total_max_bytes
            .div_ceil(HFSPLUS_CACHE_SHARDS)
            .max(4 * DECMPFS_CHUNK_SIZE);
        Self {
            total_entries: AtomicUsize::new(0),
            read_hits: AtomicU64::new(0),
            shards: core::array::from_fn(|_| {
                AlignedCacheShard::new(DecmpfsChunkLruCache::with_max_bytes(per_shard_bytes))
            }),
        }
    }

    #[inline]
    pub(crate) fn get(&self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        let hit = self.shards[shard_idx_pair_u32(key.0, key.1)].0.read().peek(key);
        if hit.is_some() {
            self.read_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    #[inline]
    pub(crate) fn insert(&self, key: (u32, u32), data: Arc<[u8]>) {
        let mut g = self.shards[shard_idx_pair_u32(key.0, key.1)].0.write();
        let before = g.len();
        g.insert(key, data);
        track_len_delta(&self.total_entries, before, g.len());
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return (0, 0, 0, 0);
        }
        let mut chunks = 0usize;
        let mut bytes = 0usize;
        let mut hits = self.read_hits.load(Ordering::Relaxed);
        let mut misses = 0u64;
        for s in &self.shards {
            let (c, b, h, m) = s.0.read().stats();
            chunks += c;
            bytes += b;
            hits += h;
            misses += m;
        }
        (chunks, bytes, hits, misses)
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

pub(crate) struct ShardedDecmpfsScratchPool {
    next: AtomicUsize,
    shards: [AlignedCacheShard<DecmpfsScratchPool>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDecmpfsScratchPool {
    pub(crate) fn new() -> Self {
        Self {
            next: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| AlignedCacheShard::new(DecmpfsScratchPool::new())),
        }
    }

    #[inline]
    pub(crate) fn take(&self) -> (usize, Vec<u8>, Vec<u8>) {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) & (HFSPLUS_CACHE_SHARDS - 1);
        let (comp, decomp) = self.shards[idx].0.write().take();
        (idx, comp, decomp)
    }

    #[inline]
    pub(crate) fn put(&self, idx: usize, comp: Vec<u8>, decomp: Vec<u8>) {
        let shard = idx & (HFSPLUS_CACHE_SHARDS - 1);
        self.shards[shard].0.write().put(comp, decomp);
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}

type RsrcTableEntry = (DecmpfsCodec, usize, Arc<[(u64, u32)]>);

pub(crate) struct ShardedDecmpfsRsrcIndex {
    total_entries: AtomicUsize,
    per_shard_cap: usize,
    shards: [AlignedRwShard<BTreeMap<u32, RsrcTableEntry>>; HFSPLUS_CACHE_SHARDS],
}

impl ShardedDecmpfsRsrcIndex {
    pub(crate) fn new() -> Self {
        let per_shard_cap = DECMPFS_RSRC_TABLE_CACHE_MAX_ENTRIES
            .div_ceil(HFSPLUS_CACHE_SHARDS)
            .max(4);
        Self {
            total_entries: AtomicUsize::new(0),
            per_shard_cap,
            shards: core::array::from_fn(|_| AlignedRwShard::new(BTreeMap::new())),
        }
    }

    #[inline]
    pub(crate) fn get(&self, cnid: u32) -> Option<RsrcTableEntry> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[shard_idx_u64(cnid as u64)]
            .0
            .read()
            .get(&cnid)
            .cloned()
    }

    #[inline]
    pub(crate) fn insert(
        &self,
        cnid: u32,
        codec: DecmpfsCodec,
        uncomp_sz: usize,
        chunks: Arc<[(u64, u32)]>,
    ) {
        let mut tables = self.shards[shard_idx_u64(cnid as u64)].0.write();
        let before = tables.len();
        if !tables.contains_key(&cnid) && tables.len() >= self.per_shard_cap {
            if let Some(&evict_cnid) = tables.keys().next() {
                tables.remove(&evict_cnid);
            }
        }
        tables.insert(cnid, (codec, uncomp_sz, chunks));
        track_len_delta(&self.total_entries, before, tables.len());
    }

    #[inline]
    pub(crate) fn shard_addrs(&self) -> [usize; HFSPLUS_CACHE_SHARDS] {
        core::array::from_fn(|i| self.shards[i].addr())
    }
}
