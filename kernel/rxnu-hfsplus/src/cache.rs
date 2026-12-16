//! Stage M36 (`v6.1.0`), Stage M46 (`v8.1.0`), Wave 12, Wave 13 & Wave 15 — Bounded Zero-Copy Block,
//! B-Tree Node, Zero-Alloc `&str` Positive/Negative Dentry & Dual-Mode Path Caches, Directory `readdir`,
//! Full-File `decmpfs`, `128 MiB` `O(1)`-MRU + `O(log N)` True-LRU `64 KiB`-Chunk `DecmpfsChunkLruCache`,
//! and Bounded `DecmpfsScratchPool` Decompression Buffers.
//!
//! Eliminates `O(K^2)` UTF-16BE B-Tree traversals, per-lookup heap `String` allocations, `dyld`/`CFBundle`
//! `ENOENT` localization storms, and redundant software LZVN/zlib `com.apple.decmpfs` decompressions:
//! 1. `BlockLruCache`: `alloc_block -> Arc<[u8]>` (`16,384` blocks = `64 MiB`).
//! 2. `BTreeNodeLruCache`: `(fork_cnid, node_num) -> Arc<[u8]>` (`1,024` zero-copy B-Tree nodes).
//! 3. `DentryLruCache`: `parent_cnid -> seg -> Option<(String, HfsNodeInfo)>` (`32,768` entries, zero-alloc `&str` lookup).
//! 4. `PathLruCache`: separate `follow_leaf = false | true` positive (`16,384`) & negative `ENOENT` (`16,384`)
//!    tables with zero-alloc `&str` lookup and hit/miss telemetry.
//! 5. `DirLruCache`: `dir_cnid -> Arc<[HfsDirEntry]>` (`1,024` decoded directories).
//! 6. `DecmpfsLruCache`: `file_cnid -> Arc<[u8]>` (`<= 256 KiB` eager files).
//! 7. `DecmpfsChunkLruCache`: `(cnid, chunk_idx) -> Arc<[u8]>` (`O(1)` `mru_fast` slot + `128 MiB` true-LRU).
//! 8. `DecmpfsScratchPool`: bounded (`4`-slot) reusable `(comp, decomp)` `64 KiB` scratch buffers.

use crate::consts::{
    BLOCK_CACHE_CAPACITY, BTREE_NODE_CACHE_CAPACITY, DECMPFS_CACHE_MAX_BYTES,
    DECMPFS_CHUNK_CACHE_MAX_BYTES, DECMPFS_CHUNK_SIZE, DECMPFS_SCRATCH_POOL_CAPACITY,
    DENTRY_CACHE_CAPACITY, DIR_CACHE_CAPACITY, NEGATIVE_PATH_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::{HfsDirEntry, HfsNodeInfo};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) struct BlockLruCache {
    order: VecDeque<u32>,
    blocks: BTreeMap<u32, Arc<[u8]>>,
}

impl BlockLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            blocks: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, blk: u32) -> Option<Arc<[u8]>> {
        self.blocks.get(&blk).cloned()
    }

    pub(crate) fn insert(&mut self, blk: u32, data: Arc<[u8]>) {
        if self.blocks.contains_key(&blk) {
            return;
        }
        if self.order.len() >= BLOCK_CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.blocks.remove(&evict);
            }
        }
        self.order.push_back(blk);
        self.blocks.insert(blk, data);
    }
}

pub(crate) struct BTreeNodeLruCache {
    order: VecDeque<(u32, u32)>,
    nodes: BTreeMap<(u32, u32), Arc<[u8]>>,
}

impl BTreeNodeLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            nodes: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        self.nodes.get(&key).cloned()
    }

    pub(crate) fn insert(&mut self, key: (u32, u32), data: Arc<[u8]>) {
        if self.nodes.contains_key(&key) {
            return;
        }
        if self.order.len() >= BTREE_NODE_CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.nodes.remove(&evict);
            }
        }
        self.order.push_back(key);
        self.nodes.insert(key, data);
    }
}

pub(crate) struct DentryLruCache {
    order: VecDeque<(u32, String)>,
    entries: BTreeMap<u32, BTreeMap<String, Option<(String, HfsNodeInfo)>>>,
}

impl DentryLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, parent: u32, seg: &str) -> Option<Option<(String, HfsNodeInfo)>> {
        self.entries
            .get(&parent)
            .and_then(|children| children.get(seg))
            .cloned()
    }

    pub(crate) fn insert(
        &mut self,
        parent: u32,
        seg: String,
        val: Option<(String, HfsNodeInfo)>,
    ) {
        if self
            .entries
            .get(&parent)
            .map_or(false, |children| children.contains_key(seg.as_str()))
        {
            return;
        }
        if self.order.len() >= DENTRY_CACHE_CAPACITY {
            if let Some((ev_parent, ev_seg)) = self.order.pop_front() {
                let remove_parent = if let Some(children) = self.entries.get_mut(&ev_parent) {
                    children.remove(ev_seg.as_str());
                    children.is_empty()
                } else {
                    false
                };
                if remove_parent {
                    self.entries.remove(&ev_parent);
                }
            }
        }
        self.order.push_back((parent, seg.clone()));
        self.entries.entry(parent).or_default().insert(seg, val);
    }
}

pub(crate) struct PathLruCache {
    pos_order: VecDeque<(bool, String)>,
    pos_false: BTreeMap<String, (String, HfsNodeInfo)>,
    pos_true: BTreeMap<String, (String, HfsNodeInfo)>,
    neg_order: VecDeque<(bool, String)>,
    neg_false: BTreeSet<String>,
    neg_true: BTreeSet<String>,
    pub(crate) positive_hits: u64,
    pub(crate) negative_hits: u64,
    pub(crate) misses: u64,
}

impl PathLruCache {
    pub(crate) fn new() -> Self {
        Self {
            pos_order: VecDeque::new(),
            pos_false: BTreeMap::new(),
            pos_true: BTreeMap::new(),
            neg_order: VecDeque::new(),
            neg_false: BTreeSet::new(),
            neg_true: BTreeSet::new(),
            positive_hits: 0,
            negative_hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64, u64) {
        (
            self.pos_order.len(),
            self.neg_order.len(),
            self.positive_hits,
            self.negative_hits,
            self.misses,
        )
    }

    #[inline]
    pub(crate) fn get(
        &mut self,
        follow_leaf: bool,
        path: &str,
    ) -> Option<Option<(String, HfsNodeInfo)>> {
        let pos_map = if follow_leaf {
            &self.pos_true
        } else {
            &self.pos_false
        };
        if let Some(hit) = pos_map.get(path) {
            self.positive_hits += 1;
            return Some(Some(hit.clone()));
        }
        let neg_set = if follow_leaf {
            &self.neg_true
        } else {
            &self.neg_false
        };
        if neg_set.contains(path) {
            self.negative_hits += 1;
            return Some(None);
        }
        self.misses += 1;
        None
    }

    pub(crate) fn insert(
        &mut self,
        follow_leaf: bool,
        path: String,
        val: Option<(String, HfsNodeInfo)>,
    ) {
        match val {
            Some(hit) => {
                let already_pos = if follow_leaf {
                    self.pos_true.contains_key(path.as_str())
                } else {
                    self.pos_false.contains_key(path.as_str())
                };
                if already_pos {
                    return;
                }
                if self.pos_order.len() >= PATH_CACHE_CAPACITY {
                    if let Some((ev_follow, ev_path)) = self.pos_order.pop_front() {
                        if ev_follow {
                            self.pos_true.remove(ev_path.as_str());
                        } else {
                            self.pos_false.remove(ev_path.as_str());
                        }
                    }
                }
                self.pos_order.push_back((follow_leaf, path.clone()));
                if follow_leaf {
                    self.pos_true.insert(path, hit);
                } else {
                    self.pos_false.insert(path, hit);
                }
            }
            None => {
                let already_known = if follow_leaf {
                    self.neg_true.contains(path.as_str())
                        || self.pos_true.contains_key(path.as_str())
                } else {
                    self.neg_false.contains(path.as_str())
                        || self.pos_false.contains_key(path.as_str())
                };
                if already_known {
                    return;
                }
                if self.neg_order.len() >= NEGATIVE_PATH_CACHE_CAPACITY {
                    if let Some((ev_follow, ev_path)) = self.neg_order.pop_front() {
                        if ev_follow {
                            self.neg_true.remove(ev_path.as_str());
                        } else {
                            self.neg_false.remove(ev_path.as_str());
                        }
                    }
                }
                self.neg_order.push_back((follow_leaf, path.clone()));
                if follow_leaf {
                    self.neg_true.insert(path);
                } else {
                    self.neg_false.insert(path);
                }
            }
        }
    }
}

pub(crate) struct DirLruCache {
    order: VecDeque<u32>,
    dirs: BTreeMap<u32, Arc<[HfsDirEntry]>>,
}

impl DirLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            dirs: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.dirs.len()
    }

    #[inline]
    pub(crate) fn get(&self, dir_cnid: u32) -> Option<Arc<[HfsDirEntry]>> {
        self.dirs.get(&dir_cnid).cloned()
    }

    pub(crate) fn insert(&mut self, dir_cnid: u32, entries: Arc<[HfsDirEntry]>) {
        if self.dirs.contains_key(&dir_cnid) {
            return;
        }
        if self.order.len() >= DIR_CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.dirs.remove(&evict);
            }
        }
        self.order.push_back(dir_cnid);
        self.dirs.insert(dir_cnid, entries);
    }
}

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
    order: VecDeque<u32>,
    files: BTreeMap<u32, Arc<[u8]>>,
    total_bytes: usize,
    pub(crate) hits: u64,
    pub(crate) misses: u64,
}

impl DecmpfsLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            files: BTreeMap::new(),
            total_bytes: 0,
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64) {
        (self.files.len(), self.total_bytes, self.hits, self.misses)
    }

    #[inline]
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
        if sz > DECMPFS_CACHE_MAX_BYTES / 2 {
            return !self.files.is_empty();
        }
        while self.total_bytes.saturating_add(sz) > DECMPFS_CACHE_MAX_BYTES {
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
