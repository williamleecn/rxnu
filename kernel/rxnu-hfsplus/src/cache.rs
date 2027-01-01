#![forbid(unsafe_code)]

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


#[path = "cache_decmpfs_p63.rs"]
mod cache_decmpfs_p63;
#[path = "cache_sharded.rs"]
mod cache_sharded;
pub use self::cache_decmpfs_p63::{DecmpfsChunkLruCache, DecmpfsScratchPool};
pub(crate) use self::cache_decmpfs_p63::DecmpfsLruCache;
pub use self::cache_sharded::{
    shard_idx_pair_u32, shard_idx_parent_name, shard_idx_str, shard_idx_u64,
    HfsPlusCacheShardLayout, HFSPLUS_CACHE_SHARDS,
};
pub(crate) use self::cache_sharded::{
    AlignedCacheShard, ShardedBTreeNodeCache, ShardedBlockCache, ShardedDecmpfsCache,
    ShardedDecmpfsChunkCache, ShardedDecmpfsRsrcIndex, ShardedDecmpfsScratchPool,
    ShardedDentryCache, ShardedDirCache, ShardedPathCache,
};

use crate::consts::{
    BLOCK_CACHE_CAPACITY, BTREE_NODE_CACHE_CAPACITY, DENTRY_CACHE_CAPACITY, DIR_CACHE_CAPACITY,
    NEGATIVE_PATH_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::{HfsDirEntry, HfsNodeInfo};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct BlockLruCache {
    cap: usize,
    order: VecDeque<u32>,
    blocks: BTreeMap<u32, Arc<[u8]>>,
}

impl BlockLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(BLOCK_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            blocks: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.blocks.len()
    }

    #[inline]
    pub(crate) fn get(&self, blk: u32) -> Option<Arc<[u8]>> {
        self.blocks.get(&blk).cloned()
    }

    pub(crate) fn insert(&mut self, blk: u32, data: Arc<[u8]>) {
        if self.blocks.contains_key(&blk) {
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.blocks.remove(&evict);
            }
        }
        self.order.push_back(blk);
        self.blocks.insert(blk, data);
    }
}

pub(crate) struct BTreeNodeLruCache {
    cap: usize,
    order: VecDeque<(u32, u32)>,
    nodes: BTreeMap<(u32, u32), Arc<[u8]>>,
}

impl BTreeNodeLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(BTREE_NODE_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            nodes: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub(crate) fn get(&self, key: (u32, u32)) -> Option<Arc<[u8]>> {
        self.nodes.get(&key).cloned()
    }

    pub(crate) fn insert(&mut self, key: (u32, u32), data: Arc<[u8]>) {
        if self.nodes.contains_key(&key) {
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.nodes.remove(&evict);
            }
        }
        self.order.push_back(key);
        self.nodes.insert(key, data);
    }
}

pub(crate) struct DentryLruCache {
    cap: usize,
    order: VecDeque<(u32, String)>,
    entries: BTreeMap<u32, BTreeMap<String, Option<(String, HfsNodeInfo)>>>,
}

impl DentryLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(DENTRY_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.order.len()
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
        if self.order.len() >= self.cap {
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
    pos_cap: usize,
    neg_cap: usize,
    pos_order: VecDeque<(bool, String)>,
    pos_false: BTreeMap<String, (String, HfsNodeInfo)>,
    pos_true: BTreeMap<String, (String, HfsNodeInfo)>,
    neg_order: VecDeque<(bool, String)>,
    neg_false: BTreeSet<String>,
    neg_true: BTreeSet<String>,
    pub(crate) positive_hits: AtomicU64,
    pub(crate) negative_hits: AtomicU64,
    pub(crate) misses: AtomicU64,
}

impl PathLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(PATH_CACHE_CAPACITY, NEGATIVE_PATH_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(pos_cap: usize, neg_cap: usize) -> Self {
        Self {
            pos_cap: pos_cap.max(1),
            neg_cap: neg_cap.max(1),
            pos_order: VecDeque::new(),
            pos_false: BTreeMap::new(),
            pos_true: BTreeMap::new(),
            neg_order: VecDeque::new(),
            neg_false: BTreeSet::new(),
            neg_true: BTreeSet::new(),
            positive_hits: AtomicU64::new(0),
            negative_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.pos_order.len() + self.neg_order.len()
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, usize, u64, u64, u64) {
        (
            self.pos_order.len(),
            self.neg_order.len(),
            self.positive_hits.load(Ordering::Relaxed),
            self.negative_hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub(crate) fn get(
        &self,
        follow_leaf: bool,
        path: &str,
    ) -> Option<Option<(String, HfsNodeInfo)>> {
        let pos_map = if follow_leaf {
            &self.pos_true
        } else {
            &self.pos_false
        };
        if let Some(hit) = pos_map.get(path) {
            self.positive_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Some(hit.clone()));
        }
        let neg_set = if follow_leaf {
            &self.neg_true
        } else {
            &self.neg_false
        };
        if neg_set.contains(path) {
            self.negative_hits.fetch_add(1, Ordering::Relaxed);
            return Some(None);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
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
                if self.pos_order.len() >= self.pos_cap {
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
                if self.neg_order.len() >= self.neg_cap {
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
    cap: usize,
    order: VecDeque<u32>,
    dirs: BTreeMap<u32, Arc<[HfsDirEntry]>>,
}

impl DirLruCache {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(DIR_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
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
        if self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.dirs.remove(&evict);
            }
        }
        self.order.push_back(dir_cnid);
        self.dirs.insert(dir_cnid, entries);
    }
}
