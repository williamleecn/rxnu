//! Stage M36 (`v6.1.0`) — Bounded Zero-Copy Block, B-Tree Node, Positive/Negative Dentry & Dual-Mode Path Caches.
//!
//! Eliminates `O(K^2)` UTF-16BE B-Tree traversals and per-node `8 KiB` heap allocations during `dyld`
//! `140+`-dylib startup by caching:
//! 1. `BlockLruCache`: `alloc_block -> Arc<[u8]>` (`16,384` blocks = `64 MiB`).
//! 2. `BTreeNodeLruCache`: `(fork_cnid, node_num) -> Arc<[u8]>` (`1,024` zero-copy B-Tree nodes).
//! 3. `DentryLruCache`: `(parent_cnid, component) -> Option<(String, HfsNodeInfo)>` (positive & negative).
//! 4. `PathLruCache`: `(follow_leaf, path) -> Option<(String, HfsNodeInfo)>` (positive & negative for both modes!).

use crate::consts::{
    BLOCK_CACHE_CAPACITY, BTREE_NODE_CACHE_CAPACITY, DENTRY_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::HfsNodeInfo;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;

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
    entries: BTreeMap<(u32, String), Option<(String, HfsNodeInfo)>>,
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
            .get(&(parent, String::from(seg)))
            .cloned()
    }

    pub(crate) fn insert(
        &mut self,
        parent: u32,
        seg: String,
        val: Option<(String, HfsNodeInfo)>,
    ) {
        let key = (parent, seg);
        if self.entries.contains_key(&key) {
            return;
        }
        if self.order.len() >= DENTRY_CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.entries.remove(&evict);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, val);
    }
}

pub(crate) struct PathLruCache {
    order: VecDeque<(bool, String)>,
    nodes: BTreeMap<(bool, String), Option<(String, HfsNodeInfo)>>,
}

impl PathLruCache {
    pub(crate) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            nodes: BTreeMap::new(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, follow_leaf: bool, path: &str) -> Option<Option<(String, HfsNodeInfo)>> {
        self.nodes
            .get(&(follow_leaf, String::from(path)))
            .cloned()
    }

    pub(crate) fn insert(
        &mut self,
        follow_leaf: bool,
        path: String,
        val: Option<(String, HfsNodeInfo)>,
    ) {
        let key = (follow_leaf, path);
        if self.nodes.contains_key(&key) {
            return;
        }
        if self.order.len() >= PATH_CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.nodes.remove(&evict);
            }
        }
        self.order.push_back(key.clone());
        self.nodes.insert(key, val);
    }
}
