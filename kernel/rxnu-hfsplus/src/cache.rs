//! Stage M36 (`v6.1.0`) & Stage M46 (`v8.1.0`) — Bounded Zero-Copy Block, B-Tree Node,
//! Positive/Negative Dentry, Dual-Mode Path, Directory `readdir`, and `256 MiB` `decmpfs` Decompression Caches.
//!
//! Eliminates `O(K^2)` UTF-16BE B-Tree traversals, repeated directory leaf scans, and redundant
//! software LZVN/zlib `com.apple.decmpfs` decompressions across `fork + execve` dylib loading:
//! 1. `BlockLruCache`: `alloc_block -> Arc<[u8]>` (`16,384` blocks = `64 MiB`).
//! 2. `BTreeNodeLruCache`: `(fork_cnid, node_num) -> Arc<[u8]>` (`1,024` zero-copy B-Tree nodes).
//! 3. `DentryLruCache`: `(parent_cnid, component) -> Option<(String, HfsNodeInfo)>` (positive & negative).
//! 4. `PathLruCache`: `(follow_leaf, path) -> Option<(String, HfsNodeInfo)>` (positive & negative for both modes!).
//! 5. `DirLruCache`: `dir_cnid -> Arc<[HfsDirEntry]>` (`1,024` decoded directories).
//! 6. `DecmpfsLruCache`: `file_cnid -> Arc<[u8]>` (byte-budgeted `256 MiB` decompressed dylib/binary cache).

use crate::consts::{
    BLOCK_CACHE_CAPACITY, BTREE_NODE_CACHE_CAPACITY, DECMPFS_CACHE_MAX_BYTES,
    DENTRY_CACHE_CAPACITY, DIR_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::{HfsDirEntry, HfsNodeInfo};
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

    pub(crate) fn insert(&mut self, cnid: u32, data: Arc<[u8]>) {
        if self.files.contains_key(&cnid) {
            return;
        }
        self.misses += 1;
        let sz = data.len();
        if sz > DECMPFS_CACHE_MAX_BYTES / 2 {
            return;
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
    }
}
