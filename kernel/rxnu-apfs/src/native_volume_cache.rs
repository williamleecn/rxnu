//! 16-Shard Cache-Line-Aligned Dentry, Inode, Extent, Directory, OMAP & Path Metadata Caches
//! for `NativeApfsVolume`.
//!
//! Uses 16 `#[repr(align(64))]` `IrqRwLock` shards per cache with atomic hit/miss counters so
//! concurrent cores reading/stat'ing a read-only APFS root (`/`) never contend on a single lock.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::native_fs_records::{FsDirRec, FsFileExtent, FsInodeVal};
use crate::native_volume::{ApfsNodeInfo, ApfsNodeKind, NativeApfsVolume};
use crate::ApfsError;

pub const APFS_CACHE_SHARDS: usize = 16;

static CACHE_CLOCK_HAND: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) fn shard_idx_u64(key: u64) -> usize {
    let mut z = key.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (APFS_CACHE_SHARDS - 1)
}

#[inline]
pub(crate) fn shard_idx_str(s: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    shard_idx_u64(h)
}

#[repr(align(64))]
pub(crate) struct AlignedMetaShard<T>(pub(crate) IrqRwLock<T>);

impl<T> AlignedMetaShard<T> {
    pub(crate) const fn new(inner: T) -> Self {
        Self(IrqRwLock::new(inner))
    }
}

/// 16-shard cache-line-aligned `IrqRwLock` map with atomic hit/miss counters.
pub(crate) struct ShardedMetaCache<K, V> {
    shards: [AlignedMetaShard<BTreeMap<K, V>>; APFS_CACHE_SHARDS],
    per_shard_cap: usize,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl<K: Ord + Clone, V: Clone> ShardedMetaCache<K, V> {
    pub(crate) fn new(total_capacity: usize) -> Self {
        let per_shard_cap = total_capacity.div_ceil(APFS_CACHE_SHARDS).max(4);
        Self {
            shards: core::array::from_fn(|_| AlignedMetaShard::new(BTreeMap::new())),
            per_shard_cap,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn get_cloned(&self, shard_idx: usize, key: &K) -> Option<V> {
        let res = self.shards[shard_idx].0.read().get(key).cloned();
        if res.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    pub(crate) fn insert(&self, shard_idx: usize, key: K, val: V) {
        let mut g = self.shards[shard_idx].0.write();
        if g.len() >= self.per_shard_cap && !g.contains_key(&key) {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 {
                g.keys().next().cloned()
            } else {
                g.keys().next_back().cloned()
            };
            if let Some(k) = victim {
                g.remove(&k);
            }
        }
        g.insert(key, val);
    }

    pub(crate) fn clear(&self) {
        for s in &self.shards {
            s.0.write().clear();
        }
    }

    #[inline]
    pub(crate) fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.shards.iter().map(|s| s.0.read().len()).sum()
    }

    #[inline]
    pub(crate) fn shard_align() -> usize {
        core::mem::align_of::<AlignedMetaShard<BTreeMap<K, V>>>()
    }
}

/// Telemetry snapshot for `NativeApfsVolume`'s 16-shard 64B-aligned concurrent caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsShardedCacheStats {
    pub shard_count: usize,
    pub block_shard_align: usize,
    pub meta_shard_align: usize,
    pub block_hits: u64,
    pub block_misses: u64,
    pub path_hits: u64,
    pub path_misses: u64,
    pub dir_hits: u64,
    pub dir_misses: u64,
    pub dentry_hits: u64,
    pub dentry_misses: u64,
    pub inode_hits: u64,
    pub inode_misses: u64,
    pub extent_hits: u64,
    pub extent_misses: u64,
    pub omap_hits: u64,
    pub omap_misses: u64,
    pub cached_blocks: usize,
    pub cached_paths: usize,
    pub cached_dirs: usize,
    pub cached_inodes: usize,
    pub cached_extents: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum CachedDentry {
    Hit(FsDirRec),
    Miss,
}

#[inline]
fn fold_char_apfs(ch: char) -> char {
    let cp = ch as u32;
    if (0x41..=0x5A).contains(&cp) || (0xC0..=0xD6).contains(&cp) || (0xD8..=0xDE).contains(&cp) {
        char::from_u32(cp + 0x20).unwrap_or(ch)
    } else {
        ch
    }
}

/// Canonical lookup key matching `crate::hash::apfs_names_equal(a, b, case_insensitive)`:
/// two filenames compare equal under APFS NFD + optional case-folding iff their keys match.
pub(crate) fn dentry_cache_key(name: &str, case_insensitive: bool) -> String {
    if name.is_ascii() {
        return if case_insensitive {
            name.to_ascii_lowercase()
        } else {
            String::from(name)
        };
    }
    let mut out = String::with_capacity(name.len() + 4);
    for raw_ch in name.chars() {
        let ch = if case_insensitive {
            fold_char_apfs(raw_ch)
        } else {
            raw_ch
        };
        let cp = ch as u32;
        if (0xAC00..=0xD7A3).contains(&cp) {
            let s_idx = cp - 0xAC00;
            let l = 0x1100 + s_idx / (21 * 28);
            let v = 0x1161 + (s_idx % (21 * 28)) / 28;
            let t = s_idx % 28;
            if let Some(c) = char::from_u32(l) {
                out.push(c);
            }
            if let Some(c) = char::from_u32(v) {
                out.push(c);
            }
            if t != 0 {
                if let Some(c) = char::from_u32(0x11A7 + t) {
                    out.push(c);
                }
            }
            continue;
        }
        let decomp: Option<(u32, u32)> = match cp {
            0x00E0 => Some((0x0061, 0x0300)),
            0x00E1 => Some((0x0061, 0x0301)),
            0x00E2 => Some((0x0061, 0x0302)),
            0x00E3 => Some((0x0061, 0x0303)),
            0x00E4 => Some((0x0061, 0x0308)),
            0x00E5 => Some((0x0061, 0x030A)),
            0x00E7 => Some((0x0063, 0x0327)),
            0x00E8 => Some((0x0065, 0x0300)),
            0x00E9 => Some((0x0065, 0x0301)),
            0x00EA => Some((0x0065, 0x0302)),
            0x00EB => Some((0x0065, 0x0308)),
            0x00EC => Some((0x0069, 0x0300)),
            0x00ED => Some((0x0069, 0x0301)),
            0x00EE => Some((0x0069, 0x0302)),
            0x00EF => Some((0x0069, 0x0308)),
            0x00F1 => Some((0x006E, 0x0303)),
            0x00F2 => Some((0x006F, 0x0300)),
            0x00F3 => Some((0x006F, 0x0301)),
            0x00F4 => Some((0x006F, 0x0302)),
            0x00F5 => Some((0x006F, 0x0303)),
            0x00F6 => Some((0x006F, 0x0308)),
            0x00F9 => Some((0x0075, 0x0300)),
            0x00FA => Some((0x0075, 0x0301)),
            0x00FB => Some((0x0075, 0x0302)),
            0x00FC => Some((0x0075, 0x0308)),
            0x00FD => Some((0x0079, 0x0301)),
            0x00FF => Some((0x0079, 0x0308)),
            0x00C0 => Some((0x0041, 0x0300)),
            0x00C1 => Some((0x0041, 0x0301)),
            0x00C9 => Some((0x0045, 0x0301)),
            _ => None,
        };
        if let Some((b, comb)) = decomp {
            if let Some(c) = char::from_u32(b) {
                out.push(c);
            }
            if let Some(c) = char::from_u32(comb) {
                out.push(c);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

impl NativeApfsVolume {
    /// Returns telemetry for `NativeApfsVolume`'s 16-shard 64B-aligned concurrent caches.
    pub fn sharded_cache_stats(&self) -> ApfsShardedCacheStats {
        ApfsShardedCacheStats {
            shard_count: APFS_CACHE_SHARDS,
            block_shard_align: crate::block_cache::StreamingBlockCache::shard_align(),
            meta_shard_align: ShardedMetaCache::<u64, u64>::shard_align(),
            block_hits: self.cache.cache_hits(),
            block_misses: self.cache.cache_misses(),
            path_hits: self.path_cache.hits(),
            path_misses: self.path_cache.misses(),
            dir_hits: self.dir_cache.hits(),
            dir_misses: self.dir_cache.misses(),
            dentry_hits: self.dentry_cache.hits(),
            dentry_misses: self.dentry_cache.misses(),
            inode_hits: self.inode_cache.hits(),
            inode_misses: self.inode_cache.misses(),
            extent_hits: self.extent_cache.hits(),
            extent_misses: self.extent_cache.misses(),
            omap_hits: self.omap_cache.hits(),
            omap_misses: self.omap_cache.misses(),
            cached_blocks: self.cache.cached_block_count(),
            cached_paths: self.path_cache.len(),
            cached_dirs: self.dir_cache.len(),
            cached_inodes: self.inode_cache.len(),
            cached_extents: self.extent_cache.len(),
        }
    }

    #[inline]
    pub(crate) fn lookup_cached_dentry(
        &self,
        parent_oid: u64,
        name: &str,
    ) -> Option<Result<FsDirRec, ApfsError>> {
        let key = (parent_oid, dentry_cache_key(name, self.case_insensitive));
        let idx = shard_idx_u64(parent_oid) ^ shard_idx_str(&key.1);
        self.dentry_cache
            .get_cloned(idx & (APFS_CACHE_SHARDS - 1), &key)
            .map(|entry| match entry {
                CachedDentry::Hit(drec) => Ok(drec),
                CachedDentry::Miss => Err(ApfsError::NotFound),
            })
    }

    pub(crate) fn store_cached_dentry_hit(&self, parent_oid: u64, drec: &FsDirRec) {
        let key = (
            parent_oid,
            dentry_cache_key(&drec.name, self.case_insensitive),
        );
        let idx = (shard_idx_u64(parent_oid) ^ shard_idx_str(&key.1)) & (APFS_CACHE_SHARDS - 1);
        self.dentry_cache
            .insert(idx, key, CachedDentry::Hit(drec.clone()));
    }

    pub(crate) fn store_cached_dentry_miss(&self, parent_oid: u64, name: &str) {
        let key = (parent_oid, dentry_cache_key(name, self.case_insensitive));
        let idx = (shard_idx_u64(parent_oid) ^ shard_idx_str(&key.1)) & (APFS_CACHE_SHARDS - 1);
        self.dentry_cache.insert(idx, key, CachedDentry::Miss);
    }

    /// Pre-seed `dentry_cache` from a `readdir_oid` result for small/medium directories.
    pub(crate) fn seed_dentry_cache_from_drecs(&self, parent_oid: u64, drecs: &[FsDirRec]) {
        if drecs.len() <= 256 {
            for drec in drecs {
                self.store_cached_dentry_hit(parent_oid, drec);
            }
        }
    }

    #[inline]
    pub(crate) fn lookup_cached_inode(&self, oid: u64) -> Option<FsInodeVal> {
        self.inode_cache.get_cloned(shard_idx_u64(oid), &oid)
    }

    pub(crate) fn store_cached_inode(&self, oid: u64, ino: &FsInodeVal) {
        self.inode_cache
            .insert(shard_idx_u64(oid), oid, ino.clone());
    }

    #[inline]
    pub(crate) fn lookup_cached_path(
        &self,
        path: &str,
        follow_leaf: bool,
    ) -> Option<Option<(String, ApfsNodeInfo)>> {
        let key = (follow_leaf, String::from(path));
        self.path_cache.get_cloned(shard_idx_str(path), &key)
    }

    pub(crate) fn store_cached_path_miss(&self, path: &str, follow_leaf: bool) {
        let idx = shard_idx_str(path);
        self.path_cache
            .insert(idx, (follow_leaf, String::from(path)), None);
        if !follow_leaf {
            self.path_cache
                .insert(idx, (true, String::from(path)), None);
        }
    }

    pub(crate) fn store_cached_path_hit(
        &self,
        path: &str,
        follow_leaf: bool,
        canon: &str,
        info: &ApfsNodeInfo,
    ) {
        let idx = shard_idx_str(path);
        let entry = Some((String::from(canon), info.clone()));
        self.path_cache
            .insert(idx, (follow_leaf, String::from(path)), entry.clone());
        let non_symlink_leaf = !matches!(info.kind, ApfsNodeKind::Symlink { .. });
        if non_symlink_leaf && (!follow_leaf || canon == path) {
            self.path_cache
                .insert(idx, (!follow_leaf, String::from(path)), entry);
        }
    }

    /// Cached list of all `APFS_TYPE_FILE_EXTENT` extents belonging to `data_oid`.
    pub(crate) fn read_extents_cached(
        &self,
        data_oid: u64,
    ) -> Result<Arc<[FsFileExtent]>, ApfsError> {
        let idx = shard_idx_u64(data_oid);
        if let Some(hit) = self.extent_cache.get_cloned(idx, &data_oid) {
            return Ok(hit);
        }
        let exts = self.read_extents_shared(data_oid)?;
        let arc_exts: Arc<[FsFileExtent]> = Arc::from(exts);
        self.extent_cache
            .insert(idx, data_oid, Arc::clone(&arc_exts));
        Ok(arc_exts)
    }
}
