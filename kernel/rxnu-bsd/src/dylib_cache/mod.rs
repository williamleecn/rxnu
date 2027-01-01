//! Stage M51 (`v9.1.0`), Wave 13 (`M244`), Wave 14 (`M249`) & Wave 16 — System-Wide Pre-Warmed Shared Dylib,
//! Cryptex/Apps `FilePageSource`, `VfsStatInfo`, & Negative `ENOENT` Accelerator (HFS+ & Native APFS Root):
//! 1. Canonical immutable disk-root `VfsEntry` source cache (`GLOBAL_HFS_SOURCE_CACHE`) covering
//!    immutable system trees (`/System/`, `/usr/`, `/Library/`, `/Applications/`, `/bin/`, `/sbin/`,
//!    `/Install macOS ...`) with zero-allocation `&str` read-lock lookups!
//! 2. `O(1)` immutable `VfsStatInfo` metadata cache (`GLOBAL_HFS_STAT_CACHE`, capped at `4,096`),
//!    positive symlink-resolution cache (`GLOBAL_HFS_RESOLVE_HIT_CACHE`), and negative `ENOENT` /
//!    resolved-miss caches (`GLOBAL_HFS_NEGATIVE_CACHE`, `GLOBAL_HFS_RESOLVE_MISS_CACHE`).
//! 3. `4 KiB` slice-cached `StreamingApfsFile` `pread`/`read` fast-path (`GLOBAL_DYLIB_PREAD_CACHE`, `64 MiB`),
//!    zero-allocation `GLOBAL_FILE_PAGE_CACHE` / `GLOBAL_DYLIB_PREAD_CACHE` cross-layer reuse for
//!    `VerifiedCodePageSource`, and boot-time core Darwin dylib pre-warmer (`prewarm_core_system_dylibs`).

pub use crate::dylib_cache_consts::*;

mod pread_prewarm;
pub use pread_prewarm::*;

use crate::vfs::{VfsEntry, VfsStatInfo};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

const PATH_CACHE_SHARDS: usize = 16;
const DYLIB_PREAD_CACHE_SHARDS: usize = 16;

#[repr(align(64))]
struct AlignedRwLock<T>(IrqRwLock<T>);

impl<T> AlignedRwLock<T> {
    #[inline]
    const fn new(val: T) -> Self {
        Self(IrqRwLock::new(val))
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn fnv1a_path_hash(vol_key: usize, flag: bool, path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    h ^= (vol_key as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (flag as u64);
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    splitmix64(h)
}

#[inline]
fn pread_shard_index(cid: u64, page_off: u64) -> usize {
    let mixed = splitmix64(cid ^ splitmix64(page_off.wrapping_add(0x9e37_79b9_7f4a_7c15)));
    (mixed as usize) & (DYLIB_PREAD_CACHE_SHARDS - 1)
}

enum PathBucket<V> {
    One(usize, bool, String, V),
    Many(Vec<(usize, bool, String, V)>),
}

struct ShardedPathCache<V> {
    shards: [AlignedRwLock<BTreeMap<u64, PathBucket<V>>>; PATH_CACHE_SHARDS],
}

impl<V> ShardedPathCache<V> {
    const fn new() -> Self {
        Self {
            shards: [
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
            ],
        }
    }

    #[inline]
    fn get_with<R>(&self, vol_key: usize, flag: bool, path: &str, f: impl FnOnce(&V) -> R) -> Option<R> {
        let h = fnv1a_path_hash(vol_key, flag, path);
        let shard = &self.shards[(h as usize) & (PATH_CACHE_SHARDS - 1)];
        let g = shard.0.read();
        match g.get(&h)? {
            PathBucket::One(vk, fl, k, v) => {
                if *vk == vol_key && *fl == flag && k.as_str() == path {
                    Some(f(v))
                } else {
                    None
                }
            }
            PathBucket::Many(vec_items) => vec_items
                .iter()
                .find(|(vk, fl, k, _)| *vk == vol_key && *fl == flag && k.as_str() == path)
                .map(|(_, _, _, v)| f(v)),
        }
    }

    fn insert(&self, vol_key: usize, flag: bool, path: &str, val: V, max_total: usize) {
        let h = fnv1a_path_hash(vol_key, flag, path);
        let shard = &self.shards[(h as usize) & (PATH_CACHE_SHARDS - 1)];
        let per_shard_cap = max_total.div_ceil(PATH_CACHE_SHARDS).max(64);
        let mut g = shard.0.write();
        if let Some(bucket) = g.get_mut(&h) {
            match bucket {
                PathBucket::One(vk, fl, k, _) => {
                    if *vk == vol_key && *fl == flag && k.as_str() == path {
                        return;
                    }
                }
                PathBucket::Many(items) => {
                    if items
                        .iter()
                        .any(|(vk, fl, k, _)| *vk == vol_key && *fl == flag && k.as_str() == path)
                    {
                        return;
                    }
                    items.push((vol_key, flag, String::from(path), val));
                    return;
                }
            }
            // Hash collision on an existing `One` bucket -> promote to `Many`.
            let old = g.remove(&h).unwrap();
            if let PathBucket::One(ovk, ofl, ok, ov) = old {
                g.insert(
                    h,
                    PathBucket::Many(vec![(ovk, ofl, ok, ov), (vol_key, flag, String::from(path), val)]),
                );
            }
            return;
        }
        if g.len() >= per_shard_cap {
            if let Some(&first_k) = g.keys().next() {
                g.remove(&first_k);
            }
        }
        g.insert(h, PathBucket::One(vol_key, flag, String::from(path), val));
    }

    fn clear_all(&self) {
        for shard in &self.shards {
            shard.0.write().clear();
        }
    }

    fn retain_all(&self, mut keep: impl FnMut(&str, &V) -> bool) {
        for shard in &self.shards {
            let dirty = {
                let g = shard.0.read();
                g.values().any(|b| match b {
                    PathBucket::One(_, _, k, v) => !keep(k.as_str(), v),
                    PathBucket::Many(items) => items.iter().any(|(_, _, k, v)| !keep(k.as_str(), v)),
                })
            };
            if !dirty {
                continue;
            }
            let mut g = shard.0.write();
            let mut empty_hashes: Vec<u64> = Vec::new();
            for (&h, bucket) in g.iter_mut() {
                match bucket {
                    PathBucket::One(_, _, k, v) => {
                        if !keep(k.as_str(), v) {
                            empty_hashes.push(h);
                        }
                    }
                    PathBucket::Many(items) => {
                        items.retain(|(_, _, k, v)| keep(k.as_str(), v));
                        if items.is_empty() {
                            empty_hashes.push(h);
                        }
                    }
                }
            }
            for h in empty_hashes {
                g.remove(&h);
            }
        }
    }
}

static GLOBAL_HFS_SOURCE_CACHE: ShardedPathCache<VfsEntry> = ShardedPathCache::new();
static GLOBAL_HFS_STAT_CACHE: ShardedPathCache<VfsStatInfo> = ShardedPathCache::new();
static GLOBAL_HFS_NEGATIVE_CACHE: ShardedPathCache<()> = ShardedPathCache::new();
static GLOBAL_HFS_RESOLVE_HIT_CACHE: ShardedPathCache<String> = ShardedPathCache::new();
static GLOBAL_HFS_RESOLVE_MISS_CACHE: ShardedPathCache<String> = ShardedPathCache::new();
struct ShardedPreadCache {
    shards: [AlignedRwLock<BTreeMap<(u64, u64), Arc<Vec<u8>>>>; DYLIB_PREAD_CACHE_SHARDS],
}

impl ShardedPreadCache {
    const fn new() -> Self {
        Self {
            shards: [
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
                AlignedRwLock::new(BTreeMap::new()),
            ],
        }
    }

    #[inline]
    fn get_cloned(&self, cid: u64, page_off: u64) -> Option<Arc<Vec<u8>>> {
        let idx = pread_shard_index(cid, page_off);
        self.shards[idx].0.read().get(&(cid, page_off)).cloned()
    }

    #[inline]
    fn copy_slice(
        &self,
        cid: u64,
        page_off: u64,
        in_page_off: usize,
        dst: &mut [u8],
    ) -> Option<usize> {
        let idx = pread_shard_index(cid, page_off);
        let g = self.shards[idx].0.read();
        let hit = g.get(&(cid, page_off))?;
        let end = in_page_off.checked_add(dst.len())?;
        let slice = hit.get(in_page_off..end)?;
        dst.copy_from_slice(slice);
        Some(dst.len())
    }

    fn insert_bounded(&self, cid: u64, page_off: u64, page_arc: Arc<Vec<u8>>, max_total: usize) {
        let idx = pread_shard_index(cid, page_off);
        let per_shard_cap = max_total.div_ceil(DYLIB_PREAD_CACHE_SHARDS).max(1);
        let mut g = self.shards[idx].0.write();
        if g.contains_key(&(cid, page_off)) {
            return;
        }
        if g.len() >= per_shard_cap {
            if let Some(&first_k) = g.keys().next() {
                g.remove(&first_k);
            }
        }
        g.insert((cid, page_off), page_arc);
    }
}

static GLOBAL_DYLIB_PREAD_CACHE: ShardedPreadCache = ShardedPreadCache::new();

static PREWARMED_DYLIBS_COUNT: AtomicU64 = AtomicU64::new(0);
static HFS_SOURCE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static HFS_STAT_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static HFS_NEGATIVE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static DYLIB_PREAD_PAGE_HITS: AtomicU64 = AtomicU64::new(0);
static DYLIB_PREAD_PAGE_MISSES: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn is_cacheable_immutable_hfs_path(norm_path: &str) -> bool {
    if norm_path.len() <= 1
        || !norm_path.starts_with('/')
        || norm_path.ends_with('/')
        || norm_path.contains("//")
        || norm_path.ends_with("/.")
        || norm_path.ends_with("/..")
        || norm_path.contains("/./")
        || norm_path.contains("/../")
    {
        return false;
    }
    if norm_path == "/System/Volumes/Data"
        || norm_path.starts_with("/System/Volumes/Data/")
        || norm_path == "/dev"
        || norm_path.starts_with("/dev/")
        || norm_path == "/private"
        || norm_path.starts_with("/private/")
        || norm_path == "/Volumes"
        || norm_path.starts_with("/Volumes/")
        || norm_path.starts_with("/tmp")
        || norm_path == "/var"
        || norm_path.starts_with("/var/")
        || norm_path == "/etc"
        || norm_path.starts_with("/etc/")
        || norm_path == "/Users"
        || norm_path.starts_with("/Users/")
    {
        return false;
    }
    if matches!(
        norm_path,
        "/System" | "/usr" | "/Library" | "/Applications" | "/bin" | "/sbin"
    ) || norm_path.starts_with("/usr/")
        || (norm_path.starts_with("/Library/")
            && !norm_path.starts_with("/Library/Caches/")
            && norm_path != "/Library/Caches"
            && !norm_path.starts_with("/Library/Logs/")
            && norm_path != "/Library/Logs")
        || norm_path.starts_with("/Install macOS ")
    {
        return true;
    }
    IMMUTABLE_DYLIB_PREFIXES
        .iter()
        .any(|&prefix| norm_path.starts_with(prefix))
}

#[inline]
pub fn is_cacheable_hfs_path(norm_path: &str) -> bool {
    is_cacheable_immutable_hfs_path(norm_path)
}

pub fn lookup_cached_hfs_entry(hfs_vol_key: usize, norm_path: &str) -> Option<VfsEntry> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return None;
    }
    let hit = GLOBAL_HFS_SOURCE_CACHE.get_with(hfs_vol_key, false, norm_path, Clone::clone);
    if hit.is_some() {
        HFS_SOURCE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_entry(hfs_vol_key: usize, norm_path: &str, entry: &VfsEntry) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    if !matches!(
        entry,
        VfsEntry::StreamingApfsFile { .. } | VfsEntry::Symlink { .. } | VfsEntry::Directory(_)
    ) {
        return;
    }
    GLOBAL_HFS_SOURCE_CACHE.insert(
        hfs_vol_key,
        false,
        norm_path,
        entry.clone(),
        MAX_CACHED_HFS_SOURCES,
    );
}

pub fn lookup_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str) -> Option<VfsStatInfo> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return None;
    }
    let hit = GLOBAL_HFS_STAT_CACHE.get_with(hfs_vol_key, false, norm_path, |s| *s);
    if hit.is_some() {
        HFS_STAT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str, stat: VfsStatInfo) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    GLOBAL_HFS_STAT_CACHE.insert(hfs_vol_key, false, norm_path, stat, MAX_CACHED_HFS_STATS);
}

pub fn is_cached_hfs_negative_path(hfs_vol_key: usize, norm_path: &str) -> bool {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return false;
    }
    let hit = GLOBAL_HFS_NEGATIVE_CACHE
        .get_with(hfs_vol_key, false, norm_path, |_| ())
        .is_some();
    if hit {
        HFS_NEGATIVE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

#[inline]
pub fn lookup_negative_hfs_path(hfs_vol_key: usize, norm_path: &str) -> bool {
    is_cached_hfs_negative_path(hfs_vol_key, norm_path)
}

pub fn insert_cached_hfs_negative_path(hfs_vol_key: usize, norm_path: &str) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    GLOBAL_HFS_NEGATIVE_CACHE.insert(
        hfs_vol_key,
        false,
        norm_path,
        (),
        MAX_CACHED_HFS_NEGATIVE_PATHS,
    );
}

#[inline]
pub fn insert_negative_hfs_path(hfs_vol_key: usize, norm_path: &str) {
    insert_cached_hfs_negative_path(hfs_vol_key, norm_path);
}

pub fn lookup_cached_hfs_resolved_hit(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
) -> Option<String> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(path) {
        return None;
    }
    let hit = GLOBAL_HFS_RESOLVE_HIT_CACHE.get_with(hfs_vol_key, follow_leaf, path, Clone::clone);
    if hit.is_some() {
        HFS_STAT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_resolved_hit(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
    resolved_canon: &str,
) {
    if hfs_vol_key == 0
        || !is_cacheable_immutable_hfs_path(path)
        || !is_cacheable_immutable_hfs_path(resolved_canon)
    {
        return;
    }
    GLOBAL_HFS_RESOLVE_HIT_CACHE.insert(
        hfs_vol_key,
        follow_leaf,
        path,
        String::from(resolved_canon),
        MAX_CACHED_HFS_STATS,
    );
}

pub fn lookup_cached_hfs_resolved_miss(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
) -> Option<String> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(path) {
        return None;
    }
    let hit = GLOBAL_HFS_RESOLVE_MISS_CACHE.get_with(hfs_vol_key, follow_leaf, path, Clone::clone);
    if hit.is_some() {
        HFS_NEGATIVE_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_resolved_miss(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
    resolved_norm: &str,
) {
    if hfs_vol_key == 0
        || !is_cacheable_immutable_hfs_path(path)
        || !is_cacheable_immutable_hfs_path(resolved_norm)
    {
        return;
    }
    GLOBAL_HFS_RESOLVE_MISS_CACHE.insert(
        hfs_vol_key,
        follow_leaf,
        path,
        String::from(resolved_norm),
        MAX_CACHED_HFS_RESOLVE_MISSES,
    );
}

#[inline]
fn path_equals_or_is_under(candidate: &str, base: &str) -> bool {
    candidate == base
        || (candidate.len() > base.len()
            && candidate.starts_with(base)
            && candidate.as_bytes().get(base.len()) == Some(&b'/'))
}

pub fn invalidate_cached_hfs_path(norm_path: &str) {
    if norm_path != "/" && !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    if norm_path == "/" {
        GLOBAL_HFS_SOURCE_CACHE.clear_all();
        GLOBAL_HFS_STAT_CACHE.clear_all();
        GLOBAL_HFS_NEGATIVE_CACHE.clear_all();
        GLOBAL_HFS_RESOLVE_HIT_CACHE.clear_all();
        GLOBAL_HFS_RESOLVE_MISS_CACHE.clear_all();
        return;
    }
    GLOBAL_HFS_SOURCE_CACHE.retain_all(|k, _| !path_equals_or_is_under(k, norm_path));
    GLOBAL_HFS_STAT_CACHE.retain_all(|k, _| !path_equals_or_is_under(k, norm_path));
    GLOBAL_HFS_NEGATIVE_CACHE.retain_all(|k, _| !path_equals_or_is_under(k, norm_path));
    GLOBAL_HFS_RESOLVE_HIT_CACHE.retain_all(|k, v| {
        !path_equals_or_is_under(k, norm_path) && !path_equals_or_is_under(v.as_str(), norm_path)
    });
    GLOBAL_HFS_RESOLVE_MISS_CACHE.retain_all(|k, v| {
        !path_equals_or_is_under(k, norm_path) && !path_equals_or_is_under(v.as_str(), norm_path)
    });
}
