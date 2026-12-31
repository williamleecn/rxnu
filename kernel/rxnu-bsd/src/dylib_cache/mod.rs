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
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

static GLOBAL_HFS_SOURCE_CACHE: IrqRwLock<BTreeMap<usize, BTreeMap<String, VfsEntry>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_STAT_CACHE: IrqRwLock<BTreeMap<usize, BTreeMap<String, VfsStatInfo>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_NEGATIVE_CACHE: IrqRwLock<BTreeMap<usize, BTreeSet<String>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_RESOLVE_HIT_CACHE: IrqRwLock<BTreeMap<(usize, bool), BTreeMap<String, String>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_HFS_RESOLVE_MISS_CACHE: IrqRwLock<BTreeMap<(usize, bool), BTreeMap<String, String>>> =
    IrqRwLock::new(BTreeMap::new());
static GLOBAL_DYLIB_PREAD_CACHE: IrqRwLock<BTreeMap<(u64, u64), Arc<Vec<u8>>>> =
    IrqRwLock::new(BTreeMap::new());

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
    let hit = GLOBAL_HFS_SOURCE_CACHE
        .read()
        .get(&hfs_vol_key)
        .and_then(|m| m.get(norm_path))
        .cloned();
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
    let mut g = GLOBAL_HFS_SOURCE_CACHE.write();
    if g.get(&hfs_vol_key)
        .is_some_and(|m| m.contains_key(norm_path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_SOURCES {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path), entry.clone());
}

pub fn lookup_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str) -> Option<VfsStatInfo> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return None;
    }
    let hit = GLOBAL_HFS_STAT_CACHE
        .read()
        .get(&hfs_vol_key)
        .and_then(|m| m.get(norm_path))
        .copied();
    if hit.is_some() {
        HFS_STAT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

pub fn insert_cached_hfs_stat(hfs_vol_key: usize, norm_path: &str, stat: VfsStatInfo) {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    let mut g = GLOBAL_HFS_STAT_CACHE.write();
    if g.get(&hfs_vol_key)
        .is_some_and(|m| m.contains_key(norm_path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_STATS {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path), stat);
}

pub fn is_cached_hfs_negative_path(hfs_vol_key: usize, norm_path: &str) -> bool {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(norm_path) {
        return false;
    }
    let hit = GLOBAL_HFS_NEGATIVE_CACHE
        .read()
        .get(&hfs_vol_key)
        .is_some_and(|s| s.contains(norm_path));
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
    let mut g = GLOBAL_HFS_NEGATIVE_CACHE.write();
    if g.get(&hfs_vol_key).is_some_and(|s| s.contains(norm_path)) {
        return;
    }
    let total: usize = g.values().map(|s| s.len()).sum();
    if total >= MAX_CACHED_HFS_NEGATIVE_PATHS {
        if let Some(sub) = g.values_mut().find(|s| !s.is_empty()) {
            if let Some(first_k) = sub.iter().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry(hfs_vol_key)
        .or_default()
        .insert(String::from(norm_path));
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
    let hit = GLOBAL_HFS_RESOLVE_HIT_CACHE
        .read()
        .get(&(hfs_vol_key, follow_leaf))
        .and_then(|m| m.get(path))
        .cloned();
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
    let mut g = GLOBAL_HFS_RESOLVE_HIT_CACHE.write();
    if g.get(&(hfs_vol_key, follow_leaf))
        .is_some_and(|m| m.contains_key(path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_STATS {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry((hfs_vol_key, follow_leaf))
        .or_default()
        .insert(String::from(path), String::from(resolved_canon));
}

pub fn lookup_cached_hfs_resolved_miss(
    hfs_vol_key: usize,
    follow_leaf: bool,
    path: &str,
) -> Option<String> {
    if hfs_vol_key == 0 || !is_cacheable_immutable_hfs_path(path) {
        return None;
    }
    let hit = GLOBAL_HFS_RESOLVE_MISS_CACHE
        .read()
        .get(&(hfs_vol_key, follow_leaf))
        .and_then(|m| m.get(path))
        .cloned();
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
    let mut g = GLOBAL_HFS_RESOLVE_MISS_CACHE.write();
    if g.get(&(hfs_vol_key, follow_leaf))
        .is_some_and(|m| m.contains_key(path))
    {
        return;
    }
    let total: usize = g.values().map(|m| m.len()).sum();
    if total >= MAX_CACHED_HFS_RESOLVE_MISSES {
        if let Some(sub) = g.values_mut().find(|m| !m.is_empty()) {
            if let Some(first_k) = sub.keys().next().cloned() {
                sub.remove(first_k.as_str());
            }
        }
    }
    g.entry((hfs_vol_key, follow_leaf))
        .or_default()
        .insert(String::from(path), String::from(resolved_norm));
}

#[inline]
fn path_equals_or_is_under(candidate: &str, base: &str) -> bool {
    candidate == base
        || (candidate.len() > base.len()
            && candidate.starts_with(base)
            && candidate.as_bytes().get(base.len()) == Some(&b'/'))
}

#[inline]
fn btreemap_has_path_or_prefix<V>(map: &BTreeMap<String, V>, norm_path: &str, prefix: &str) -> bool {
    if map.contains_key(norm_path) {
        return true;
    }
    map.range::<str, _>((
        core::ops::Bound::Included(prefix),
        core::ops::Bound::Unbounded,
    ))
    .next()
    .is_some_and(|(k, _)| k.starts_with(prefix))
}

#[inline]
fn btreemap_remove_path_or_prefix<V>(map: &mut BTreeMap<String, V>, norm_path: &str, prefix: &str) {
    map.remove(norm_path);
    let to_del: Vec<String> = map
        .range::<str, _>((
            core::ops::Bound::Included(prefix),
            core::ops::Bound::Unbounded,
        ))
        .take_while(|(k, _)| k.starts_with(prefix))
        .map(|(k, _)| k.clone())
        .collect();
    for k in to_del {
        map.remove(&k);
    }
}

#[inline]
fn btreeset_has_path_or_prefix(set: &BTreeSet<String>, norm_path: &str, prefix: &str) -> bool {
    if set.contains(norm_path) {
        return true;
    }
    set.range::<str, _>((
        core::ops::Bound::Included(prefix),
        core::ops::Bound::Unbounded,
    ))
    .next()
    .is_some_and(|k| k.starts_with(prefix))
}

#[inline]
fn btreeset_remove_path_or_prefix(set: &mut BTreeSet<String>, norm_path: &str, prefix: &str) {
    set.remove(norm_path);
    let to_del: Vec<String> = set
        .range::<str, _>((
            core::ops::Bound::Included(prefix),
            core::ops::Bound::Unbounded,
        ))
        .take_while(|k| k.starts_with(prefix))
        .cloned()
        .collect();
    for k in to_del {
        set.remove(&k);
    }
}

pub fn invalidate_cached_hfs_path(norm_path: &str) {
    if norm_path != "/" && !is_cacheable_immutable_hfs_path(norm_path) {
        return;
    }
    if norm_path == "/" {
        GLOBAL_HFS_SOURCE_CACHE.write().clear();
        GLOBAL_HFS_STAT_CACHE.write().clear();
        GLOBAL_HFS_NEGATIVE_CACHE.write().clear();
        GLOBAL_HFS_RESOLVE_HIT_CACHE.write().clear();
        GLOBAL_HFS_RESOLVE_MISS_CACHE.write().clear();
        return;
    }
    let prefix = alloc::format!("{}/", norm_path);
    if GLOBAL_HFS_SOURCE_CACHE
        .read()
        .values()
        .any(|sub| btreemap_has_path_or_prefix(sub, norm_path, &prefix))
    {
        let mut g = GLOBAL_HFS_SOURCE_CACHE.write();
        for sub in g.values_mut() {
            btreemap_remove_path_or_prefix(sub, norm_path, &prefix);
        }
    }
    if GLOBAL_HFS_STAT_CACHE
        .read()
        .values()
        .any(|sub| btreemap_has_path_or_prefix(sub, norm_path, &prefix))
    {
        let mut g = GLOBAL_HFS_STAT_CACHE.write();
        for sub in g.values_mut() {
            btreemap_remove_path_or_prefix(sub, norm_path, &prefix);
        }
    }
    if GLOBAL_HFS_NEGATIVE_CACHE
        .read()
        .values()
        .any(|sub| btreeset_has_path_or_prefix(sub, norm_path, &prefix))
    {
        let mut g = GLOBAL_HFS_NEGATIVE_CACHE.write();
        for sub in g.values_mut() {
            btreeset_remove_path_or_prefix(sub, norm_path, &prefix);
        }
    }
    let hit_dirty = GLOBAL_HFS_RESOLVE_HIT_CACHE.read().values().any(|sub| {
        btreemap_has_path_or_prefix(sub, norm_path, &prefix)
            || sub.values().any(|v| path_equals_or_is_under(v.as_str(), norm_path))
    });
    if hit_dirty {
        let mut g = GLOBAL_HFS_RESOLVE_HIT_CACHE.write();
        for sub in g.values_mut() {
            sub.retain(|k, v| {
                !path_equals_or_is_under(k.as_str(), norm_path)
                    && !path_equals_or_is_under(v.as_str(), norm_path)
            });
        }
    }
    let miss_dirty = GLOBAL_HFS_RESOLVE_MISS_CACHE.read().values().any(|sub| {
        btreemap_has_path_or_prefix(sub, norm_path, &prefix)
            || sub.values().any(|v| path_equals_or_is_under(v.as_str(), norm_path))
    });
    if miss_dirty {
        let mut g = GLOBAL_HFS_RESOLVE_MISS_CACHE.write();
        for sub in g.values_mut() {
            sub.retain(|k, v| {
                !path_equals_or_is_under(k.as_str(), norm_path)
                    && !path_equals_or_is_under(v.as_str(), norm_path)
            });
        }
    }
}
