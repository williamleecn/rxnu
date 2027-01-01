//! Bounded Dentry, Inode, Extent & Dual-Mode Path Metadata Caches for `NativeApfsVolume`.
//!
//! Eliminates repeated component B-Tree walks (`System -> Library -> Frameworks -> ...`),
//! redundant `APFS_TYPE_INODE` lookups during uncompressed `4 KiB` demand-paging, and
//! duplicate `(follow_leaf = true/false)` path walks while preserving 100% Apple APFS
//! NFD/case-folding and CoW invalidation semantics (`invalidate_read_caches()`).

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

static CACHE_CLOCK_HAND: AtomicUsize = AtomicUsize::new(0);

use crate::consts::*;
use crate::native_fs_records::{FsDirRec, FsFileExtent, FsInodeVal};
use crate::native_volume::{ApfsNodeInfo, ApfsNodeKind, NativeApfsVolume};
use crate::ApfsError;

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
    #[inline]
    pub(crate) fn lookup_cached_dentry(
        &self,
        parent_oid: u64,
        name: &str,
    ) -> Option<Result<FsDirRec, ApfsError>> {
        let key = (parent_oid, dentry_cache_key(name, self.case_insensitive));
        self.dentry_cache.get(&key).map(|entry| match entry {
            CachedDentry::Hit(drec) => Ok(drec.clone()),
            CachedDentry::Miss => Err(ApfsError::NotFound),
        })
    }

    pub(crate) fn store_cached_dentry_hit(&mut self, parent_oid: u64, drec: &FsDirRec) {
        let key = (
            parent_oid,
            dentry_cache_key(&drec.name, self.case_insensitive),
        );
        if self.dentry_cache.len() >= DENTRY_CACHE_CAPACITY && !self.dentry_cache.contains_key(&key)
        {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 { self.dentry_cache.keys().next().cloned() } else { self.dentry_cache.keys().next_back().cloned() };
            if let Some(k) = victim { self.dentry_cache.remove(&k); }
        }
        self.dentry_cache.insert(key, CachedDentry::Hit(drec.clone()));
    }

    pub(crate) fn store_cached_dentry_miss(&mut self, parent_oid: u64, name: &str) {
        let key = (parent_oid, dentry_cache_key(name, self.case_insensitive));
        if self.dentry_cache.len() >= DENTRY_CACHE_CAPACITY && !self.dentry_cache.contains_key(&key)
        {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 { self.dentry_cache.keys().next().cloned() } else { self.dentry_cache.keys().next_back().cloned() };
            if let Some(k) = victim { self.dentry_cache.remove(&k); }
        }
        self.dentry_cache.insert(key, CachedDentry::Miss);
    }

    /// Pre-seed `dentry_cache` from a `readdir_oid` result for small/medium directories
    /// so immediate per-entry `stat` / `open` sweeps require zero B-Tree `DIR_REC` queries.
    pub(crate) fn seed_dentry_cache_from_drecs(&mut self, parent_oid: u64, drecs: &[FsDirRec]) {
        if drecs.len() <= 256 {
            for drec in drecs {
                self.store_cached_dentry_hit(parent_oid, drec);
            }
        }
    }

    #[inline]
    pub(crate) fn lookup_cached_inode(&self, oid: u64) -> Option<FsInodeVal> {
        self.inode_cache.get(&oid).cloned()
    }

    pub(crate) fn store_cached_inode(&mut self, oid: u64, ino: &FsInodeVal) {
        if self.inode_cache.len() >= INODE_CACHE_CAPACITY && !self.inode_cache.contains_key(&oid) {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 { self.inode_cache.keys().next().copied() } else { self.inode_cache.keys().next_back().copied() };
            if let Some(k) = victim { self.inode_cache.remove(&k); }
        }
        self.inode_cache.insert(oid, ino.clone());
    }

    fn insert_single_path_cache_slot(
        &mut self,
        key: (bool, String),
        val: Option<(String, ApfsNodeInfo)>,
    ) {
        if self.path_cache.len() >= PATH_CACHE_CAPACITY && !self.path_cache.contains_key(&key) {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 { self.path_cache.keys().next().cloned() } else { self.path_cache.keys().next_back().cloned() };
            if let Some(k) = victim { self.path_cache.remove(&k); }
        }
        self.path_cache.insert(key, val);
    }

    /// Record a `NotFound` path result. When `follow_leaf == false` (`lstat` miss), `stat`
    /// (`follow_leaf == true`) is also guaranteed `NotFound`; when `follow_leaf == true`,
    /// keep `(false, path)` untouched so `lstat` on a dangling symlink still succeeds.
    pub(crate) fn store_cached_path_miss(&mut self, path: &str, follow_leaf: bool) {
        self.insert_single_path_cache_slot((follow_leaf, String::from(path)), None);
        if !follow_leaf {
            self.insert_single_path_cache_slot((true, String::from(path)), None);
        }
    }

    /// Record a resolved path result, dual-seeding both `(true, path)` and `(false, path)`
    /// whenever the leaf is not a symlink and `follow_leaf == false` (or `canon == path`),
    /// eliminating back-to-back `stat` -> `lstat`/`open` duplicate walks.
    pub(crate) fn store_cached_path_hit(
        &mut self,
        path: &str,
        follow_leaf: bool,
        canon: &str,
        info: &ApfsNodeInfo,
    ) {
        let entry = Some((String::from(canon), info.clone()));
        self.insert_single_path_cache_slot((follow_leaf, String::from(path)), entry.clone());
        let non_symlink_leaf = !matches!(info.kind, ApfsNodeKind::Symlink { .. });
        if non_symlink_leaf && (!follow_leaf || canon == path) {
            self.insert_single_path_cache_slot((!follow_leaf, String::from(path)), entry);
        }
    }

    /// Cached list of all `APFS_TYPE_FILE_EXTENT` extents belonging to `data_oid`.
    pub(crate) fn read_extents_cached(
        &mut self,
        data_oid: u64,
    ) -> Result<Arc<[FsFileExtent]>, ApfsError> {
        if let Some(hit) = self.extent_cache.get(&data_oid) {
            return Ok(Arc::clone(hit));
        }
        let exts = self.read_extents(data_oid)?;
        let arc_exts: Arc<[FsFileExtent]> = Arc::from(exts);
        if self.extent_cache.len() >= EXTENT_CACHE_CAPACITY {
            let victim = if (CACHE_CLOCK_HAND.fetch_add(1, Ordering::Relaxed) & 1) == 0 { self.extent_cache.keys().next().copied() } else { self.extent_cache.keys().next_back().copied() };
            if let Some(k) = victim { self.extent_cache.remove(&k); }
        }
        self.extent_cache.insert(data_oid, Arc::clone(&arc_exts));
        Ok(arc_exts)
    }
}
