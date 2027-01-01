#![forbid(unsafe_code)]

//! Lazy Zero-RAM-Preload `HfsPlusVolume` Root VFS Backend (`Stage M33..M51` & `Wave 13` — `BaseSystem_15.2_24C101.dmg`).
//!
//! Unlike RAM-preloaded archives, `mount_hfsplus_root` stores only `Arc<HfsPlusVolume>` (bounded LRU
//! zero-copy B-Tree node, dentry, path, and `64 KiB` cluster caches) and resolves all `54,920` files,
//! `12,466` directories, and `6,419` symlinks on demand while keeping `/dev`, `/private/tmp`,
//! `/private/var`, and copy-up edits mutable in the `RamFs` writable overlay, plus Stage M51 & Wave 13
//! `GLOBAL_HFS_SOURCE_CACHE`, `GLOBAL_HFS_STAT_CACHE`, and negative `ENOENT` short-circuiting!

#[path = "hfsplus_mount_p64.rs"]
mod hfsplus_mount_p64;

use super::*;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hfsplus::HfsNodeKind;

const HFS_CNID_PATH_SHARDS: usize = 16;
const HFS_CNID_PATH_SHARD_CAP: usize = 1_024; // 16 * 1,024 = 16,384 total

#[repr(align(64))]
struct AlignedHfsCnidShard(IrqRwLock<BTreeMap<u64, String>>);

impl AlignedHfsCnidShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn hfs_cnid_shard(cnid: u64) -> &'static IrqRwLock<BTreeMap<u64, String>> {
    let mut z = cnid.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    &GLOBAL_HFS_CNID_PATH_MAP[((z ^ (z >> 31)) as usize) & (HFS_CNID_PATH_SHARDS - 1)].0
}

static GLOBAL_HFS_CNID_PATH_MAP: [AlignedHfsCnidShard; HFS_CNID_PATH_SHARDS] = [
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
    AlignedHfsCnidShard::new(), AlignedHfsCnidShard::new(),
];

fn record_hfs_cnid_path(cnid: u32, path: &str) {
    if cnid >= 2 && path.starts_with('/') && !path.contains('\0') {
        let key = cnid as u64;
        let shard = hfs_cnid_shard(key);
        if shard.read().contains_key(&key) {
            return;
        }
        let mut g = shard.write();
        if g.len() < HFS_CNID_PATH_SHARD_CAP {
            g.entry(key).or_insert_with(|| String::from(path));
        }
    }
}

#[inline]
fn is_immutable_canonical_path_shape(path: &str) -> bool {
    if path.len() <= 1
        || !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains("/.")
    {
        return false;
    }
    if path.starts_with("/dev/")
        || path == "/dev"
        || path.starts_with("/private/")
        || path == "/private"
        || path.starts_with("/tmp/")
        || path == "/tmp"
        || path.starts_with("/var/")
        || path == "/var"
        || path.starts_with("/etc/")
        || path == "/etc"
    {
        return false;
    }
    if path == "/System/Volumes/Data" || path.starts_with("/System/Volumes/Data/") {
        return false;
    }
    true
}

#[inline]
fn is_overlay_free_canonical_hfs_candidate(
    map: &BTreeMap<String, VfsEntry>,
    path: &str,
) -> bool {
    if !is_immutable_canonical_path_shape(path) {
        return false;
    }
    for (idx, b) in path.bytes().enumerate().skip(1) {
        if b == b'/' && matches!(map.get(&path[..idx]), Some(VfsEntry::Symlink { .. })) {
            return false;
        }
    }
    !map.contains_key(path)
}

fn is_whiteout_path(whiteouts: &alloc::collections::BTreeSet<String>, path: &str) -> bool {
    if whiteouts.contains(path) {
        return true;
    }
    let mut cur = path;
    while let Some(slash) = cur.rfind('/') {
        if slash == 0 {
            break;
        }
        cur = &cur[..slash];
        if whiteouts.contains(cur) {
            return true;
        }
    }
    false
}

impl RamFs {
    /// Mounts an Apple TN1150 `HfsPlusVolume` as the live root filesystem (`/`), removing the
    /// boot-time empty `/tmp` placeholder directory when the HFS+ root volume provides the standard
    /// macOS `/tmp -> private/tmp` symlink (while preserving `/private/tmp` & `/dev` writable in `RamFs`).
    pub fn mount_hfsplus_root(&self, vol: Arc<HfsPlusVolume>) -> BsdResult<(u32, u32)> {
        let files = vol.file_count();
        let folders = vol.folder_count();
        let has_tmp_symlink = vol.readlink("/tmp").is_ok();
        {
            let mut g = self.files.write();
            if has_tmp_symlink {
                let tmp_has_children = g.keys().any(|k| k.starts_with("/tmp/"));
                if !tmp_has_children && matches!(g.get("/tmp"), Some(VfsEntry::Directory(_))) {
                    g.remove("/tmp");
                }
                g.entry(String::from("/private"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private")));
                g.entry(String::from("/private/tmp"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/tmp")));
                g.entry(String::from("/private/var"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var")));
                g.entry(String::from("/private/var/run"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var/run")));
            }
        }
        *self.hfs_root.write() = Some(vol);
        Ok((files, folders))
    }

    pub fn mounted_hfsplus_root(&self) -> Option<Arc<HfsPlusVolume>> {
        self.hfs_root.read().clone()
    }

    /// Resolves a 64-bit `obj_id` (`ATTR_CMN_FILEID` / `ATTR_CMN_OBJID` / HFS+ `CNID`) to its POSIX path
    /// for `#427 fsgetpath` & `#217 fsgetpath_ext` (`CoreServicesInternal` / `LaunchServices` / `lsd`).
    pub fn resolve_fsgetpath(&self, objid: u64) -> BsdResult<String> {
        if objid == 2 {
            return Ok(String::from("/"));
        }
        // Fast O(log N) shared-read lookup for APFS OIDs (which are small sequential integers)
        // BEFORE ever scanning `self.files` (eliminates O(N) full-map hash scans!).
        if objid < 0x1_0000_0000 {
            if let Some(p) = self.lookup_cached_apfs_oid_for_fsgetpath(objid) {
                return Ok(p);
            }
            if let Some(cp) = hfs_cnid_shard(objid).read().get(&objid).cloned() {
                if !self.is_whiteout_unlocked(&cp) {
                    return Ok(cp);
                }
            }
        }
        {
            let map = self.files.read();
            for k in map.keys() {
                let ino = fnv1a_ino(k);
                if ino == objid || (ino & 0xFFFF_FFFF) == objid {
                    return Ok(k.clone());
                }
            }
        }
        let cached_cnid_path = hfs_cnid_shard(objid).read().get(&objid).cloned();
        if let Some(cp) = cached_cnid_path {
            if !self.is_whiteout_unlocked(&cp) {
                return Ok(cp);
            }
        }
        if objid <= u32::MAX as u64 {
            let hfs_opt = self.hfs_root.read().clone();
            if let Some(hfs) = hfs_opt {
                if let Ok(Some(p)) = hfs.resolve_cnid_to_path(objid as u32) {
                    if !self.is_whiteout_unlocked(&p) {
                        return Ok(p);
                    }
                }
            }
        }
        if let Some(p) = self.resolve_apfs_oid_for_fsgetpath(objid) {
            return Ok(p);
        }
        Err(Errno::Enoent)
    }

    /// Lock-free-across-I/O symlink-aware path resolver: NEVER holds `self.files` or
    /// `self.hfs_whiteouts` while invoking `HfsPlusVolume` or `NativeApfsVolume` B-Tree/disk I/O!
    pub(super) fn resolve_path_unlocked(&self, path: &str, follow_leaf: bool) -> BsdResult<String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let hfs_opt = self.hfs_root.read().clone();
        let apfs_opt = if hfs_opt.is_none() {
            self.apfs_root.read().clone()
        } else {
            None
        };
        let apfs_data_opt = if hfs_opt.is_none() {
            self.apfs_data_lazy.read().clone()
        } else {
            None
        };
        let mut hfs_not_found_vol_key: Option<usize> = None;

        if let Some(ref hfs) = hfs_opt {
            if is_immutable_canonical_path_shape(path)
                && !self.is_whiteout_unlocked(path)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(path)
            {
                let vol_key = Arc::as_ptr(hfs) as usize;
                if let Some(cached_miss) = crate::dylib_cache::lookup_cached_hfs_resolved_miss(
                    vol_key,
                    follow_leaf,
                    path,
                ) {
                    if !cached_miss.starts_with("/private/")
                        && !cached_miss.starts_with("/dev/")
                        && is_immutable_canonical_path_shape(&cached_miss)
                        && !self.is_whiteout_unlocked(&cached_miss)
                        && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(&cached_miss)
                    {
                        return Ok(cached_miss);
                    }
                }
                match hfs.lookup_path(path, follow_leaf) {
                    Ok((canon, info)) => {
                        if !canon.starts_with("/private/")
                            && !canon.starts_with("/dev/")
                            && !self.is_whiteout_unlocked(&canon)
                            && !self.files.read().contains_key(&canon)
                        {
                            record_hfs_cnid_path(info.cnid, &canon);
                            crate::dylib_cache::insert_cached_hfs_stat(
                                vol_key,
                                &canon,
                                VfsStatInfo {
                                    mode: info.mode,
                                    ino: info.cnid as u64,
                                    size: info.size,
                                    mtime_sec: info.mtime_unix,
                                    mtime_nsec: 0,
                                },
                            );
                            return Ok(canon);
                        }
                    }
                    Err(rxnu_hfsplus::HfsError::SymlinkLoop) => return Err(Errno::Eloop),
                    Err(rxnu_hfsplus::HfsError::NotFound) => {
                        hfs_not_found_vol_key = Some(vol_key);
                        if crate::dylib_cache::is_cacheable_immutable_hfs_path(path) {
                            let parent = match path.rfind('/') {
                                Some(0) | None => "/",
                                Some(idx) => &path[..idx],
                            };
                            let parent_is_direct_dir = parent == "/"
                                || matches!(
                                    hfs.lookup_path(parent, false),
                                    Ok((ref cp, ref pi))
                                        if cp == parent
                                            && matches!(pi.kind, HfsNodeKind::Directory { .. })
                                );
                            let leaf_absent = !follow_leaf
                                || matches!(
                                    hfs.lookup_path(path, false),
                                    Err(rxnu_hfsplus::HfsError::NotFound)
                                );
                            if parent_is_direct_dir && leaf_absent {
                                let folded = self.fold_firmlink_path(path);
                                if crate::dylib_cache::is_cacheable_immutable_hfs_path(&folded)
                                    && is_immutable_canonical_path_shape(&folded)
                                    && !self.is_whiteout_unlocked(&folded)
                                    && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(&folded)
                                {
                                    crate::dylib_cache::insert_cached_hfs_resolved_miss(
                                        vol_key,
                                        follow_leaf,
                                        path,
                                        &folded,
                                    );
                                    crate::dylib_cache::insert_cached_hfs_negative_path(
                                        vol_key,
                                        &folded,
                                    );
                                    return Ok(folded);
                                }
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        } else if let Some(ref apfs) = apfs_opt {
            let shadowed_by_dyn_hfs = self.has_dynamic_hfs_mounts()
                && self.match_dynamic_hfs_mount(path).is_some();
            let shadowed_by_data = apfs_data_opt.is_some()
                && super::apfs_data_lazy::data_volume_rel_path(path).is_some();
            if !shadowed_by_dyn_hfs
                && !shadowed_by_data
                && is_immutable_canonical_path_shape(path)
                && !self.is_whiteout_unlocked(path)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(path)
            {
                if let Some(res) = self.fast_resolve_apfs_root_unlocked(apfs, path, follow_leaf) {
                    return res;
                }
            }
        }

        let mut pending: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .rev()
            .map(String::from)
            .collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let _ = resolved.pop();
                continue;
            }

            let is_last = pending.is_empty();
            let mut cand = String::new();
            for r in &resolved {
                cand.push('/');
                cand.push_str(r);
            }
            cand.push('/');
            cand.push_str(&seg);

            let (ram_found, ram_sym) = {
                let map = self.files.read();
                match map.get(&cand) {
                    Some(VfsEntry::Symlink { target, .. }) => (true, Some(target.clone())),
                    Some(_) => (true, None),
                    None => (false, None),
                }
            };
            let symlink_target = if ram_found {
                ram_sym
            } else if !cand.starts_with("/dev/") && !self.is_whiteout_unlocked(&cand) {
                if self.has_dynamic_hfs_mounts() && self.match_dynamic_hfs_mount(&cand).is_some() {
                    self.readlink_dynamic_hfs_component(&cand)
                } else if let Some(ref hfs) = hfs_opt {
                    hfs.readlink(&cand).ok()
                } else {
                    apfs_data_opt
                        .as_ref()
                        .and_then(|d| Self::readlink_apfs_data_component_with(d, &cand))
                        .or_else(|| {
                            apfs_opt
                                .as_ref()
                                .and_then(|a| Self::readlink_apfs_root_component_with(a, &cand))
                        })
                }
            } else {
                None
            };

            if (!is_last || follow_leaf) && symlink_target.is_some() {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(Errno::Eloop);
                }
                let target = symlink_target.unwrap();
                if target.starts_with('/') {
                    resolved.clear();
                }
                for t_seg in target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .rev()
                {
                    pending.push(String::from(t_seg));
                }
                continue;
            }
            resolved.push(seg);
        }

        let out = if resolved.is_empty() {
            String::from("/")
        } else {
            let mut s = String::new();
            for r in &resolved {
                s.push('/');
                s.push_str(r);
            }
            s
        };
        let folded = self.fold_firmlink_path(&out);
        if let Some(vol_key) = hfs_not_found_vol_key {
            if hops == 0
                && is_immutable_canonical_path_shape(&folded)
                && !self.is_whiteout_unlocked(&folded)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(&folded)
                && crate::dylib_cache::is_cacheable_immutable_hfs_path(path)
                && crate::dylib_cache::is_cacheable_immutable_hfs_path(&folded)
            {
                crate::dylib_cache::insert_cached_hfs_resolved_miss(
                    vol_key,
                    follow_leaf,
                    path,
                    &folded,
                );
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, &folded);
            }
        }
        Ok(folded)
    }

    /// Legacy compatibility shim for callers that already hold a `files` read reference.
    /// Prefer [`Self::resolve_path_unlocked`] so disk I/O never runs under `self.files`.
    #[allow(dead_code)]
    pub(super) fn resolve_with_mounts(
        &self,
        map: &BTreeMap<String, VfsEntry>,
        path: &str,
        follow_leaf: bool,
    ) -> BsdResult<String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let hfs_opt = self.hfs_root.read().clone();
        let apfs_opt = if hfs_opt.is_none() {
            self.apfs_root.read().clone()
        } else {
            None
        };
        let apfs_data_opt = if hfs_opt.is_none() {
            self.apfs_data_lazy.read().clone()
        } else {
            None
        };
        let whiteouts = self.hfs_whiteouts.read();
        let mut hfs_not_found_vol_key: Option<usize> = None;

        if let Some(ref hfs) = hfs_opt {
            if !is_whiteout_path(&whiteouts, path)
                && is_overlay_free_canonical_hfs_candidate(map, path)
            {
                let vol_key = Arc::as_ptr(hfs) as usize;
                if let Some(cached_miss) = crate::dylib_cache::lookup_cached_hfs_resolved_miss(
                    vol_key,
                    follow_leaf,
                    path,
                ) {
                    if !cached_miss.starts_with("/private/")
                        && !cached_miss.starts_with("/dev/")
                        && !is_whiteout_path(&whiteouts, &cached_miss)
                        && is_overlay_free_canonical_hfs_candidate(map, &cached_miss)
                    {
                        return Ok(cached_miss);
                    }
                }
                match hfs.lookup_path(path, follow_leaf) {
                    Ok((canon, info)) => {
                        if !canon.starts_with("/private/")
                            && !canon.starts_with("/dev/")
                            && !is_whiteout_path(&whiteouts, &canon)
                            && !map.contains_key(&canon)
                        {
                            record_hfs_cnid_path(info.cnid, &canon);
                            crate::dylib_cache::insert_cached_hfs_stat(
                                vol_key,
                                &canon,
                                VfsStatInfo {
                                    mode: info.mode,
                                    ino: info.cnid as u64,
                                    size: info.size,
                                    mtime_sec: info.mtime_unix,
                                    mtime_nsec: 0,
                                },
                            );
                            return Ok(canon);
                        }
                    }
                    Err(rxnu_hfsplus::HfsError::SymlinkLoop) => return Err(Errno::Eloop),
                    Err(rxnu_hfsplus::HfsError::NotFound) => {
                        hfs_not_found_vol_key = Some(vol_key);
                        if crate::dylib_cache::is_cacheable_immutable_hfs_path(path) {
                            let parent = match path.rfind('/') {
                                Some(0) | None => "/",
                                Some(idx) => &path[..idx],
                            };
                            let parent_is_direct_dir = parent == "/"
                                || matches!(
                                    hfs.lookup_path(parent, false),
                                    Ok((ref cp, ref pi))
                                        if cp == parent
                                            && matches!(pi.kind, HfsNodeKind::Directory { .. })
                                );
                            let leaf_absent = !follow_leaf
                                || matches!(
                                    hfs.lookup_path(path, false),
                                    Err(rxnu_hfsplus::HfsError::NotFound)
                                );
                            if parent_is_direct_dir && leaf_absent {
                                let folded = self.fold_firmlink_path(path);
                                if crate::dylib_cache::is_cacheable_immutable_hfs_path(&folded)
                                    && !is_whiteout_path(&whiteouts, &folded)
                                    && is_overlay_free_canonical_hfs_candidate(map, &folded)
                                {
                                    crate::dylib_cache::insert_cached_hfs_resolved_miss(
                                        vol_key,
                                        follow_leaf,
                                        path,
                                        &folded,
                                    );
                                    crate::dylib_cache::insert_cached_hfs_negative_path(
                                        vol_key,
                                        &folded,
                                    );
                                    return Ok(folded);
                                }
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        } else if let Some(ref apfs) = apfs_opt {
            let shadowed_by_data = apfs_data_opt.is_some()
                && super::apfs_data_lazy::data_volume_rel_path(path).is_some();
            if !shadowed_by_data
                && !is_whiteout_path(&whiteouts, path)
                && is_overlay_free_canonical_hfs_candidate(map, path)
            {
                if let Some(res) =
                    Self::fast_resolve_apfs_root_with(apfs, map, &whiteouts, path, follow_leaf)
                {
                    return res;
                }
            }
        }

        let mut pending: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .rev()
            .map(String::from)
            .collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let _ = resolved.pop();
                continue;
            }

            let is_last = pending.is_empty();
            let mut cand = String::new();
            for r in &resolved {
                cand.push('/');
                cand.push_str(r);
            }
            cand.push('/');
            cand.push_str(&seg);

            let symlink_target = if let Some(entry) = map.get(&cand) {
                match entry {
                    VfsEntry::Symlink { target, .. } => Some(target.clone()),
                    _ => None,
                }
            } else if !cand.starts_with("/dev/") && !is_whiteout_path(&whiteouts, &cand) {
                if let Some(ref hfs) = hfs_opt {
                    hfs.readlink(&cand).ok()
                } else {
                    apfs_data_opt
                        .as_ref()
                        .and_then(|d| Self::readlink_apfs_data_component_with(d, &cand))
                        .or_else(|| {
                            apfs_opt
                                .as_ref()
                                .and_then(|a| Self::readlink_apfs_root_component_with(a, &cand))
                        })
                }
            } else {
                None
            };

            if (!is_last || follow_leaf) && symlink_target.is_some() {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(Errno::Eloop);
                }
                let target = symlink_target.unwrap();
                if target.starts_with('/') {
                    resolved.clear();
                }
                for t_seg in target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .rev()
                {
                    pending.push(String::from(t_seg));
                }
            } else {
                resolved.push(seg);
            }
        }

        if resolved.is_empty() {
            return Ok(String::from("/"));
        }
        let mut out = String::new();
        for r in resolved {
            out.push('/');
            out.push_str(&r);
        }
        let folded = self.fold_firmlink_path(&out);
        if let Some(vol_key) = hfs_not_found_vol_key {
            if crate::dylib_cache::is_cacheable_immutable_hfs_path(path)
                && crate::dylib_cache::is_cacheable_immutable_hfs_path(&folded)
                && !folded.starts_with("/private/")
                && !folded.starts_with("/dev/")
                && !is_whiteout_path(&whiteouts, &folded)
                && is_overlay_free_canonical_hfs_candidate(map, &folded)
            {
                crate::dylib_cache::insert_cached_hfs_resolved_miss(
                    vol_key,
                    follow_leaf,
                    path,
                    &folded,
                );
            }
        }
        Ok(folded)
    }
}
