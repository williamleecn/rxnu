//! Lazy Zero-RAM-Preload `HfsPlusVolume` Root VFS Backend (`Stage M33..M51` & `Wave 13` — `BaseSystem_15.2_24C101.dmg`).
//!
//! Unlike RAM-preloaded archives, `mount_hfsplus_root` stores only `Arc<HfsPlusVolume>` (bounded LRU
//! zero-copy B-Tree node, dentry, path, and `64 KiB` cluster caches) and resolves all `54,920` files,
//! `12,466` directories, and `6,419` symlinks on demand while keeping `/dev`, `/private/tmp`,
//! `/private/var`, and copy-up edits mutable in the `RamFs` writable overlay, plus Stage M51 & Wave 13
//! `GLOBAL_HFS_SOURCE_CACHE`, `GLOBAL_HFS_STAT_CACHE`, and negative `ENOENT` short-circuiting!

use super::*;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hfsplus::HfsNodeKind;

static GLOBAL_HFS_CNID_PATH_MAP: IrqSpinLock<BTreeMap<u64, String>> =
    IrqSpinLock::new(BTreeMap::new());

fn record_hfs_cnid_path(cnid: u32, path: &str) {
    if cnid >= 2 && path.starts_with('/') && !path.contains('\0') {
        let mut g = GLOBAL_HFS_CNID_PATH_MAP.lock();
        if g.len() < 16_384 {
            g.entry(cnid as u64).or_insert_with(|| String::from(path));
        }
    }
}

#[inline]
fn is_overlay_free_canonical_hfs_candidate(
    map: &BTreeMap<String, VfsEntry>,
    path: &str,
) -> bool {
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
            let mut g = self.files.lock();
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
        *self.hfs_root.lock() = Some(vol);
        Ok((files, folders))
    }

    pub fn mounted_hfsplus_root(&self) -> Option<Arc<HfsPlusVolume>> {
        self.hfs_root.lock().clone()
    }

    /// Resolves a 64-bit `obj_id` (`ATTR_CMN_FILEID` / `ATTR_CMN_OBJID` / HFS+ `CNID`) to its POSIX path
    /// for `#427 fsgetpath` & `#217 fsgetpath_ext` (`CoreServicesInternal` / `LaunchServices` / `lsd`).
    pub fn resolve_fsgetpath(&self, objid: u64) -> BsdResult<String> {
        if objid == 2 {
            return Ok(String::from("/"));
        }
        {
            let map = self.files.lock();
            for k in map.keys() {
                let ino = fnv1a_ino(k);
                if ino == objid || (ino & 0xFFFF_FFFF) == objid {
                    return Ok(k.clone());
                }
            }
        }
        let cached_cnid_path = GLOBAL_HFS_CNID_PATH_MAP.lock().get(&objid).cloned();
        if let Some(cp) = cached_cnid_path {
            let whiteout = is_whiteout_path(&self.hfs_whiteouts.lock(), &cp);
            if !whiteout {
                return Ok(cp);
            }
        }
        if objid <= u32::MAX as u64 {
            let hfs_opt = self.hfs_root.lock().clone();
            if let Some(hfs) = hfs_opt {
                if let Ok(Some(p)) = hfs.resolve_cnid_to_path(objid as u32) {
                    let whiteout = is_whiteout_path(&self.hfs_whiteouts.lock(), &p);
                    if !whiteout {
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

    /// Unified symlink-aware path resolver checking `RamFs` overlay first, then mounted `HfsPlusVolume`.
    /// Wave 13 adds zero-allocation `O(1)` positive, `VfsStatInfo`-seeding, and negative (`ENOENT`)
    /// short-circuit fast-paths for overlay-free immutable `/System`, `/Applications`, `/Library`,
    /// `/usr`, `/bin`, and `/sbin` paths while preserving `/var`, `/tmp`, `/etc` -> `RamFs` symlink crossings!
    pub(super) fn resolve_with_mounts(
        &self,
        map: &BTreeMap<String, VfsEntry>,
        path: &str,
        follow_leaf: bool,
    ) -> BsdResult<String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let hfs_opt = self.hfs_root.lock().clone();
        let apfs_opt = if hfs_opt.is_none() {
            self.apfs_root.lock().clone()
        } else {
            None
        };
        let whiteouts = self.hfs_whiteouts.lock();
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
            if !is_whiteout_path(&whiteouts, path) && is_overlay_free_canonical_hfs_candidate(map, path) {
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
                } else if let Some(ref apfs) = apfs_opt {
                    Self::readlink_apfs_root_component_with(apfs, &cand)
                } else {
                    None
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

    pub(super) fn lookup_hfs_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/")
            || is_whiteout_path(&self.hfs_whiteouts.lock(), norm_path)
        {
            return None;
        }
        let Some(hfs) = self.hfs_root.lock().clone() else {
            return self.lookup_apfs_root_fallback(norm_path);
        };
        let vol_key = Arc::as_ptr(&hfs) as usize;
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
            return Some(cached);
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, norm_path) {
            return None;
        }
        let (canon, info) = match hfs.lookup_path(norm_path, false) {
            Ok(v) => v,
            Err(rxnu_hfsplus::HfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, norm_path);
                return None;
            }
            Err(_) => return None,
        };
        record_hfs_cnid_path(info.cnid, &canon);
        crate::dylib_cache::insert_cached_hfs_stat(
            vol_key,
            norm_path,
            VfsStatInfo {
                mode: info.mode,
                ino: info.cnid as u64,
                size: info.size,
                mtime_sec: info.mtime_unix,
                mtime_nsec: 0,
            },
        );
        let built = match info.kind {
            HfsNodeKind::Directory { .. } => VfsEntry::Directory(canon),
            HfsNodeKind::Symlink { target } => VfsEntry::Symlink {
                path: canon,
                target,
            },
            HfsNodeKind::RegularFile { .. } => {
                let src: Arc<dyn FilePageSource> = hfs.make_node_page_source(&info).ok()?;
                VfsEntry::StreamingApfsFile {
                    path: canon,
                    source: src,
                    mode: info.mode,
                }
            }
        };
        crate::dylib_cache::insert_cached_hfs_entry(vol_key, norm_path, &built);
        Some(built)
    }

    pub(super) fn stat_hfs_fallback(&self, norm_path: &str) -> Option<VfsStatInfo> {
        if norm_path.starts_with("/dev/")
            || is_whiteout_path(&self.hfs_whiteouts.lock(), norm_path)
        {
            return None;
        }
        let Some(hfs) = self.hfs_root.lock().clone() else {
            return self.stat_apfs_root_fallback(norm_path);
        };
        let vol_key = Arc::as_ptr(&hfs) as usize;
        if let Some(mut cached_stat) =
            crate::dylib_cache::lookup_cached_hfs_stat(vol_key, norm_path)
        {
            let (s, ns) =
                self.effective_mtime_ns(norm_path, cached_stat.mtime_sec, cached_stat.mtime_nsec);
            cached_stat.mtime_sec = s;
            cached_stat.mtime_nsec = ns;
            return Some(cached_stat);
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, norm_path) {
            return None;
        }
        let (canon, info) = match hfs.lookup_path(norm_path, false) {
            Ok(v) => v,
            Err(rxnu_hfsplus::HfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, norm_path);
                return None;
            }
            Err(_) => return None,
        };
        record_hfs_cnid_path(info.cnid, &canon);
        let raw_stat = VfsStatInfo {
            mode: info.mode,
            ino: info.cnid as u64,
            size: info.size,
            mtime_sec: info.mtime_unix,
            mtime_nsec: 0,
        };
        crate::dylib_cache::insert_cached_hfs_stat(vol_key, norm_path, raw_stat);
        let (mtime_sec, mtime_nsec) =
            self.effective_mtime_ns(norm_path, raw_stat.mtime_sec, raw_stat.mtime_nsec);
        Some(VfsStatInfo {
            mtime_sec,
            mtime_nsec,
            ..raw_stat
        })
    }

    pub(super) fn merge_hfs_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) {
        if norm_dir == "/dev" || norm_dir.starts_with("/dev/") {
            return;
        }
        let Some(hfs) = self.hfs_root.lock().clone() else {
            self.merge_apfs_root_readdir(norm_dir, seen);
            return;
        };
        let Ok(entries) = hfs.readdir_arc(norm_dir) else {
            return;
        };
        let whiteouts = self.hfs_whiteouts.lock();
        if is_whiteout_path(&whiteouts, norm_dir) {
            return;
        }
        for ent in entries.iter() {
            let child_full = if norm_dir == "/" {
                format!("/{}", ent.name)
            } else {
                format!("{}/{}", norm_dir, ent.name)
            };
            if is_whiteout_path(&whiteouts, &child_full) {
                continue;
            }
            seen.entry(ent.name.clone()).or_insert((ent.dtype, ent.size));
        }
    }
}
