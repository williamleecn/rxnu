//! Lazy Zero-RAM-Preload `HfsPlusVolume` Root VFS Backend (`Stage M33..M51` — `BaseSystem_15.2_24C101.dmg`).
//!
//! Unlike RAM-preloaded archives, `mount_hfsplus_root` stores only `Arc<HfsPlusVolume>` (bounded LRU
//! zero-copy B-Tree node, dentry, path, and `64 KiB` cluster caches) and resolves all `54,920` files,
//! `12,466` directories, and `6,419` symlinks on demand while keeping `/dev`, `/private/tmp`,
//! `/private/var`, and copy-up edits mutable in the `RamFs` writable overlay, plus Stage M51
//! `GLOBAL_HFS_SOURCE_CACHE` canonical dylib/executable `FilePageSource` reuse!

use super::*;
use rxnu_hfsplus::HfsNodeKind;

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

    /// Unified symlink-aware path resolver checking `RamFs` overlay first, then mounted `HfsPlusVolume`.
    /// Stage M36 (`v6.1.0`) adds a zero-allocation `O(1)` `PathLruCache` fast-path for clean read-only
    /// `/System`, `/Library`, `/usr`, `/bin`, and `/sbin` paths untouched by `RamFs` overlay or whiteouts.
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
        let whiteouts = self.hfs_whiteouts.lock();

        if let Some(ref hfs) = hfs_opt {
            if !is_whiteout_path(&whiteouts, path) && is_overlay_free_canonical_hfs_candidate(map, path) {
                match hfs.lookup_path(path, follow_leaf) {
                    Ok((canon, _)) => {
                        if !canon.starts_with("/private/")
                            && !canon.starts_with("/dev/")
                            && !is_whiteout_path(&whiteouts, &canon)
                            && !map.contains_key(&canon)
                        {
                            return Ok(canon);
                        }
                    }
                    Err(rxnu_hfsplus::HfsError::SymlinkLoop) => return Err(Errno::Eloop),
                    Err(_) => {}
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
        Ok(self.fold_firmlink_path(&out))
    }

    pub(super) fn lookup_hfs_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/") || is_whiteout_path(&self.hfs_whiteouts.lock(), norm_path) {
            return None;
        }
        let hfs = self.hfs_root.lock().clone()?;
        let vol_key = Arc::as_ptr(&hfs) as usize;
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
            return Some(cached);
        }
        let (canon, info) = hfs.lookup_path(norm_path, false).ok()?;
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
        if norm_path.starts_with("/dev/") || is_whiteout_path(&self.hfs_whiteouts.lock(), norm_path) {
            return None;
        }
        let hfs = self.hfs_root.lock().clone()?;
        let (_, info) = hfs.lookup_path(norm_path, false).ok()?;
        Some(VfsStatInfo {
            mode: info.mode,
            ino: info.cnid as u64,
            size: info.size,
            mtime_sec: self.effective_mtime(norm_path, info.mtime_unix),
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
