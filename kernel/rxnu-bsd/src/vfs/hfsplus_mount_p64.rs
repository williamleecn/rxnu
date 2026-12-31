#![forbid(unsafe_code)]

//! `HfsPlusVolume` Root VFS Fallback `lookup`, `stat`, & `readdir` Overlay Mergers (`Stage M33..M51`).

use super::super::*;
use super::{is_whiteout_path, record_hfs_cnid_path};
use rxnu_hfsplus::HfsNodeKind;

impl RamFs {
    pub(in crate::vfs) fn lookup_hfs_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/") || self.is_whiteout_unlocked(norm_path) {
            return None;
        }
        if self.has_dynamic_hfs_mounts() {
            if let Some(entry) = self.lookup_dynamic_hfs(norm_path) {
                return Some(entry);
            }
            if self.match_dynamic_hfs_mount(norm_path).is_some() {
                return None;
            }
        }
        let Some(hfs) = self.hfs_root.read().clone() else {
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

    pub(in crate::vfs) fn stat_hfs_fallback(&self, norm_path: &str) -> Option<VfsStatInfo> {
        if norm_path.starts_with("/dev/") || self.is_whiteout_unlocked(norm_path) {
            return None;
        }
        if self.has_dynamic_hfs_mounts() {
            if let Some(st) = self.stat_dynamic_hfs(norm_path) {
                return Some(st);
            }
            if self.match_dynamic_hfs_mount(norm_path).is_some() {
                return None;
            }
        }
        let Some(hfs) = self.hfs_root.read().clone() else {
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

    pub(in crate::vfs) fn merge_hfs_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) {
        if norm_dir == "/dev" || norm_dir.starts_with("/dev/") {
            return;
        }
        if self.has_dynamic_hfs_mounts() && self.merge_dynamic_hfs_readdir(norm_dir, seen) {
            return;
        }
        let Some(hfs) = self.hfs_root.read().clone() else {
            self.merge_apfs_root_readdir(norm_dir, seen);
            return;
        };
        let Ok(entries) = hfs.readdir_arc(norm_dir) else {
            return;
        };
        if !self.has_hfs_whiteouts.load(Ordering::Acquire) {
            for ent in entries.iter() {
                seen.entry(ent.name.clone()).or_insert((ent.dtype, ent.size));
            }
            return;
        }
        let whiteouts = self.hfs_whiteouts.read();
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
