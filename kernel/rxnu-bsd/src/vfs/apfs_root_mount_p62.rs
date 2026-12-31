#![forbid(unsafe_code)]

//! Lazy `NativeApfsVolume` Root VFS Fast-Resolve, `lookup`/`stat` Fallbacks, and `readdir` Overlay Merger.

use super::*;
use rxnu_apfs::ApfsNodeInfo;

pub(in crate::vfs) fn build_apfs_vfs_entry(
    apfs: &Arc<MountedApfsRoot>,
    canon: &str,
    info: &ApfsNodeInfo,
) -> VfsEntry {
    match &info.kind {
        ApfsNodeKind::Directory => VfsEntry::Directory(String::from(canon)),
        ApfsNodeKind::Symlink { target } => VfsEntry::Symlink {
            path: String::from(canon),
            target: target.clone(),
        },
        ApfsNodeKind::RegularFile { .. } => {
            let cid = apfs.cache_id_for_oid(info.oid);
            let src: Arc<dyn FilePageSource> = NativeApfsPageSource::new_with_cache_id(
                Arc::clone(&apfs.vol),
                info.oid,
                info.size,
                cid,
            );
            VfsEntry::StreamingApfsFile {
                path: String::from(canon),
                source: src,
                mode: info.mode,
            }
        }
    }
}

#[inline]
fn has_ramfs_overlay_or_symlink_prefix(
    map: &BTreeMap<String, VfsEntry>,
    canon_path: &str,
) -> bool {
    if map.contains_key(canon_path) {
        return true;
    }
    for (idx, b) in canon_path.bytes().enumerate().skip(1) {
        if b == b'/' && matches!(map.get(&canon_path[..idx]), Some(VfsEntry::Symlink { .. })) {
            return true;
        }
    }
    false
}

impl RamFs {
    /// Lock-free-across-APFS-I/O fast path for resolving immutable APFS root paths:
    /// NEVER holds `self.files` or `self.hfs_whiteouts` while `apfs.vol.lock()` runs!
    pub(in crate::vfs) fn fast_resolve_apfs_root_unlocked(
        &self,
        apfs: &Arc<MountedApfsRoot>,
        path: &str,
        follow_leaf: bool,
    ) -> Option<BsdResult<String>> {
        let vol_key = apfs.dylib_cache_vol_key();
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, path) {
            return None;
        }
        if let Some(st) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, path) {
            let is_symlink = (st.mode & 0o170000) == 0o120000;
            if (!follow_leaf || !is_symlink)
                && !self.is_whiteout_unlocked(path)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(path)
            {
                return Some(Ok(String::from(path)));
            }
        }
        if let Some(canon) =
            crate::dylib_cache::lookup_cached_hfs_resolved_hit(vol_key, follow_leaf, path)
        {
            if !canon.starts_with("/private/")
                && !canon.starts_with("/dev/")
                && !self.is_whiteout_unlocked(&canon)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(&canon)
            {
                return Some(Ok(canon));
            }
        }

        let parent_for_miss = match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        };
        let cached_parent_dir: Option<bool> = if parent_for_miss == "/" {
            Some(true)
        } else {
            crate::dylib_cache::lookup_cached_hfs_stat(vol_key, parent_for_miss)
                .map(|pst| (pst.mode & 0o170000) == 0o040000)
        };

        // Acquire ONLY `apfs.vol.lock()` with ZERO `RamFs` locks held!
        let (lookup_res, fresh_parent_info) = {
            let mut vg = apfs.vol.lock();
            match vg.lookup_path(path, follow_leaf) {
                Ok(v) => (Ok(v), None),
                Err(ApfsError::NotFound) => {
                    let mut seeded_parent: Option<ApfsNodeInfo> = None;
                    let parent_is_direct_dir = match cached_parent_dir {
                        Some(is_dir) => is_dir,
                        None => match vg.lookup_path(parent_for_miss, false) {
                            Ok((cp, pi)) if cp == parent_for_miss => {
                                let is_dir = matches!(pi.kind, ApfsNodeKind::Directory);
                                seeded_parent = Some(pi);
                                is_dir
                            }
                            _ => false,
                        },
                    };
                    let leaf_absent = !follow_leaf
                        || !parent_is_direct_dir
                        || matches!(vg.lookup_path(path, false), Err(ApfsError::NotFound));
                    (
                        Err((ApfsError::NotFound, parent_is_direct_dir && leaf_absent)),
                        seeded_parent,
                    )
                }
                Err(e) => (Err((e, false)), None),
            }
        };

        if let Some(pinfo) = fresh_parent_info {
            if !parent_for_miss.starts_with("/private/")
                && !parent_for_miss.starts_with("/dev/")
                && !self.is_whiteout_unlocked(parent_for_miss)
                && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(parent_for_miss)
            {
                record_apfs_oid_path(apfs.volume_cache_ns, pinfo.oid, parent_for_miss);
                crate::dylib_cache::insert_cached_hfs_stat(
                    vol_key,
                    parent_for_miss,
                    VfsStatInfo {
                        mode: pinfo.mode,
                        ino: pinfo.oid,
                        size: pinfo.size,
                        mtime_sec: pinfo.mtime_unix,
                        mtime_nsec: 0,
                    },
                );
            }
        }

        match lookup_res {
            Ok((canon, info)) => {
                if !canon.starts_with("/private/")
                    && !canon.starts_with("/dev/")
                    && !self.is_whiteout_unlocked(&canon)
                    && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(&canon)
                {
                    record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
                    crate::dylib_cache::insert_cached_hfs_stat(
                        vol_key,
                        &canon,
                        VfsStatInfo {
                            mode: info.mode,
                            ino: info.oid,
                            size: info.size,
                            mtime_sec: info.mtime_unix,
                            mtime_nsec: 0,
                        },
                    );
                    if canon == path || !matches!(info.kind, ApfsNodeKind::Symlink { .. }) {
                        let built = build_apfs_vfs_entry(apfs, &canon, &info);
                        crate::dylib_cache::insert_cached_hfs_entry(vol_key, &canon, &built);
                    }
                    if canon != path {
                        crate::dylib_cache::insert_cached_hfs_resolved_hit(
                            vol_key,
                            follow_leaf,
                            path,
                            &canon,
                        );
                    }
                    return Some(Ok(canon));
                }
                None
            }
            Err((ApfsError::NotFound, direct_absent)) => {
                if direct_absent
                    && !self.is_whiteout_unlocked(path)
                    && !self.has_ramfs_overlay_or_symlink_prefix_unlocked(path)
                {
                    crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, path);
                }
                None
            }
            Err((ApfsError::InvalidPath, _)) => Some(Err(Errno::Eloop)),
            Err(_) => None,
        }
    }

    pub(in crate::vfs) fn fast_resolve_apfs_root_with(
        apfs: &Arc<MountedApfsRoot>,
        map: &BTreeMap<String, VfsEntry>,
        whiteouts: &alloc::collections::BTreeSet<String>,
        path: &str,
        follow_leaf: bool,
    ) -> Option<BsdResult<String>> {
        let vol_key = apfs.dylib_cache_vol_key();
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, path) {
            return None;
        }
        if let Some(st) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, path) {
            let is_symlink = (st.mode & 0o170000) == 0o120000;
            if (!follow_leaf || !is_symlink)
                && !is_whiteout_path_apfs(whiteouts, path)
                && !has_ramfs_overlay_or_symlink_prefix(map, path)
            {
                return Some(Ok(String::from(path)));
            }
        }
        if let Some(canon) =
            crate::dylib_cache::lookup_cached_hfs_resolved_hit(vol_key, follow_leaf, path)
        {
            if !canon.starts_with("/private/")
                && !canon.starts_with("/dev/")
                && !is_whiteout_path_apfs(whiteouts, &canon)
                && !has_ramfs_overlay_or_symlink_prefix(map, &canon)
            {
                return Some(Ok(canon));
            }
        }

        let parent_for_miss = match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        };
        let cached_parent_dir: Option<bool> = if parent_for_miss == "/" {
            Some(true)
        } else {
            crate::dylib_cache::lookup_cached_hfs_stat(vol_key, parent_for_miss)
                .map(|pst| (pst.mode & 0o170000) == 0o040000)
        };

        let (lookup_res, fresh_parent_info) = {
            let mut vg = apfs.vol.lock();
            match vg.lookup_path(path, follow_leaf) {
                Ok(v) => (Ok(v), None),
                Err(ApfsError::NotFound) => {
                    let mut seeded_parent: Option<ApfsNodeInfo> = None;
                    let parent_is_direct_dir = match cached_parent_dir {
                        Some(is_dir) => is_dir,
                        None => match vg.lookup_path(parent_for_miss, false) {
                            Ok((cp, pi)) if cp == parent_for_miss => {
                                let is_dir = matches!(pi.kind, ApfsNodeKind::Directory);
                                seeded_parent = Some(pi);
                                is_dir
                            }
                            _ => false,
                        },
                    };
                    let leaf_absent = !follow_leaf
                        || !parent_is_direct_dir
                        || matches!(vg.lookup_path(path, false), Err(ApfsError::NotFound));
                    (
                        Err((ApfsError::NotFound, parent_is_direct_dir && leaf_absent)),
                        seeded_parent,
                    )
                }
                Err(e) => (Err((e, false)), None),
            }
        };

        if let Some(pinfo) = fresh_parent_info {
            if !parent_for_miss.starts_with("/private/")
                && !parent_for_miss.starts_with("/dev/")
                && !is_whiteout_path_apfs(whiteouts, parent_for_miss)
                && !has_ramfs_overlay_or_symlink_prefix(map, parent_for_miss)
            {
                record_apfs_oid_path(apfs.volume_cache_ns, pinfo.oid, parent_for_miss);
                crate::dylib_cache::insert_cached_hfs_stat(
                    vol_key,
                    parent_for_miss,
                    VfsStatInfo {
                        mode: pinfo.mode,
                        ino: pinfo.oid,
                        size: pinfo.size,
                        mtime_sec: pinfo.mtime_unix,
                        mtime_nsec: 0,
                    },
                );
            }
        }

        match lookup_res {
            Ok((canon, info)) => {
                if !canon.starts_with("/private/")
                    && !canon.starts_with("/dev/")
                    && !is_whiteout_path_apfs(whiteouts, &canon)
                    && !has_ramfs_overlay_or_symlink_prefix(map, &canon)
                {
                    record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
                    crate::dylib_cache::insert_cached_hfs_stat(
                        vol_key,
                        &canon,
                        VfsStatInfo {
                            mode: info.mode,
                            ino: info.oid,
                            size: info.size,
                            mtime_sec: info.mtime_unix,
                            mtime_nsec: 0,
                        },
                    );
                    if canon == path || !matches!(info.kind, ApfsNodeKind::Symlink { .. }) {
                        let built = build_apfs_vfs_entry(apfs, &canon, &info);
                        crate::dylib_cache::insert_cached_hfs_entry(vol_key, &canon, &built);
                    }
                    if canon != path {
                        crate::dylib_cache::insert_cached_hfs_resolved_hit(
                            vol_key,
                            follow_leaf,
                            path,
                            &canon,
                        );
                    }
                    return Some(Ok(canon));
                }
                None
            }
            Err((ApfsError::NotFound, direct_absent)) => {
                if direct_absent
                    && !is_whiteout_path_apfs(whiteouts, path)
                    && !has_ramfs_overlay_or_symlink_prefix(map, path)
                {
                    crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, path);
                }
                None
            }
            Err((ApfsError::InvalidPath, _)) => Some(Err(Errno::Eloop)),
            Err(_) => None,
        }
    }

    pub(in crate::vfs) fn lookup_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/") || self.is_whiteout_unlocked(norm_path) {
            return None;
        }
        if let Some(data_res) = self.lookup_apfs_data_fallback(norm_path) {
            return data_res;
        }
        let apfs = self.apfs_root.read().clone()?;
        let vol_key = apfs.dylib_cache_vol_key();
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
            if crate::sched::boot_audit::is_enabled() {
                let sz = match &cached {
                    VfsEntry::StreamingApfsFile { source, .. } => source.file_len(),
                    _ => 0,
                };
                crate::sched::boot_audit::record_file_access(
                    norm_path,
                    crate::sched::boot_audit::VOL_BIT_SYS,
                    crate::sched::boot_audit::ACC_OPEN,
                    sz,
                );
            }
            return Some(cached);
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, norm_path) {
            return None;
        }
        let lookup_res = {
            let mut vg = apfs.vol.lock();
            vg.lookup_path(norm_path, false)
        };
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, norm_path);
                return None;
            }
            Err(_) => return None,
        };
        record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
        if canon == norm_path {
            crate::dylib_cache::insert_cached_hfs_stat(
                vol_key,
                &canon,
                VfsStatInfo {
                    mode: info.mode,
                    ino: info.oid,
                    size: info.size,
                    mtime_sec: info.mtime_unix,
                    mtime_nsec: 0,
                },
            );
        }
        let built = build_apfs_vfs_entry(&apfs, &canon, &info);
        if canon == norm_path {
            crate::dylib_cache::insert_cached_hfs_entry(vol_key, norm_path, &built);
        }
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                &canon,
                crate::sched::boot_audit::VOL_BIT_SYS,
                crate::sched::boot_audit::ACC_OPEN,
                info.size,
            );
        }
        Some(built)
    }

    pub(in crate::vfs) fn stat_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsStatInfo> {
        if norm_path.starts_with("/dev/") || self.is_whiteout_unlocked(norm_path) {
            return None;
        }
        if let Some(data_res) = self.stat_apfs_data_fallback(norm_path) {
            return data_res;
        }
        let apfs = self.apfs_root.read().clone()?;
        let vol_key = apfs.dylib_cache_vol_key();
        if let Some(mut cached_stat) =
            crate::dylib_cache::lookup_cached_hfs_stat(vol_key, norm_path)
        {
            let (s, ns) =
                self.effective_mtime_ns(norm_path, cached_stat.mtime_sec, cached_stat.mtime_nsec);
            cached_stat.mtime_sec = s;
            cached_stat.mtime_nsec = ns;
            if crate::sched::boot_audit::is_enabled() {
                crate::sched::boot_audit::record_file_access(
                    norm_path,
                    crate::sched::boot_audit::VOL_BIT_SYS,
                    crate::sched::boot_audit::ACC_STAT,
                    cached_stat.size,
                );
            }
            return Some(cached_stat);
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, norm_path) {
            return None;
        }
        let lookup_res = {
            let mut vg = apfs.vol.lock();
            vg.lookup_path(norm_path, false)
        };
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, norm_path);
                return None;
            }
            Err(_) => return None,
        };
        record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
        let raw_stat = VfsStatInfo {
            mode: info.mode,
            ino: info.oid,
            size: info.size,
            mtime_sec: info.mtime_unix,
            mtime_nsec: 0,
        };
        if canon == norm_path {
            crate::dylib_cache::insert_cached_hfs_stat(vol_key, norm_path, raw_stat);
        }
        let (mtime_sec, mtime_nsec) =
            self.effective_mtime_ns(norm_path, raw_stat.mtime_sec, raw_stat.mtime_nsec);
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                &canon,
                crate::sched::boot_audit::VOL_BIT_SYS,
                crate::sched::boot_audit::ACC_STAT,
                raw_stat.size,
            );
        }
        Some(VfsStatInfo {
            mtime_sec,
            mtime_nsec,
            ..raw_stat
        })
    }

    pub(in crate::vfs) fn merge_apfs_root_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) {
        if norm_dir == "/dev" || norm_dir.starts_with("/dev/") {
            return;
        }
        if self.merge_apfs_data_readdir(norm_dir, seen) {
            return;
        }
        let Some(apfs) = self.apfs_root.read().clone() else {
            return;
        };
        let entries_opt = {
            let mut vg = apfs.vol.lock();
            vg.readdir_entries(norm_dir).ok()
        };
        let Some(entries) = entries_opt else {
            return;
        };
        if !self.has_hfs_whiteouts.load(Ordering::Acquire) {
            for ent in entries.iter() {
                seen.entry(ent.name.clone()).or_insert((ent.dtype, 0));
            }
        } else {
            let whiteouts = self.hfs_whiteouts.read();
            if is_whiteout_path_apfs(&whiteouts, norm_dir) {
                return;
            }
            for ent in entries.iter() {
                let child_full = if norm_dir == "/" {
                    format!("/{}", ent.name)
                } else {
                    format!("{}/{}", norm_dir, ent.name)
                };
                if is_whiteout_path_apfs(&whiteouts, &child_full) {
                    continue;
                }
                seen.entry(ent.name.clone()).or_insert((ent.dtype, 0));
            }
        }
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                norm_dir,
                crate::sched::boot_audit::VOL_BIT_SYS,
                crate::sched::boot_audit::ACC_READDIR,
                0,
            );
        }
    }
}
