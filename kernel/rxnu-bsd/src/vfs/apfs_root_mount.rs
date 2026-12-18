//! Lazy Zero-RAM-Preload `NativeApfsVolume` Root VFS Backend (macOS 26.7.3+ APFS BaseSystem).
//!
//! Mirrors `hfsplus_mount.rs`: `mount_native_apfs_root` stores only `Arc<MountedApfsRoot>`
//! (backed by `NativeApfsVolume`'s bounded B-Tree block, extent, path, directory, and `decmpfs`
//! LRU caches) and resolves all files, directories, symlinks, and extended attributes on demand
//! while keeping `/dev`, `/private/tmp`, `/private/var`, `RXNUOVL1`, and copy-up writes mutable
//! in the `RamFs` overlay, accelerated by `O(1)` lock-free `dylib_cache` positive `VfsEntry` /
//! `VfsStatInfo` and negative `ENOENT` fast-paths (`dyld-1387.2` shared-cache probe storm guard).

use super::*;
use rxnu_apfs::{ApfsError, ApfsNodeInfo, ApfsNodeKind};
use rxnu_hal::sync::IrqSpinLock;

const APFS_ROOT_METADATA_CACHE_BLOCKS: usize = 2_048;

static GLOBAL_APFS_OID_PATH_MAP: IrqSpinLock<BTreeMap<(u64, u64), String>> =
    IrqSpinLock::new(BTreeMap::new());

fn record_apfs_oid_path(volume_cache_ns: u64, oid: u64, path: &str) {
    if oid >= 2 && path.starts_with('/') && !path.contains('\0') {
        let owned_path = String::from(path);
        let key = (volume_cache_ns, oid);
        let mut g = GLOBAL_APFS_OID_PATH_MAP.lock();
        if g.len() >= 16_384 && !g.contains_key(&key) {
            if let Some(&first_k) = g.keys().next() {
                g.remove(&first_k);
            }
        }
        g.entry(key).or_insert(owned_path);
    }
}

fn is_whiteout_path_apfs(whiteouts: &alloc::collections::BTreeSet<String>, path: &str) -> bool {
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

fn build_apfs_vfs_entry(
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

/// Mounted read-only lazy Apple APFS root volume descriptor with snapshotted statfs telemetry
/// and a disjoint 64-bit `GLOBAL_FILE_PAGE_CACHE` namespace (`bit 63 = 1`).
pub struct MountedApfsRoot {
    pub vol: Arc<IrqSpinLock<NativeApfsVolume>>,
    pub volume_cache_ns: u64,
    pub vol_name: String,
    pub block_size: u32,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub num_files: u64,
    pub num_directories: u64,
}

impl MountedApfsRoot {
    /// Returns a deterministic, collision-free `FilePageSource::cache_id` for APFS `oid`
    /// so repeated opens and hardlinks share `GLOBAL_FILE_PAGE_CACHE` & `GLOBAL_DYLIB_PREAD_CACHE`.
    #[inline]
    pub fn cache_id_for_oid(&self, oid: u64) -> u64 {
        self.volume_cache_ns | (oid & 0x0000_FFFF_FFFF_FFFF)
    }

    /// Returns a unique, non-zero `dylib_cache` volume key immune to heap `Arc` address reuse
    /// across distinct `RamFs` instances.
    #[inline]
    pub fn dylib_cache_vol_key(&self) -> usize {
        #[cfg(target_pointer_width = "64")]
        {
            self.volume_cache_ns as usize
        }
        #[cfg(not(target_pointer_width = "64"))]
        {
            ((self.volume_cache_ns >> 32) as usize) | 1
        }
    }
}

impl RamFs {
    /// Mounts a genuine Apple `NativeApfsVolume` lazily as the live root filesystem (`/`),
    /// matching `mount_hfsplus_root`: zero full-catalog RAM preload, `/tmp` placeholder cleanup
    /// when APFS provides `/tmp -> private/tmp`, and preserved writable `/private` & `/dev`.
    pub fn mount_native_apfs_root(
        &self,
        vol: Arc<IrqSpinLock<NativeApfsVolume>>,
    ) -> BsdResult<(u64, u64)> {
        let (vol_name, block_size, total_blocks, free_blocks, num_files, num_directories, has_tmp_symlink) = {
            let mut vg = vol.lock();
            vg.set_cache_capacity(APFS_ROOT_METADATA_CACHE_BLOCKS);
            let apsb = vg.apsb().clone();
            let has_tmp = vg
                .lookup_path("/tmp", false)
                .is_ok_and(|(_, info)| matches!(info.kind, ApfsNodeKind::Symlink { .. }));
            (
                apsb.volname,
                vg.block_size() as u32,
                vg.total_blocks(),
                vg.free_blocks(),
                apsb.num_files,
                apsb.num_directories,
                has_tmp,
            )
        };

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

        // Bit 63 = 1 guarantees zero overlap with low-32-bit RamFs IDs and HFS+ `(id << 32)` namespaces.
        let ns_slot = (alloc_file_page_cache_id() & 0x7FFF) << 48;
        let volume_cache_ns = 0x8000_0000_0000_0000u64 | ns_slot;
        *self.apfs_root.lock() = Some(Arc::new(MountedApfsRoot {
            vol,
            volume_cache_ns,
            vol_name,
            block_size: block_size.max(4096),
            total_blocks,
            free_blocks,
            num_files,
            num_directories,
        }));
        Ok((num_files, num_directories))
    }

    pub fn mounted_apfs_root(&self) -> Option<Arc<MountedApfsRoot>> {
        self.apfs_root.lock().clone()
    }

    /// Returns `true` when either a lazy HFS+ root or a lazy native APFS root volume is mounted.
    #[inline]
    pub fn has_mounted_disk_root(&self) -> bool {
        let has_hfs = self.hfs_root.lock().is_some();
        has_hfs || self.apfs_root.lock().is_some()
    }

    pub(super) fn resolve_apfs_oid_for_fsgetpath(&self, objid: u64) -> Option<String> {
        let apfs = self.apfs_root.lock().clone()?;
        // Bind outside `if let` so `GLOBAL_APFS_OID_PATH_MAP` drops BEFORE `self.hfs_whiteouts.lock()`!
        let cached_oid_path = {
            let g = GLOBAL_APFS_OID_PATH_MAP.lock();
            g.get(&(apfs.volume_cache_ns, objid)).cloned()
        };
        if let Some(cp) = cached_oid_path {
            let whiteout = is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), &cp);
            if !whiteout {
                return Some(cp);
            }
        }
        let path_opt = {
            let mut vg = apfs.vol.lock();
            vg.resolve_oid_to_path(objid).ok()?
        };
        let p = path_opt?;
        let whiteout = is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), &p);
        if whiteout {
            return None;
        }
        record_apfs_oid_path(apfs.volume_cache_ns, objid, &p);
        Some(p)
    }

    pub(super) fn readlink_apfs_root_component_with(
        apfs: &Arc<MountedApfsRoot>,
        cand: &str,
    ) -> Option<String> {
        let vol_key = apfs.dylib_cache_vol_key();
        if let Some(cached_entry) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, cand) {
            return match cached_entry {
                VfsEntry::Symlink { target, .. } => Some(target),
                _ => None,
            };
        }
        if let Some(st) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, cand) {
            if (st.mode & 0o170000) != 0o120000 {
                return None;
            }
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, cand) {
            return None;
        }

        let lookup_res = {
            let mut vg = apfs.vol.lock();
            vg.lookup_path(cand, false)
        };
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, cand);
                return None;
            }
            Err(_) => return None,
        };
        record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
        if canon == cand {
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
        match info.kind {
            ApfsNodeKind::Symlink { target } => {
                if canon == cand {
                    let sym_entry = VfsEntry::Symlink {
                        path: canon,
                        target: target.clone(),
                    };
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, cand, &sym_entry);
                }
                Some(target)
            }
            ApfsNodeKind::Directory => {
                if canon == cand {
                    let dir_entry = VfsEntry::Directory(canon);
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, cand, &dir_entry);
                }
                None
            }
            ApfsNodeKind::RegularFile { .. } => None,
        }
    }

    pub(super) fn fast_resolve_apfs_root_with(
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

    pub(super) fn lookup_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/") {
            return None;
        }
        let whiteout = is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), norm_path);
        if whiteout {
            return None;
        }
        let apfs = self.apfs_root.lock().clone()?;
        let vol_key = apfs.dylib_cache_vol_key();
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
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
        Some(built)
    }

    pub(super) fn stat_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsStatInfo> {
        if norm_path.starts_with("/dev/") {
            return None;
        }
        let whiteout = is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), norm_path);
        if whiteout {
            return None;
        }
        let apfs = self.apfs_root.lock().clone()?;
        let vol_key = apfs.dylib_cache_vol_key();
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
        Some(VfsStatInfo {
            mtime_sec,
            mtime_nsec,
            ..raw_stat
        })
    }

    pub(super) fn merge_apfs_root_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) {
        if norm_dir == "/dev" || norm_dir.starts_with("/dev/") {
            return;
        }
        let Some(apfs) = self.apfs_root.lock().clone() else {
            return;
        };
        let entries_opt = {
            let mut vg = apfs.vol.lock();
            vg.readdir_entries(norm_dir).ok()
        };
        let Some(entries) = entries_opt else {
            return;
        };
        let whiteouts = self.hfs_whiteouts.lock();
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
}
