//! Lazy Zero-RAM-Preload `NativeApfsVolume` Root VFS Backend (macOS 26.7.3+ APFS BaseSystem).
//!
//! Mirrors `hfsplus_mount.rs`: `mount_native_apfs_root` stores only `Arc<MountedApfsRoot>`
//! (backed by `NativeApfsVolume`'s bounded B-Tree block, extent, path, directory, and `decmpfs`
//! LRU caches) and resolves all files, directories, symlinks, and extended attributes on demand
//! while keeping `/dev`, `/private/tmp`, `/private/var`, `RXNUOVL1`, and copy-up writes mutable
//! in the `RamFs` overlay.

use super::*;
use rxnu_apfs::{ApfsError, ApfsNodeKind};
use rxnu_hal::sync::IrqSpinLock;

const APFS_ROOT_METADATA_CACHE_BLOCKS: usize = 2_048;

static GLOBAL_APFS_OID_PATH_MAP: IrqSpinLock<BTreeMap<u64, String>> =
    IrqSpinLock::new(BTreeMap::new());

fn record_apfs_oid_path(oid: u64, path: &str) {
    if oid >= 2 && path.starts_with('/') && !path.contains('\0') {
        let mut g = GLOBAL_APFS_OID_PATH_MAP.lock();
        if g.len() < 16_384 {
            g.entry(oid).or_insert_with(|| String::from(path));
        }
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
                .map_or(false, |(_, info)| matches!(info.kind, ApfsNodeKind::Symlink { .. }));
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
        self.hfs_root.lock().is_some() || self.apfs_root.lock().is_some()
    }

    pub(super) fn resolve_apfs_oid_for_fsgetpath(&self, objid: u64) -> Option<String> {
        if let Some(cp) = GLOBAL_APFS_OID_PATH_MAP.lock().get(&objid).cloned() {
            if !is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), &cp) {
                return Some(cp);
            }
        }
        let apfs = self.apfs_root.lock().clone()?;
        let path_opt = apfs.vol.lock().resolve_oid_to_path(objid).ok()?;
        let p = path_opt?;
        if is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), &p) {
            return None;
        }
        record_apfs_oid_path(objid, &p);
        Some(p)
    }

    pub(super) fn readlink_apfs_root_component_with(
        apfs: &Arc<MountedApfsRoot>,
        cand: &str,
    ) -> Option<String> {
        let (_, info) = apfs.vol.lock().lookup_path(cand, false).ok()?;
        match info.kind {
            ApfsNodeKind::Symlink { target } => Some(target),
            _ => None,
        }
    }

    pub(super) fn fast_resolve_apfs_root_with(
        apfs: &Arc<MountedApfsRoot>,
        map: &BTreeMap<String, VfsEntry>,
        whiteouts: &alloc::collections::BTreeSet<String>,
        path: &str,
        follow_leaf: bool,
    ) -> Option<BsdResult<String>> {
        match apfs.vol.lock().lookup_path(path, follow_leaf) {
            Ok((canon, _)) => {
                if !canon.starts_with("/private/")
                    && !canon.starts_with("/dev/")
                    && !is_whiteout_path_apfs(whiteouts, &canon)
                    && !map.contains_key(&canon)
                {
                    return Some(Ok(canon));
                }
                None
            }
            Err(ApfsError::InvalidPath) => Some(Err(Errno::Eloop)),
            Err(_) => None,
        }
    }

    pub(super) fn lookup_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsEntry> {
        if norm_path.starts_with("/dev/")
            || is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), norm_path)
        {
            return None;
        }
        let apfs = self.apfs_root.lock().clone()?;
        let vol_key = Arc::as_ptr(&apfs) as usize;
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
            return Some(cached);
        }
        let (canon, info) = apfs.vol.lock().lookup_path(norm_path, false).ok()?;
        record_apfs_oid_path(info.oid, &canon);
        let built = match info.kind {
            ApfsNodeKind::Directory => VfsEntry::Directory(canon),
            ApfsNodeKind::Symlink { target } => VfsEntry::Symlink {
                path: canon,
                target,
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
                    path: canon,
                    source: src,
                    mode: info.mode,
                }
            }
        };
        crate::dylib_cache::insert_cached_hfs_entry(vol_key, norm_path, &built);
        Some(built)
    }

    pub(super) fn stat_apfs_root_fallback(&self, norm_path: &str) -> Option<VfsStatInfo> {
        if norm_path.starts_with("/dev/")
            || is_whiteout_path_apfs(&self.hfs_whiteouts.lock(), norm_path)
        {
            return None;
        }
        let apfs = self.apfs_root.lock().clone()?;
        let (canon, info) = apfs.vol.lock().lookup_path(norm_path, false).ok()?;
        record_apfs_oid_path(info.oid, &canon);
        Some(VfsStatInfo {
            mode: info.mode,
            ino: info.oid,
            size: info.size,
            mtime_sec: self.effective_mtime(norm_path, info.mtime_unix),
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
        let Ok(entries) = apfs.vol.lock().readdir_entries(norm_dir) else {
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
