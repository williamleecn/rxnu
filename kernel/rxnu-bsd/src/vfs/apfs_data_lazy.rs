#![forbid(unsafe_code)]

//! Lazy Zero-RAM-Preload Same-Container Sibling `NativeApfsVolume` Data Mount
//! (`/System/Volumes/Data`, `APFS_VOL_ROLE_DATA = 0x0040`) for macOS 26.7.3+ Full Desktop.
//!
//! Works alongside `MountedApfsRoot` (System Volume, `APFS_VOL_ROLE_SYSTEM = 0x0001`) from
//! the same Apple APFS container with zero boot-time catalog preloading, disjoint page-cache
//! and `dylib_cache` namespaces, macOS `/usr/share/firmlinks` resolution order
//! (`RamFs` overlay / `RXNUOVL1` / runtime copy-up writes > Data volume > System volume),
//! and zero cross-volume `nx_omap` desynchronization.

use super::apfs_root_mount::{
    build_apfs_vfs_entry, is_whiteout_path_apfs, record_apfs_oid_path, MountedApfsRoot, SharedNativeApfsVol,
};
use super::xattr_firmlink::{
    DATA_VOLUME_MOUNT_POINT, MACOS_FIRMLINK_PREFIXES, XATTR_SHOWCOMPRESSION,
};
use super::*;
use rxnu_apfs::{ApfsError, ApfsNodeKind};
use rxnu_hal::sync::IrqSpinLock;

const APFS_DATA_METADATA_CACHE_BLOCKS: usize = 8_192;
const APFS_DATA_METADATA_READAHEAD_BLOCKS: usize = 16;

/// Maps a canonical VFS path to `(data_volume_rel_path, is_explicit_data_mount)`.
///
/// - `"/System/Volumes/Data"` -> `Some(("/", true))`
/// - `"/System/Volumes/Data/foo"` -> `Some(("/foo", true))`
/// - `"/Users/rxnu/..."` (any `MACOS_FIRMLINK_PREFIXES` hit) -> `Some(("/Users/rxnu/...", false))`
/// - Pure System paths (`"/System/Library/Frameworks/..."`, `"/bin/..."`) -> `None`
#[inline]
pub(super) fn data_volume_rel_path(norm_path: &str) -> Option<(&str, bool)> {
    if norm_path == DATA_VOLUME_MOUNT_POINT {
        return Some(("/", true));
    }
    if norm_path.starts_with(DATA_VOLUME_MOUNT_POINT)
        && norm_path.as_bytes().get(DATA_VOLUME_MOUNT_POINT.len()) == Some(&b'/')
    {
        return Some((&norm_path[DATA_VOLUME_MOUNT_POINT.len()..], true));
    }
    for &pfx in MACOS_FIRMLINK_PREFIXES {
        if norm_path == pfx
            || (norm_path.starts_with(pfx) && norm_path.as_bytes().get(pfx.len()) == Some(&b'/'))
        {
            return Some((norm_path, false));
        }
    }
    None
}

impl RamFs {
    /// Mounts an owned sibling `APFS_VOL_ROLE_DATA` (`0x0040`) `NativeApfsVolume` lazily at
    /// `/System/Volumes/Data` directly behind `IrqRwLock<NativeApfsVolume>` (zero `IrqSpinLock`).
    pub fn mount_native_apfs_data_lazy_owned(
        &self,
        mut vol: NativeApfsVolume,
    ) -> BsdResult<(u64, u64)> {
        vol.set_cache_capacity(APFS_DATA_METADATA_CACHE_BLOCKS);
        vol.set_readahead_blocks(APFS_DATA_METADATA_READAHEAD_BLOCKS);
        let apsb = vol.apsb().clone();
        let vol_name = apsb.volname;
        let block_size = vol.block_size() as u32;
        let total_blocks = vol.total_blocks();
        let free_blocks = vol.free_blocks();
        let num_files = apsb.num_files;
        let num_directories = apsb.num_directories;
        if !self.has_data_volume_firmlinks() {
            self.enable_data_volume_firmlinks();
        }
        let ns_slot = (alloc_file_page_cache_id() & 0x7FFF) << 48;
        let volume_cache_ns = 0x8000_0000_0000_0000u64 | ns_slot;
        let vol = SharedNativeApfsVol::from_owned(vol);
        *self.apfs_data_lazy.write() = Some(Arc::new(MountedApfsRoot {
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

    /// Mounts a sibling `APFS_VOL_ROLE_DATA` (`0x0040`) `NativeApfsVolume` lazily at
    /// `/System/Volumes/Data` (zero catalog preload, disjoint page/dylib cache namespace).
    pub fn mount_native_apfs_data_lazy(
        &self,
        vol: Arc<IrqSpinLock<NativeApfsVolume>>,
    ) -> BsdResult<(u64, u64)> {
        let (vol_name, block_size, total_blocks, free_blocks, num_files, num_directories) = {
            let mut vg = vol.lock();
            vg.set_cache_capacity(APFS_DATA_METADATA_CACHE_BLOCKS);
            vg.set_readahead_blocks(APFS_DATA_METADATA_READAHEAD_BLOCKS);
            let apsb = vg.apsb().clone();
            (
                apsb.volname,
                vg.block_size() as u32,
                vg.total_blocks(),
                vg.free_blocks(),
                apsb.num_files,
                apsb.num_directories,
            )
        };
        if !self.has_data_volume_firmlinks() {
            self.enable_data_volume_firmlinks();
        }
        let ns_slot = (alloc_file_page_cache_id() & 0x7FFF) << 48;
        let volume_cache_ns = 0x8000_0000_0000_0000u64 | ns_slot;
        let vol = SharedNativeApfsVol::from_spin_arc(vol);
        *self.apfs_data_lazy.write() = Some(Arc::new(MountedApfsRoot {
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

    pub fn mounted_apfs_data_lazy(&self) -> Option<Arc<MountedApfsRoot>> {
        self.apfs_data_lazy.read().clone()
    }

    pub(super) fn readlink_apfs_data_component_with(
        data_apfs: &Arc<MountedApfsRoot>,
        cand: &str,
    ) -> Option<String> {
        let (rel, _) = data_volume_rel_path(cand)?;
        let vol_key = data_apfs.dylib_cache_vol_key();
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, rel) {
            return match cached {
                VfsEntry::Symlink { target, .. } => Some(target),
                _ => None,
            };
        }
        if let Some(st) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, rel) {
            if (st.mode & 0o170000) != 0o120000 {
                return None;
            }
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, rel) {
            return None;
        }
        let lookup_res = data_apfs.vol.with_shared(|vg| vg.lookup_path_shared(rel, false));
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, rel);
                return None;
            }
            Err(_) => return None,
        };
        record_apfs_oid_path(data_apfs.volume_cache_ns, info.oid, cand);
        if canon == rel {
            crate::dylib_cache::insert_cached_hfs_stat(
                vol_key,
                rel,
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
                if canon == rel {
                    let sym = VfsEntry::Symlink {
                        path: String::from(cand),
                        target: target.clone(),
                    };
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, rel, &sym);
                }
                Some(target)
            }
            ApfsNodeKind::Directory => {
                if canon == rel {
                    let dir = VfsEntry::Directory(String::from(cand));
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, rel, &dir);
                }
                None
            }
            ApfsNodeKind::RegularFile { .. } => None,
        }
    }

    /// Returns `Some(Some(entry))` on hit, `Some(None)` on explicit `/System/Volumes/Data/...` miss
    /// (preventing System root leakage), or `None` to allow System volume fallthrough on firmlinks.
    pub(super) fn lookup_apfs_data_fallback(&self, norm_path: &str) -> Option<Option<VfsEntry>> {
        let data_apfs = self.apfs_data_lazy.read().clone()?;
        let (rel, explicit_data) = data_volume_rel_path(norm_path)?;
        let vol_key = data_apfs.dylib_cache_vol_key();
        if let Some(cached) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, norm_path) {
            if crate::sched::boot_audit::is_enabled() {
                let sz = match &cached {
                    VfsEntry::StreamingApfsFile { source, .. } => source.file_len(),
                    _ => 0,
                };
                crate::sched::boot_audit::record_file_access(
                    norm_path,
                    crate::sched::boot_audit::VOL_BIT_DATA,
                    crate::sched::boot_audit::ACC_OPEN,
                    sz,
                );
            }
            return Some(Some(cached));
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, rel) {
            return if explicit_data { Some(None) } else { None };
        }
        let lookup_res = data_apfs.vol.with_shared(|vg| vg.lookup_path_shared(rel, false));
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, rel);
                return if explicit_data { Some(None) } else { None };
            }
            Err(_) => return if explicit_data { Some(None) } else { None },
        };
        let display_path = if explicit_data { norm_path } else { &canon };
        record_apfs_oid_path(data_apfs.volume_cache_ns, info.oid, display_path);
        if canon == rel {
            crate::dylib_cache::insert_cached_hfs_stat(
                vol_key,
                rel,
                VfsStatInfo {
                    mode: info.mode,
                    ino: info.oid,
                    size: info.size,
                    mtime_sec: info.mtime_unix,
                    mtime_nsec: 0,
                },
            );
        }
        let built = build_apfs_vfs_entry(&data_apfs, display_path, &info);
        if canon == rel {
            crate::dylib_cache::insert_cached_hfs_entry(vol_key, norm_path, &built);
        }
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                display_path,
                crate::sched::boot_audit::VOL_BIT_DATA,
                crate::sched::boot_audit::ACC_OPEN,
                info.size,
            );
        }
        Some(Some(built))
    }

    pub(super) fn stat_apfs_data_fallback(&self, norm_path: &str) -> Option<Option<VfsStatInfo>> {
        let data_apfs = self.apfs_data_lazy.read().clone()?;
        let (rel, explicit_data) = data_volume_rel_path(norm_path)?;
        let vol_key = data_apfs.dylib_cache_vol_key();
        if let Some(mut cached_stat) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, rel) {
            let (s, ns) =
                self.effective_mtime_ns(norm_path, cached_stat.mtime_sec, cached_stat.mtime_nsec);
            cached_stat.mtime_sec = s;
            cached_stat.mtime_nsec = ns;
            if crate::sched::boot_audit::is_enabled() {
                crate::sched::boot_audit::record_file_access(
                    norm_path,
                    crate::sched::boot_audit::VOL_BIT_DATA,
                    crate::sched::boot_audit::ACC_STAT,
                    cached_stat.size,
                );
            }
            return Some(Some(cached_stat));
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, rel) {
            return if explicit_data { Some(None) } else { None };
        }
        let lookup_res = data_apfs.vol.with_shared(|vg| vg.lookup_path_shared(rel, false));
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, rel);
                return if explicit_data { Some(None) } else { None };
            }
            Err(_) => return if explicit_data { Some(None) } else { None },
        };
        let display_path = if explicit_data { norm_path } else { &canon };
        record_apfs_oid_path(data_apfs.volume_cache_ns, info.oid, display_path);
        let raw_stat = VfsStatInfo {
            mode: info.mode,
            ino: info.oid,
            size: info.size,
            mtime_sec: info.mtime_unix,
            mtime_nsec: 0,
        };
        if canon == rel {
            crate::dylib_cache::insert_cached_hfs_stat(vol_key, rel, raw_stat);
        }
        let (mtime_sec, mtime_nsec) =
            self.effective_mtime_ns(norm_path, raw_stat.mtime_sec, raw_stat.mtime_nsec);
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                display_path,
                crate::sched::boot_audit::VOL_BIT_DATA,
                crate::sched::boot_audit::ACC_STAT,
                raw_stat.size,
            );
        }
        Some(Some(VfsStatInfo {
            mtime_sec,
            mtime_nsec,
            ..raw_stat
        }))
    }

    /// Merges Data volume `readdir` entries into `seen`. Returns `true` when `norm_dir` is an
    /// explicit `/System/Volumes/Data` path so System root entries are not mixed into it.
    pub(super) fn merge_apfs_data_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) -> bool {
        let Some(data_apfs) = self.apfs_data_lazy.read().clone() else {
            return false;
        };
        let Some((rel, explicit_data)) = data_volume_rel_path(norm_dir) else {
            return false;
        };
        let entries_opt = data_apfs.vol.with_shared(|vg| vg.readdir_entries_shared(rel).ok());
        let Some(entries) = entries_opt else {
            return explicit_data;
        };
        if !self.has_hfs_whiteouts.load(Ordering::Acquire) {
            for ent in entries.iter() {
                seen.entry(ent.name.clone()).or_insert((ent.dtype, 0));
            }
        } else {
            let whiteouts = self.hfs_whiteouts.read();
            if is_whiteout_path_apfs(&whiteouts, norm_dir) {
                return explicit_data;
            }
            for ent in entries.iter() {
                let child_full = if norm_dir == "/" {
                    format!("/{}", ent.name)
                } else {
                    format!("{}/{}", norm_dir, ent.name)
                };
                if is_whiteout_path_apfs(&whiteouts, &child_full)
                    || is_whiteout_path_apfs(&whiteouts, &self.fold_firmlink_path(&child_full))
                {
                    continue;
                }
                seen.entry(ent.name.clone()).or_insert((ent.dtype, 0));
            }
        }
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                norm_dir,
                crate::sched::boot_audit::VOL_BIT_DATA,
                crate::sched::boot_audit::ACC_READDIR,
                0,
            );
        }
        explicit_data
    }

    pub(super) fn get_apfs_data_xattr(
        &self,
        folded: &str,
        attr_name: &str,
        options: i32,
    ) -> Option<BsdResult<Vec<u8>>> {
        let data_apfs = self.apfs_data_lazy.read().clone()?;
        let (rel, _) = data_volume_rel_path(folded)?;
        data_apfs.vol.with_shared(|vg| {
            if attr_name == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME
                && (options & XATTR_SHOWCOMPRESSION) == 0
            {
                if let Ok((_, info)) = vg.lookup_path_shared(rel, false) {
                    if (info.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0 {
                        return Some(Err(Errno::Enoattr));
                    }
                }
            }
            vg.get_xattr_nofollow(rel, attr_name).ok().map(Ok)
        })
    }

    pub(super) fn list_apfs_data_xattrs(
        &self,
        folded: &str,
        show_comp: bool,
        names: &mut BTreeSet<String>,
    ) {
        let Some(data_apfs) = self.apfs_data_lazy.read().clone() else {
            return;
        };
        let Some((rel, _)) = data_volume_rel_path(folded) else {
            return;
        };
        let (is_comp, list_res) = data_apfs.vol.with_shared(|vg| {
            let ic = vg
                .lookup_path_shared(rel, false)
                .map_or(false, |(_, i)| (i.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0);
            (ic, vg.list_xattrs_nofollow(rel))
        });
        if let Ok(apfs_list) = list_res {
            for n in apfs_list {
                let hide_rsrc =
                    is_comp && n == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME && !show_comp;
                if (n != rxnu_hfsplus::xattr_decmpfs::DECMPFS_XATTR_NAME || show_comp)
                    && !hide_rsrc
                {
                    names.insert(n);
                }
            }
        }
    }

    pub(super) fn resolve_apfs_data_oid_for_fsgetpath(&self, objid: u64) -> Option<String> {
        let data_apfs = self.apfs_data_lazy.read().clone()?;
        let path_opt = data_apfs.vol.with_shared(|vg| vg.resolve_oid_to_path_shared(objid).ok())?;
        let p = path_opt?;
        let display = if data_volume_rel_path(&p).is_some() {
            p
        } else if p == "/" {
            String::from(DATA_VOLUME_MOUNT_POINT)
        } else {
            format!("{}{}", DATA_VOLUME_MOUNT_POINT, p)
        };
        if self.is_whiteout_unlocked(&display) {
            return None;
        }
        record_apfs_oid_path(data_apfs.volume_cache_ns, objid, &display);
        Some(display)
    }
}
