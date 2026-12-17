#![forbid(unsafe_code)]

//! Phase LVII (`M282a` Part 2, `v56.0.0` GA — macOS 26.7.3 Tahoe) — Dynamic Read-Write
//! `NativeApfsVolume` Mount Lifecycle (`#167 mount("apfs", dir, flags, data_va)` & `#159 unmount`),
//! Longest-Prefix-First `apfs_dynamic_mounts` Routing, Subtree Hydration/Cleanup, & APFS `statfs64`.

use super::{map_apfs_err, MountedRwApfsDataVolume, RwApfsBackend};
use crate::errno::{BsdResult, Errno};
use crate::mount_privexec_consts::{MNT_CMDFLAGS_MASK, MNT_RDONLY};
use crate::vfs::xattr_firmlink::{VfsMountStatEntry, DATA_VOLUME_MOUNT_POINT};
use crate::vfs::{
    invalidate_global_page_cache_file, normalize_vfs_path, FilePageSource, NativeApfsPageSource,
    RamFs, VfsEntry,
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicI32, Ordering};
use rxnu_apfs::{ApfsCatalogEntry, NativeApfsContainer};
use rxnu_hal::sync::IrqSpinLock;

const DARWIN_MNT_LOCAL: u32 = 0x0000_1000;
const DARWIN_MNT_JOURNALED: u32 = 0x0080_0000;
const DARWIN_USER_VISIBLE_MNT_FLAGS_MASK: u32 = 0x00FF_0FFF;

/// Normalizes an `apfs_mount_args.fspec` device path (e.g. `"/dev/rdisk5"`, `"/dev/disk5"`,
/// `"rdisk5"`, or `"disk5"`) into `(canonical_block_dev_path, bsd_name)` -> `("/dev/disk5", "disk5")`.
pub fn normalize_apfs_fspec_device(raw_fspec: &str) -> BsdResult<(String, String)> {
    let trimmed = raw_fspec.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(Errno::Einval);
    }
    let tail: String = if let Some(rest) = trimmed.strip_prefix("/dev/") {
        String::from(rest)
    } else if trimmed.starts_with('/') {
        let norm = normalize_vfs_path(trimmed)?;
        String::from(norm.strip_prefix("/dev/").ok_or(Errno::Enodev)?)
    } else {
        String::from(trimmed)
    };
    let bsd_name = if let Some(stripped) = tail.strip_prefix("rdisk") {
        if stripped.is_empty() {
            return Err(Errno::Einval);
        }
        format!("disk{}", stripped)
    } else if tail.starts_with("disk") && tail.len() > 4 {
        tail
    } else {
        return Err(Errno::Enodev);
    };
    if bsd_name.contains('/') {
        return Err(Errno::Einval);
    }
    let dev_path = format!("/dev/{}", bsd_name);
    Ok((dev_path, bsd_name))
}

fn build_dynamic_apfs_statfs_entry(
    mnton: &str,
    mnt: &MountedRwApfsDataVolume,
) -> VfsMountStatEntry {
    let (bsd, _xid, _used, total_blks, free_blks, ino_cnt, _role) = mnt.telemetry_tuple();
    let raw_flags = (mnt.mount_flags.load(Ordering::Acquire) & !MNT_CMDFLAGS_MASK) as u32;
    let mut stat_flags =
        DARWIN_MNT_LOCAL | DARWIN_MNT_JOURNALED | (raw_flags & DARWIN_USER_VISIBLE_MNT_FLAGS_MASK);
    if !mnt.is_read_only() {
        stat_flags &= !(MNT_RDONLY as u32);
    }
    VfsMountStatEntry {
        fstype_id: 0x1A,
        fssubtype: 1,
        fstype_name: b"apfs",
        mnton: String::from(mnton),
        mntfrom: format!("/dev/{}", bsd),
        bsize: 4096,
        blocks: total_blks.max(16),
        bfree: free_blks,
        files: ino_cnt.saturating_add(free_blks.clamp(256, 65_536)),
        ffree: free_blks.clamp(256, 65_536),
        fsid0: mnt.fsid0,
        flags: stat_flags,
    }
}

impl RamFs {
    #[inline]
    pub fn is_dynamic_ramdisk_unit(&self, unit: u32) -> bool {
        self.dynamic_ramdisk_units.lock().contains(&unit)
    }

    /// Returns `true` if `disk{unit}` or any slice `disk{unit}s*` is currently mounted in `RamFs`.
    pub fn is_bsd_disk_unit_mounted(&self, unit: u32) -> bool {
        let exact = format!("disk{}", unit);
        let slice_pfx = format!("disk{}s", unit);
        let dyn_g = self.apfs_dynamic_mounts.lock();
        if dyn_g
            .iter()
            .any(|(_, m)| m.bsd_dev == exact || m.bsd_dev.starts_with(&slice_pfx))
        {
            return true;
        }
        drop(dyn_g);
        if let Some(data_m) = self.apfs_data_rw.lock().as_ref() {
            if data_m.bsd_dev == exact || data_m.bsd_dev.starts_with(&slice_pfx) {
                return true;
            }
        }
        false
    }

    pub(crate) fn match_dynamic_apfs_rw_mount(
        &self,
        norm_path: &str,
    ) -> Option<(Arc<MountedRwApfsDataVolume>, String)> {
        let folded = self.fold_firmlink_path(norm_path);
        let dyn_g = self.apfs_dynamic_mounts.lock();
        for (mp, mnt) in dyn_g.iter() {
            if folded == *mp {
                return Some((Arc::clone(mnt), String::from("/")));
            }
            if folded.starts_with(mp.as_str()) && folded.as_bytes().get(mp.len()) == Some(&b'/') {
                let rel = String::from(&folded[mp.len()..]);
                return Some((Arc::clone(mnt), rel));
            }
        }
        None
    }

    /// Opens `NativeApfsContainer` + `NativeApfsVolume` (`index 0`) from `raw_fspec` (`"/dev/[r]diskN"`),
    /// hydrates all persisted files/directories/symlinks/xattrs under `norm_dir`, and registers the
    /// writable CoW volume in `self.apfs_dynamic_mounts` (sorted longest-prefix-first).
    pub fn mount_dynamic_native_apfs_from_fspec(
        &self,
        raw_fspec: &str,
        norm_dir: &str,
        flags: i32,
        fsid0: i32,
    ) -> BsdResult<usize> {
        let canonical_dir = normalize_vfs_path(norm_dir)?;
        let mount_key = self.fold_firmlink_path(&canonical_dir);
        if mount_key == "/"
            || mount_key == "/dev"
            || mount_key.starts_with("/dev/")
            || mount_key == DATA_VOLUME_MOUNT_POINT
        {
            return Err(Errno::Ebusy);
        }

        let (dev_path, bsd_name) = normalize_apfs_fspec_device(raw_fspec)?;

        let disk = match self.lookup_ex(&dev_path, true) {
            Ok(VfsEntry::DiskDevice(d)) => d,
            Ok(_) => return Err(Errno::Enodev),
            Err(e) => return Err(e),
        };
        let stored_flags = flags & !MNT_CMDFLAGS_MASK;
        if (stored_flags & MNT_RDONLY) == 0 && !disk.writable {
            return Err(Errno::Erofs);
        }

        {
            let dyn_g = self.apfs_dynamic_mounts.lock();
            if dyn_g
                .iter()
                .any(|(mp, m)| mp == &mount_key || m.bsd_dev == bsd_name)
            {
                return Err(Errno::Ebusy);
            }
        }

        let (dev, base_lba) = disk
            .backing_block_device_and_start_lba()
            .ok_or(Errno::Enxio)?;
        let start_lba = if NativeApfsContainer::probe(&dev, base_lba) {
            base_lba
        } else if base_lba != 0 && NativeApfsContainer::probe(&dev, 0) {
            0
        } else if let Ok(gpt) = rxnu_storage::parse_gpt_from_device(dev.as_ref()) {
            gpt.partitions
                .iter()
                .find(|p| NativeApfsContainer::probe(&dev, p.first_lba))
                .map(|p| p.first_lba)
                .unwrap_or(base_lba)
        } else {
            base_lba
        };

        let vol = NativeApfsContainer::open(dev, start_lba)
            .map_err(map_apfs_err)?
            .open_volume(0)
            .map_err(map_apfs_err)?;

        let shared_vol = Arc::new(IrqSpinLock::new(vol));
        let (catalog, all_xattrs, root_xattrs) = {
            let mut vg = shared_vol.lock();
            let cat = vg.export_catalog_entries().map_err(map_apfs_err)?;
            let xas = vg.export_all_xattrs().map_err(map_apfs_err)?;
            let mut rxas = Vec::new();
            if let Ok(rnames) = vg.list_xattrs_nofollow("/") {
                for rn in rnames {
                    if let Ok(rv) = vg.get_xattr_nofollow("/", &rn) {
                        rxas.push((rn, rv));
                    }
                }
            }
            (cat, xas, rxas)
        };

        {
            let mut g = self.files.lock();
            Self::ensure_parent_dirs_pub(&mut g, &mount_key);
            g.insert(mount_key.clone(), VfsEntry::Directory(mount_key.clone()));
        }

        let mut imported = 0usize;
        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    let vfs_key = if path == "/" {
                        mount_key.clone()
                    } else {
                        format!("{}{}", mount_key, path)
                    };
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.hfs_whiteouts.lock().remove(&vfs_key);
                    g.insert(vfs_key.clone(), VfsEntry::Directory(vfs_key));
                    imported += 1;
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    let vfs_key = format!("{}{}", mount_key, path);
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.hfs_whiteouts.lock().remove(&vfs_key);
                    g.insert(
                        vfs_key.clone(),
                        VfsEntry::Symlink {
                            path: vfs_key,
                            target,
                        },
                    );
                    imported += 1;
                }
                ApfsCatalogEntry::RegularFile {
                    path,
                    oid,
                    mode,
                    size_bytes,
                } => {
                    let src: Arc<dyn FilePageSource> =
                        NativeApfsPageSource::new(Arc::clone(&shared_vol), oid, size_bytes);
                    let vfs_key = format!("{}{}", mount_key, path);
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.hfs_whiteouts.lock().remove(&vfs_key);
                    g.insert(
                        vfs_key.clone(),
                        VfsEntry::StreamingApfsFile {
                            path: vfs_key,
                            source: src,
                            mode: 0o100000 | (mode & 0o7777),
                        },
                    );
                    imported += 1;
                }
            }
        }

        if !root_xattrs.is_empty() || !all_xattrs.is_empty() {
            let mut xo = self.xattr_overlay.lock();
            for (attr_name, val) in root_xattrs {
                xo.entry(mount_key.clone())
                    .or_default()
                    .insert(attr_name, Some(val));
            }
            for (rel_path, attr_name, val) in all_xattrs {
                let vfs_key = if rel_path == "/" {
                    mount_key.clone()
                } else {
                    format!("{}{}", mount_key, rel_path)
                };
                xo.entry(vfs_key).or_default().insert(attr_name, Some(val));
            }
        }

        let mounted = Arc::new(MountedRwApfsDataVolume {
            backend: RwApfsBackend::Native(shared_vol),
            bsd_dev: bsd_name,
            mount_flags: AtomicI32::new(stored_flags),
            fsid0,
        });
        let mut dyn_g = self.apfs_dynamic_mounts.lock();
        dyn_g.retain(|(mp, _)| mp != &mount_key);
        dyn_g.push((mount_key, mounted));
        dyn_g.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(imported)
    }

    pub fn update_dynamic_apfs_mount_flags(&self, norm_dir: &str, stored_flags: i32) -> bool {
        let Ok(canonical_dir) = normalize_vfs_path(norm_dir) else {
            return false;
        };
        let mount_key = self.fold_firmlink_path(&canonical_dir);
        let dyn_g = self.apfs_dynamic_mounts.lock();
        if let Some((_, mnt)) = dyn_g.iter().find(|(mp, _)| mp == &mount_key) {
            mnt.mount_flags
                .store(stored_flags & !MNT_CMDFLAGS_MASK, Ordering::Release);
            return true;
        }
        false
    }

    /// Flushes and detaches a dynamically mounted APFS volume at `norm_dir`, removing all hydrated
    /// files, directories, symlinks, and xattrs under `norm_dir` while leaving `norm_dir` itself as
    /// an empty mountpoint directory so re-mounting reloads persisted CoW state from disk.
    pub fn unmount_dynamic_apfs_volume(&self, norm_dir: &str) -> BsdResult<bool> {
        let canonical_dir = normalize_vfs_path(norm_dir)?;
        let mount_key = self.fold_firmlink_path(&canonical_dir);
        let detached = {
            let mut dyn_g = self.apfs_dynamic_mounts.lock();
            if let Some(pos) = dyn_g.iter().position(|(mp, _)| mp == &mount_key) {
                Some(dyn_g.remove(pos).1)
            } else {
                None
            }
        };
        let Some(mnt) = detached else {
            return Ok(false);
        };

        mnt.flush_backend()?;

        let prefix = format!("{}/", mount_key);
        let mut removed_paths = Vec::new();
        let mut removed_cache_ids = Vec::new();
        {
            let mut g = self.files.lock();
            let keys: Vec<String> = g
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in keys {
                if let Some(VfsEntry::RegularFile { cache_id, .. }) = g.remove(&k) {
                    removed_cache_ids.push(cache_id.load(Ordering::Acquire));
                }
                removed_paths.push(k);
            }
            Self::ensure_parent_dirs_pub(&mut g, &mount_key);
            g.insert(mount_key.clone(), VfsEntry::Directory(mount_key.clone()));
        }

        for cid in removed_cache_ids {
            invalidate_global_page_cache_file(cid);
        }
        for p in &removed_paths {
            crate::dylib_cache::invalidate_cached_hfs_path(p);
            self.ubc.invalidate_file(p);
        }

        self.xattr_overlay
            .lock()
            .retain(|k, _| k != &mount_key && !k.starts_with(&prefix));
        self.mtime_overrides
            .lock()
            .retain(|k, _| !k.starts_with(&prefix));
        self.bsd_flags
            .lock()
            .retain(|k, _| !k.starts_with(&prefix));
        self.owner_overrides
            .lock()
            .retain(|k, _| !k.starts_with(&prefix));
        self.dir_mode_overrides
            .lock()
            .retain(|k, _| !k.starts_with(&prefix));
        self.hfs_whiteouts
            .lock()
            .retain(|k| !k.starts_with(&prefix));

        Ok(true)
    }

    pub(crate) fn flush_dynamic_apfs_rw_mounts(&self) -> BsdResult<()> {
        let list: Vec<Arc<MountedRwApfsDataVolume>> = self
            .apfs_dynamic_mounts
            .lock()
            .iter()
            .map(|(_, m)| Arc::clone(m))
            .collect();
        for m in list {
            m.flush_backend()?;
        }
        Ok(())
    }

    pub(crate) fn append_dynamic_apfs_statfs_entries(&self, out: &mut Vec<VfsMountStatEntry>) {
        let snap: Vec<(String, Arc<MountedRwApfsDataVolume>)> =
            self.apfs_dynamic_mounts.lock().clone();
        for (mp, mnt) in snap {
            out.push(build_dynamic_apfs_statfs_entry(&mp, &mnt));
        }
    }

    pub(crate) fn match_dynamic_apfs_statfs(&self, raw_path: &str) -> Option<VfsMountStatEntry> {
        let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
        let folded = self.fold_firmlink_path(&norm);
        let dyn_g = self.apfs_dynamic_mounts.lock();
        for (mp, mnt) in dyn_g.iter() {
            if folded == *mp
                || (folded.starts_with(mp.as_str())
                    && folded.as_bytes().get(mp.len()) == Some(&b'/'))
            {
                return Some(build_dynamic_apfs_statfs_entry(mp, mnt));
            }
        }
        None
    }
}
