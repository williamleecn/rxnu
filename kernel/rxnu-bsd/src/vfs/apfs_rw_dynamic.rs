#![forbid(unsafe_code)]

//! Phase LVII (`M282a` Part 2, `v56.0.0` GA) & Phase LVIII (`M287c` — macOS 26.7.3 Tahoe) —
//! Dynamic Read-Write `NativeApfsVolume` Mount Lifecycle (`#167 mount("apfs", dir, flags, data_va)`
//! & `#159 unmount`), Longest-Prefix-First `apfs_dynamic_mounts` Routing, Chronological `mount_seq`
//! `getfsstat64` Ordering, Subtree Hydration/Cleanup, & Live `ApfsVolumeStatSnapshot` `statfs64`.

#[path = "apfs_rw_dynamic_p62.rs"]
mod apfs_rw_dynamic_p62;

use super::{map_apfs_err, MountedRwApfsDataVolume, RwApfsBackend};
use crate::errno::{BsdResult, Errno};
use crate::mount_privexec_consts::{MNT_CMDFLAGS_MASK, MNT_RDONLY};
use crate::vfs::xattr_firmlink::{translate_data_firmlink_to_canonical, DATA_VOLUME_MOUNT_POINT};
use crate::vfs::{normalize_vfs_path, FilePageSource, NativeApfsPageSource, RamFs, VfsEntry};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_apfs::{ApfsCatalogEntry, NativeApfsContainer};
use rxnu_hal::sync::IrqSpinLock;

const APFS_DEFAULT_IOSIZE: u32 = 1_048_576;

static NEXT_APFS_MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(in crate::vfs) fn alloc_apfs_mount_seq() -> u64 {
    NEXT_APFS_MOUNT_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsVolumeStatSnapshot {
    pub bsd_dev: String,
    pub block_size: u32,
    pub iosize: u32,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub inode_count: u64,
    pub fssubtype: u32,
    pub vol_name: String,
    pub vol_uuid: [u8; 16],
}

impl MountedRwApfsDataVolume {
    pub fn statfs_snapshot(&self) -> ApfsVolumeStatSnapshot {
        match &self.backend {
            RwApfsBackend::Legacy { vol, .. } => {
                let v = vol.lock();
                let block_size = rxnu_apfs::APFS_BLOCK_SIZE as u32;
                let total_blocks = v.total_blocks();
                let free_blocks = v.free_blocks().min(total_blocks);
                let fb = self.fsid0.to_be_bytes();
                let vol_uuid = [
                    0x52, 0x58, 0x4E, 0x55, 0x41, 0x50, 0x46, 0x53, 0x80, 0x00, 0x00, 0x10, fb[0],
                    fb[1], fb[2], fb[3],
                ];
                ApfsVolumeStatSnapshot {
                    bsd_dev: self.bsd_dev.clone(),
                    block_size,
                    iosize: block_size.max(APFS_DEFAULT_IOSIZE),
                    total_blocks,
                    free_blocks,
                    inode_count: v.inode_count(),
                    fssubtype: 1,
                    vol_name: String::from(v.volume_name()),
                    vol_uuid,
                }
            }
            RwApfsBackend::Native(vol) => {
                let v = vol.lock();
                let block_size = (v.block_size() as u32).max(512);
                let total_blocks = v.total_blocks();
                let free_blocks = v.free_blocks().min(total_blocks);
                let (_, case_insensitive) =
                    rxnu_apfs::hash::drec_mode_from_incompat(v.apsb().incompat_features);
                ApfsVolumeStatSnapshot {
                    bsd_dev: self.bsd_dev.clone(),
                    block_size,
                    iosize: block_size.max(APFS_DEFAULT_IOSIZE),
                    total_blocks,
                    free_blocks,
                    inode_count: v.inode_count(),
                    fssubtype: if case_insensitive { 1 } else { 0 },
                    vol_name: String::from(v.volume_name()),
                    vol_uuid: v.apsb().vol_uuid,
                }
            }
        }
    }
}

#[inline]
fn fold_dynamic_mount_path(canonical_path: &str) -> String {
    translate_data_firmlink_to_canonical(canonical_path)
        .unwrap_or_else(|| String::from(canonical_path))
}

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

impl RamFs {
    #[inline]
    pub fn is_dynamic_ramdisk_unit(&self, unit: u32) -> bool {
        self.dynamic_ramdisk_units.lock().contains(&unit)
    }

    /// Returns `true` if `disk{unit}` or any slice `disk{unit}s*` is currently mounted in `RamFs`.
    pub fn is_bsd_disk_unit_mounted(&self, unit: u32) -> bool {
        let exact = format!("disk{}", unit);
        let slice_pfx = format!("disk{}s", unit);
        if self.apfs_dynamic_mounts.has_any_lockfree() {
            let dyn_g = self.apfs_dynamic_mounts.read();
            if dyn_g
                .iter()
                .any(|(_, m)| m.bsd_dev == exact || m.bsd_dev.starts_with(&slice_pfx))
            {
                return true;
            }
        }
        if self.hfs_dynamic_mounts.has_any_lockfree() {
            let hfs_dyn = self.hfs_dynamic_mounts.read();
            if hfs_dyn
                .iter()
                .any(|(_, m)| m.bsd_dev == exact || m.bsd_dev.starts_with(&slice_pfx))
            {
                return true;
            }
        }
        if self.apfs_data_rw.has_any_lockfree() {
            if let Some(m) = self.apfs_data_rw.read().as_ref() {
                if m.bsd_dev == exact || m.bsd_dev.starts_with(&slice_pfx) {
                    return true;
                }
            }
        }
        false
    }

    fn canonical_dynamic_mount_key(&self, raw_dir: &str) -> BsdResult<String> {
        let resolved = self.resolve_symlink_target_path(raw_dir, true);
        let canonical = normalize_vfs_path(&resolved)?;
        Ok(fold_dynamic_mount_path(&canonical))
    }

    pub(crate) fn match_dynamic_apfs_rw_mount(
        &self,
        norm_path: &str,
    ) -> Option<(Arc<MountedRwApfsDataVolume>, String)> {
        if self.apfs_dynamic_mounts.is_empty_lockfree() {
            return None;
        }
        let folded = fold_dynamic_mount_path(&self.fold_firmlink_path(norm_path));
        let dyn_g = self.apfs_dynamic_mounts.read();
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

    #[inline]
    pub fn mount_dynamic_native_apfs_from_fspec(
        &self,
        raw_fspec: &str,
        norm_dir: &str,
        flags: i32,
        fsid0: i32,
    ) -> BsdResult<usize> {
        self.mount_dynamic_native_apfs_from_fspec_with_owner(raw_fspec, norm_dir, flags, fsid0, 0)
    }

    /// Opens `NativeApfsContainer` + `NativeApfsVolume` (`index 0`) from `raw_fspec` (`"/dev/[r]diskN"`),
    /// hydrates all persisted files/directories/symlinks/xattrs under `norm_dir`, and registers the
    /// writable CoW volume in `self.apfs_dynamic_mounts` (sorted longest-prefix-first).
    pub fn mount_dynamic_native_apfs_from_fspec_with_owner(
        &self,
        raw_fspec: &str,
        norm_dir: &str,
        flags: i32,
        fsid0: i32,
        owner_uid: u32,
    ) -> BsdResult<usize> {
        let mount_key = self.canonical_dynamic_mount_key(norm_dir)?;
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
            let mut g = self.files.write();
            Self::ensure_parent_dirs_pub(&mut g, &mount_key);
            g.insert(mount_key.clone(), VfsEntry::Directory(mount_key.clone()));
        }
        // Clear any pre-mount stub directory permission override (e.g. `diskarbitrationd`'s
        // `mkdir("/Volumes/<vol>", 0o111)`) so the mounted volume root exposes authentic `0o755`.
        self.dir_mode_overrides.remove(&mount_key);

        let mut imported = 0usize;
        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    let vfs_key = if path == "/" {
                        mount_key.clone()
                    } else {
                        format!("{}{}", mount_key, path)
                    };
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.remove_whiteout(&vfs_key);
                    g.insert(vfs_key.clone(), VfsEntry::Directory(vfs_key));
                    imported += 1;
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    let vfs_key = format!("{}{}", mount_key, path);
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.remove_whiteout(&vfs_key);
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
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.remove_whiteout(&vfs_key);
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
            owner_uid,
            mount_seq: alloc_apfs_mount_seq(),
        });
        let mut dyn_g = self.apfs_dynamic_mounts.lock();
        dyn_g.retain(|(mp, _)| mp != &mount_key);
        dyn_g.push((mount_key, mounted));
        dyn_g.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(imported)
    }
}
