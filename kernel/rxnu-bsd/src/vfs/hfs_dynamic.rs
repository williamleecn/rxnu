#![forbid(unsafe_code)]

//! Dynamic Read-Only / Lazy `HfsPlusVolume` Submount Support (`#167 mount("hfs", dir, flags, data)`
//! & `#159 unmount`), Longest-Prefix-First `hfs_dynamic_mounts` Routing, Symlink/Xattr/Readdir/PageSource
//! Dispatch, and Live `statfs64` / `getfsstat64` Entries for Mounted `.dmg` HFS+ Volumes.

use super::apfs_rw_mount::{alloc_apfs_mount_seq, normalize_apfs_fspec_device};
use super::xattr_firmlink::{
    translate_data_firmlink_to_canonical, VfsMountStatEntry, DATA_VOLUME_MOUNT_POINT,
};
use super::{normalize_vfs_path, FilePageSource, RamFs, VfsEntry, VfsStatInfo};
use crate::errno::{BsdResult, Errno};
use crate::mount_privexec_consts::{MNT_CMDFLAGS_MASK, MNT_RDONLY};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicI32, Ordering};
use rxnu_hfsplus::{HfsError, HfsNodeKind, HfsPlusVolume};

const DARWIN_MNT_LOCAL: u32 = 0x0000_1000;
const DARWIN_USER_VISIBLE_MNT_FLAGS_MASK: u32 = 0x00FF_0FFF;
const HFS_DEFAULT_IOSIZE: u32 = 1_048_576;

pub struct MountedDynamicHfsVolume {
    pub bsd_dev: String,
    pub mount_flags: AtomicI32,
    pub fsid0: i32,
    pub owner_uid: u32,
    pub mount_seq: u64,
    pub vol: Arc<HfsPlusVolume>,
}

fn map_hfs_err(e: HfsError) -> Errno {
    match e {
        HfsError::NotFound => Errno::Enoent,
        HfsError::NotADirectory => Errno::Enotdir,
        HfsError::IsADirectory => Errno::Eisdir,
        HfsError::SymlinkLoop => Errno::Eloop,
        HfsError::Storage(_) => Errno::Eio,
        _ => Errno::Einval,
    }
}

#[inline]
fn fold_dynamic_hfs_path(canonical_path: &str) -> String {
    translate_data_firmlink_to_canonical(canonical_path)
        .unwrap_or_else(|| String::from(canonical_path))
}

fn build_dynamic_hfs_statfs_entry(
    mnton: &str,
    mnt: &MountedDynamicHfsVolume,
) -> VfsMountStatEntry {
    let bsize = (mnt.vol.block_size() as u32).max(512);
    let blocks = (mnt.vol.total_blocks() as u64).max(16);
    let bfree = (mnt.vol.free_blocks() as u64).min(blocks);
    let files = (mnt.vol.file_count() as u64)
        .saturating_add(mnt.vol.folder_count() as u64)
        .max(16);
    let raw_flags = (mnt.mount_flags.load(Ordering::Acquire) & !MNT_CMDFLAGS_MASK) as u32;
    let stat_flags = DARWIN_MNT_LOCAL
        | (MNT_RDONLY as u32)
        | (raw_flags & DARWIN_USER_VISIBLE_MNT_FLAGS_MASK);
    let fb = mnt.fsid0.to_be_bytes();
    let vol_uuid = [
        0x52, 0x58, 0x4E, 0x55, 0x48, 0x46, 0x53, 0x2B, 0x80, 0x00, 0x00, 0x20, fb[0], fb[1],
        fb[2], fb[3],
    ];
    let vol_name = mnt.vol.volume_name();
    let fssubtype = if mnt.vol.signature() == 0x4858 { 2 } else { 1 };
    VfsMountStatEntry {
        fstype_id: 0x11,
        fssubtype,
        fstype_name: b"hfs",
        mnton: String::from(mnton),
        mntfrom: format!("/dev/{}", mnt.bsd_dev),
        bsize,
        iosize: bsize.max(HFS_DEFAULT_IOSIZE),
        blocks,
        bfree,
        bavail: bfree,
        files,
        ffree: bfree,
        fsid0: mnt.fsid0,
        owner: mnt.owner_uid,
        flags: stat_flags,
        vol_name: if vol_name.is_empty() {
            None
        } else {
            Some(String::from(vol_name))
        },
        vol_uuid: Some(vol_uuid),
    }
}

impl RamFs {
    fn canonical_dynamic_hfs_mount_key(&self, raw_dir: &str) -> BsdResult<String> {
        let resolved = self.resolve_symlink_target_path(raw_dir, true);
        let canonical = normalize_vfs_path(&resolved)?;
        Ok(fold_dynamic_hfs_path(&canonical))
    }

    #[inline]
    pub(crate) fn has_dynamic_hfs_mounts(&self) -> bool {
        self.hfs_dynamic_mounts.has_any_lockfree()
    }

    pub(crate) fn match_dynamic_hfs_mount(
        &self,
        norm_path: &str,
    ) -> Option<(String, Arc<MountedDynamicHfsVolume>, String)> {
        if self.hfs_dynamic_mounts.is_empty_lockfree() {
            return None;
        }
        let folded = fold_dynamic_hfs_path(&self.fold_firmlink_path(norm_path));
        let dyn_g = self.hfs_dynamic_mounts.read();
        for (mp, mnt) in dyn_g.iter() {
            if folded == *mp {
                return Some((mp.clone(), Arc::clone(mnt), String::from("/")));
            }
            if folded.starts_with(mp.as_str()) && folded.as_bytes().get(mp.len()) == Some(&b'/') {
                let rel = String::from(&folded[mp.len()..]);
                return Some((mp.clone(), Arc::clone(mnt), rel));
            }
        }
        None
    }

    /// Mounts a lazy zero-RAM-preload `HfsPlusVolume` backed by `raw_fspec` (`"/dev/[r]diskNsM"`)
    /// at `norm_dir` (e.g. `"/Volumes/Antigravity"`).
    pub fn mount_dynamic_hfs_from_fspec_with_owner(
        &self,
        raw_fspec: &str,
        norm_dir: &str,
        flags: i32,
        fsid0: i32,
        owner_uid: u32,
    ) -> BsdResult<()> {
        let mount_key = self.canonical_dynamic_hfs_mount_key(norm_dir)?;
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

        {
            let dyn_g = self.hfs_dynamic_mounts.read();
            if dyn_g
                .iter()
                .any(|(mp, m)| mp == &mount_key || m.bsd_dev == bsd_name)
            {
                return Err(Errno::Ebusy);
            }
        }

        let (dev, _base_lba) = disk
            .backing_block_device_and_start_lba()
            .ok_or(Errno::Enxio)?;
        let vol = HfsPlusVolume::mount_partition(Arc::clone(&dev))
            .or_else(|_| HfsPlusVolume::mount_auto(dev))
            .map_err(map_hfs_err)?;

        {
            let mut g = self.files.write();
            Self::ensure_parent_dirs_pub(&mut g, &mount_key);
            g.insert(mount_key.clone(), VfsEntry::Directory(mount_key.clone()));
        }
        // Clear any pre-mount stub directory permission override (e.g. `diskarbitrationd`'s
        // `mkdir("/Volumes/<vol>", 0o111)`) so the mounted volume root exposes authentic `0o755`.
        self.dir_mode_overrides.remove(&mount_key);

        let stored_flags = (flags & !MNT_CMDFLAGS_MASK) | MNT_RDONLY;
        let mounted = Arc::new(MountedDynamicHfsVolume {
            bsd_dev: bsd_name,
            mount_flags: AtomicI32::new(stored_flags),
            fsid0,
            owner_uid,
            mount_seq: alloc_apfs_mount_seq(),
            vol,
        });

        let mut dyn_g = self.hfs_dynamic_mounts.lock();
        dyn_g.retain(|(mp, _)| mp != &mount_key);
        dyn_g.push((mount_key, mounted));
        dyn_g.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(())
    }

    pub fn unmount_dynamic_hfs_volume(&self, norm_dir: &str) -> BsdResult<bool> {
        let mount_key = self.canonical_dynamic_hfs_mount_key(norm_dir)?;
        let detached = {
            let mut dyn_g = self.hfs_dynamic_mounts.lock();
            if let Some(pos) = dyn_g.iter().position(|(mp, _)| mp == &mount_key) {
                Some(dyn_g.remove(pos).1)
            } else {
                None
            }
        };
        let Some(_mnt) = detached else {
            return Ok(false);
        };
        self.dir_mode_overrides.remove(&mount_key);
        let prefix = format!("{}/", mount_key);
        crate::dylib_cache::invalidate_cached_hfs_path(&mount_key);
        self.ubc.invalidate_file(&mount_key);
        let keys: Vec<String> = self
            .files
            .read()
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for k in &keys {
            crate::dylib_cache::invalidate_cached_hfs_path(k);
            self.ubc.invalidate_file(k);
        }
        Ok(true)
    }

    pub(in crate::vfs) fn lookup_dynamic_hfs(&self, norm_path: &str) -> Option<VfsEntry> {
        let (mp, mnt, rel) = self.match_dynamic_hfs_mount(norm_path)?;
        let (canon_rel, info) = mnt.vol.lookup_path(&rel, false).ok()?;
        let full_canon = if canon_rel == "/" {
            mp
        } else {
            format!("{}{}", mp, canon_rel)
        };
        match info.kind {
            HfsNodeKind::Directory { .. } => Some(VfsEntry::Directory(full_canon)),
            HfsNodeKind::Symlink { target } => Some(VfsEntry::Symlink {
                path: full_canon,
                target,
            }),
            HfsNodeKind::RegularFile { .. } => {
                let src: Arc<dyn FilePageSource> = mnt.vol.make_node_page_source(&info).ok()?;
                Some(VfsEntry::StreamingApfsFile {
                    path: full_canon,
                    source: src,
                    mode: info.mode,
                })
            }
        }
    }

    pub(in crate::vfs) fn stat_dynamic_hfs(&self, norm_path: &str) -> Option<VfsStatInfo> {
        let (_mp, mnt, rel) = self.match_dynamic_hfs_mount(norm_path)?;
        let (_canon_rel, info) = mnt.vol.lookup_path(&rel, false).ok()?;
        Some(VfsStatInfo {
            mode: info.mode,
            ino: info.cnid as u64,
            size: info.size,
            mtime_sec: info.mtime_unix,
            mtime_nsec: 0,
        })
    }

    pub(in crate::vfs) fn merge_dynamic_hfs_readdir(
        &self,
        norm_dir: &str,
        seen: &mut BTreeMap<String, (u8, u64)>,
    ) -> bool {
        let Some((_mp, mnt, rel)) = self.match_dynamic_hfs_mount(norm_dir) else {
            return false;
        };
        if let Ok(entries) = mnt.vol.readdir_arc(&rel) {
            for ent in entries.iter() {
                seen.entry(ent.name.clone()).or_insert((ent.dtype, ent.size));
            }
        }
        true
    }

    pub(in crate::vfs) fn readlink_dynamic_hfs_component(&self, cand: &str) -> Option<String> {
        let (_mp, mnt, rel) = self.match_dynamic_hfs_mount(cand)?;
        if rel == "/" {
            return None;
        }
        mnt.vol.readlink(&rel).ok()
    }

    pub(in crate::vfs) fn get_dynamic_hfs_xattr(
        &self,
        folded_path: &str,
        attr_name: &str,
    ) -> Option<BsdResult<Vec<u8>>> {
        let (_mp, mnt, rel) = self.match_dynamic_hfs_mount(folded_path)?;
        match mnt.vol.get_xattr(&rel, attr_name, false) {
            Ok(Some(v)) => Some(Ok(v)),
            _ => Some(Err(Errno::Enoattr)),
        }
    }

    pub(in crate::vfs) fn list_dynamic_hfs_xattrs(
        &self,
        folded_path: &str,
        show_comp: bool,
        names: &mut BTreeSet<String>,
    ) -> bool {
        let Some((_mp, mnt, rel)) = self.match_dynamic_hfs_mount(folded_path) else {
            return false;
        };
        if let Ok(list) = mnt.vol.list_xattrs(&rel, false) {
            for n in list {
                if n != "com.apple.decmpfs" || show_comp {
                    names.insert(n);
                }
            }
        }
        true
    }

    /// Rejects any write or metadata mutation targeting a read-only dynamic HFS+ mount.
    #[inline]
    pub(crate) fn check_dynamic_hfs_writable(&self, norm_path: &str) -> BsdResult<()> {
        if self.match_dynamic_hfs_mount(norm_path).is_some() {
            return Err(Errno::Erofs);
        }
        Ok(())
    }

    pub(crate) fn append_dynamic_hfs_statfs_entries(&self, out: &mut Vec<VfsMountStatEntry>) {
        if self.hfs_dynamic_mounts.is_empty_lockfree() {
            return;
        }
        let mut snap: Vec<(String, Arc<MountedDynamicHfsVolume>)> =
            self.hfs_dynamic_mounts.read().clone();
        snap.sort_by_key(|(_, mnt)| mnt.mount_seq);
        for (mp, mnt) in snap {
            out.push(build_dynamic_hfs_statfs_entry(&mp, &mnt));
        }
    }

    pub(crate) fn match_dynamic_hfs_statfs_folded(
        &self,
        resolved_path: &str,
    ) -> Option<VfsMountStatEntry> {
        if self.hfs_dynamic_mounts.is_empty_lockfree() {
            return None;
        }
        let folded = fold_dynamic_hfs_path(resolved_path);
        let hit = {
            let dyn_g = self.hfs_dynamic_mounts.read();
            dyn_g
                .iter()
                .find(|(mp, _)| {
                    folded == *mp
                        || (folded.starts_with(mp.as_str())
                            && folded.as_bytes().get(mp.len()) == Some(&b'/'))
                })
                .map(|(mp, mnt)| (mp.clone(), Arc::clone(mnt)))
        };
        hit.map(|(mp, mnt)| build_dynamic_hfs_statfs_entry(&mp, &mnt))
    }
}
