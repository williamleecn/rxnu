#![forbid(unsafe_code)]

//! Dynamic Read-Write `NativeApfsVolume` Remount (`MNT_UPDATE`), Unmount Cleanup, Flush, and `statfs64` / `getfsstat64` Builders.

use super::{fold_dynamic_mount_path, MountedRwApfsDataVolume};
use crate::errno::{BsdResult, Errno};
use crate::mount_privexec_consts::{MNT_CMDFLAGS_MASK, MNT_RDONLY};
use crate::vfs::xattr_firmlink::VfsMountStatEntry;
use crate::vfs::{invalidate_global_page_cache_file, RamFs, VfsEntry};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

const DARWIN_MNT_LOCAL: u32 = 0x0000_1000;
const DARWIN_MNT_JOURNALED: u32 = 0x0080_0000;
const DARWIN_USER_VISIBLE_MNT_FLAGS_MASK: u32 = 0x00FF_0FFF;

fn build_dynamic_apfs_statfs_entry(
    mnton: &str,
    mnt: &MountedRwApfsDataVolume,
) -> VfsMountStatEntry {
    let snap = mnt.statfs_snapshot();
    let bsize = snap.block_size.max(512);
    let blocks = snap.total_blocks.max(16);
    let bfree = snap.free_blocks.min(blocks);
    let bavail = bfree;
    let ffree = bavail.saturating_mul((bsize / 1024).max(1) as u64);
    let files = snap.inode_count.saturating_add(ffree);
    let raw_flags = (mnt.mount_flags.load(Ordering::Acquire) & !MNT_CMDFLAGS_MASK) as u32;
    let mut stat_flags =
        DARWIN_MNT_LOCAL | DARWIN_MNT_JOURNALED | (raw_flags & DARWIN_USER_VISIBLE_MNT_FLAGS_MASK);
    if !mnt.is_read_only() {
        stat_flags &= !(MNT_RDONLY as u32);
    }
    VfsMountStatEntry {
        fstype_id: 0x1A,
        fssubtype: snap.fssubtype,
        fstype_name: b"apfs",
        mnton: String::from(mnton),
        mntfrom: format!("/dev/{}", snap.bsd_dev),
        bsize,
        iosize: snap.iosize,
        blocks,
        bfree,
        bavail,
        files,
        ffree,
        fsid0: mnt.fsid0,
        owner: mnt.owner_uid,
        flags: stat_flags,
        vol_name: if snap.vol_name.is_empty() {
            None
        } else {
            Some(snap.vol_name)
        },
        vol_uuid: Some(snap.vol_uuid),
    }
}

impl RamFs {
    /// Validates and applies an `MNT_UPDATE` flag transition on a dynamically mounted APFS volume,
    /// returning `Err(Errno::Erofs)` if transitioning `RDONLY -> RW` on a read-only `DiskDevice`.
    pub fn update_dynamic_apfs_mount_flags(
        &self,
        norm_dir: &str,
        stored_flags: i32,
    ) -> BsdResult<bool> {
        let mount_key = self.canonical_dynamic_mount_key(norm_dir)?;
        let mnt_opt = if self.apfs_dynamic_mounts.has_any_lockfree() {
            let dyn_g = self.apfs_dynamic_mounts.read();
            dyn_g
                .iter()
                .find(|(mp, _)| mp == &mount_key)
                .map(|(_, mnt)| Arc::clone(mnt))
        } else {
            None
        };
        let Some(mnt) = mnt_opt else {
            return Ok(false);
        };
        let clean_flags = stored_flags & !MNT_CMDFLAGS_MASK;
        if (clean_flags & MNT_RDONLY) == 0 {
            let dev_path = format!("/dev/{}", mnt.bsd_dev);
            if let Ok(VfsEntry::DiskDevice(disk)) = self.lookup_ex(&dev_path, true) {
                if !disk.writable {
                    return Err(Errno::Erofs);
                }
            }
        } else {
            mnt.flush_backend()?;
        }
        mnt.mount_flags.store(clean_flags, Ordering::Release);
        Ok(true)
    }

    /// Flushes and detaches a dynamically mounted APFS volume at `norm_dir`, removing all hydrated
    /// files, directories, symlinks, and xattrs under `norm_dir` while leaving `norm_dir` itself as
    /// an empty mountpoint directory so re-mounting reloads persisted CoW state from disk.
    pub fn unmount_dynamic_apfs_volume(&self, norm_dir: &str) -> BsdResult<bool> {
        let mount_key = self.canonical_dynamic_mount_key(norm_dir)?;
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
            let mut g = self.files.write();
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
        self.mtime_overrides.retain(|k, _| !k.starts_with(&prefix));
        self.bsd_flags.retain(|k, _| !k.starts_with(&prefix));
        self.owner_overrides.retain(|k, _| !k.starts_with(&prefix));
        self.dir_mode_overrides
            .retain(|k, _| k != &mount_key && !k.starts_with(&prefix));
        {
            let mut wo = self.hfs_whiteouts.write();
            wo.retain(|k| !k.starts_with(&prefix));
            self.has_hfs_whiteouts
                .store(!wo.is_empty(), Ordering::Release);
        }

        Ok(true)
    }

    pub(crate) fn flush_dynamic_apfs_rw_mounts(&self) -> BsdResult<()> {
        if self.apfs_dynamic_mounts.is_empty_lockfree() {
            return Ok(());
        }
        let list: Vec<Arc<MountedRwApfsDataVolume>> = self
            .apfs_dynamic_mounts
            .read()
            .iter()
            .map(|(_, m)| Arc::clone(m))
            .collect();
        for m in list {
            m.flush_backend()?;
        }
        Ok(())
    }

    pub(crate) fn append_dynamic_apfs_statfs_entries(&self, out: &mut Vec<VfsMountStatEntry>) {
        if self.apfs_dynamic_mounts.is_empty_lockfree() {
            return;
        }
        let mut snap: Vec<(String, Arc<MountedRwApfsDataVolume>)> =
            self.apfs_dynamic_mounts.read().clone();
        snap.sort_by_key(|(_, mnt)| mnt.mount_seq);
        for (mp, mnt) in snap {
            out.push(build_dynamic_apfs_statfs_entry(&mp, &mnt));
        }
    }

    pub(crate) fn match_dynamic_apfs_statfs_folded(
        &self,
        resolved_path: &str,
    ) -> Option<VfsMountStatEntry> {
        if self.apfs_dynamic_mounts.is_empty_lockfree() {
            return None;
        }
        let folded = fold_dynamic_mount_path(resolved_path);
        let hit = {
            let dyn_g = self.apfs_dynamic_mounts.read();
            dyn_g
                .iter()
                .find(|(mp, _)| {
                    folded == *mp
                        || (folded.starts_with(mp.as_str())
                            && folded.as_bytes().get(mp.len()) == Some(&b'/'))
                })
                .map(|(mp, mnt)| (mp.clone(), Arc::clone(mnt)))
        };
        hit.map(|(mp, mnt)| build_dynamic_apfs_statfs_entry(&mp, &mnt))
    }

    #[allow(dead_code)]
    pub(crate) fn match_dynamic_apfs_statfs(&self, raw_path: &str) -> Option<VfsMountStatEntry> {
        let resolved = self.resolve_symlink_target_path(raw_path, true);
        self.match_dynamic_apfs_statfs_folded(&resolved)
    }
}
