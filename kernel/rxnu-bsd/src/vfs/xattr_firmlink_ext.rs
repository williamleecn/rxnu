//! Symlink-Aware Multi-Mount `statfs64` / `fstatfs64` / `getfsstat64` Table & Fast `st_dev` (`fsid0`)
//! Resolution across `/`, `/dev`, `/System/Volumes/Data`, FAT32, and Dynamic APFS Mounts.

use super::{map_canonical_to_nofirmlink_data_path, VfsMountStatEntry, DATA_VOLUME_MOUNT_POINT};
use crate::vfs::{normalize_vfs_path, RamFs};
use alloc::{format, string::String, vec::Vec};

const DARWIN_MNT_LOCAL: u32 = 0x0000_1000;
const DARWIN_MNT_ROOTFS: u32 = 0x0000_4000;
const DARWIN_MNT_JOURNALED: u32 = 0x0080_0000;
const DARWIN_MNT_DONTBROWSE: u32 = 0x0010_0000;
const APFS_DEFAULT_IOSIZE: u32 = 1_048_576;

impl RamFs {
    pub fn active_mount_entries(&self) -> Vec<VfsMountStatEntry> {
        let mut list = Vec::with_capacity(6);
        if let Some(hfs) = self.mounted_hfsplus_root() {
            let total_files = (hfs.file_count() as u64) + (hfs.folder_count() as u64);
            let bsize = hfs.block_size() as u32;
            let blocks = hfs.total_blocks() as u64;
            let bfree = (hfs.free_blocks() as u64).min(blocks);
            list.push(VfsMountStatEntry {
                fstype_id: 0x11,
                fssubtype: 1, // Journaled HFS+ (`HFSJ`)
                fstype_name: b"hfs",
                mnton: String::from("/"),
                mntfrom: String::from("/dev/disk0s2"),
                bsize,
                iosize: bsize.max(4096),
                blocks,
                bfree,
                bavail: bfree,
                files: total_files.max(1024),
                ffree: 32_768.min(total_files.max(1024)),
                fsid0: 0x0100_0002,
                owner: 0,
                flags: DARWIN_MNT_LOCAL | DARWIN_MNT_ROOTFS | DARWIN_MNT_JOURNALED,
                vol_name: None,
                vol_uuid: None,
            });
        } else if let Some(apfs) = self.mounted_apfs_root() {
            let total_files = apfs.num_files.saturating_add(apfs.num_directories);
            let bsize = apfs.block_size;
            let blocks = apfs.total_blocks.max(16);
            let bfree = apfs.free_blocks.min(blocks);
            list.push(VfsMountStatEntry {
                fstype_id: 0x1A,
                fssubtype: 1, // Case-insensitive APFS
                fstype_name: b"apfs",
                mnton: String::from("/"),
                mntfrom: String::from("/dev/disk4s1"),
                bsize,
                iosize: bsize.max(APFS_DEFAULT_IOSIZE),
                blocks,
                bfree,
                bavail: bfree,
                files: total_files.max(1024),
                ffree: 32_768.min(total_files.max(1024)),
                fsid0: 0x0100_0001,
                owner: 0,
                flags: DARWIN_MNT_LOCAL | DARWIN_MNT_ROOTFS | DARWIN_MNT_JOURNALED,
                vol_name: Some(apfs.vol_name.clone()),
                vol_uuid: None,
            });
        } else {
            let file_cnt = self.files.read().len() as u64;
            list.push(VfsMountStatEntry {
                fstype_id: 0x1A,
                fssubtype: 1, // Case-insensitive APFS
                fstype_name: b"apfs",
                mnton: String::from("/"),
                mntfrom: String::from("/dev/disk0s1"),
                bsize: 4096,
                iosize: APFS_DEFAULT_IOSIZE,
                blocks: 262_144,
                bfree: 196_608,
                bavail: 196_608,
                files: file_cnt + 4096,
                ffree: 4096,
                fsid0: 0x0100_0001,
                owner: 0,
                flags: DARWIN_MNT_LOCAL | DARWIN_MNT_ROOTFS | DARWIN_MNT_JOURNALED,
                vol_name: None,
                vol_uuid: None,
            });
        }

        list.push(VfsMountStatEntry {
            fstype_id: 0x13,
            fssubtype: 0,
            fstype_name: b"devfs",
            mnton: String::from("/dev"),
            mntfrom: String::from("devfs"),
            bsize: 512,
            iosize: 4096,
            blocks: 2,
            bfree: 0,
            bavail: 0,
            files: 64,
            ffree: 0,
            fsid0: 0x0200_0001,
            owner: 0,
            flags: DARWIN_MNT_LOCAL | DARWIN_MNT_DONTBROWSE,
            vol_name: None,
            vol_uuid: None,
        });

        if self.has_data_volume_firmlinks() {
            let data_mnt_opt = if self.apfs_data_rw.has_any_lockfree() {
                self.apfs_data_rw.read().clone()
            } else {
                None
            };
            if let Some(data_mnt) = data_mnt_opt {
                let snap = data_mnt.statfs_snapshot();
                let bsize = snap.block_size.max(512);
                let blocks = snap.total_blocks.max(16);
                let bfree = snap.free_blocks.min(blocks);
                let bavail = bfree;
                let ffree = bavail.saturating_mul((bsize / 1024).max(1) as u64);
                let files = snap.inode_count.saturating_add(ffree);
                list.push(VfsMountStatEntry {
                    fstype_id: 0x1A,
                    fssubtype: snap.fssubtype,
                    fstype_name: b"apfs",
                    mnton: String::from(DATA_VOLUME_MOUNT_POINT),
                    mntfrom: format!("/dev/{}", snap.bsd_dev),
                    bsize,
                    iosize: snap.iosize,
                    blocks,
                    bfree,
                    bavail,
                    files,
                    ffree,
                    fsid0: data_mnt.fsid0,
                    owner: data_mnt.owner_uid,
                    flags: DARWIN_MNT_LOCAL | DARWIN_MNT_JOURNALED,
                    vol_name: None,
                    vol_uuid: None,
                });
            } else if let Some(data_apfs) = self.mounted_apfs_data_lazy() {
                let bsize = data_apfs.block_size.max(4096);
                let blocks = data_apfs.total_blocks.max(16);
                let bfree = data_apfs.free_blocks.min(blocks);
                let files = data_apfs.num_files.saturating_add(data_apfs.num_directories).max(1024);
                list.push(VfsMountStatEntry {
                    fstype_id: 0x1A,
                    fssubtype: 1, // Case-insensitive APFS
                    fstype_name: b"apfs",
                    mnton: String::from(DATA_VOLUME_MOUNT_POINT),
                    mntfrom: String::from("/dev/disk4s2"),
                    bsize,
                    iosize: bsize.max(APFS_DEFAULT_IOSIZE),
                    blocks,
                    bfree,
                    bavail: bfree,
                    files,
                    ffree: bfree.saturating_mul((bsize / 1024).max(1) as u64),
                    fsid0: 0x0100_0010,
                    owner: 0,
                    flags: DARWIN_MNT_LOCAL | DARWIN_MNT_JOURNALED,
                    vol_name: Some(data_apfs.vol_name.clone()),
                    vol_uuid: None,
                });
            } else {
                let data_files = self.files.read().len() as u64;
                list.push(VfsMountStatEntry {
                    fstype_id: 0x1A,
                    fssubtype: 1, // Case-insensitive APFS
                    fstype_name: b"apfs",
                    mnton: String::from(DATA_VOLUME_MOUNT_POINT),
                    mntfrom: String::from("/dev/disk1s1"),
                    bsize: 4096,
                    iosize: APFS_DEFAULT_IOSIZE,
                    blocks: 524_288,
                    bfree: 516_096,
                    bavail: 516_096,
                    files: data_files + 8192,
                    ffree: 8192,
                    fsid0: 0x0100_0010,
                    owner: 0,
                    flags: DARWIN_MNT_LOCAL | DARWIN_MNT_JOURNALED,
                    vol_name: None,
                    vol_uuid: None,
                });
            }
        }

        let fat_disk_base = if self.mounted_apfs_root().is_some() {
            5
        } else {
            4
        };
        if self.fat32_mounts.has_any_lockfree() {
            for (idx, (mp, fat_vol)) in self.fat32_mounts.read().iter().enumerate() {
                let _ = fat_vol;
                list.push(VfsMountStatEntry {
                    fstype_id: 0x10,
                    fssubtype: 0,
                    fstype_name: b"msdos",
                    mnton: mp.clone(),
                    mntfrom: format!("/dev/disk{}s1", idx + fat_disk_base),
                    bsize: 4096,
                    iosize: 4096,
                    blocks: 2048,
                    bfree: 1536,
                    bavail: 1536,
                    files: 512,
                    ffree: 480,
                    fsid0: 0x0300_0001 + (idx as i32),
                    owner: 0,
                    flags: DARWIN_MNT_LOCAL,
                    vol_name: None,
                    vol_uuid: None,
                });
            }
        }

        self.append_dynamic_apfs_statfs_entries(&mut list);
        self.append_dynamic_hfs_statfs_entries(&mut list);
        list
    }

    #[inline]
    fn fold_root_alias_fast(norm: &str) -> String {
        for (alias, target) in [
            ("/var", "/private/var"),
            ("/tmp", "/private/tmp"),
            ("/etc", "/private/etc"),
        ] {
            if norm == alias {
                return String::from(target);
            }
            if let Some(rest) = norm.strip_prefix(alias) {
                if rest.starts_with('/') {
                    let mut out = String::with_capacity(target.len() + rest.len());
                    out.push_str(target);
                    out.push_str(rest);
                    return out;
                }
            }
        }
        String::from(norm)
    }

    /// Returns `true` when `raw_path` is an active VFS mountpoint (XNU `VROOT || vnode_mountedhere`),
    /// including `/` (`rootfs`), `/dev` (`devfs`), `/System/Volumes/Data`, FAT32, and dynamic HFS+/APFS mounts.
    pub fn is_active_mountpoint(&self, raw_path: &str) -> bool {
        let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
        if norm == "/" || norm == "/dev" {
            return true;
        }
        if self.has_data_volume_firmlinks() && norm == DATA_VOLUME_MOUNT_POINT {
            return true;
        }
        if self.hfs_dynamic_mounts.is_empty_lockfree()
            && self.apfs_dynamic_mounts.is_empty_lockfree()
            && self.fat32_mounts.is_empty_lockfree()
        {
            return false;
        }
        let folded = self.fold_firmlink_path(&norm);
        if self.hfs_dynamic_mounts.has_any_lockfree()
            && self
                .hfs_dynamic_mounts
                .read()
                .iter()
                .any(|(mp, _)| mp == &folded || mp == &norm)
        {
            return true;
        }
        if self.apfs_dynamic_mounts.has_any_lockfree()
            && self
                .apfs_dynamic_mounts
                .read()
                .iter()
                .any(|(mp, _)| mp == &folded || mp == &norm)
        {
            return true;
        }
        self.fat32_mounts.has_any_lockfree()
            && self
                .fat32_mounts
                .read()
                .iter()
                .any(|(mp, _)| mp == &folded || mp == &norm)
    }

    pub fn fast_fsid0_for_path_ex(&self, raw_path: &str, follow_leaf: bool) -> i32 {
        let has_dyn =
            self.apfs_dynamic_mounts.has_any_lockfree() || self.has_dynamic_hfs_mounts();
        let resolved = if has_dyn {
            self.resolve_symlink_target_path(raw_path, follow_leaf)
        } else {
            let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            Self::fold_root_alias_fast(&self.fold_firmlink_path(&norm))
        };
        if resolved == "/dev" || resolved.starts_with("/dev/") {
            return 0x0200_0001;
        }
        if has_dyn {
            if let Some(st) = self.match_dynamic_hfs_statfs_folded(&resolved) {
                return st.fsid0;
            }
            if let Some(st) = self.match_dynamic_apfs_statfs_folded(&resolved) {
                return st.fsid0;
            }
        }
        if self.has_data_volume_firmlinks()
            && (resolved == DATA_VOLUME_MOUNT_POINT
                || resolved.starts_with("/System/Volumes/Data/")
                || map_canonical_to_nofirmlink_data_path(&resolved).is_some())
        {
            return 0x0100_0010;
        }
        if self.mounted_hfsplus_root().is_some() {
            0x0100_0002
        } else {
            0x0100_0001
        }
    }

    #[inline]
    pub fn fast_fsid0_for_path(&self, raw_path: &str) -> i32 {
        self.fast_fsid0_for_path_ex(raw_path, true)
    }

    pub fn statfs_for_path(&self, raw_path: &str) -> VfsMountStatEntry {
        let has_dyn =
            self.apfs_dynamic_mounts.has_any_lockfree() || self.has_dynamic_hfs_mounts();
        let resolved = if has_dyn {
            self.resolve_symlink_target_path(raw_path, true)
        } else {
            let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            Self::fold_root_alias_fast(&self.fold_firmlink_path(&norm))
        };
        if let Some(st) = self.match_dynamic_hfs_statfs_folded(&resolved) {
            return st;
        }
        if let Some(st) = self.match_dynamic_apfs_statfs_folded(&resolved) {
            return st;
        }
        let entries = self.active_mount_entries();
        let mut best: Option<&VfsMountStatEntry> = None;
        for ent in &entries[1..] {
            if resolved == ent.mnton
                || (resolved.starts_with(&ent.mnton)
                    && resolved.as_bytes().get(ent.mnton.len()) == Some(&b'/'))
            {
                if best.map_or(true, |b| ent.mnton.len() > b.mnton.len()) {
                    best = Some(ent);
                }
            }
        }
        if let Some(b) = best {
            return b.clone();
        }
        if self.has_data_volume_firmlinks()
            && (resolved == DATA_VOLUME_MOUNT_POINT
                || resolved.starts_with("/System/Volumes/Data/")
                || map_canonical_to_nofirmlink_data_path(&resolved).is_some())
        {
            if let Some(d) = entries.iter().find(|e| e.mnton == DATA_VOLUME_MOUNT_POINT) {
                return d.clone();
            }
        }
        entries[0].clone()
    }
}
