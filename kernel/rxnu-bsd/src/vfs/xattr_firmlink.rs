#![forbid(unsafe_code)]

//! Stage M38 (`v6.3.0`), Stage M48 (`v8.3.0`), Stage M52 (`v9.2.0`), Phase LVII (`M282a`, `v56.0.0`) &
//! Phase LVIII (`M287c`) — VFS Extended Attributes (`getxattr`/`setxattr`/`listxattr`/`removexattr` +
//! `FSE_XATTR_MODIFIED`/`FSE_XATTR_REMOVED`), macOS 15/26 `/System/Volumes/Data` Firmlink Architecture
//! (`/Users`, `/Library`, `/private`, `/usr/local`), Symlink-Aware Multi-Mount `statfs64` / `fstatfs64` /
//! `getfsstat64` Table (`/`, `/dev`, `/System/Volumes/Data`, FAT32, Dynamic APFS), and Mutable `mtime`.

pub use super::apfs_rw_mount::ApfsVolumeStatSnapshot;
use super::fsevents_consts::{
    FSE_STAT_CHANGED, FSE_XATTR_MODIFIED, FSE_XATTR_REMOVED, NOTE_ATTRIB,
};
use super::*;
use rxnu_hfsplus::xattr_decmpfs::DECMPFS_XATTR_NAME;

pub const XATTR_NOFOLLOW: i32 = 0x0001;
pub const XATTR_CREATE: i32 = 0x0002;
pub const XATTR_REPLACE: i32 = 0x0004;
pub const XATTR_SHOWCOMPRESSION: i32 = 0x0020;

const DARWIN_MNT_LOCAL: u32 = 0x0000_1000;
const DARWIN_MNT_ROOTFS: u32 = 0x0000_4000;
const DARWIN_MNT_JOURNALED: u32 = 0x0080_0000;
const DARWIN_MNT_DONTBROWSE: u32 = 0x0010_0000;
const APFS_DEFAULT_IOSIZE: u32 = 1_048_576;

/// Canonical macOS 15/26 (`/usr/share/firmlinks`) bidirectional root-to-Data Firmlink prefixes!
pub const MACOS_FIRMLINK_PREFIXES: &[&str] = &[
    "/Users",
    "/Library",
    "/private",
    "/usr/local",
];

pub const DATA_VOLUME_MOUNT_POINT: &str = "/System/Volumes/Data";

#[derive(Debug, Clone)]
pub struct VfsMountStatEntry {
    pub fstype_id: u32,
    pub fssubtype: u32,
    pub fstype_name: &'static [u8],
    pub mnton: String,
    pub mntfrom: String,
    pub bsize: u32,
    pub iosize: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub fsid0: i32,
    pub owner: u32,
    pub flags: u32,
    pub vol_name: Option<String>,
    pub vol_uuid: Option<[u8; 16]>,
}

impl VfsMountStatEntry {
    /// Encodes a 2168-byte Darwin LP64 `struct statfs64` (`xnu/bsd/sys/mount.h`)!
    pub fn encode_statfs64(&self) -> [u8; 2168] {
        let mut s = [0u8; 2168];
        let iosize = if self.iosize > 0 {
            self.iosize
        } else {
            self.bsize.max(4096)
        };
        let bfree = self.bfree.min(self.blocks);
        let bavail = self.bavail.min(bfree);
        let ffree = self.ffree.min(self.files);
        s[0..4].copy_from_slice(&self.bsize.to_le_bytes());
        s[4..8].copy_from_slice(&(iosize as i32).to_le_bytes());
        s[8..16].copy_from_slice(&self.blocks.to_le_bytes());
        s[16..24].copy_from_slice(&bfree.to_le_bytes());
        s[24..32].copy_from_slice(&bavail.to_le_bytes());
        s[32..40].copy_from_slice(&self.files.to_le_bytes());
        s[40..48].copy_from_slice(&ffree.to_le_bytes());
        s[48..52].copy_from_slice(&self.fsid0.to_le_bytes());
        s[52..56].copy_from_slice(&(self.fstype_id as i32).to_le_bytes());
        s[56..60].copy_from_slice(&self.owner.to_le_bytes());
        s[60..64].copy_from_slice(&self.fstype_id.to_le_bytes());
        s[64..68].copy_from_slice(&self.flags.to_le_bytes());
        s[68..72].copy_from_slice(&self.fssubtype.to_le_bytes());
        let ft_len = self.fstype_name.len().min(15);
        s[72..72 + ft_len].copy_from_slice(&self.fstype_name[..ft_len]);
        let on_bytes = self.mnton.as_bytes();
        let on_len = on_bytes.len().min(1023);
        s[88..88 + on_len].copy_from_slice(&on_bytes[..on_len]);
        let from_bytes = self.mntfrom.as_bytes();
        let from_len = from_bytes.len().min(1023);
        s[1112..1112 + from_len].copy_from_slice(&from_bytes[..from_len]);
        s
    }
}

pub fn translate_data_firmlink_to_canonical(norm_path: &str) -> Option<String> {
    let rest = norm_path.strip_prefix(DATA_VOLUME_MOUNT_POINT)?;
    if rest.is_empty() {
        return None;
    }
    for &pfx in MACOS_FIRMLINK_PREFIXES {
        if rest == pfx || (rest.starts_with(pfx) && rest.as_bytes().get(pfx.len()) == Some(&b'/')) {
            return Some(String::from(rest));
        }
    }
    None
}

pub fn map_canonical_to_nofirmlink_data_path(norm_path: &str) -> Option<String> {
    for &pfx in MACOS_FIRMLINK_PREFIXES {
        if norm_path == pfx
            || (norm_path.starts_with(pfx) && norm_path.as_bytes().get(pfx.len()) == Some(&b'/'))
        {
            return Some(format!("{}{}", DATA_VOLUME_MOUNT_POINT, norm_path));
        }
    }
    None
}

impl RamFs {
    pub fn enable_data_volume_firmlinks(&self) {
        self.data_firmlinks_active.store(true, Ordering::Release);
        let _ = self.mkdir("/System");
        let _ = self.mkdir("/System/Volumes");
        let _ = self.mkdir(DATA_VOLUME_MOUNT_POINT);
        let _ = self.mkdir("/Users");
        let _ = self.mkdir("/Library");
        let _ = self.mkdir("/private");
        let _ = self.mkdir("/private/tmp");
        let _ = self.mkdir("/private/var");
        let _ = self.mkdir("/usr");
        let _ = self.mkdir("/usr/local");
    }

    #[inline]
    pub fn has_data_volume_firmlinks(&self) -> bool {
        self.data_firmlinks_active.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn fold_firmlink_path(&self, norm_path: &str) -> String {
        if self.has_data_volume_firmlinks() {
            if let Some(mapped) = translate_data_firmlink_to_canonical(norm_path) {
                return mapped;
            }
        }
        String::from(norm_path)
    }

    /// Resolves VFS symlinks (e.g. `/var/...` -> `/private/var/...`, `/tmp/...` -> `/private/tmp/...`)
    /// and folds Data firmlink paths for `statfs64` / `stat64` mount-point matching.
    pub(crate) fn resolve_symlink_target_path(&self, raw_path: &str, follow_leaf: bool) -> String {
        if let Ok(resolved) = self.resolve_path_with_symlinks(raw_path, follow_leaf) {
            return resolved;
        }
        let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
        self.fold_firmlink_path(&norm)
    }

    pub fn getpath_nofirmlink(&self, path: &str) -> String {
        if self.has_data_volume_firmlinks() {
            if let Some(phys) = map_canonical_to_nofirmlink_data_path(path) {
                return phys;
            }
        }
        String::from(path)
    }

    #[inline]
    pub(crate) fn current_vfs_mtime_ns(&self) -> (i64, i64) {
        let (sec, nsec) = rxnu_hal::time::wall_clock_unix_ns();
        let raw_total = (sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec.clamp(0, 999_999_999) as u64);
        let total = loop {
            let prev = self.last_mtime_ns.load(Ordering::Relaxed);
            let next = if raw_total > prev {
                raw_total
            } else {
                prev.saturating_add(1)
            };
            if self
                .last_mtime_ns
                .compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                break next;
            }
        };
        ((total / 1_000_000_000) as i64, (total % 1_000_000_000) as i64)
    }

    #[inline]
    pub(super) fn touch_mtime_now(&self, norm_path: &str) {
        let ts = self.current_vfs_mtime_ns();
        self.mtime_overrides
            .lock()
            .insert(String::from(norm_path), ts);
    }

    #[inline]
    pub(super) fn touch_parent_mtime_now(&self, norm_path: &str) {
        let parent = match norm_path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &norm_path[..idx],
        };
        self.touch_mtime_now(parent);
    }

    #[inline]
    pub(super) fn remove_mtime_override(&self, norm_path: &str) {
        self.mtime_overrides.lock().remove(norm_path);
    }

    pub fn set_path_mtime(&self, raw_path: &str, mtime_sec: i64, follow_leaf: bool) -> BsdResult<()> {
        self.set_path_mtime_ns(raw_path, mtime_sec, 0, follow_leaf)
    }

    pub fn set_path_mtime_ns(
        &self,
        raw_path: &str,
        mtime_sec: i64,
        mtime_nsec: i64,
        follow_leaf: bool,
    ) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(raw_path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;
        let clamped_ns = mtime_nsec.clamp(0, 999_999_999);
        self.mtime_overrides
            .lock()
            .insert(folded.clone(), (mtime_sec, clamped_ns));
        self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_STAT_CHANGED));
        Ok(())
    }

    pub(super) fn effective_mtime_ns(
        &self,
        folded_path: &str,
        default_sec: i64,
        default_nsec: i64,
    ) -> (i64, i64) {
        self.mtime_overrides
            .lock()
            .get(folded_path)
            .copied()
            .unwrap_or((default_sec, default_nsec))
    }

    pub fn get_xattr(&self, raw_path: &str, attr_name: &str, options: i32) -> BsdResult<Vec<u8>> {
        if attr_name.is_empty() || attr_name.len() > 128 {
            return Err(Errno::Einval);
        }
        if attr_name == DECMPFS_XATTR_NAME && (options & XATTR_SHOWCOMPRESSION) == 0 {
            return Err(Errno::Enoattr);
        }
        let follow = (options & XATTR_NOFOLLOW) == 0;
        let resolved = self.resolve_path_with_symlinks(raw_path, follow)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;

        if let Some(per_file) = self.xattr_overlay.lock().get(&folded) {
            if let Some(opt_val) = per_file.get(attr_name) {
                return match opt_val {
                    Some(v) => Ok(v.clone()),
                    None => Err(Errno::Enoattr),
                };
            }
        }
        if let Some(hfs) = self.mounted_hfsplus_root() {
            if let Ok(Some(val)) = hfs.get_xattr(&folded, attr_name, false) {
                return Ok(val);
            }
        } else if let Some(apfs) = self.mounted_apfs_root() {
            let mut vg = apfs.vol.lock();
            if attr_name == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME
                && (options & XATTR_SHOWCOMPRESSION) == 0
            {
                if let Ok((_, info)) = vg.lookup_path(&folded, false) {
                    if (info.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0 {
                        return Err(Errno::Enoattr);
                    }
                }
            }
            if let Ok(val) = vg.get_xattr_nofollow(&folded, attr_name) {
                return Ok(val);
            }
        }
        Err(Errno::Enoattr)
    }

    pub fn set_xattr(
        &self,
        raw_path: &str,
        attr_name: &str,
        value: Vec<u8>,
        options: i32,
    ) -> BsdResult<()> {
        if attr_name.is_empty() || attr_name.len() > 128 {
            return Err(Errno::Einval);
        }
        let exists = self.get_xattr(raw_path, attr_name, options & XATTR_NOFOLLOW).is_ok();
        if (options & XATTR_CREATE) != 0 && exists {
            return Err(Errno::Eexist);
        }
        if (options & XATTR_REPLACE) != 0 && !exists {
            return Err(Errno::Enoattr);
        }
        let follow = (options & XATTR_NOFOLLOW) == 0;
        let resolved = self.resolve_path_with_symlinks(raw_path, follow)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;
        self.persist_apfs_rw_set_xattr_if_mounted(&folded, attr_name, &value)?;
        self.xattr_overlay
            .lock()
            .entry(folded.clone())
            .or_default()
            .insert(String::from(attr_name), Some(value));
        self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_XATTR_MODIFIED));
        Ok(())
    }

    pub fn remove_xattr(&self, raw_path: &str, attr_name: &str, options: i32) -> BsdResult<()> {
        let _ = self.get_xattr(raw_path, attr_name, options)?;
        let follow = (options & XATTR_NOFOLLOW) == 0;
        let resolved = self.resolve_path_with_symlinks(raw_path, follow)?;
        let folded = self.fold_firmlink_path(&resolved);
        self.persist_apfs_rw_remove_xattr_if_mounted(&folded, attr_name)?;
        self.xattr_overlay
            .lock()
            .entry(folded.clone())
            .or_default()
            .insert(String::from(attr_name), None);
        self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_XATTR_REMOVED));
        Ok(())
    }

    pub fn list_xattrs_nul_blob(&self, raw_path: &str, options: i32) -> BsdResult<Vec<u8>> {
        let follow = (options & XATTR_NOFOLLOW) == 0;
        let show_comp = (options & XATTR_SHOWCOMPRESSION) != 0;
        let resolved = self.resolve_path_with_symlinks(raw_path, follow)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;

        let mut names = BTreeSet::new();
        if let Some(hfs) = self.mounted_hfsplus_root() {
            if let Ok(hfs_list) = hfs.list_xattrs(&folded, false) {
                for n in hfs_list {
                    if n != DECMPFS_XATTR_NAME || show_comp {
                        names.insert(n);
                    }
                }
            }
        } else if let Some(apfs) = self.mounted_apfs_root() {
            let mut vg = apfs.vol.lock();
            let is_comp = vg
                .lookup_path(&folded, false)
                .map_or(false, |(_, i)| (i.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0);
            if let Ok(apfs_list) = vg.list_xattrs_nofollow(&folded) {
                for n in apfs_list {
                    let hide_rsrc =
                        is_comp && n == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME && !show_comp;
                    if (n != DECMPFS_XATTR_NAME || show_comp) && !hide_rsrc {
                        names.insert(n);
                    }
                }
            }
        }
        if let Some(per_file) = self.xattr_overlay.lock().get(&folded) {
            for (k, v_opt) in per_file {
                match v_opt {
                    Some(_) => {
                        if k != DECMPFS_XATTR_NAME || show_comp {
                            names.insert(k.clone());
                        }
                    }
                    None => {
                        names.remove(k);
                    }
                }
            }
        }
        let mut blob = Vec::new();
        for n in names {
            blob.extend_from_slice(n.as_bytes());
            blob.push(0);
        }
        Ok(blob)
    }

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
                vol_name: None,
                vol_uuid: None,
            });
        } else {
            let file_cnt = self.files.lock().len() as u64;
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
            let data_mnt_opt = self.apfs_data_rw.lock().clone();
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
            } else {
                let data_files = self.files.lock().len() as u64;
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

        let fat_disk_base = if self.mounted_apfs_root().is_some() { 5 } else { 4 };
        for (idx, (mp, fat_vol)) in self.fat32_mounts.lock().iter().enumerate() {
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

        self.append_dynamic_apfs_statfs_entries(&mut list);
        list
    }

    #[inline]
    fn fold_root_alias_fast(norm: &str) -> String {
        for (alias, target) in [("/var", "/private/var"), ("/tmp", "/private/tmp"), ("/etc", "/private/etc")] {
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

    pub fn fast_fsid0_for_path_ex(&self, raw_path: &str, follow_leaf: bool) -> i32 {
        let has_dyn = !self.apfs_dynamic_mounts.lock().is_empty();
        let resolved = if has_dyn {
            self.resolve_symlink_target_path(raw_path, follow_leaf)
        } else {
            let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            Self::fold_root_alias_fast(&self.fold_firmlink_path(&norm))
        };
        if resolved == "/dev" || resolved.starts_with("/dev/") {
            return 0x0200_0001;
        }
        if let Some(st) = self.match_dynamic_apfs_statfs_folded(&resolved) {
            return st.fsid0;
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
        let has_dyn = !self.apfs_dynamic_mounts.lock().is_empty();
        let resolved = if has_dyn {
            self.resolve_symlink_target_path(raw_path, true)
        } else {
            let norm = normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            Self::fold_root_alias_fast(&self.fold_firmlink_path(&norm))
        };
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
