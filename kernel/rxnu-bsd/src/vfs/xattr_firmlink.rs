//! Stage M38 (`v6.3.0`), Stage M48 (`v8.3.0`), Stage M52 (`v9.2.0`), Phase LVII (`M282a`, `v56.0.0`) &
//! Phase LVIII (`M287c`) — VFS Extended Attributes (`getxattr`/`setxattr`/`listxattr`/`removexattr` +
//! `FSE_XATTR_MODIFIED`/`FSE_XATTR_REMOVED`), macOS 15/26 `/System/Volumes/Data` Firmlink Architecture
//! (`/Users`, `/Library`, `/private`, `/usr/local`), Symlink-Aware Multi-Mount `statfs64` / `fstatfs64` /
//! `getfsstat64` Table (`/`, `/dev`, `/System/Volumes/Data`, FAT32, Dynamic APFS), and Mutable `mtime`.

#[path = "xattr_firmlink_ext.rs"]
mod xattr_firmlink_ext;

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

/// Canonical macOS 15/26 (`/usr/share/firmlinks`) bidirectional root-to-Data Firmlink prefixes!
pub const MACOS_FIRMLINK_PREFIXES: &[&str] = &[
    "/Users", "/Library", "/private", "/usr/local",
    "/Applications", "/Volumes", "/opt", "/System/Library/Caches",
];

pub const DATA_VOLUME_MOUNT_POINT: &str = "/System/Volumes/Data";

/// Number of 64B cache-line-aligned `IrqRwLock` shards backing `RamFs.xattr_overlay`.
pub const XATTR_OVERLAY_SHARDS: usize = 16;

type XattrOverlayMap = BTreeMap<String, BTreeMap<String, Option<Vec<u8>>>>;

#[inline]
pub fn xattr_overlay_shard_index(canonical_path: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in canonical_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // SplitMix64 avalanche for uniform 16-shard distribution across shared path prefixes.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (XATTR_OVERLAY_SHARDS - 1)
}

#[repr(align(64))]
pub(super) struct AlignedXattrShard(IrqRwLock<XattrOverlayMap>);

impl AlignedXattrShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// Returns the alignment (in bytes) of a single `xattr_overlay` shard (guaranteed `>= 64`).
pub const fn xattr_overlay_shard_align() -> usize {
    core::mem::align_of::<AlignedXattrShard>()
}

/// 16-shard 64B-aligned `IrqRwLock` extended-attribute overlay with an `AtomicUsize`
/// empty-table fast-path so unmodified APFS/HFS+ system files bypass locking completely.
pub(super) struct ShardedXattrOverlay {
    shards: [AlignedXattrShard; XATTR_OVERLAY_SHARDS],
    count: AtomicUsize,
}

impl ShardedXattrOverlay {
    pub(super) const fn new() -> Self {
        Self {
            shards: [
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
                AlignedXattrShard::new(),
            ],
            count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(super) fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.count.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(super) fn get_attr(&self, folded_path: &str, attr_name: &str) -> Option<Option<Vec<u8>>> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let shard = &self.shards[xattr_overlay_shard_index(folded_path)];
        shard
            .0
            .read()
            .get(folded_path)
            .and_then(|per_file| per_file.get(attr_name).cloned())
    }

    #[inline]
    pub(super) fn visit_path_attrs<R>(
        &self,
        folded_path: &str,
        f: impl FnOnce(&BTreeMap<String, Option<Vec<u8>>>) -> R,
    ) -> Option<R> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let shard = &self.shards[xattr_overlay_shard_index(folded_path)];
        let g = shard.0.read();
        g.get(folded_path).map(f)
    }

    #[inline]
    pub(super) fn insert_attr(&self, folded_path: String, attr_name: String, value: Option<Vec<u8>>) {
        let shard = &self.shards[xattr_overlay_shard_index(&folded_path)];
        let mut g = shard.0.write();
        let inserted_new_path = !g.contains_key(&folded_path);
        g.entry(folded_path).or_default().insert(attr_name, value);
        if inserted_new_path {
            self.count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn shard_counts(&self) -> [usize; XATTR_OVERLAY_SHARDS] {
        let mut out = [0usize; XATTR_OVERLAY_SHARDS];
        for (i, shard) in self.shards.iter().enumerate() {
            out[i] = shard.0.read().len();
        }
        out
    }

    /// Backwards-compatible exclusive view across all 16 shards in ascending lock order
    /// for legacy cold-path callers (mount hydration, rename prefix relocation, unmount).
    pub(super) fn lock(&self) -> XattrOverlayCompatGuard<'_> {
        let mut guards = Vec::with_capacity(XATTR_OVERLAY_SHARDS);
        let mut merged = XattrOverlayMap::new();
        for shard in &self.shards {
            let mut g = shard.0.write();
            if !g.is_empty() {
                for (k, v) in core::mem::take(&mut *g) {
                    merged.insert(k, v);
                }
            }
            guards.push(g);
        }
        XattrOverlayCompatGuard {
            guards,
            merged,
            count: &self.count,
        }
    }
}

pub(super) struct XattrOverlayCompatGuard<'a> {
    guards: Vec<rxnu_hal::sync::IrqRwWriteGuard<'a, XattrOverlayMap>>,
    merged: XattrOverlayMap,
    count: &'a AtomicUsize,
}

impl core::ops::Deref for XattrOverlayCompatGuard<'_> {
    type Target = XattrOverlayMap;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.merged
    }
}

impl core::ops::DerefMut for XattrOverlayCompatGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.merged
    }
}

impl Drop for XattrOverlayCompatGuard<'_> {
    fn drop(&mut self) {
        let total = self.merged.len();
        for (k, v) in core::mem::take(&mut self.merged) {
            let idx = xattr_overlay_shard_index(&k);
            self.guards[idx].insert(k, v);
        }
        self.count.store(total, Ordering::Release);
    }
}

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
        for d in [
            "/System",
            "/System/Volumes",
            DATA_VOLUME_MOUNT_POINT,
            "/Users",
            "/Library",
            "/private",
            "/private/tmp",
            "/private/var",
            "/usr",
            "/usr/local",
        ] {
            let _ = self.mkdir(d);
        }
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
            .write()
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
        self.mtime_overrides.write().remove(norm_path);
    }

    pub fn set_path_mtime(
        &self,
        raw_path: &str,
        mtime_sec: i64,
        follow_leaf: bool,
    ) -> BsdResult<()> {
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
            .write()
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
            .read()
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

        if let Some(opt_val) = self.xattr_overlay.get_attr(&folded, attr_name) {
            return match opt_val {
                Some(v) => Ok(v),
                None => Err(Errno::Enoattr),
            };
        }
        if self.has_dynamic_hfs_mounts() {
            if let Some(res) = self.get_dynamic_hfs_xattr(&folded, attr_name) {
                return res;
            }
        }
        if let Some(res) = self.get_apfs_data_xattr(&folded, attr_name, options) {
            return res;
        }
        if let Some(hfs) = self.mounted_hfsplus_root() {
            if let Ok(Some(val)) = hfs.get_xattr(&folded, attr_name, false) {
                return Ok(val);
            }
        } else if let Some(apfs) = self.mounted_apfs_root() {
            let xres = apfs.vol.with_shared(|vg| {
                if attr_name == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME
                    && (options & XATTR_SHOWCOMPRESSION) == 0
                {
                    if let Ok((_, info)) = vg.lookup_path_shared(&folded, false) {
                        if (info.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0 {
                            return Some(Err(Errno::Enoattr));
                        }
                    }
                }
                vg.get_xattr_nofollow(&folded, attr_name).ok().map(Ok)
            });
            if let Some(res) = xres {
                return res;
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
        let exists = self
            .get_xattr(raw_path, attr_name, options & XATTR_NOFOLLOW)
            .is_ok();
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
            .insert_attr(folded.clone(), String::from(attr_name), Some(value));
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
            .insert_attr(folded.clone(), String::from(attr_name), None);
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
        let handled_dyn_hfs = self.has_dynamic_hfs_mounts()
            && self.list_dynamic_hfs_xattrs(&folded, show_comp, &mut names);
        if !handled_dyn_hfs {
            self.list_apfs_data_xattrs(&folded, show_comp, &mut names);
            if let Some(hfs) = self.mounted_hfsplus_root() {
                if let Ok(hfs_list) = hfs.list_xattrs(&folded, false) {
                    for n in hfs_list {
                        if n != DECMPFS_XATTR_NAME || show_comp {
                            names.insert(n);
                        }
                    }
                }
            } else if let Some(apfs) = self.mounted_apfs_root() {
                let (is_comp, list_res) = apfs.vol.with_shared(|vg| {
                    let ic = vg
                        .lookup_path_shared(&folded, false)
                        .map_or(false, |(_, i)| (i.bsd_flags & rxnu_apfs::APFS_UF_COMPRESSED) != 0);
                    (ic, vg.list_xattrs_nofollow(&folded))
                });
                if let Ok(apfs_list) = list_res {
                    for n in apfs_list {
                        let hide_rsrc =
                            is_comp && n == rxnu_apfs::APFS_RSRC_FORK_XATTR_NAME && !show_comp;
                        if (n != DECMPFS_XATTR_NAME || show_comp) && !hide_rsrc {
                            names.insert(n);
                        }
                    }
                }
            }
        }
        self.xattr_overlay.visit_path_attrs(&folded, |per_file| {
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
        });
        let mut blob = Vec::new();
        for n in names {
            blob.extend_from_slice(n.as_bytes());
            blob.push(0);
        }
        Ok(blob)
    }

    #[inline]
    pub fn xattr_overlay_count(&self) -> usize {
        self.xattr_overlay.count()
    }

    #[inline]
    pub fn xattr_overlay_is_empty(&self) -> bool {
        self.xattr_overlay.is_empty()
    }

    pub fn xattr_overlay_shard_counts(&self) -> [usize; XATTR_OVERLAY_SHARDS] {
        self.xattr_overlay.shard_counts()
    }
}
