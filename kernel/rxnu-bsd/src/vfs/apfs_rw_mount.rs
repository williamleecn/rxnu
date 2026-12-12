//! Stage M48 (`v8.3.0`) & Native Apple APFS — Persistent Read-Write APFS `/System/Volumes/Data`
//! (`/dev/disk1s1`) Write-Through Mount Engine over Live SATA/NVMe `BlockDevice`.
//!
//! Supports BOTH:
//! - **Native Apple APFS** (`rxnu_apfs::NativeApfsVolume`): spec-compliant Apple `apfs.kext`
//!   format with Checkpoint Ring, Spaceman CAB/CIB/Bitmap allocator, ExtentRef tree,
//!   CRC32C hashed directory records, `com.apple.fs.symlink`, true hardlinks (`SIBLING_LINK`/
//!   `SIBLING_MAP`), CoW clones, inline & dstream xattrs, and zero-preload `NativeApfsPageSource`!
//! - **Legacy `RXNU-APFS-Lite`** (`rxnu_apfs::ApfsVolume`): retained for tiny `< 256`-block
//!   unit-test partitions and backward compatibility with existing legacy disk images.

use super::xattr_firmlink::{DATA_VOLUME_MOUNT_POINT, MACOS_FIRMLINK_PREFIXES};
use super::*;
use rxnu_apfs::{ApfsCatalogEntry, ApfsError, ApfsVolume, NativeApfsVolume};
use rxnu_storage::BlockDevice;

pub enum RwApfsBackend {
    Legacy {
        vol: IrqSpinLock<ApfsVolume>,
        dev: Option<Arc<dyn BlockDevice>>,
    },
    Native(Arc<IrqSpinLock<NativeApfsVolume>>),
}

pub struct MountedRwApfsDataVolume {
    pub backend: RwApfsBackend,
    pub bsd_dev: String,
}

fn map_apfs_err(e: ApfsError) -> Errno {
    match e {
        ApfsError::NotFound | ApfsError::ObjectNotFound { .. } => Errno::Enoent,
        ApfsError::AlreadyExists => Errno::Eexist,
        ApfsError::NotADirectory => Errno::Enotdir,
        ApfsError::IsADirectory => Errno::Eisdir,
        ApfsError::DirectoryNotEmpty => Errno::Enotempty,
        ApfsError::NoSpace => Errno::Enospc,
        ApfsError::ReadOnly => Errno::Erofs,
        ApfsError::NotARegularFile | ApfsError::NotASymlink | ApfsError::InvalidPath => {
            Errno::Einval
        }
        ApfsError::IoError
        | ApfsError::InvalidImageSize
        | ApfsError::ChecksumMismatch { .. }
        | ApfsError::BadContainerMagic
        | ApfsError::BadVolumeMagic
        | ApfsError::CorruptBTree => Errno::Eio,
    }
}

/// Ephemeral runtime subtrees kept purely in RAM so transient boot sockets/PIDs/tmp/tracev3 rings
/// never stall XPC startup or leak stale daemon PIDs across cold disk reboots.
fn is_ephemeral_runtime_data_subpath(rel: &str) -> bool {
    const EPHEMERAL_PREFIXES: &[&str] = &[
        "/private/tmp",
        "/private/var/run",
        "/private/var/folders",
        "/private/var/log",
        "/private/var/db/diagnostics",
        "/private/var/db/uuidtext",
        "/private/etc/ssh",
        "/Library/RXNU",
    ];
    for &p in EPHEMERAL_PREFIXES {
        if rel == p || (rel.starts_with(p) && rel.as_bytes().get(p.len()) == Some(&b'/')) {
            return true;
        }
    }
    false
}

fn data_rel_to_canonical_vfs_key(rel: &str) -> String {
    for &pfx in MACOS_FIRMLINK_PREFIXES {
        if rel == pfx || (rel.starts_with(pfx) && rel.as_bytes().get(pfx.len()) == Some(&b'/')) {
            return String::from(rel);
        }
    }
    if rel == "/" {
        String::from(DATA_VOLUME_MOUNT_POINT)
    } else {
        format!("{}{}", DATA_VOLUME_MOUNT_POINT, rel)
    }
}

impl RamFs {
    /// Mounts a Read-Write Legacy `ApfsVolume` at `/System/Volumes/Data` (e.g. `bsd_dev = "disk1s1"`),
    /// hydrating all persisted catalog entries & extended attributes and enabling live CoW write-through!
    pub fn mount_rw_apfs_data_volume(
        &self,
        vol: ApfsVolume,
        dev: Option<Arc<dyn BlockDevice>>,
        bsd_dev: &str,
    ) -> BsdResult<usize> {
        if !self.has_data_volume_firmlinks() {
            self.enable_data_volume_firmlinks();
        }

        let catalog = vol.export_catalog_entries().map_err(map_apfs_err)?;
        let all_xattrs = vol.export_all_xattrs().map_err(map_apfs_err)?;
        let mut imported = 0usize;

        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    g.insert(vfs_key.clone(), VfsEntry::Directory(vfs_key));
                    imported += 1;
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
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
                ApfsCatalogEntry::RegularFile { path, mode, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let bytes = vol.read_file(&path).map_err(map_apfs_err)?;
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.hfs_whiteouts.lock().remove(&vfs_key);
                    g.insert(
                        vfs_key.clone(),
                        VfsEntry::RegularFile {
                            path: vfs_key,
                            buf: Arc::new(IrqSpinLock::new(bytes)),
                            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                            mode: 0o100000 | (mode & 0o7777),
                        },
                    );
                    imported += 1;
                }
            }
        }

        if !all_xattrs.is_empty() {
            let mut xo = self.xattr_overlay.lock();
            for (rel_path, attr_name, val) in all_xattrs {
                if is_ephemeral_runtime_data_subpath(&rel_path) {
                    continue;
                }
                let vfs_key = data_rel_to_canonical_vfs_key(&rel_path);
                xo.entry(vfs_key).or_default().insert(attr_name, Some(val));
            }
        }

        *self.apfs_data_rw.lock() = Some(Arc::new(MountedRwApfsDataVolume {
            backend: RwApfsBackend::Legacy {
                vol: IrqSpinLock::new(vol),
                dev,
            },
            bsd_dev: String::from(bsd_dev),
        }));
        Ok(imported)
    }

    /// Mounts a Read-Write **Native Apple APFS** `NativeApfsVolume` at `/System/Volumes/Data`
    /// with **zero full-file RAM preload** (regular files stream lazily via `NativeApfsPageSource`
    /// and copy-up automatically on first write, committing crash-consistent Apple APFS CoW checkpoints!).
    pub fn mount_rw_native_apfs_data_volume(
        &self,
        vol: NativeApfsVolume,
        bsd_dev: &str,
    ) -> BsdResult<usize> {
        if !self.has_data_volume_firmlinks() {
            self.enable_data_volume_firmlinks();
        }

        let shared_vol = Arc::new(IrqSpinLock::new(vol));
        let (catalog, all_xattrs) = {
            let mut vg = shared_vol.lock();
            let cat = vg.export_catalog_entries().map_err(map_apfs_err)?;
            let xas = vg.export_all_xattrs().map_err(map_apfs_err)?;
            (cat, xas)
        };
        let mut imported = 0usize;

        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
                    let mut g = self.files.lock();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    g.insert(vfs_key.clone(), VfsEntry::Directory(vfs_key));
                    imported += 1;
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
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
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let src: Arc<dyn FilePageSource> =
                        NativeApfsPageSource::new(Arc::clone(&shared_vol), oid, size_bytes);
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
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

        if !all_xattrs.is_empty() {
            let mut xo = self.xattr_overlay.lock();
            for (rel_path, attr_name, val) in all_xattrs {
                if is_ephemeral_runtime_data_subpath(&rel_path) {
                    continue;
                }
                let vfs_key = data_rel_to_canonical_vfs_key(&rel_path);
                xo.entry(vfs_key).or_default().insert(attr_name, Some(val));
            }
        }

        *self.apfs_data_rw.lock() = Some(Arc::new(MountedRwApfsDataVolume {
            backend: RwApfsBackend::Native(shared_vol),
            bsd_dev: String::from(bsd_dev),
        }));
        Ok(imported)
    }

    pub fn apfs_data_volume_telemetry(&self) -> Option<(String, u64, u64, u64, u64, u64, u16)> {
        let mnt = self.apfs_data_rw.lock().clone()?;
        match &mnt.backend {
            RwApfsBackend::Legacy { vol, .. } => {
                let v = vol.lock();
                Some((
                    mnt.bsd_dev.clone(),
                    v.transaction_xid(),
                    v.used_blocks(),
                    v.total_blocks(),
                    v.free_blocks(),
                    v.inode_count(),
                    v.volume_role(),
                ))
            }
            RwApfsBackend::Native(vol) => {
                let v = vol.lock();
                Some((
                    mnt.bsd_dev.clone(),
                    v.xid(),
                    v.used_blocks(),
                    v.total_blocks(),
                    v.free_blocks(),
                    v.inode_count(),
                    v.volume_role(),
                ))
            }
        }
    }

    pub(super) fn match_apfs_rw_mount(
        &self,
        norm_path: &str,
    ) -> Option<(Arc<MountedRwApfsDataVolume>, String)> {
        let mnt = self.apfs_data_rw.lock().clone()?;
        let rel = if norm_path == DATA_VOLUME_MOUNT_POINT {
            return None;
        } else if let Some(rest) = norm_path.strip_prefix("/System/Volumes/Data/") {
            if rest.is_empty() {
                return None;
            }
            format!("/{}", rest)
        } else {
            let mut matched_firmlink = None;
            for &pfx in MACOS_FIRMLINK_PREFIXES {
                if norm_path.starts_with(pfx) && norm_path.as_bytes().get(pfx.len()) == Some(&b'/')
                {
                    matched_firmlink = Some(String::from(norm_path));
                    break;
                }
            }
            matched_firmlink?
        };

        if is_ephemeral_runtime_data_subpath(&rel) {
            return None;
        }
        Some((mnt, rel))
    }

    #[inline]
    pub(super) fn has_apfs_rw_target(&self, norm_path: &str) -> bool {
        self.match_apfs_rw_mount(norm_path).is_some()
    }

    pub(super) fn persist_apfs_rw_file_if_mounted(
        &self,
        norm_path: &str,
        mode: u16,
        data: &[u8],
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    v.commit_write_file_with_mode_cow(
                        &rel,
                        mode & 0o7777,
                        data.to_vec(),
                        dev.as_deref(),
                    )
                    .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&rel).map_err(map_apfs_err)?;
                    v.write_file_cow(&rel, data, mode & 0o7777)
                        .map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_mkdir_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    v.commit_mkdir_cow(&rel, 0o755, dev.as_deref())
                        .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.mkdir_all_cow(&rel, 0o755).map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_symlink_if_mounted(
        &self,
        norm_path: &str,
        target: &str,
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    v.commit_symlink_cow(&rel, target, dev.as_deref())
                        .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&rel).map_err(map_apfs_err)?;
                    let _ = v.unlink_cow(&rel);
                    v.symlink_cow(&rel, target).map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_hardlink_if_mounted(
        &self,
        src_norm: &str,
        dst_norm: &str,
        mode: u16,
        fallback_data: &[u8],
    ) -> BsdResult<()> {
        match (
            self.match_apfs_rw_mount(src_norm),
            self.match_apfs_rw_mount(dst_norm),
        ) {
            (Some((m1, r1)), Some((m2, r2))) if Arc::ptr_eq(&m1, &m2) => match &m1.backend {
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&r2).map_err(map_apfs_err)?;
                    if v.lstat_path(&r1).is_ok() {
                        v.link_cow(&r1, &r2).map_err(map_apfs_err)?;
                    } else {
                        v.write_file_cow(&r2, fallback_data, mode & 0o7777)
                            .map_err(map_apfs_err)?;
                    }
                    Ok(())
                }
                RwApfsBackend::Legacy { .. } => {
                    self.persist_apfs_rw_file_if_mounted(dst_norm, mode, fallback_data)
                }
            },
            (_, Some(_)) => self.persist_apfs_rw_file_if_mounted(dst_norm, mode, fallback_data),
            _ => Ok(()),
        }
    }

    pub(super) fn persist_apfs_rw_unlink_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    let _ = v.commit_unlink_any_cow(&rel, dev.as_deref());
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    let _ = v.unlink_cow(&rel);
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_rmdir_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    if v.stat_path(&rel).is_ok() {
                        v.commit_rmdir_cow(&rel, dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    if v.lstat_path(&rel).is_ok() {
                        v.rmdir_cow(&rel).map_err(map_apfs_err)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_rename_if_mounted(
        &self,
        old_norm: &str,
        new_norm: &str,
        new_file_payload: Option<(u16, &[u8])>,
        new_symlink_target: Option<&str>,
    ) -> BsdResult<()> {
        match (
            self.match_apfs_rw_mount(old_norm),
            self.match_apfs_rw_mount(new_norm),
        ) {
            (Some((m1, r1)), Some((m2, r2))) if Arc::ptr_eq(&m1, &m2) => match &m1.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    if v.stat_path(&r1).is_ok() {
                        v.commit_rename_cow(&r1, &r2, dev.as_deref())
                            .map_err(map_apfs_err)?;
                    } else if let Some((mode, b)) = new_file_payload {
                        v.commit_write_file_with_mode_cow(
                            &r2,
                            mode & 0o7777,
                            b.to_vec(),
                            dev.as_deref(),
                        )
                        .map_err(map_apfs_err)?;
                    } else if let Some(t) = new_symlink_target {
                        v.commit_symlink_cow(&r2, t, dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&r2).map_err(map_apfs_err)?;
                    if v.lstat_path(&r1).is_ok() {
                        v.rename_cow(&r1, &r2).map_err(map_apfs_err)?;
                    } else if let Some((mode, b)) = new_file_payload {
                        v.write_file_cow(&r2, b, mode & 0o7777)
                            .map_err(map_apfs_err)?;
                    } else if let Some(t) = new_symlink_target {
                        let _ = v.unlink_cow(&r2);
                        v.symlink_cow(&r2, t).map_err(map_apfs_err)?;
                    }
                }
            },
            (Some((m1, r1)), None) => match &m1.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    let _ = v.commit_unlink_any_cow(&r1, dev.as_deref());
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    let _ = v.unlink_cow(&r1);
                }
            },
            (None, Some((m2, r2))) => match &m2.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    if let Some((mode, b)) = new_file_payload {
                        v.commit_write_file_with_mode_cow(
                            &r2,
                            mode & 0o7777,
                            b.to_vec(),
                            dev.as_deref(),
                        )
                        .map_err(map_apfs_err)?;
                    } else if let Some(t) = new_symlink_target {
                        v.commit_symlink_cow(&r2, t, dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&r2).map_err(map_apfs_err)?;
                    if let Some((mode, b)) = new_file_payload {
                        v.write_file_cow(&r2, b, mode & 0o7777)
                            .map_err(map_apfs_err)?;
                    } else if let Some(t) = new_symlink_target {
                        let _ = v.unlink_cow(&r2);
                        v.symlink_cow(&r2, t).map_err(map_apfs_err)?;
                    }
                }
            },
            (Some(_), Some(_)) | (None, None) => {}
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_set_xattr_if_mounted(
        &self,
        folded_path: &str,
        attr_name: &str,
        value: &[u8],
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(folded_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    if v.stat_path(&rel).is_ok() {
                        v.commit_set_xattr_cow(&rel, attr_name, value.to_vec(), dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    if v.lstat_path(&rel).is_ok() {
                        v.set_xattr_cow(&rel, attr_name, value)
                            .map_err(map_apfs_err)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_apfs_rw_remove_xattr_if_mounted(
        &self,
        folded_path: &str,
        attr_name: &str,
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(folded_path) {
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.lock();
                    let _ = v.commit_remove_xattr_cow(&rel, attr_name, dev.as_deref());
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    let _ = v.remove_xattr_cow(&rel, attr_name);
                }
            }
        }
        Ok(())
    }

    pub(super) fn flush_apfs_rw_if_mounted(&self) -> BsdResult<()> {
        if let Some(mnt) = self.apfs_data_rw.lock().clone() {
            match &mnt.backend {
                RwApfsBackend::Legacy { dev, .. } => {
                    if let Some(ref d) = dev {
                        d.flush().map_err(|_| Errno::Eio)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    vol.lock().flush().map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }
}
