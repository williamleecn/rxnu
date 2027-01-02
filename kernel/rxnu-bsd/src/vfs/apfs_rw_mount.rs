//! Stage M48 (`v8.3.0`), Native Apple APFS, Phase LVII (`M282a`, `v56.0.0`) & Phase LVIII (`M287c`) —
//! Persistent Read-Write APFS `/System/Volumes/Data` (`/dev/disk1s1`) + Dynamic `#167 mount("apfs", ...)`
//! Write-Through Mount Engine over Live SATA/NVMe/RAMDisk `BlockDevice`.
//!
//! Supports BOTH:
//! - **Native Apple APFS** (`rxnu_apfs::NativeApfsVolume`): spec-compliant Apple `apfs.kext`
//!   format with Checkpoint Ring, Spaceman CAB/CIB/Bitmap allocator, ExtentRef tree,
//!   CRC32C hashed directory records, `com.apple.fs.symlink`, true hardlinks (`SIBLING_LINK`/
//!   `SIBLING_MAP`), CoW clones, inline & dstream xattrs, and zero-preload `NativeApfsPageSource`!
//! - **Legacy `RXNU-APFS-Lite`** (`rxnu_apfs::ApfsVolume`): retained for tiny `< 256`-block
//!   unit-test partitions and backward compatibility with existing legacy disk images.

#[path = "apfs_rw_dynamic.rs"]
mod apfs_rw_dynamic;
#[path = "apfs_rw_mount_ops.rs"]
mod apfs_rw_mount_ops;

pub use apfs_rw_dynamic::ApfsVolumeStatSnapshot;
pub(super) use apfs_rw_dynamic::{alloc_apfs_mount_seq, normalize_apfs_fspec_device};

use super::xattr_firmlink::{DATA_VOLUME_MOUNT_POINT, MACOS_FIRMLINK_PREFIXES};
use super::*;
use core::sync::atomic::AtomicI32;
use rxnu_apfs::{ApfsCatalogEntry, ApfsError, ApfsVolume, NativeApfsVolume};
use rxnu_storage::BlockDevice;

const DATA_VOL_DEFAULT_FSID0: i32 = 0x0100_0010;

pub enum RwApfsBackend {
    Legacy {
        vol: IrqRwLock<ApfsVolume>,
        dev: Option<Arc<dyn BlockDevice>>,
    },
    Native(Arc<super::apfs_root_mount::SharedNativeApfsVol>),
}

pub struct MountedRwApfsDataVolume {
    pub backend: RwApfsBackend,
    pub bsd_dev: String,
    pub mount_flags: AtomicI32,
    pub fsid0: i32,
    pub owner_uid: u32,
    pub mount_seq: u64,
}

impl MountedRwApfsDataVolume {
    #[inline]
    pub fn is_read_only(&self) -> bool {
        (self.mount_flags.load(Ordering::Acquire) & crate::mount_privexec_consts::MNT_RDONLY) != 0
    }

    pub fn telemetry_tuple(&self) -> (String, u64, u64, u64, u64, u64, u16) {
        match &self.backend {
            RwApfsBackend::Legacy { vol, .. } => {
                let v = vol.read();
                (
                    self.bsd_dev.clone(),
                    v.transaction_xid(),
                    v.used_blocks(),
                    v.total_blocks(),
                    v.free_blocks(),
                    v.inode_count(),
                    v.volume_role(),
                )
            }
            RwApfsBackend::Native(vol) => vol.with_shared(|v| {
                (
                    self.bsd_dev.clone(),
                    v.xid(),
                    v.used_blocks(),
                    v.total_blocks(),
                    v.free_blocks(),
                    v.inode_count(),
                    v.volume_role(),
                )
            }),
        }
    }

    pub(super) fn flush_backend(&self) -> BsdResult<()> {
        if self.is_read_only() {
            return Ok(());
        }
        match &self.backend {
            RwApfsBackend::Legacy { dev, .. } => {
                if let Some(ref d) = dev {
                    d.flush().map_err(|_| Errno::Eio)?;
                }
            }
            RwApfsBackend::Native(vol) => {
                vol.lock().flush().map_err(map_apfs_err)?;
            }
        }
        Ok(())
    }
}

pub(super) fn map_apfs_err(e: ApfsError) -> Errno {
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
    fn hydrate_data_dir(&self, path: &str) -> usize {
        if is_ephemeral_runtime_data_subpath(path) {
            return 0;
        }
        let vfs_key = data_rel_to_canonical_vfs_key(path);
        let mut g = self.files.write();
        Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
        g.insert(vfs_key.clone(), VfsEntry::Directory(vfs_key));
        1
    }

    fn hydrate_data_symlink(&self, path: &str, target: String) -> usize {
        if is_ephemeral_runtime_data_subpath(path) {
            return 0;
        }
        let vfs_key = data_rel_to_canonical_vfs_key(path);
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
        1
    }

    fn hydrate_data_xattrs(&self, all_xattrs: Vec<(String, String, Vec<u8>)>) {
        if all_xattrs.is_empty() {
            return;
        }
        let mut xo = self.xattr_overlay.lock();
        for (rel_path, attr_name, val) in all_xattrs {
            if is_ephemeral_runtime_data_subpath(&rel_path) {
                continue;
            }
            let vfs_key = data_rel_to_canonical_vfs_key(&rel_path);
            xo.entry(vfs_key).or_default().insert(attr_name, Some(val));
        }
    }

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
                    imported += self.hydrate_data_dir(&path);
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    imported += self.hydrate_data_symlink(&path, target);
                }
                ApfsCatalogEntry::RegularFile { path, mode, .. } => {
                    if is_ephemeral_runtime_data_subpath(&path) {
                        continue;
                    }
                    let bytes = vol.read_file(&path).map_err(map_apfs_err)?;
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &vfs_key);
                    self.remove_whiteout(&vfs_key);
                    g.insert(
                        vfs_key.clone(),
                        VfsEntry::RegularFile {
                            path: vfs_key,
                            buf: super::types::SyncedFileBuf::arc(bytes),
                            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                            mode: 0o100000 | (mode & 0o7777),
                        },
                    );
                    imported += 1;
                }
            }
        }

        self.hydrate_data_xattrs(all_xattrs);
        *self.apfs_data_rw.lock() = Some(Arc::new(MountedRwApfsDataVolume {
            backend: RwApfsBackend::Legacy {
                vol: IrqRwLock::new(vol),
                dev,
            },
            bsd_dev: String::from(bsd_dev),
            mount_flags: AtomicI32::new(0),
            fsid0: DATA_VOL_DEFAULT_FSID0,
            owner_uid: 0,
            mount_seq: alloc_apfs_mount_seq(),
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
        let shared_vol = super::apfs_root_mount::SharedNativeApfsVol::from_owned(vol);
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
                    imported += self.hydrate_data_dir(&path);
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    imported += self.hydrate_data_symlink(&path, target);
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
                        NativeApfsPageSource::new_shared(Arc::clone(&shared_vol), oid, size_bytes);
                    let vfs_key = data_rel_to_canonical_vfs_key(&path);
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

        self.hydrate_data_xattrs(all_xattrs);
        *self.apfs_data_rw.lock() = Some(Arc::new(MountedRwApfsDataVolume {
            backend: RwApfsBackend::Native(shared_vol),
            bsd_dev: String::from(bsd_dev),
            mount_flags: AtomicI32::new(0),
            fsid0: DATA_VOL_DEFAULT_FSID0,
            owner_uid: 0,
            mount_seq: alloc_apfs_mount_seq(),
        }));
        Ok(imported)
    }

    pub fn apfs_data_volume_telemetry(&self) -> Option<(String, u64, u64, u64, u64, u64, u16)> {
        if self.apfs_data_rw.is_empty_lockfree() {
            return None;
        }
        let mnt = self.apfs_data_rw.read().clone()?;
        Some(mnt.telemetry_tuple())
    }

    pub(super) fn match_apfs_rw_mount(
        &self,
        norm_path: &str,
    ) -> Option<(Arc<MountedRwApfsDataVolume>, String)> {
        if let Some(dyn_hit) = self.match_dynamic_apfs_rw_mount(norm_path) {
            return Some(dyn_hit);
        }
        if self.fat32_mounts.has_any_lockfree()
            && self.fat32_mounts.read().iter().any(|(mp, _)| {
                norm_path == mp
                    || (norm_path.starts_with(mp.as_str())
                        && norm_path.as_bytes().get(mp.len()) == Some(&b'/'))
            })
        {
            return None;
        }
        if self.apfs_data_rw.is_empty_lockfree() {
            return None;
        }
        let mnt = self.apfs_data_rw.read().clone()?;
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
}
