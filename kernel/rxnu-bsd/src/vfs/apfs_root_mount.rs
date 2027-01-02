#![forbid(unsafe_code)]

//! Lazy Zero-RAM-Preload `NativeApfsVolume` Root VFS Backend (macOS 26.7.3+ APFS BaseSystem).
//!
//! Mirrors `hfsplus_mount.rs`: `mount_native_apfs_root` stores only `Arc<MountedApfsRoot>`
//! (backed by `NativeApfsVolume`'s bounded B-Tree block, extent, path, directory, and `decmpfs`
//! LRU caches) and resolves all files, directories, symlinks, and extended attributes on demand
//! while keeping `/dev`, `/private/tmp`, `/private/var`, `RXNUOVL1`, and copy-up writes mutable
//! in the `RamFs` overlay, accelerated by `O(1)` lock-free `dylib_cache` positive `VfsEntry` /
//! `VfsStatInfo` and negative `ENOENT` fast-paths (`dyld-1387.2` shared-cache probe storm guard).

#[path = "apfs_root_mount_p62.rs"]
mod apfs_root_mount_p62;
pub(super) use self::apfs_root_mount_p62::build_apfs_vfs_entry;

use super::*;
use rxnu_apfs::{ApfsError, ApfsNodeKind};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};

const APFS_ROOT_METADATA_CACHE_BLOCKS: usize = 16_384;
const APFS_ROOT_METADATA_READAHEAD_BLOCKS: usize = 16;

struct OidPathFifoCache {
    map: BTreeMap<(u64, u64), String>,
    order: alloc::collections::VecDeque<(u64, u64)>,
}

impl OidPathFifoCache {
    const fn new() -> Self {
        Self { map: BTreeMap::new(), order: alloc::collections::VecDeque::new() }
    }
    fn get(&self, key: &(u64, u64)) -> Option<&String> {
        self.map.get(key)
    }
    fn contains_key(&self, key: &(u64, u64)) -> bool {
        self.map.contains_key(key)
    }
    fn insert_fifo(&mut self, key: (u64, u64), path: String) {
        if self.map.contains_key(&key) {
            return;
        }
        while self.map.len() >= APFS_OID_PATH_SHARD_CAP {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            } else {
                break;
            }
        }
        self.map.insert(key, path);
        self.order.push_back(key);
    }
}

const APFS_OID_PATH_SHARDS: usize = 16;
const APFS_OID_PATH_SHARD_CAP: usize = 2_048; // 16 * 2,048 = 32,768 total

#[repr(align(64))]
struct AlignedApfsOidShard(IrqRwLock<OidPathFifoCache>);

impl AlignedApfsOidShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(OidPathFifoCache::new()))
    }
}

#[inline]
fn apfs_oid_shard(oid: u64) -> &'static IrqRwLock<OidPathFifoCache> {
    let mut z = oid.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    &GLOBAL_APFS_OID_PATH_MAP[((z ^ (z >> 31)) as usize) & (APFS_OID_PATH_SHARDS - 1)].0
}

static GLOBAL_APFS_OID_PATH_MAP: [AlignedApfsOidShard; APFS_OID_PATH_SHARDS] = [
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
    AlignedApfsOidShard::new(), AlignedApfsOidShard::new(),
];

pub(super) fn record_apfs_oid_path(volume_cache_ns: u64, oid: u64, path: &str) {
    if oid >= 2 && path.starts_with('/') && !path.contains('\0') {
        let key = (volume_cache_ns, oid);
        let shard = apfs_oid_shard(oid);
        if shard.read().contains_key(&key) {
            return;
        }
        let owned_path = String::from(path);
        shard.write().insert_fifo(key, owned_path);
    }
}

pub(super) fn is_whiteout_path_apfs(whiteouts: &alloc::collections::BTreeSet<String>, path: &str) -> bool {
    if whiteouts.contains(path) {
        return true;
    }
    let mut cur = path;
    while let Some(slash) = cur.rfind('/') {
        if slash == 0 {
            break;
        }
        cur = &cur[..slash];
        if whiteouts.contains(cur) {
            return true;
        }
    }
    false
}

/// Mounted read-only lazy Apple APFS root volume descriptor with snapshotted statfs telemetry
/// and a disjoint 64-bit `GLOBAL_FILE_PAGE_CACHE` namespace (`bit 63 = 1`).
pub enum SharedNativeApfsWriteGuard<'a> {
    Rw(rxnu_hal::sync::IrqRwWriteGuard<'a, NativeApfsVolume>),
    Spin(rxnu_hal::sync::IrqSpinGuard<'a, NativeApfsVolume>),
}

impl core::ops::Deref for SharedNativeApfsWriteGuard<'_> {
    type Target = NativeApfsVolume;
    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Rw(g) => g,
            Self::Spin(g) => g,
        }
    }
}

impl core::ops::DerefMut for SharedNativeApfsWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Rw(g) => g,
            Self::Spin(g) => g,
        }
    }
}

pub enum SharedNativeApfsVol {
    Rw(IrqRwLock<NativeApfsVolume>),
    Spin(Arc<IrqSpinLock<NativeApfsVolume>>),
}

impl SharedNativeApfsVol {
    #[inline]
    pub fn from_owned(vol: NativeApfsVolume) -> Arc<Self> {
        Arc::new(Self::Rw(IrqRwLock::new(vol)))
    }

    #[inline]
    pub fn from_rw_arc(rw: IrqRwLock<NativeApfsVolume>) -> Arc<Self> {
        Arc::new(Self::Rw(rw))
    }

    #[inline]
    pub const fn is_rw_backed(&self) -> bool {
        matches!(self, Self::Rw(_))
    }

    pub fn from_spin_arc(vol: Arc<IrqSpinLock<NativeApfsVolume>>) -> Arc<Self> {
        match Arc::try_unwrap(vol) {
            Ok(spin) => Arc::new(Self::Rw(IrqRwLock::new(spin.into_inner()))),
            Err(shared_spin) => Arc::new(Self::Spin(shared_spin)),
        }
    }

    #[inline]
    pub fn with_shared<R>(&self, f: impl FnOnce(&NativeApfsVolume) -> R) -> R {
        match self {
            Self::Rw(rw) => {
                let g = rw.read();
                f(&g)
            }
            Self::Spin(sp) => {
                let g = sp.lock();
                f(&g)
            }
        }
    }

    #[inline]
    pub fn lock(&self) -> SharedNativeApfsWriteGuard<'_> {
        match self {
            Self::Rw(rw) => SharedNativeApfsWriteGuard::Rw(rw.write()),
            Self::Spin(sp) => SharedNativeApfsWriteGuard::Spin(sp.lock()),
        }
    }
}

pub struct MountedApfsRoot {
    pub vol: Arc<SharedNativeApfsVol>,
    pub volume_cache_ns: u64,
    pub vol_name: String,
    pub block_size: u32,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub num_files: u64,
    pub num_directories: u64,
}

impl MountedApfsRoot {
    /// Returns a deterministic, collision-free `FilePageSource::cache_id` for APFS `oid`
    /// so repeated opens and hardlinks share `GLOBAL_FILE_PAGE_CACHE` & `GLOBAL_DYLIB_PREAD_CACHE`.
    #[inline]
    pub fn cache_id_for_oid(&self, oid: u64) -> u64 {
        self.volume_cache_ns | (oid & 0x0000_FFFF_FFFF_FFFF)
    }

    /// Returns a unique, non-zero `dylib_cache` volume key immune to heap `Arc` address reuse
    /// across distinct `RamFs` instances.
    #[inline]
    pub fn dylib_cache_vol_key(&self) -> usize {
        #[cfg(target_pointer_width = "64")]
        {
            self.volume_cache_ns as usize
        }
        #[cfg(not(target_pointer_width = "64"))]
        {
            ((self.volume_cache_ns >> 32) as usize) | 1
        }
    }
}

impl RamFs {
    /// Mounts an owned Apple `NativeApfsVolume` lazily as the live root filesystem (`/`)
    /// directly behind `IrqRwLock<NativeApfsVolume>` without constructing any `IrqSpinLock`.
    pub fn mount_native_apfs_root_owned(
        &self,
        mut vol: NativeApfsVolume,
    ) -> BsdResult<(u64, u64)> {
        vol.set_cache_capacity(APFS_ROOT_METADATA_CACHE_BLOCKS);
        vol.set_readahead_blocks(APFS_ROOT_METADATA_READAHEAD_BLOCKS);
        let apsb = vol.apsb().clone();
        let has_tmp_symlink = vol
            .lookup_path_shared("/tmp", false)
            .is_ok_and(|(_, info)| matches!(info.kind, ApfsNodeKind::Symlink { .. }));
        let vol_name = apsb.volname;
        let block_size = vol.block_size() as u32;
        let total_blocks = vol.total_blocks();
        let free_blocks = vol.free_blocks();
        let num_files = apsb.num_files;
        let num_directories = apsb.num_directories;

        {
            let mut g = self.files.write();
            if has_tmp_symlink {
                let tmp_has_children = g.keys().any(|k| k.starts_with("/tmp/"));
                if !tmp_has_children && matches!(g.get("/tmp"), Some(VfsEntry::Directory(_))) {
                    g.remove("/tmp");
                }
                g.entry(String::from("/private"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private")));
                g.entry(String::from("/private/tmp"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/tmp")));
                g.entry(String::from("/private/var"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var")));
                g.entry(String::from("/private/var/run"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var/run")));
            }
        }

        // Bit 63 = 1 guarantees zero overlap with low-32-bit RamFs IDs and HFS+ `(id << 32)` namespaces.
        let ns_slot = (alloc_file_page_cache_id() & 0x7FFF) << 48;
        let volume_cache_ns = 0x8000_0000_0000_0000u64 | ns_slot;
        let vol = SharedNativeApfsVol::from_owned(vol);
        *self.apfs_root.write() = Some(Arc::new(MountedApfsRoot {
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

    /// Mounts a genuine Apple `NativeApfsVolume` lazily as the live root filesystem (`/`),
    /// matching `mount_hfsplus_root`: zero full-catalog RAM preload, `/tmp` placeholder cleanup
    /// when APFS provides `/tmp -> private/tmp`, and preserved writable `/private` & `/dev`.
    pub fn mount_native_apfs_root(
        &self,
        vol: Arc<IrqSpinLock<NativeApfsVolume>>,
    ) -> BsdResult<(u64, u64)> {
        let (vol_name, block_size, total_blocks, free_blocks, num_files, num_directories, has_tmp_symlink) = {
            let mut vg = vol.lock();
            vg.set_cache_capacity(APFS_ROOT_METADATA_CACHE_BLOCKS);
            vg.set_readahead_blocks(APFS_ROOT_METADATA_READAHEAD_BLOCKS);
            let apsb = vg.apsb().clone();
            let has_tmp = vg
                .lookup_path_shared("/tmp", false)
                .is_ok_and(|(_, info)| matches!(info.kind, ApfsNodeKind::Symlink { .. }));
            (
                apsb.volname,
                vg.block_size() as u32,
                vg.total_blocks(),
                vg.free_blocks(),
                apsb.num_files,
                apsb.num_directories,
                has_tmp,
            )
        };

        {
            let mut g = self.files.write();
            if has_tmp_symlink {
                let tmp_has_children = g.keys().any(|k| k.starts_with("/tmp/"));
                if !tmp_has_children && matches!(g.get("/tmp"), Some(VfsEntry::Directory(_))) {
                    g.remove("/tmp");
                }
                g.entry(String::from("/private"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private")));
                g.entry(String::from("/private/tmp"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/tmp")));
                g.entry(String::from("/private/var"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var")));
                g.entry(String::from("/private/var/run"))
                    .or_insert_with(|| VfsEntry::Directory(String::from("/private/var/run")));
            }
        }

        // Bit 63 = 1 guarantees zero overlap with low-32-bit RamFs IDs and HFS+ `(id << 32)` namespaces.
        let ns_slot = (alloc_file_page_cache_id() & 0x7FFF) << 48;
        let volume_cache_ns = 0x8000_0000_0000_0000u64 | ns_slot;
        let vol = SharedNativeApfsVol::from_spin_arc(vol);
        *self.apfs_root.write() = Some(Arc::new(MountedApfsRoot {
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

    pub fn mounted_apfs_root(&self) -> Option<Arc<MountedApfsRoot>> {
        self.apfs_root.read().clone()
    }

    /// Returns `true` when either a lazy HFS+ root or a lazy native APFS root volume is mounted.
    #[inline]
    pub fn has_mounted_disk_root(&self) -> bool {
        let has_hfs = self.hfs_root.read().is_some();
        has_hfs || self.apfs_root.read().is_some()
    }

    /// O(log N) shared-read lookup against `GLOBAL_APFS_OID_PATH_MAP` for System & Data APFS
    /// volumes before falling back to `self.files` scan or full B-Tree OID resolution.
    pub(super) fn lookup_cached_apfs_oid_for_fsgetpath(&self, objid: u64) -> Option<String> {
        let sys_ns = self.apfs_root.read().as_ref().map(|a| a.volume_cache_ns);
        let data_ns = self.apfs_data_lazy.read().as_ref().map(|d| d.volume_cache_ns);
        let g = apfs_oid_shard(objid).read();
        if let Some(ns) = sys_ns {
            if let Some(cp) = g.get(&(ns, objid)) {
                let cp = cp.clone();
                drop(g);
                if !self.is_whiteout_unlocked(&cp) {
                    return Some(cp);
                }
                return None;
            }
        }
        if let Some(ns) = data_ns {
            if let Some(cp) = g.get(&(ns, objid)) {
                let cp = cp.clone();
                drop(g);
                if !self.is_whiteout_unlocked(&cp) {
                    return Some(cp);
                }
            }
        }
        None
    }

    pub(super) fn resolve_apfs_oid_for_fsgetpath(&self, objid: u64) -> Option<String> {
        let apfs = self.apfs_root.read().clone()?;
        let cached_oid_path = apfs_oid_shard(objid)
            .read()
            .get(&(apfs.volume_cache_ns, objid))
            .cloned();
        if let Some(cp) = cached_oid_path {
            if !self.is_whiteout_unlocked(&cp) {
                return Some(cp);
            }
        }
        let path_opt = apfs.vol.with_shared(|vg| vg.resolve_oid_to_path_shared(objid).ok().flatten());
        if let Some(p) = path_opt {
            if !self.is_whiteout_unlocked(&p) {
                record_apfs_oid_path(apfs.volume_cache_ns, objid, &p);
                return Some(p);
            }
        }
        self.resolve_apfs_data_oid_for_fsgetpath(objid)
    }

    pub(super) fn readlink_apfs_root_component_with(
        apfs: &Arc<MountedApfsRoot>,
        cand: &str,
    ) -> Option<String> {
        let vol_key = apfs.dylib_cache_vol_key();
        if let Some(cached_entry) = crate::dylib_cache::lookup_cached_hfs_entry(vol_key, cand) {
            return match cached_entry {
                VfsEntry::Symlink { target, .. } => Some(target),
                _ => None,
            };
        }
        if let Some(st) = crate::dylib_cache::lookup_cached_hfs_stat(vol_key, cand) {
            if (st.mode & 0o170000) != 0o120000 {
                return None;
            }
        }
        if crate::dylib_cache::is_cached_hfs_negative_path(vol_key, cand) {
            return None;
        }

        let lookup_res = apfs.vol.with_shared(|vg| vg.lookup_path_shared(cand, false));
        let (canon, info) = match lookup_res {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                crate::dylib_cache::insert_cached_hfs_negative_path(vol_key, cand);
                return None;
            }
            Err(_) => return None,
        };
        record_apfs_oid_path(apfs.volume_cache_ns, info.oid, &canon);
        if canon == cand {
            crate::dylib_cache::insert_cached_hfs_stat(
                vol_key,
                &canon,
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
                if canon == cand {
                    let sym_entry = VfsEntry::Symlink {
                        path: canon,
                        target: target.clone(),
                    };
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, cand, &sym_entry);
                }
                Some(target)
            }
            ApfsNodeKind::Directory => {
                if canon == cand {
                    let dir_entry = VfsEntry::Directory(canon);
                    crate::dylib_cache::insert_cached_hfs_entry(vol_key, cand, &dir_entry);
                }
                None
            }
            ApfsNodeKind::RegularFile { .. } => None,
        }
    }
}
