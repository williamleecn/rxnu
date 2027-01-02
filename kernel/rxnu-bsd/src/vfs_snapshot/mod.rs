#![forbid(unsafe_code)]

//! Stage M107 (`v20.2.0`) — Generic `RamFs` VFS Point-in-Time CoW Directory-Tree Snapshots
//! (`#518 fs_snapshot`: `SNAPSHOT_OP_CREATE/DELETE/RENAME/MOUNT/REVERT/ROOT/LIST`),
//! Deadlock-Free Atomic Two-File Data Swap (`#223 exchangedata`), Fast Catalog Subtree Search
//! (`#225 searchfs`), Metadata-Preserving File Copy (`#227 copyfile`), &
//! `sysctl kern.vfs_snapshot_summary` (`[1, 188]`) Subsystem.

pub use crate::vfs_snapshot_consts::*;

mod file_ops;
mod p64_ext;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use rxnu_mach::vm::{alloc_file_page_cache_id, invalidate_global_page_cache_file};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path, RamFs, VfsEntry};

/// Immutable point-in-time CoW snapshot of a `RamFs` directory subtree.
#[derive(Clone)]
struct VfsSnapshotPoint {
    files: BTreeMap<String, (u16, Arc<Vec<u8>>)>,
    dirs: BTreeSet<String>,
}

#[inline]
fn validate_snapshot_name(name: &str) -> BsdResult<()> {
    if name.is_empty()
        || name.len() > MAX_SNAPSHOT_NAME_LEN
        || name == "."
        || name == ".."
        || name.bytes().any(|b| b == b'/' || b == 0)
    {
        return Err(Errno::Einval);
    }
    Ok(())
}

#[inline]
fn join_vfs_child(dir_path: &str, rel_child: &str) -> String {
    if rel_child.is_empty() {
        String::from(dir_path)
    } else if dir_path == "/" {
        format!("/{}", rel_child)
    } else {
        format!("{}/{}", dir_path, rel_child)
    }
}

#[inline]
fn parent_vfs_dir(norm_path: &str) -> &str {
    match norm_path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &norm_path[..idx],
    }
}

#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[inline]
fn rotate_file_cache_id(cache_id: &AtomicU64) {
    let prev = cache_id.swap(alloc_file_page_cache_id(), Ordering::AcqRel);
    invalidate_global_page_cache_file(prev);
}

fn read_user_cstr(proc: &BsdProcess, va: u64, max_len: usize) -> BsdResult<String> {
    if va == 0 {
        return Err(Errno::Efault);
    }
    proc.task
        .vm
        .lock()
        .read_user_cstring(va, max_len)
        .map_err(Errno::from_kern_return)
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    let raw = read_user_cstr(proc, path_va, VFS_SNAP_PATH_MAX)?;
    if raw.is_empty() {
        return Err(Errno::Enoent);
    }
    let cwd = proc.cwd.read().clone();
    resolve_cwd_path(&cwd, &raw)
}

fn walk_capture_snapshot_tree(
    vfs: &RamFs,
    base_dir: &str,
    rel_dir: &str,
    depth: usize,
    files: &mut BTreeMap<String, (u16, Arc<Vec<u8>>)>,
    dirs: &mut BTreeSet<String>,
) -> BsdResult<()> {
    let cur_abs = join_vfs_child(base_dir, rel_dir);
    for (child_name, _dtype, _sz) in vfs.list_dir_entries_typed(&cur_abs)? {
        if child_name.is_empty() || child_name == "." || child_name == ".." {
            continue;
        }
        let child_abs = join_vfs_child(&cur_abs, &child_name);
        let child_rel = if rel_dir.is_empty() {
            child_name
        } else {
            format!("{}/{}", rel_dir, child_name)
        };
        match vfs.lookup_ex(&child_abs, false) {
            Ok(VfsEntry::RegularFile { buf, mode, .. }) => {
                files.insert(child_rel, (mode, Arc::new(buf.read().clone())));
            }
            Ok(VfsEntry::Directory(_)) if depth < VFS_SNAP_MAX_DEPTH => {
                dirs.insert(child_rel.clone());
                walk_capture_snapshot_tree(vfs, base_dir, &child_rel, depth + 1, files, dirs)?;
            }
            _ => {}
        }
    }
    Ok(())
}

struct SyncedSnapshotMap {
    inner: IrqRwLock<BTreeMap<(String, String), VfsSnapshotPoint>>,
    active_snapshots: AtomicUsize,
}

struct SyncedSnapshotWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<(String, String), VfsSnapshotPoint>>>,
    active_snapshots: &'a AtomicUsize,
}

impl Deref for SyncedSnapshotWriteGuard<'_> {
    type Target = BTreeMap<(String, String), VfsSnapshotPoint>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl DerefMut for SyncedSnapshotWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedSnapshotWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.active_snapshots.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

impl SyncedSnapshotMap {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
            active_snapshots: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn len_fast(&self) -> usize {
        self.active_snapshots.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<(String, String), VfsSnapshotPoint>> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> SyncedSnapshotWriteGuard<'_> {
        SyncedSnapshotWriteGuard {
            guard: Some(self.inner.write()),
            active_snapshots: &self.active_snapshots,
        }
    }
}

/// Kernel-wide Generic `RamFs` Point-in-Time Snapshot (`#518 fs_snapshot`), `#223 exchangedata`,
/// `#225 searchfs`, & `#227 copyfile` Subsystem backed by `IrqRwLock` and `AtomicU64` counters.
pub struct VfsSnapshotSubsystem {
    snapshots: SyncedSnapshotMap,
    create_ops: AtomicU64,
    revert_ops: AtomicU64,
    delete_ops: AtomicU64,
    exchange_ops: AtomicU64,
    searchfs_ops: AtomicU64,
    copyfile_ops: AtomicU64,
}

impl Default for VfsSnapshotSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsSnapshotSubsystem {
    /// Constructs an empty `VfsSnapshotSubsystem` with zeroed snapshot map and telemetry counters.
    pub const fn new() -> Self {
        Self {
            snapshots: SyncedSnapshotMap::new(),
            create_ops: AtomicU64::new(0),
            revert_ops: AtomicU64::new(0),
            delete_ops: AtomicU64::new(0),
            exchange_ops: AtomicU64::new(0),
            searchfs_ops: AtomicU64::new(0),
            copyfile_ops: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_snapshots_count(&self) -> usize {
        self.snapshots.len_fast()
    }
    #[inline]
    pub fn create_ops_count(&self) -> u64 {
        self.create_ops.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn revert_ops_count(&self) -> u64 {
        self.revert_ops.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn delete_ops_count(&self) -> u64 {
        self.delete_ops.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn exchange_ops_count(&self) -> u64 {
        self.exchange_ops.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn searchfs_ops_count(&self) -> u64 {
        self.searchfs_ops.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn copyfile_ops_count(&self) -> u64 {
        self.copyfile_ops.load(Ordering::Relaxed)
    }

    /// Captures an immutable point-in-time CoW directory-tree snapshot `(dir_path, snap_name)`.
    pub fn create_snapshot_raw(
        &self,
        vfs: &RamFs,
        caller_euid: u32,
        dir_path: &str,
        snap_name: &str,
    ) -> BsdResult<usize> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        validate_snapshot_name(snap_name)?;
        let norm_dir = normalize_vfs_path(dir_path)?;
        let resolved_dir = vfs.resolve_path_with_symlinks(&norm_dir, true)?;
        if !matches!(vfs.lookup_ex(&resolved_dir, false)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        let key = (norm_dir, String::from(snap_name));
        if self.active_snapshots_count() != 0 {
            let map = self.snapshots.read();
            if map.contains_key(&key) {
                return Err(Errno::Eexist);
            }
            if map.len() >= MAX_VFS_SNAPSHOTS {
                return Err(Errno::Enospc);
            }
        }

        let mut files = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        walk_capture_snapshot_tree(vfs, &resolved_dir, "", 0, &mut files, &mut dirs)?;
        let captured_count = files.len();

        {
            let mut map = self.snapshots.write();
            if map.contains_key(&key) {
                return Err(Errno::Eexist);
            }
            if map.len() >= MAX_VFS_SNAPSHOTS {
                return Err(Errno::Enospc);
            }
            map.insert(key, VfsSnapshotPoint { files, dirs });
        }
        self.create_ops.fetch_add(1, Ordering::Relaxed);
        Ok(captured_count)
    }

    /// Reverts `dir_path` back to the captured point-in-time snapshot `(dir_path, snap_name)`.
    pub fn revert_snapshot_raw(
        &self,
        vfs: &RamFs,
        caller_euid: u32,
        dir_path: &str,
        snap_name: &str,
    ) -> BsdResult<usize> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let norm_dir = normalize_vfs_path(dir_path)?;
        if self.active_snapshots_count() == 0 {
            return Err(Errno::Enoent);
        }
        let key = (norm_dir.clone(), String::from(snap_name));
        let snap = self
            .snapshots
            .read()
            .get(&key)
            .cloned()
            .ok_or(Errno::Enoent)?;

        let target_root = match vfs.resolve_path_with_symlinks(&norm_dir, true) {
            Ok(resolved) => {
                match vfs.lookup_ex(&resolved, false) {
                    Ok(VfsEntry::Directory(_)) => {}
                    Err(Errno::Enoent) => {
                        let _ = vfs.mkdir(&resolved);
                    }
                    Ok(_) => return Err(Errno::Enotdir),
                    Err(e) => return Err(e),
                }
                resolved
            }
            Err(Errno::Enoent) => {
                vfs.mkdir(&norm_dir)?;
                norm_dir
            }
            Err(e) => return Err(e),
        };

        for rel_dir in &snap.dirs {
            let abs_dir = join_vfs_child(&target_root, rel_dir);
            match vfs.lookup_ex(&abs_dir, false) {
                Ok(VfsEntry::Directory(_)) => {}
                Ok(VfsEntry::RegularFile { .. }) => {
                    let _ = vfs.unlink(&abs_dir);
                    if let Err(e) = vfs.mkdir(&abs_dir) {
                        if e != Errno::Eexist {
                            return Err(e);
                        }
                    }
                }
                Err(Errno::Enoent) => {
                    if let Err(e) = vfs.mkdir(&abs_dir) {
                        if e != Errno::Eexist {
                            return Err(e);
                        }
                    }
                }
                Ok(_) => return Err(Errno::Enotdir),
                Err(e) => return Err(e),
            }
        }

        for rel_dir in &snap.dirs {
            let abs_dir = join_vfs_child(&target_root, rel_dir);
            if let Ok(entries) = vfs.list_dir_entries_typed(&abs_dir) {
                for (child_name, _dtype, _sz) in entries {
                    if child_name.is_empty() || child_name == "." || child_name == ".." {
                        continue;
                    }
                    let child_rel = if rel_dir.is_empty() {
                        child_name.clone()
                    } else {
                        format!("{}/{}", rel_dir, child_name)
                    };
                    if !snap.files.contains_key(&child_rel) {
                        let child_abs = join_vfs_child(&abs_dir, &child_name);
                        if matches!(
                            vfs.lookup_ex(&child_abs, false),
                            Ok(VfsEntry::RegularFile { .. })
                        ) {
                            let _ = vfs.unlink(&child_abs);
                            vfs.ubc.invalidate_file(&child_abs);
                        }
                    }
                }
            }
        }

        let mut restored_count = 0usize;
        for (rel_file, (mode, data_arc)) in &snap.files {
            let abs_file = join_vfs_child(&target_root, rel_file);
            let restored_bytes = data_arc.as_ref().clone();
            if let Ok(VfsEntry::RegularFile { buf, cache_id, .. }) =
                vfs.lookup_ex(&abs_file, false)
            {
                *buf.lock() = restored_bytes.clone();
                rotate_file_cache_id(&cache_id);
            }
            vfs.insert_file_with_mode(&abs_file, *mode, restored_bytes)?;
            vfs.chmod_path(&abs_file, *mode, false)?;
            vfs.ubc.invalidate_file(&abs_file);
            restored_count += 1;
        }

        self.revert_ops.fetch_add(1, Ordering::Relaxed);
        Ok(restored_count)
    }
}
