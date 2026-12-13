#![forbid(unsafe_code)]

//! Stage M107 (`v20.2.0`) — Generic `RamFs` VFS Point-in-Time CoW Directory-Tree Snapshots
//! (`#518 fs_snapshot`: `SNAPSHOT_OP_CREATE/DELETE/RENAME/MOUNT/REVERT/ROOT/LIST`),
//! Deadlock-Free Atomic Two-File Data Swap (`#223 exchangedata`), Fast Catalog Subtree Search
//! (`#225 searchfs`), Metadata-Preserving File Copy (`#227 copyfile`), &
//! `sysctl kern.vfs_snapshot_summary` (`[1, 188]`) Subsystem.

pub use crate::vfs_snapshot_consts::*;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::{alloc_file_page_cache_id, invalidate_global_page_cache_file};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::xattr_firmlink::XATTR_NOFOLLOW;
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
    proc.task.vm.lock().read_user_cstring(va, max_len).map_err(Errno::from_kern_return)
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    let raw = read_user_cstr(proc, path_va, VFS_SNAP_PATH_MAX)?;
    if raw.is_empty() {
        return Err(Errno::Enoent);
    }
    let cwd = proc.cwd.lock().clone();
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
                files.insert(child_rel, (mode, Arc::new(buf.lock().clone())));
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

/// Kernel-wide Generic `RamFs` Point-in-Time Snapshot (`#518 fs_snapshot`), `#223 exchangedata`,
/// `#225 searchfs`, & `#227 copyfile` Subsystem backed by `IrqRwLock` and `AtomicU64` counters.
pub struct VfsSnapshotSubsystem {
    snapshots: IrqRwLock<BTreeMap<(String, String), VfsSnapshotPoint>>,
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
            snapshots: IrqRwLock::new(BTreeMap::new()),
            create_ops: AtomicU64::new(0),
            revert_ops: AtomicU64::new(0),
            delete_ops: AtomicU64::new(0),
            exchange_ops: AtomicU64::new(0),
            searchfs_ops: AtomicU64::new(0),
            copyfile_ops: AtomicU64::new(0),
        }
    }

    #[inline] pub fn active_snapshots_count(&self) -> usize { self.snapshots.read().len() }
    #[inline] pub fn create_ops_count(&self) -> u64 { self.create_ops.load(Ordering::Relaxed) }
    #[inline] pub fn revert_ops_count(&self) -> u64 { self.revert_ops.load(Ordering::Relaxed) }
    #[inline] pub fn delete_ops_count(&self) -> u64 { self.delete_ops.load(Ordering::Relaxed) }
    #[inline] pub fn exchange_ops_count(&self) -> u64 { self.exchange_ops.load(Ordering::Relaxed) }
    #[inline] pub fn searchfs_ops_count(&self) -> u64 { self.searchfs_ops.load(Ordering::Relaxed) }
    #[inline] pub fn copyfile_ops_count(&self) -> u64 { self.copyfile_ops.load(Ordering::Relaxed) }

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
        {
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
        let key = (norm_dir.clone(), String::from(snap_name));
        let snap = self.snapshots.read().get(&key).cloned().ok_or(Errno::Enoent)?;

        let target_root = match vfs.resolve_path_with_symlinks(&norm_dir, true) {
            Ok(resolved) => {
                match vfs.lookup_ex(&resolved, false) {
                    Ok(VfsEntry::Directory(_)) => {}
                    Err(Errno::Enoent) => { let _ = vfs.mkdir(&resolved); }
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
                        if e != Errno::Eexist { return Err(e); }
                    }
                }
                Err(Errno::Enoent) => {
                    if let Err(e) = vfs.mkdir(&abs_dir) {
                        if e != Errno::Eexist { return Err(e); }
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
                        if matches!(vfs.lookup_ex(&child_abs, false), Ok(VfsEntry::RegularFile { .. })) {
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
            if let Ok(VfsEntry::RegularFile { buf, cache_id, .. }) = vfs.lookup_ex(&abs_file, false) {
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

    /// Deletes an existing snapshot `(dir_path, snap_name)`.
    pub fn delete_snapshot_raw(
        &self,
        caller_euid: u32,
        dir_path: &str,
        snap_name: &str,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let norm_dir = normalize_vfs_path(dir_path)?;
        if self.snapshots.write().remove(&(norm_dir, String::from(snap_name))).is_none() {
            return Err(Errno::Enoent);
        }
        self.delete_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Atomically renames snapshot `old_name` to `new_name` on `dir_path`.
    pub fn rename_snapshot_raw(
        &self,
        caller_euid: u32,
        dir_path: &str,
        old_name: &str,
        new_name: &str,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        validate_snapshot_name(old_name)?;
        validate_snapshot_name(new_name)?;
        let norm_dir = normalize_vfs_path(dir_path)?;

        let mut map = self.snapshots.write();
        let old_key = (norm_dir.clone(), String::from(old_name));
        if !map.contains_key(&old_key) {
            return Err(Errno::Enoent);
        }
        let new_key = (norm_dir, String::from(new_name));
        if map.contains_key(&new_key) {
            return Err(Errno::Eexist);
        }
        let pt = map.remove(&old_key).ok_or(Errno::Enoent)?;
        map.insert(new_key, pt);
        Ok(())
    }

    /// Lists all active snapshot names attached to `dir_path` in deterministic lexical order.
    pub fn list_snapshots_raw(&self, dir_path: &str) -> Vec<String> {
        let Ok(norm_dir) = normalize_vfs_path(dir_path) else { return Vec::new(); };
        self.snapshots
            .read()
            .keys()
            .filter(|(d, _)| d == &norm_dir)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Atomically swaps the data buffers of two `VfsEntry::RegularFile` nodes in deterministic
    /// lexical path lock order so concurrent `exchangedata(a, b)` and `exchangedata(b, a)` never deadlock.
    pub fn exchangedata_raw(
        &self,
        vfs: &RamFs,
        path1: &str,
        path2: &str,
        options: u32,
    ) -> BsdResult<()> {
        if (options & !0x03) != 0 {
            return Err(Errno::Einval);
        }
        let (norm1, norm2) = (normalize_vfs_path(path1)?, normalize_vfs_path(path2)?);
        let follow = (options & FSOPT_NOFOLLOW) == 0;

        let (canon1, buf1, cache_id1) = match vfs.lookup_ex(&norm1, follow)? {
            VfsEntry::RegularFile { path, buf, cache_id, .. } => (path, buf, cache_id),
            _ => return Err(Errno::Einval),
        };
        let (canon2, buf2, cache_id2) = match vfs.lookup_ex(&norm2, follow)? {
            VfsEntry::RegularFile { path, buf, cache_id, .. } => (path, buf, cache_id),
            _ => return Err(Errno::Einval),
        };

        if canon1 == canon2 || Arc::ptr_eq(&buf1, &buf2) {
            return Ok(());
        }
        if canon1 < canon2 {
            let mut g1 = buf1.lock();
            let mut g2 = buf2.lock();
            core::mem::swap(&mut *g1, &mut *g2);
        } else {
            let mut g2 = buf2.lock();
            let mut g1 = buf1.lock();
            core::mem::swap(&mut *g1, &mut *g2);
        }

        rotate_file_cache_id(&cache_id1);
        rotate_file_cache_id(&cache_id2);
        vfs.ubc.invalidate_file(&canon1);
        vfs.ubc.invalidate_file(&canon2);
        self.exchange_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Copies regular file data, POSIX mode, extended attributes (`xattrs`), and `kauth_acl_ext`
    /// security state from `src_path` to `dst_path` according to `COPYFILE_*` flags.
    pub fn copyfile_raw(
        &self,
        vfs: &RamFs,
        src_path: &str,
        dst_path: &str,
        flags: u32,
    ) -> BsdResult<usize> {
        if src_path == dst_path {
            return Err(Errno::Einval);
        }
        let (src_norm, dst_norm) = (normalize_vfs_path(src_path)?, normalize_vfs_path(dst_path)?);
        if src_norm == dst_norm {
            return Err(Errno::Einval);
        }
        let src_resolved = vfs.resolve_path_with_symlinks(&src_norm, true)?;
        let dst_resolved = vfs.resolve_path_with_symlinks(&dst_norm, false)?;
        if src_resolved == dst_resolved {
            return Err(Errno::Einval);
        }

        let (src_bytes, src_mode) = match vfs.lookup_ex(&src_resolved, false)? {
            VfsEntry::RegularFile { buf, mode, .. } => (buf.lock().clone(), mode),
            _ => return Err(Errno::Einval),
        };

        let dst_existing = vfs.lookup_ex(&dst_resolved, false).ok();
        if (flags & COPYFILE_EXCL) != 0 && dst_existing.is_some() {
            return Err(Errno::Eexist);
        }
        if matches!(dst_existing, Some(VfsEntry::Directory(_))) {
            return Err(Errno::Einval);
        }
        if !matches!(vfs.lookup_ex(parent_vfs_dir(&dst_resolved), true)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        let copy_data = flags == 0 || (flags & COPYFILE_DATA) != 0;
        let copy_stat = flags == 0 || (flags & COPYFILE_STAT) != 0;
        let existing_dst_mode = match &dst_existing {
            Some(VfsEntry::RegularFile { mode, .. }) => Some(*mode),
            _ => None,
        };
        let target_mode = if copy_stat {
            src_mode
        } else {
            existing_dst_mode.unwrap_or(COPYFILE_DEFAULT_REG_MODE)
        };

        let bytes_copied = if copy_data {
            let n = src_bytes.len();
            if let Some(VfsEntry::RegularFile { buf, cache_id, .. }) = dst_existing {
                *buf.lock() = src_bytes.clone();
                rotate_file_cache_id(&cache_id);
            }
            vfs.insert_file_with_mode(&dst_resolved, target_mode, src_bytes)?;
            if copy_stat {
                vfs.chmod_path(&dst_resolved, src_mode, false)?;
            }
            vfs.ubc.invalidate_file(&dst_resolved);
            n
        } else {
            if dst_existing.is_none() {
                vfs.insert_file_with_mode(&dst_resolved, target_mode, Vec::new())?;
            } else if copy_stat {
                vfs.chmod_path(&dst_resolved, src_mode, false)?;
            }
            0
        };

        if (flags & COPYFILE_XATTR) != 0 {
            if let Ok(blob) = vfs.list_xattrs_nul_blob(&src_resolved, 0) {
                for raw_name in blob.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    if let Ok(attr_name) = core::str::from_utf8(raw_name) {
                        if let Ok(val) = vfs.get_xattr(&src_resolved, attr_name, 0) {
                            let _ = vfs.set_xattr(&dst_resolved, attr_name, val, XATTR_NOFOLLOW);
                        }
                    }
                }
            }
        }

        if (flags & COPYFILE_ACL) != 0 {
            if let Some(sec) = vfs.phase21.kauth_acl_ext.get_path_security(&src_resolved) {
                let applied_mode = if copy_stat { sec.mode } else { target_mode };
                vfs.phase21.kauth_acl_ext.set_path_security(
                    &dst_resolved,
                    sec.uid,
                    sec.gid,
                    applied_mode,
                    sec.filesec,
                );
            }
        }

        self.copyfile_ops.fetch_add(1, Ordering::Relaxed);
        Ok(bytes_copied)
    }

    /// Searches directory tree `root_path` for entries whose basename contains byte substring `needle`,
    /// returning up to `max_matches.min(64)` `SearchfsMatchWire` records.
    pub fn searchfs_raw(
        &self,
        vfs: &RamFs,
        root_path: &str,
        needle: &[u8],
        max_matches: usize,
    ) -> BsdResult<Vec<SearchfsMatchWire>> {
        if needle.is_empty() || max_matches == 0 {
            return Err(Errno::Einval);
        }
        let norm_root = normalize_vfs_path(root_path)?;
        let resolved_root = vfs.resolve_path_with_symlinks(&norm_root, true)?;
        if !matches!(vfs.lookup_ex(&resolved_root, false)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        let cap = max_matches.min(SEARCHFS_MAX_MATCHES);
        let mut matches = Vec::new();
        let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
        let mut visited_dirs = BTreeSet::new();
        queue.push_back((resolved_root.clone(), norm_root, 0));
        visited_dirs.insert(resolved_root);

        while let Some((cur_abs_dir, cur_disp_dir, depth)) = queue.pop_front() {
            if matches.len() >= cap {
                break;
            }
            let Ok(entries) = vfs.list_dir_entries_typed(&cur_abs_dir) else { continue; };
            for (child_name, _dtype, fallback_sz) in entries {
                if matches.len() >= cap {
                    break;
                }
                if child_name.is_empty() || child_name == "." || child_name == ".." {
                    continue;
                }
                let child_abs = join_vfs_child(&cur_abs_dir, &child_name);
                let child_disp = join_vfs_child(&cur_disp_dir, &child_name);
                let is_dir = matches!(vfs.lookup_ex(&child_abs, false), Ok(VfsEntry::Directory(_)));

                if contains_subslice(child_name.as_bytes(), needle) {
                    let (ino, size, mode) = match vfs.stat_path_ex(&child_abs, false) {
                        Ok(st) => (st.ino, st.size, st.mode as u32),
                        Err(_) => (1, fallback_sz, if is_dir { 0o040755 } else { 0o100644 }),
                    };
                    matches.push(SearchfsMatchWire::from_match(ino, size, mode, &child_disp));
                }
                if is_dir && depth < SEARCHFS_MAX_TREE_DEPTH && visited_dirs.insert(child_abs.clone()) {
                    queue.push_back((child_abs, child_disp, depth + 1));
                }
            }
        }

        self.searchfs_ops.fetch_add(1, Ordering::Relaxed);
        Ok(matches)
    }

    /// Handles Darwin BSD syscall `#518 fs_snapshot(uint32_t op, int dirfd, user_addr_t name1, user_addr_t name2, user_addr_t data, uint32_t flags)`.
    pub fn handle_sys_fs_snapshot(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (op, dirfd, name1_va, name2_va, data_va, flags) = (
            frame.arg0_rdi as u32,
            frame.arg1_rsi as i32,
            frame.arg2_rdx,
            frame.arg3_r10,
            frame.arg4_r8,
            frame.arg5_r9 as u32,
        );
        let dir_path = proc.fds.lock().get_fd_path(dirfd)?;
        let caller_euid = proc.euid.load(Ordering::Acquire);

        match op {
            SNAPSHOT_OP_CREATE => {
                let name1 = read_user_cstr(proc, name1_va, VFS_SNAP_PATH_MAX)?;
                let _ = self.create_snapshot_raw(&proc.vfs, caller_euid, &dir_path, &name1)?;
                Ok(0)
            }
            SNAPSHOT_OP_REVERT => {
                let name1 = read_user_cstr(proc, name1_va, VFS_SNAP_PATH_MAX)?;
                let _ = self.revert_snapshot_raw(&proc.vfs, caller_euid, &dir_path, &name1)?;
                Ok(0)
            }
            SNAPSHOT_OP_DELETE => {
                let name1 = read_user_cstr(proc, name1_va, VFS_SNAP_PATH_MAX)?;
                self.delete_snapshot_raw(caller_euid, &dir_path, &name1)?;
                Ok(0)
            }
            SNAPSHOT_OP_RENAME => {
                let name1 = read_user_cstr(proc, name1_va, VFS_SNAP_PATH_MAX)?;
                let name2 = read_user_cstr(proc, name2_va, VFS_SNAP_PATH_MAX)?;
                self.rename_snapshot_raw(caller_euid, &dir_path, &name1, &name2)?;
                Ok(0)
            }
            SNAPSHOT_OP_MOUNT | SNAPSHOT_OP_ROOT => {
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let name1 = read_user_cstr(proc, name1_va, VFS_SNAP_PATH_MAX)?;
                validate_snapshot_name(&name1)?;
                let norm_dir = normalize_vfs_path(&dir_path)?;
                if !self.snapshots.read().contains_key(&(norm_dir, name1)) {
                    return Err(Errno::Enoent);
                }
                Ok(0)
            }
            SNAPSHOT_OP_LIST => {
                let resolved_dir = proc.vfs.resolve_path_with_symlinks(&dir_path, true)?;
                if !matches!(proc.vfs.lookup_ex(&resolved_dir, false)?, VfsEntry::Directory(_)) {
                    return Err(Errno::Enotdir);
                }
                let names = self.list_snapshots_raw(&dir_path);
                let (count, max_bytes) = (names.len() as i64, flags as usize);
                if max_bytes > 0 {
                    if data_va == 0 {
                        return Err(Errno::Efault);
                    }
                    let mut blob = Vec::new();
                    for name in &names {
                        blob.extend_from_slice(name.as_bytes());
                        blob.push(0);
                    }
                    let copy_len = blob.len().min(max_bytes);
                    if copy_len > 0 {
                        proc.task.vm.lock().write_user_bytes(data_va, &blob[..copy_len]).map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(count)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles Darwin BSD syscall `#223 exchangedata(user_addr_t path1, user_addr_t path2, uint32_t options)`.
    pub fn handle_sys_exchangedata(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path1 = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let path2 = read_resolved_user_path(proc, frame.arg1_rsi)?;
        self.exchangedata_raw(&proc.vfs, &path1, &path2, frame.arg2_rdx as u32)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#227 copyfile(user_addr_t from, user_addr_t to, int state, uint32_t flags)`.
    pub fn handle_sys_copyfile(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let src_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let dst_path = read_resolved_user_path(proc, frame.arg1_rsi)?;
        let _state = frame.arg2_rdx;
        let _ = self.copyfile_raw(&proc.vfs, &src_path, &dst_path, frame.arg3_r10 as u32)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#225 searchfs(user_addr_t path, user_addr_t needle, size_t needle_len, user_addr_t out_matches, size_t max_matches, user_addr_t out_count)`.
    pub fn handle_sys_searchfs(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (path_va, needle_va, needle_len, out_matches_va, max_matches, out_count_va) = (
            frame.arg0_rdi,
            frame.arg1_rsi,
            frame.arg2_rdx as usize,
            frame.arg3_r10,
            frame.arg4_r8 as usize,
            frame.arg5_r9,
        );
        if needle_len == 0 || needle_len > VFS_SNAP_PATH_MAX || max_matches == 0 {
            return Err(Errno::Einval);
        }
        if needle_va == 0 {
            return Err(Errno::Efault);
        }

        let root_path = read_resolved_user_path(proc, path_va)?;
        let needle = proc.task.vm.lock().read_user_bytes(needle_va, needle_len).map_err(Errno::from_kern_return)?;
        let matches = self.searchfs_raw(&proc.vfs, &root_path, &needle, max_matches)?;

        if out_matches_va != 0 && !matches.is_empty() {
            let mut wire_buf = Vec::with_capacity(matches.len() * SEARCHFS_MATCH_WIRE_LEN);
            for item in &matches {
                wire_buf.extend_from_slice(&item.encode());
            }
            proc.task.vm.lock().write_user_bytes(out_matches_va, &wire_buf).map_err(Errno::from_kern_return)?;
        }
        if out_count_va != 0 {
            let count_bytes = (matches.len() as u32).to_le_bytes();
            proc.task.vm.lock().write_user_bytes(out_count_va, &count_bytes).map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    }

    /// Formats `sysctl kern.vfs_snapshot_summary` (`[1, 188]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_snapshots={} create_ops={} revert_ops={} delete_ops={} exchange_ops={} searchfs_ops={} copyfile_ops={}",
            self.active_snapshots_count(),
            self.create_ops_count(),
            self.revert_ops_count(),
            self.delete_ops_count(),
            self.exchange_ops_count(),
            self.searchfs_ops_count(),
            self.copyfile_ops_count(),
        )
    }

    /// Alias returning the `sysctl kern.vfs_snapshot_summary` (`[1, 188]`) telemetry summary string.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
