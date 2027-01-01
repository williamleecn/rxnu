#![forbid(unsafe_code)]

//! `#518 fs_snapshot` Delete / Rename / List Operations, Syscall Dispatcher, & `sysctl [1, 188]` Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, VfsEntry};
use crate::vfs_snapshot_consts::*;

use super::{read_user_cstr, validate_snapshot_name, VfsSnapshotSubsystem};

impl VfsSnapshotSubsystem {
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
        if self.active_snapshots_count() == 0 {
            return Err(Errno::Enoent);
        }
        if self
            .snapshots
            .write()
            .remove(&(norm_dir, String::from(snap_name)))
            .is_none()
        {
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
        if self.active_snapshots_count() == 0 {
            return Err(Errno::Enoent);
        }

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
        if self.active_snapshots_count() == 0 {
            return Vec::new();
        }
        let Ok(norm_dir) = normalize_vfs_path(dir_path) else {
            return Vec::new();
        };
        self.snapshots
            .read()
            .keys()
            .filter(|(d, _)| d == &norm_dir)
            .map(|(_, name)| name.clone())
            .collect()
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
                if self.active_snapshots_count() == 0
                    || !self.snapshots.read().contains_key(&(norm_dir, name1))
                {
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
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(data_va, &blob[..copy_len])
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(count)
            }
            _ => Err(Errno::Einval),
        }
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
