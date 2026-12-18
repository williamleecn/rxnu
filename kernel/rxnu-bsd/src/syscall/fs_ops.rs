//! Darwin VFS Path, Open/Guarded-Open, Symlink/Readlink, Directory/Link Mutation, `chdir`/`getcwd`, and Permission/Sync Syscalls.

use super::*;
use crate::vfs::consts::{O_CREAT, O_NOFOLLOW, O_SYMLINK, RENAME_NOFOLLOW_ANY_DARWIN};

#[path = "fs_stat_attr.rs"]
mod fs_stat_attr;

#[inline]
fn resolve_ctty_alias(proc: &BsdProcess, path: String) -> String {
    if path == "/dev/tty" {
        if let Some(ctty) = proc.ctty_dev.lock().clone() {
            return ctty;
        }
    }
    path
}

#[inline]
fn copyin_cwd_path(proc: &BsdProcess, va: u64) -> BsdResult<String> {
    let raw = proc.task.vm.lock().read_user_cstring(va, 1024).map_err(Errno::from_kern_return)?;
    let cwd = proc.cwd.lock().clone();
    resolve_cwd_path(&cwd, &raw)
}

#[inline]
fn copyin_dirfd_path(proc: &BsdProcess, dirfd: i32, va: u64) -> BsdResult<String> {
    let raw = proc.task.vm.lock().read_user_cstring(va, 1024).map_err(Errno::from_kern_return)?;
    resolve_dirfd_path(proc, dirfd, &raw)
}

#[inline]
fn uncollapsed_dirfd_path(proc: &BsdProcess, dirfd: i32, raw: &str) -> BsdResult<String> {
    if raw.is_empty() {
        return Err(Errno::Einval);
    }
    if raw.starts_with('/') {
        return Ok(String::from(raw));
    }
    let base = if dirfd == AT_FDCWD_DARWIN || dirfd == -100 {
        proc.cwd.lock().clone()
    } else {
        proc.fds.lock().get_fd_path(dirfd)?
    };
    if base == "/" {
        Ok(alloc::format!("/{}", raw))
    } else {
        Ok(alloc::format!("{}/{}", base.trim_end_matches('/'), raw))
    }
}

#[inline]
fn opt_ugid(raw: u32) -> Option<u32> {
    if raw == u32::MAX {
        None
    } else {
        Some(raw)
    }
}

#[inline]
fn record_creator_owner_if_nonroot(proc: &BsdProcess, path: &str) {
    if path == "/private/var/folders"
        || path.starts_with("/private/var/folders/")
        || path == "/var/folders"
        || path.starts_with("/var/folders/")
    {
        return;
    }
    let euid = proc.euid.load(Ordering::Acquire);
    let egid = proc.egid.load(Ordering::Acquire);
    if euid != 0 || egid != 0 {
        let _ = proc.vfs.set_path_owner(path, Some(euid), Some(egid), false);
    }
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_fs_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut delegated: Option<Option<BsdResult<i64>>> = None;
        let res: BsdResult<i64> = (|| match num {
            SYS_OPEN | SYS_OPEN_NOCANCEL | SYS_OPEN_EXTENDED | SYS_OPEN_DPROTECTED_NP => {
                let path = resolve_ctty_alias(proc, copyin_cwd_path(proc, frame.arg0_rdi)?);
                let oflags = frame.arg1_rsi as i32;
                let existed = (oflags & O_CREAT) == 0
                    || proc
                        .vfs
                        .stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0)
                        .is_ok();
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid,
                    proc.ppid,
                    proc.euid.load(Ordering::Acquire),
                    &path,
                )?;
                let fd = proc.fds.lock().open_with_mode(
                    &path,
                    oflags,
                    frame.arg2_rdx as u16,
                    proc.current_umask(),
                )?;
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) {
                        record_creator_owner_if_nonroot(proc, &fd_p);
                    }
                }
                if num == SYS_OPEN_EXTENDED {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_open_extended_xsec(proc, &path, frame)?;
                }
                Ok(fd as i64)
            }
            SYS_GUARDED_OPEN_NP | SYS_GUARDED_OPEN_DPROTECTED_NP => {
                let (raw_path, guard_id) = {
                    let mut vm = proc.task.vm.lock();
                    let p = vm.read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let gid = if frame.arg1_rsi != 0 {
                        vm.read_user_u64(frame.arg1_rsi).map_err(Errno::from_kern_return)?
                    } else {
                        0
                    };
                    (p, gid)
                };
                let cwd = proc.cwd.lock().clone();
                let path = resolve_ctty_alias(proc, resolve_cwd_path(&cwd, &raw_path)?);
                let oflags = frame.arg3_r10 as i32;
                let existed = (oflags & O_CREAT) == 0
                    || proc
                        .vfs
                        .stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0)
                        .is_ok();
                let fd = proc.fds.lock().open_guarded_with_mode(
                    &path,
                    oflags,
                    frame.arg4_r8 as u16,
                    proc.current_umask(),
                    guard_id,
                    frame.arg2_rdx as u32,
                )?;
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) {
                        record_creator_owner_if_nonroot(proc, &fd_p);
                    }
                }
                Ok(fd as i64)
            }
            SYS_CHANGE_FDGUARD_NP => {
                let fd = frame.arg0_rdi as i32;
                let (old_g, new_g, mut fdf_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let og = if frame.arg1_rsi != 0 {
                        vm.read_user_u64(frame.arg1_rsi).map_err(Errno::from_kern_return)?
                    } else {
                        0
                    };
                    let ng = if frame.arg3_r10 != 0 {
                        vm.read_user_u64(frame.arg3_r10).map_err(Errno::from_kern_return)?
                    } else {
                        0
                    };
                    let fdf = if frame.arg5_r9 != 0 {
                        let mut b = [0u8; 4];
                        vm.read_user_into(frame.arg5_r9, &mut b).map_err(Errno::from_kern_return)?;
                        Some(i32::from_le_bytes(b))
                    } else {
                        None
                    };
                    (og, ng, fdf)
                };
                proc.fds.lock().apply_change_fdguard_entry(
                    fd,
                    old_g,
                    frame.arg2_rdx as u32,
                    new_g,
                    frame.arg4_r8 as u32,
                    fdf_opt.as_mut(),
                )?;
                if let Some(prev_fdf) = fdf_opt {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg5_r9, &prev_fdf.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_OPENAT | SYS_OPENAT_NOCANCEL | SYS_OPENAT_DPROTECTED_NP => {
                let path = resolve_ctty_alias(
                    proc,
                    copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?,
                );
                let oflags = frame.arg2_rdx as i32;
                let existed = (oflags & O_CREAT) == 0
                    || proc
                        .vfs
                        .stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0)
                        .is_ok();
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid,
                    proc.ppid,
                    proc.euid.load(Ordering::Acquire),
                    &path,
                )?;
                let fd = proc.fds.lock().open_with_mode(
                    &path,
                    oflags,
                    frame.arg3_r10 as u16,
                    proc.current_umask(),
                )?;
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) {
                        record_creator_owner_if_nonroot(proc, &fd_p);
                    }
                }
                Ok(fd as i64)
            }

            SYS_SYMLINK => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm.read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let l = vm.read_user_cstring(frame.arg1_rsi, 1024).map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let link_path = resolve_cwd_path(&proc.cwd.lock().clone(), &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                record_creator_owner_if_nonroot(proc, &link_path);
                Ok(0)
            }
            SYS_SYMLINKAT => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm.read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let l = vm.read_user_cstring(frame.arg2_rdx, 1024).map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let link_path = resolve_dirfd_path(proc, frame.arg1_rsi as i32, &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                record_creator_owner_if_nonroot(proc, &link_path);
                Ok(0)
            }

            SYS_READLINK => {
                let path = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min((frame.arg2_rdx as usize).min(4096));
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }
            SYS_READLINKAT => {
                let path = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min((frame.arg3_r10 as usize).min(4096));
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg2_rdx, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }
            SYS_FREADLINK => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let target = proc.vfs.readlink(&p)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min((frame.arg2_rdx as usize).min(4096));
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }

            SYS_MKDIR => {
                let path = copyin_cwd_path(proc, frame.arg0_rdi)?;
                proc.vfs.mkdir(&path)?;
                record_creator_owner_if_nonroot(proc, &path);
                let raw_mode = (frame.arg1_rsi as u16) & 0o7777;
                if raw_mode != 0 {
                    let eff = raw_mode & !(proc.current_umask() & 0o0777);
                    let _ = proc.vfs.set_dir_mode_override(&path, eff, false);
                }
                Ok(0)
            }
            SYS_MKDIRAT => {
                let path = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                proc.vfs.mkdir(&path)?;
                record_creator_owner_if_nonroot(proc, &path);
                let raw_mode = (frame.arg2_rdx as u16) & 0o7777;
                if raw_mode != 0 {
                    let eff = raw_mode & !(proc.current_umask() & 0o0777);
                    let _ = proc.vfs.set_dir_mode_override(&path, eff, false);
                }
                Ok(0)
            }
            SYS_RMDIR => {
                let path = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let resolved_opt = proc.vfs.resolve_path_with_symlinks(&path, false).ok();
                proc.vfs.rmdir(&path)?;
                if let Some(ref rp) = resolved_opt {
                    proc.vfs.remove_path_metadata_overrides(rp);
                }
                Ok(0)
            }
            SYS_UNLINK => {
                let path = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let resolved_opt = proc.vfs.resolve_path_with_symlinks(&path, false).ok();
                proc.vfs.unlink(&path)?;
                if let Some(ref rp) = resolved_opt {
                    proc.vfs.remove_path_metadata_overrides(rp);
                }
                Ok(0)
            }
            SYS_UNLINKAT => {
                let path = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let resolved_opt = proc.vfs.resolve_path_with_symlinks(&path, false).ok();
                if (frame.arg2_rdx as i32 & (AT_REMOVEDIR_DARWIN | AT_REMOVEDIR_DATALESS_DARWIN)) != 0 {
                    proc.vfs.rmdir(&path)?;
                } else {
                    proc.vfs.unlink(&path)?;
                }
                if let Some(ref rp) = resolved_opt {
                    proc.vfs.remove_path_metadata_overrides(rp);
                }
                Ok(0)
            }

            SYS_RENAME => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm.read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let n = vm.read_user_cstring(frame.arg1_rsi, 1024).map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let cwd = proc.cwd.lock().clone();
                proc.vfs.rename_with_flags(
                    &resolve_cwd_path(&cwd, &old_raw)?,
                    &resolve_cwd_path(&cwd, &new_raw)?,
                    0,
                )?;
                Ok(0)
            }
            SYS_RENAMEAT | SYS_RENAMEATX_NP => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm.read_user_cstring(frame.arg1_rsi, 1024).map_err(Errno::from_kern_return)?;
                    let n = vm.read_user_cstring(frame.arg3_r10, 1024).map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let rflags = if num == SYS_RENAMEATX_NP { frame.arg4_r8 as u32 } else { 0 };
                let old_dfd = frame.arg0_rdi as i32;
                let new_dfd = frame.arg2_rdx as i32;
                let old_p = resolve_dirfd_path(proc, old_dfd, &old_raw)?;
                let new_p = resolve_dirfd_path(proc, new_dfd, &new_raw)?;
                if (rflags & RENAME_NOFOLLOW_ANY_DARWIN) != 0 {
                    let old_uncol = uncollapsed_dirfd_path(proc, old_dfd, &old_raw)?;
                    let new_uncol = uncollapsed_dirfd_path(proc, new_dfd, &new_raw)?;
                    proc.vfs.check_nofollow_any_path(&old_uncol)?;
                    proc.vfs.check_nofollow_any_path(&new_uncol)?;
                }
                proc.vfs.rename_with_flags(&old_p, &new_p, rflags)?;
                Ok(0)
            }

            SYS_CHROOT => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_chroot(proc, frame),
            SYS_PTHREAD_CHDIR => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_chdir(proc, frame),
            SYS_PTHREAD_FCHDIR => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_fchdir(proc, frame),
            SYS_CHDIR => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&norm, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }
            SYS_FCHDIR => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&p, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }

            SYS_GETCWD => {
                if is_native {
                    return Ok(0);
                }
                let (buf_va, max_sz) = (frame.arg0_rdi, frame.arg1_rsi as usize);
                let cwd = proc.cwd.lock().clone();
                if cwd.len() + 1 > max_sz {
                    return Err(Errno::Einval);
                }
                let mut bytes = cwd.into_bytes();
                bytes.push(0);
                proc.task.vm.lock().write_user_bytes(buf_va, &bytes).map_err(Errno::from_kern_return)?;
                Ok(buf_va as i64)
            }

            SYS_ACCESS | SYS_CHMOD | SYS_CHOWN | SYS_LCHOWN | SYS_CHFLAGS => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let follow = num != SYS_LCHOWN;
                let st = proc.vfs.stat_path_ex(&norm, follow)?;
                if num == SYS_ACCESS
                    && (frame.arg1_rsi as i32 & 0x01) != 0
                    && (st.mode & 0o170000) == 0o100000
                    && (st.mode & 0o0111) == 0
                {
                    return Err(Errno::Eacces);
                }
                if num == SYS_CHMOD {
                    let _ = proc.vfs.chmod_path(&norm, frame.arg1_rsi as u16, true);
                    if (st.mode & 0o170000) == 0o040000 {
                        let _ = proc.vfs.set_dir_mode_override(&norm, frame.arg1_rsi as u16, true);
                    }
                } else if num == SYS_CHOWN || num == SYS_LCHOWN {
                    proc.vfs.set_path_owner(
                        &norm,
                        opt_ugid(frame.arg1_rsi as u32),
                        opt_ugid(frame.arg2_rdx as u32),
                        follow,
                    )?;
                } else if num == SYS_CHFLAGS {
                    proc.vfs.set_path_bsd_flags(&norm, frame.arg1_rsi as u32, true)?;
                }
                Ok(0)
            }
            SYS_UTIMES => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let (mtime_sec, mtime_nsec) = if frame.arg1_rsi != 0 {
                    let mut b = [0u8; 32];
                    proc.task.vm.lock().read_user_into(frame.arg1_rsi, &mut b).map_err(Errno::from_kern_return)?;
                    let sec = i64::from_le_bytes(b[16..24].try_into().unwrap());
                    let usec = i32::from_le_bytes(b[24..28].try_into().unwrap());
                    (sec, (usec.clamp(0, 999_999) as i64) * 1_000)
                } else {
                    proc.vfs.current_vfs_mtime_ns()
                };
                proc.vfs.set_path_mtime_ns(&norm, mtime_sec, mtime_nsec, true)?;
                Ok(0)
            }
            SYS_FUTIMES => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let (mtime_sec, mtime_nsec) = if frame.arg1_rsi != 0 {
                    let mut b = [0u8; 32];
                    proc.task.vm.lock().read_user_into(frame.arg1_rsi, &mut b).map_err(Errno::from_kern_return)?;
                    let sec = i64::from_le_bytes(b[16..24].try_into().unwrap());
                    let usec = i32::from_le_bytes(b[24..28].try_into().unwrap());
                    (sec, (usec.clamp(0, 999_999) as i64) * 1_000)
                } else {
                    proc.vfs.current_vfs_mtime_ns()
                };
                let _ = proc.vfs.set_path_mtime_ns(&p, mtime_sec, mtime_nsec, false);
                Ok(0)
            }
            SYS_FACCESSAT | SYS_FCHMODAT | SYS_FCHOWNAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let flag = if num == SYS_FCHOWNAT { frame.arg4_r8 as i32 } else { frame.arg3_r10 as i32 };
                let follow = (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let st = proc.vfs.stat_path_ex(&norm, follow)?;
                if num == SYS_FACCESSAT
                    && (frame.arg2_rdx as i32 & 0x01) != 0
                    && (st.mode & 0o170000) == 0o100000
                    && (st.mode & 0o0111) == 0
                {
                    return Err(Errno::Eacces);
                }
                if num == SYS_FCHMODAT {
                    let _ = proc.vfs.chmod_path(&norm, frame.arg2_rdx as u16, follow);
                    if (st.mode & 0o170000) == 0o040000 {
                        let _ = proc.vfs.set_dir_mode_override(&norm, frame.arg2_rdx as u16, follow);
                    }
                } else if num == SYS_FCHOWNAT {
                    proc.vfs.set_path_owner(
                        &norm,
                        opt_ugid(frame.arg2_rdx as u32),
                        opt_ugid(frame.arg3_r10 as u32),
                        follow,
                    )?;
                }
                Ok(0)
            }
            SYS_FCHMOD => {
                let fd = frame.arg0_rdi as i32;
                let st_opt = proc.fds.lock().stat_fd_ex(fd).ok();
                if let Ok(p) = proc.fds.lock().get_fd_path(fd) {
                    let m = frame.arg1_rsi as i32;
                    if m != -1 {
                        let _ = proc.vfs.chmod_path(&p, m as u16, false);
                        if st_opt.map_or(false, |s| (s.mode & 0o170000) == 0o040000) {
                            let _ = proc.vfs.set_dir_mode_override(&p, m as u16, false);
                        }
                    }
                }
                Ok(0)
            }
            SYS_FCHOWN | SYS_FCHFLAGS => {
                let fd = frame.arg0_rdi as i32;
                let _ = proc.fds.lock().stat_fd_ex(fd)?;
                if let Ok(p) = proc.fds.lock().get_fd_path(fd) {
                    if num == SYS_FCHFLAGS {
                        proc.vfs.set_path_bsd_flags(&p, frame.arg1_rsi as u32, false)?;
                    } else {
                        proc.vfs.set_path_owner(
                            &p,
                            opt_ugid(frame.arg1_rsi as u32),
                            opt_ugid(frame.arg2_rdx as u32),
                            false,
                        )?;
                    }
                }
                Ok(0)
            }
            SYS_FLOCK => {
                proc.fds.lock().apply_flock_on_fd(frame.arg0_rdi as i32, frame.arg1_rsi as i32)?;
                Ok(0)
            }
            SYS_SYNC => {
                proc.vfs.flush_mounted_volumes()?;
                Ok(0)
            }
            SYS_FSYNC | SYS_FSYNC_NOCANCEL | SYS_FDATASYNC => {
                proc.fds.lock().fsync_fd(frame.arg0_rdi as i32)?;
                Ok(0)
            }
            _ => {
                delegated = Some(self.try_handle_fs_stat_attr_syscall(proc, num, frame, is_native));
                Ok(0)
            }
        })();
        delegated.unwrap_or(Some(res))
    }
}
