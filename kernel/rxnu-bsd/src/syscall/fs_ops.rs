//! Darwin VFS Path, Open/Guarded-Open, `stat64`, `getdirentries64`, `xattr`, `fsctl`, and `fcntl` Syscalls.

use super::*;
use crate::vfs::fsevents_consts::{FSE_CHOWN, NOTE_ATTRIB};

#[inline]
fn resolve_ctty_alias(proc: &BsdProcess, path: String) -> String {
    if path == "/dev/tty" {
        if let Some(ctty) = proc.ctty_dev.lock().clone() {
            return ctty;
        }
    }
    path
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
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
            SYS_OPEN | SYS_OPEN_NOCANCEL | SYS_OPEN_EXTENDED | SYS_OPEN_DPROTECTED_NP => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_ctty_alias(proc, resolve_cwd_path(&cwd, &raw_path)?);
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid,
                    proc.ppid,
                    proc.euid.load(Ordering::Acquire),
                    &path,
                )?;
                let flags = frame.arg1_rsi as i32;
                let mode = frame.arg2_rdx as u16;
                let fd = proc
                    .fds
                    .lock()
                    .open_with_mode(&path, flags, mode, proc.current_umask())?;
                if num == SYS_OPEN_EXTENDED {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_open_extended_xsec(proc, &path, frame)?;
                }
                Ok(fd as i64)
            }
            SYS_GUARDED_OPEN_NP | SYS_GUARDED_OPEN_DPROTECTED_NP => {
                let (raw_path, guard_id) = {
                    let mut vm = proc.task.vm.lock();
                    let p = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let gid = if frame.arg1_rsi != 0 {
                        let gb = vm
                            .read_user_bytes(frame.arg1_rsi, 8)
                            .map_err(Errno::from_kern_return)?;
                        u64::from_le_bytes(gb.try_into().unwrap())
                    } else {
                        0
                    };
                    (p, gid)
                };
                let guard_flags = frame.arg2_rdx as u32;
                let flags = frame.arg3_r10 as i32;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_ctty_alias(proc, resolve_cwd_path(&cwd, &raw_path)?);
                let mode = frame.arg4_r8 as u16;
                let fd = proc.fds.lock().open_guarded_with_mode(
                    &path,
                    flags,
                    mode,
                    proc.current_umask(),
                    guard_id,
                    guard_flags,
                )?;
                Ok(fd as i64)
            }
            SYS_CHANGE_FDGUARD_NP => {
                let fd = frame.arg0_rdi as i32;
                let (old_g, new_g, mut fdf_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let og = if frame.arg1_rsi != 0 {
                        u64::from_le_bytes(vm.read_user_bytes(frame.arg1_rsi, 8).map_err(Errno::from_kern_return)?.try_into().unwrap())
                    } else { 0 };
                    let ng = if frame.arg3_r10 != 0 {
                        u64::from_le_bytes(vm.read_user_bytes(frame.arg3_r10, 8).map_err(Errno::from_kern_return)?.try_into().unwrap())
                    } else { 0 };
                    let fdf = if frame.arg5_r9 != 0 {
                        Some(i32::from_le_bytes(vm.read_user_bytes(frame.arg5_r9, 4).map_err(Errno::from_kern_return)?.try_into().unwrap()))
                    } else { None };
                    (og, ng, fdf)
                };
                proc.fds.lock().apply_change_fdguard_entry(
                    fd, old_g, frame.arg2_rdx as u32, new_g, frame.arg4_r8 as u32, fdf_opt.as_mut(),
                )?;
                if let Some(prev_fdf) = fdf_opt {
                    proc.task.vm.lock().write_user_bytes(frame.arg5_r9, &prev_fdf.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_OPENAT | SYS_OPENAT_NOCANCEL | SYS_OPENAT_DPROTECTED_NP => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_ctty_alias(proc, resolve_dirfd_path(proc, dirfd, &raw_path)?);
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid,
                    proc.ppid,
                    proc.euid.load(Ordering::Acquire),
                    &path,
                )?;
                let flags = frame.arg2_rdx as i32;
                let mode = frame.arg3_r10 as u16;
                let fd = proc
                    .fds
                    .lock()
                    .open_with_mode(&path, flags, mode, proc.current_umask())?;
                Ok(fd as i64)
            }

            SYS_SYMLINK => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let l = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let cwd = proc.cwd.lock().clone();
                let link_path = resolve_cwd_path(&cwd, &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                Ok(0)
            }
            SYS_SYMLINKAT => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let l = vm
                        .read_user_cstring(frame.arg2_rdx, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let link_path = resolve_dirfd_path(proc, frame.arg1_rsi as i32, &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                Ok(0)
            }

            SYS_READLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let buf_va = frame.arg1_rsi;
                let bufsiz = (frame.arg2_rdx as usize).min(4096);
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min(bufsiz);
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }
            SYS_READLINKAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let buf_va = frame.arg2_rdx;
                let bufsiz = (frame.arg3_r10 as usize).min(4096);
                let path = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min(bufsiz);
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &tb[..copy_len])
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
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.mkdir(&path)?;
                Ok(0)
            }
            SYS_MKDIRAT => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &raw_path)?;
                proc.vfs.mkdir(&path)?;
                Ok(0)
            }

            SYS_RMDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.rmdir(&path)?;
                Ok(0)
            }

            SYS_UNLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.unlink(&path)?;
                Ok(0)
            }
            SYS_UNLINKAT => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &raw_path)?;
                if (frame.arg2_rdx as i32 & AT_REMOVEDIR_DARWIN) != 0 {
                    proc.vfs.rmdir(&path)?;
                } else {
                    proc.vfs.unlink(&path)?;
                }
                Ok(0)
            }

            SYS_RENAME => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let n = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let cwd = proc.cwd.lock().clone();
                let old_p = resolve_cwd_path(&cwd, &old_raw)?;
                let new_p = resolve_cwd_path(&cwd, &new_raw)?;
                proc.vfs.rename_with_flags(&old_p, &new_p, 0)?;
                Ok(0)
            }
            SYS_RENAMEAT | SYS_RENAMEATX_NP => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let n = vm
                        .read_user_cstring(frame.arg3_r10, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let old_p = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &old_raw)?;
                let new_p = resolve_dirfd_path(proc, frame.arg2_rdx as i32, &new_raw)?;
                let rflags = if num == SYS_RENAMEATX_NP { frame.arg4_r8 as u32 } else { 0 };
                proc.vfs.rename_with_flags(&old_p, &new_p, rflags)?;
                Ok(0)
            }

            SYS_CHROOT => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_chroot(proc, frame)
            }
            SYS_PTHREAD_CHDIR => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_chdir(proc, frame)
            }
            SYS_PTHREAD_FCHDIR => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_fchdir(proc, frame)
            }
            SYS_CHDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cur_cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cur_cwd, &raw_path)?;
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
                let buf_va = frame.arg0_rdi;
                let max_sz = frame.arg1_rsi as usize;
                let cwd = proc.cwd.lock().clone();
                if cwd.len() + 1 > max_sz {
                    return Err(Errno::Einval);
                }
                let mut bytes = cwd.into_bytes();
                bytes.push(0);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(buf_va as i64)
            }

            SYS_ACCESS | SYS_CHMOD | SYS_CHOWN | SYS_LCHOWN | SYS_CHFLAGS => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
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
                } else if num == SYS_CHOWN || num == SYS_LCHOWN {
                    proc.vfs.emit_vfs_mutation_event(&norm, NOTE_ATTRIB, 0, Some(FSE_CHOWN));
                } else if num == SYS_CHFLAGS {
                    proc.vfs.set_path_bsd_flags(&norm, frame.arg1_rsi as u32, true)?;
                }
                Ok(0)
            }
            SYS_UTIMES => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let mtime_sec = if frame.arg1_rsi != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 32)
                        .map_err(Errno::from_kern_return)?;
                    i64::from_le_bytes(b[16..24].try_into().unwrap())
                } else {
                    rxnu_hal::time::wall_clock_unix_us().0 as i64
                };
                proc.vfs.set_path_mtime(&norm, mtime_sec, true)?;
                Ok(0)
            }
            SYS_FUTIMES => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let mtime_sec = if frame.arg1_rsi != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 32)
                        .map_err(Errno::from_kern_return)?;
                    i64::from_le_bytes(b[16..24].try_into().unwrap())
                } else {
                    rxnu_hal::time::wall_clock_unix_us().0 as i64
                };
                let _ = proc.vfs.set_path_mtime(&p, mtime_sec, false);
                Ok(0)
            }
            SYS_FACCESSAT | SYS_FCHMODAT | SYS_FCHOWNAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let flag = if num == SYS_FCHOWNAT {
                    frame.arg4_r8 as i32
                } else {
                    frame.arg3_r10 as i32
                };
                let follow = (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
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
                } else if num == SYS_FCHOWNAT {
                    proc.vfs.emit_vfs_mutation_event(&norm, NOTE_ATTRIB, 0, Some(FSE_CHOWN));
                }
                Ok(0)
            }
            SYS_FCHMOD => {
                if let Ok(p) = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32) {
                    let m = frame.arg1_rsi as i32;
                    if m != -1 {
                        let _ = proc.vfs.chmod_path(&p, m as u16, false);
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
                        proc.vfs.emit_vfs_mutation_event(&p, NOTE_ATTRIB, 0, Some(FSE_CHOWN));
                    }
                }
                Ok(0)
            }
            SYS_FLOCK => {
                proc.fds
                    .lock()
                    .apply_flock_on_fd(frame.arg0_rdi as i32, frame.arg1_rsi as i32)?;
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

            SYS_STAT64
            | SYS_LSTAT64
            | SYS_STAT64_EXTENDED
            | SYS_LSTAT64_EXTENDED
            | SYS_STAT
            | SYS_LSTAT
            | SYS_STAT_EXTENDED
            | SYS_LSTAT_EXTENDED => {
                let follow_leaf = matches!(
                    num,
                    SYS_STAT64 | SYS_STAT64_EXTENDED | SYS_STAT | SYS_STAT_EXTENDED
                );
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let stat_va = frame.arg1_rsi;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let dev_id = proc.vfs.fast_fsid0_for_path(&norm);
                let st_fl = proc.vfs.get_path_bsd_flags(&norm, follow_leaf);
                let wire = encode_darwin_stat64_info(info, &norm, dev_id, proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire), st_fl);
                proc.task.vm.lock().write_user_bytes(stat_va, &wire).map_err(Errno::from_kern_return)?;
                if matches!(num, SYS_STAT64_EXTENDED | SYS_LSTAT64_EXTENDED | SYS_STAT_EXTENDED | SYS_LSTAT_EXTENDED) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(proc, &norm, frame.arg2_rdx, frame.arg3_r10)?;
                }
                Ok(0)
            }
            SYS_FSTATAT64 | SYS_FSTATAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let stat_va = frame.arg2_rdx;
                let flag = frame.arg3_r10 as i32;
                let follow_leaf =
                    (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let dev_id = proc.vfs.fast_fsid0_for_path(&norm);
                let st_fl = proc.vfs.get_path_bsd_flags(&norm, follow_leaf);
                let wire = encode_darwin_stat64_info(info, &norm, dev_id, proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire), st_fl);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTAT64 | SYS_FSTAT64_EXTENDED | SYS_FSTAT | SYS_FSTAT_EXTENDED => {
                let fd = frame.arg0_rdi as i32;
                let stat_va = frame.arg1_rsi;
                let (info, fd_path_opt) = {
                    let fds = proc.fds.lock();
                    let inf = fds.stat_fd_ex(fd)?;
                    (inf, fds.get_fd_path(fd).ok())
                };
                let p_ref = fd_path_opt.as_deref().unwrap_or("/");
                let dev_id = proc.vfs.fast_fsid0_for_path(p_ref);
                let st_fl = proc.vfs.get_path_bsd_flags(p_ref, false);
                let wire = encode_darwin_stat64_info(info, p_ref, dev_id, proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire), st_fl);
                proc.task.vm.lock().write_user_bytes(stat_va, &wire).map_err(Errno::from_kern_return)?;
                if matches!(num, SYS_FSTAT64_EXTENDED | SYS_FSTAT_EXTENDED) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(
                        proc, fd_path_opt.as_deref().unwrap_or("/"), frame.arg2_rdx, frame.arg3_r10,
                    )?;
                }
                Ok(0)
            }

            SYS_STATFS64 | SYS_STATFS => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, true)?;
                let wire = proc.vfs.statfs_for_path(&norm).encode_statfs64();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg1_rsi, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let fd = frame.arg0_rdi as i32;
                let _ = proc.fds.lock().stat_fd_ex(fd)?;
                let p = proc.fds.lock().get_fd_path(fd).unwrap_or_else(|_| String::from("/"));
                let wire = proc.vfs.statfs_for_path(&p).encode_statfs64();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg1_rsi, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_GETFSSTAT64 | SYS_GETFSSTAT => {
                let buf_va = frame.arg0_rdi;
                let bufsize = frame.arg1_rsi as usize;
                let mounts = proc.vfs.active_mount_entries();
                if buf_va == 0 {
                    return Ok(mounts.len() as i64);
                }
                let max_items = (bufsize / 2168).min(mounts.len());
                let mut vm = proc.task.vm.lock();
                for (i, m) in mounts.iter().take(max_items).enumerate() {
                    let wire = m.encode_statfs64();
                    vm.write_user_bytes(buf_va + (i * 2168) as u64, &wire)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(max_items as i64)
            }

            SYS_GETATTRLIST | SYS_FGETATTRLIST | SYS_GETATTRLISTAT => {
                let (norm, alist_va, buf_va, buf_sz, opts) = if num == SYS_GETATTRLIST {
                    let rp = proc
                        .task
                        .vm
                        .lock()
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    (
                        resolve_cwd_path(&cwd, &rp)?,
                        frame.arg1_rsi,
                        frame.arg2_rdx,
                        frame.arg3_r10 as usize,
                        frame.arg4_r8,
                    )
                } else if num == SYS_FGETATTRLIST {
                    (
                        proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?,
                        frame.arg1_rsi,
                        frame.arg2_rdx,
                        frame.arg3_r10 as usize,
                        frame.arg4_r8,
                    )
                } else {
                    let dirfd = frame.arg0_rdi as i32;
                    let rp = proc
                        .task
                        .vm
                        .lock()
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (
                        resolve_dirfd_path(proc, dirfd, &rp)?,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                        frame.arg4_r8 as usize,
                        frame.arg5_r9,
                    )
                };
                let raw_al = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(alist_va, crate::vfs::attrlist::AttrListReq::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let packed = proc.vfs.pack_getattrlist_for_path(&norm, &alp, buf_sz, opts)?;
                let copy_len = buf_sz.min(packed.len());
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &packed[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SETATTRLIST => {
                let raw_path = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                let norm = resolve_cwd_path(&proc.cwd.lock().clone(), &raw_path)?;
                proc.vfs.apply_setattrlist_for_path(proc, &norm, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, (frame.arg4_r8 as u32 & 0x1) == 0)?;
                Ok(0)
            }
            SYS_FSETATTRLIST => {
                let fd = frame.arg0_rdi as i32;
                let _ = proc.fds.lock().stat_fd_ex(fd)?;
                if let Ok(p) = proc.fds.lock().get_fd_path(fd) {
                    proc.vfs.apply_setattrlist_for_path(proc, &p, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, false)?;
                }
                Ok(0)
            }
            SYS_SETATTRLISTAT => {
                let raw_path = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 1024).map_err(Errno::from_kern_return)?;
                let norm = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &raw_path)?;
                proc.vfs.apply_setattrlist_for_path(proc, &norm, frame.arg2_rdx, frame.arg3_r10, frame.arg4_r8 as usize, (frame.arg5_r9 as u32 & 0x1) == 0)?;
                Ok(0)
            }
            SYS_GETATTRLISTBULK => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_al = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(frame.arg1_rsi, crate::vfs::attrlist::AttrListReq::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let buf_va = frame.arg2_rdx;
                let buf_sz = frame.arg3_r10 as usize;
                let opts = frame.arg4_r8;
                let (packed, count) = proc
                    .fds
                    .lock()
                    .read_getattrlistbulk(dirfd, &alp, buf_sz, opts)?;
                if !packed.is_empty() {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &packed)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(count as i64)
            }

            SYS_GETXATTR | SYS_FGETXATTR => {
                let path = if num == SYS_GETXATTR {
                    let rp = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    resolve_cwd_path(&cwd, &rp)?
                } else {
                    proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?
                };
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let val_va = frame.arg2_rdx;
                let cap = frame.arg3_r10 as usize;
                let pos = frame.arg4_r8 as usize;
                let opts = frame.arg5_r9 as i32;
                let data = proc.vfs.get_xattr(&path, &attr_name, opts)?;
                let slice = if pos < data.len() { &data[pos..] } else { &[] };
                if val_va == 0 {
                    return Ok(slice.len() as i64);
                }
                if cap < slice.len() {
                    return Err(Errno::Erange);
                }
                if !slice.is_empty() {
                    proc.task.vm.lock().write_user_bytes(val_va, slice).map_err(Errno::from_kern_return)?;
                }
                Ok(slice.len() as i64)
            }
            SYS_SETXATTR | SYS_FSETXATTR => {
                let path = if num == SYS_SETXATTR {
                    let rp = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    resolve_cwd_path(&cwd, &rp)?
                } else {
                    proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?
                };
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let val_va = frame.arg2_rdx;
                let sz = (frame.arg3_r10 as usize).min(65536);
                let opts = frame.arg5_r9 as i32;
                let val = if sz > 0 && val_va != 0 {
                    proc.task.vm.lock().read_user_bytes(val_va, sz).map_err(Errno::from_kern_return)?
                } else {
                    Vec::new()
                };
                proc.vfs.set_xattr(&path, &attr_name, val, opts)?;
                Ok(0)
            }
            SYS_REMOVEXATTR | SYS_FREMOVEXATTR => {
                let path = if num == SYS_REMOVEXATTR {
                    let rp = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    resolve_cwd_path(&cwd, &rp)?
                } else {
                    proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?
                };
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let opts = frame.arg2_rdx as i32;
                proc.vfs.remove_xattr(&path, &attr_name, opts)?;
                Ok(0)
            }
            SYS_LISTXATTR | SYS_FLISTXATTR => {
                let path = if num == SYS_LISTXATTR {
                    let rp = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    resolve_cwd_path(&cwd, &rp)?
                } else {
                    proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?
                };
                let buf_va = frame.arg1_rsi;
                let cap = frame.arg2_rdx as usize;
                let opts = frame.arg3_r10 as i32;
                let blob = proc.vfs.list_xattrs_nul_blob(&path, opts)?;
                if buf_va == 0 {
                    return Ok(blob.len() as i64);
                }
                if cap < blob.len() {
                    return Err(Errno::Erange);
                }
                if !blob.is_empty() {
                    proc.task.vm.lock().write_user_bytes(buf_va, &blob).map_err(Errno::from_kern_return)?;
                }
                Ok(blob.len() as i64)
            }

            SYS_PATHCONF | SYS_FPATHCONF => {
                let name = frame.arg1_rsi as i32;
                let v = match name {
                    4 => 255,
                    5 => 1024,
                    6 => 16384,
                    11 => 1,
                    _ => 1024,
                };
                Ok(v)
            }
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => proc.vfs.handle_sys_fsgetpath(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as usize,
                frame.arg2_rdx,
                frame.arg3_r10,
                if num == SYS_FSGETPATH_EXT { frame.arg4_r8 } else { 0 },
            ),
            SYS_FSCTL | SYS_FFSCTL => super::fsctl::handle_fsctl_or_ffsctl(proc, frame, num == SYS_FFSCTL),

            SYS_GETDIRENTRIES64 => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let bufsize = (frame.arg2_rdx as usize).min(65536);
                let basep_va = frame.arg3_r10;
                let (bytes, base_off) = proc.fds.lock().read_direntries64(fd, bufsize)?;
                let mut vm = proc.task.vm.lock();
                if !bytes.is_empty() {
                    vm.write_user_bytes(buf_va, &bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                if basep_va != 0 {
                    vm.write_user_bytes(basep_va, &base_off.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(bytes.len() as i64)
            }

            SYS_DUP => {
                let nfd = proc.fds.lock().dup_from(frame.arg0_rdi as i32, 0)?;
                Ok(nfd as i64)
            }
            SYS_DUP2 => {
                let nfd = proc
                    .fds
                    .lock()
                    .dup2(frame.arg0_rdi as i32, frame.arg1_rsi as i32)?;
                Ok(nfd as i64)
            }

            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi as i32;
                let arg = frame.arg2_rdx;
                match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        let min_fd = (arg as i32).max(0);
                        let nfd = proc
                            .fds
                            .lock()
                            .dup_from_ex(fd, min_fd, cmd == F_DUPFD_CLOEXEC)?;
                        Ok(nfd as i64)
                    }
                    F_GETFD => Ok(proc.fds.lock().get_cloexec_flags(fd)? as i64),
                    F_SETFD => {
                        proc.fds.lock().set_cloexec_flags(fd, arg as u32)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.lock().get_fd_flags(fd)? as i64),
                    F_SETFL => {
                        proc.fds.lock().set_fd_flags(fd, arg as i32)?;
                        Ok(0)
                    }
                    crate::macos_cli_go_py_consts::F_SETNOSIGPIPE_DARWIN => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .set_fd_nosigpipe(proc.pid, fd, (arg as i32) != 0);
                        Ok(0)
                    }
                    crate::macos_cli_go_py_consts::F_GETNOSIGPIPE_DARWIN => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .get_fd_nosigpipe(proc.pid, fd) as i64)
                    }
                    F_GETPATH | F_GETPATH_NOFIRMLINK => {
                        let raw_p = proc.fds.lock().get_fd_path(fd)?;
                        let p = if cmd == F_GETPATH_NOFIRMLINK {
                            proc.vfs.getpath_nofirmlink(&raw_p)
                        } else {
                            raw_p
                        };
                        let mut bytes = p.into_bytes();
                        bytes.push(0);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg, &bytes)
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    F_ADDSIGS
                    | F_ADDFILESIGS
                    | F_ADDFILESIGS_FOR_DYLD_SIM
                    | F_ADDFILESIGS_RETURN
                    | F_ADDFILESIGS_INFO => {
                        let info = proc.fds.lock().stat_fd_ex(fd)?;
                        if (cmd == F_ADDFILESIGS_RETURN || cmd == F_ADDFILESIGS_INFO) && arg != 0 {
                            let covered_end: u64 = info.size.max(0x4000_0000);
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg, &covered_end.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    F_CHECK_LV
                    | F_SPECULATIVE_READ
                    | F_FINDSIGS
                    | F_RDADVISE
                    | F_NOCACHE
                    | F_GLOBAL_NOCACHE
                    | F_SINGLE_WRITER => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_FULLFSYNC | F_BARRIERFSYNC => {
                        proc.fds.lock().fsync_fd(fd)?;
                        Ok(0)
                    }
                    _ => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        if cmd >= 40 {
                            Ok(0)
                        } else {
                            Err(Errno::Einval)
                        }
                    }
                }
            }

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}
