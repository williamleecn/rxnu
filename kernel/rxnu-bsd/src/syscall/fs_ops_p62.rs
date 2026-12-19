#![forbid(unsafe_code)]

//! Darwin VFS `chdir`/`getcwd`, `access`/`chmod`/`chown`/`chflags`, `utimes`/`futimes`, `flock`, and `sync`/`fsync` Syscalls.

use super::*;

#[inline]
fn opt_ugid(raw: u32) -> Option<u32> {
    if raw == u32::MAX {
        None
    } else {
        Some(raw)
    }
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_fs_ops_p62_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut delegated: Option<Option<BsdResult<i64>>> = None;
        let res: BsdResult<i64> = (|| match num {
            SYS_CHROOT => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_chroot(proc, frame),
            SYS_PTHREAD_CHDIR => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_chdir(proc, frame),
            SYS_PTHREAD_FCHDIR => proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_fchdir(proc, frame),
            SYS_CHDIR => {
                sig_poll_iov_p70::precheck_chdir(frame.arg0_rdi)?;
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
                sig_poll_iov_p70::precheck_fchdir(proc, frame.arg0_rdi as i32)?;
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
            SYS_FLOCK => super::fs_link_flock_pipe_p69::handle_sys_flock_p69(proc, frame),
            SYS_SYNC => {
                proc.vfs.flush_mounted_volumes()?;
                Ok(0)
            }
            SYS_FSYNC | SYS_FSYNC_NOCANCEL | SYS_FDATASYNC => {
                super::fs_link_flock_pipe_p69::handle_sys_fsync_p69(proc, frame)
            }
            _ => {
                delegated = Some(self.try_handle_fs_stat_attr_syscall(proc, num, frame, is_native));
                Ok(0)
            }
        })();
        delegated.unwrap_or(Some(res))
    }
}
