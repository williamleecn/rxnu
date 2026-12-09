//! Darwin VFS, File Descriptor, `stat64`/`dirent64`, `fcntl`, `select`/`poll`, `munmap`/`mprotect` & `pread`/`pwrite` Syscalls.

use super::*;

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
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let flags = frame.arg1_rsi as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }
            SYS_GUARDED_OPEN_NP | SYS_GUARDED_OPEN_DPROTECTED_NP => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let flags = frame.arg3_r10 as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }
            SYS_OPENAT | SYS_OPENAT_NOCANCEL | SYS_OPENAT_DPROTECTED_NP => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let flags = frame.arg2_rdx as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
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

            SYS_MKDIR | SYS_MKDIR_EXTENDED => {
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
                proc.vfs.rename(&old_p, &new_p)?;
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
                proc.vfs.rename(&old_p, &new_p)?;
                Ok(0)
            }

            SYS_CHDIR | SYS_PTHREAD_CHDIR => {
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
            SYS_FCHDIR | SYS_PTHREAD_FCHDIR => {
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
                    // On real Darwin XNU, BSD `#304` is `__psynch_cvsignal`!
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

            SYS_ACCESS | SYS_ACCESS_EXTENDED | SYS_CHMOD | SYS_CHMOD_EXTENDED | SYS_CHOWN
            | SYS_LCHOWN | SYS_CHFLAGS | SYS_UTIMES => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let follow = num != SYS_LCHOWN;
                let _ = proc.vfs.lookup_ex(&norm, follow)?;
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
                let _ = proc.vfs.lookup_ex(&norm, follow)?;
                Ok(0)
            }
            SYS_FCHMOD | SYS_FCHMOD_EXTENDED | SYS_FCHOWN | SYS_FCHFLAGS | SYS_FUTIMES
            | SYS_FLOCK => Ok(0),
            SYS_FSYNC | SYS_FSYNC_NOCANCEL | SYS_FDATASYNC | SYS_SYNC => {
                proc.vfs.flush_mounted_volumes()?;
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
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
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
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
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
                let info = proc.fds.lock().stat_fd_ex(fd)?;
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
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
                let wire = encode_darwin_statfs64();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg1_rsi, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let _ = proc.fds.lock().stat_fd_ex(frame.arg0_rdi as i32)?;
                let wire = encode_darwin_statfs64();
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
                if buf_va != 0 && bufsize >= 2168 {
                    let wire = encode_darwin_statfs64();
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &wire)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(1)
            }

            SYS_GETATTRLIST => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let opts = frame.arg4_r8 as u32;
                let follow = (opts & 0x1) == 0; // FSOPT_NOFOLLOW = 1
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, follow)?;
                Err(Errno::Enotsup)
            }
            SYS_FGETATTRLIST => {
                let _ = proc.fds.lock().stat_fd_ex(frame.arg0_rdi as i32)?;
                Err(Errno::Enotsup)
            }
            SYS_GETATTRLISTAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let opts = frame.arg5_r9 as u32;
                let follow = (opts & 0x1) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, follow)?;
                Err(Errno::Enotsup)
            }
            SYS_SETATTRLIST | SYS_FSETATTRLIST | SYS_SETATTRLISTAT | SYS_GETATTRLISTBULK => {
                Err(Errno::Enotsup)
            }

            SYS_GETXATTR | SYS_FGETXATTR => Err(Errno::Enoattr),
            SYS_FLISTXATTR => Ok(0),
            SYS_SETXATTR | SYS_FSETXATTR | SYS_REMOVEXATTR | SYS_FREMOVEXATTR => Ok(0),

            SYS_PATHCONF | SYS_FPATHCONF => {
                let name = frame.arg1_rsi as i32;
                let v = match name {
                    4 => 255,   // _PC_NAME_MAX
                    5 => 1024,  // _PC_PATH_MAX
                    6 => 16384, // _PC_PIPE_BUF
                    11 => 1,    // _PC_CASE_SENSITIVE
                    _ => 1024,
                };
                Ok(v)
            }
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => Err(Errno::Enotsup),
            SYS_FSCTL | SYS_FFSCTL => Err(Errno::Enotsup),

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
                        let nfd = proc.fds.lock().dup_from(fd, min_fd)?;
                        Ok(nfd as i64)
                    }
                    F_GETFD | F_SETFD => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.lock().get_fd_flags(fd)? as i64),
                    F_SETFL => {
                        proc.fds.lock().set_fd_flags(fd, arg as i32)?;
                        Ok(0)
                    }
                    F_GETPATH | F_GETPATH_NOFIRMLINK => {
                        let p = proc.fds.lock().get_fd_path(fd)?;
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
                    | F_SINGLE_WRITER
                    | F_BARRIERFSYNC => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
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

            SYS_SELECT | SYS_SELECT_NOCANCEL | SYS_PSELECT | SYS_PSELECT_NOCANCEL => {
                let is_p = num == SYS_PSELECT || num == SYS_PSELECT_NOCANCEL;
                let (mut ready, wait_ns) = self.evaluate_select(proc, frame, is_p, false)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns.min(25_000_000));
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        let (r_now, _) = self.evaluate_select(proc, frame, is_p, false)?;
                        if r_now > 0 {
                            return Ok(r_now);
                        }
                        core::hint::spin_loop();
                    }
                    let (r_final, _) = self.evaluate_select(proc, frame, is_p, true)?;
                    ready = r_final;
                }
                Ok(ready)
            }

            SYS_POLL | SYS_POLL_NOCANCEL => {
                let (mut ready, wait_ns) = self.evaluate_poll(proc, frame)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns.min(25_000_000));
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        let (r_now, _) = self.evaluate_poll(proc, frame)?;
                        if r_now > 0 {
                            ready = r_now;
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
                Ok(ready)
            }

            SYS_CLOSE | SYS_CLOSE_NOCANCEL | SYS_GUARDED_CLOSE_NP => {
                proc.fds.lock().close(frame.arg0_rdi as i32)?;
                pump_hw_network_io();
                Ok(0)
            }

            SYS_READ | SYS_READ_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().read(fd, &mut kbuf)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_READV | SYS_READV_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let mut kbuf = vec![0u8; ilen];
                    match proc.fds.lock().read(fd, &mut kbuf) {
                        Ok(n) => {
                            if n > 0 {
                                proc.task
                                    .vm
                                    .lock()
                                    .write_user_bytes(base, &kbuf[..n])
                                    .map_err(Errno::from_kern_return)?;
                                total += n;
                            }
                            if n < ilen {
                                break;
                            }
                        }
                        Err(e) => {
                            if total > 0 {
                                break;
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(total as i64)
            }

            SYS_WRITE | SYS_WRITE_NOCANCEL | SYS_GUARDED_WRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (ubuf, len) = if num == SYS_GUARDED_WRITE_NP {
                    (frame.arg2_rdx, (frame.arg3_r10 as usize).min(65536))
                } else {
                    (frame.arg1_rsi, (frame.arg2_rdx as usize).min(65536))
                };
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().write(fd, &kbuf)?;
                pump_hw_network_io();
                Ok(n as i64)
            }

            SYS_WRITEV | SYS_WRITEV_NOCANCEL | SYS_GUARDED_WRITEV_NP => {
                let fd = frame.arg0_rdi as i32;
                let (iov_va, iovcnt) = if num == SYS_GUARDED_WRITEV_NP {
                    (frame.arg2_rdx, (frame.arg3_r10 as usize).min(64))
                } else {
                    (frame.arg1_rsi, (frame.arg2_rdx as usize).min(64))
                };
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let kbuf = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(base, ilen)
                        .map_err(Errno::from_kern_return)?;
                    let n = proc.fds.lock().write(fd, &kbuf)?;
                    total += n;
                    if n < ilen {
                        break;
                    }
                }
                pump_hw_network_io();
                Ok(total as i64)
            }

            SYS_LSEEK => {
                let pos = proc.fds.lock().lseek(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as i64,
                    frame.arg2_rdx as i32,
                )?;
                Ok(pos as i64)
            }

            SYS_MUNMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len == 0 {
                    return Err(Errno::Einval);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len as u64).saturating_add(0xFFF)) & !0xFFFu64;
                proc.task
                    .vm
                    .lock()
                    .unmap_range(start, (end - start) as usize)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MPROTECT => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi;
                if len == 0 {
                    return Ok(0);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len).saturating_add(0xFFF)) & !0xFFFu64;
                let prot = VmProt::from_mach_prot((frame.arg2_rdx as i32) & 0x07)
                    .map_err(Errno::from_kern_return)?;
                proc.task
                    .vm
                    .lock()
                    .mprotect_region(start, (end - start) as usize, prot)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MADVISE | SYS_MINCORE | SYS_MLOCK | SYS_MUNLOCK | SYS_MLOCKALL
            | SYS_MUNLOCKALL | SYS_MINHERIT => Ok(0),
            SYS_MSYNC | SYS_MSYNC_NOCANCEL => {
                proc.vfs.flush_mounted_volumes()?;
                Ok(0)
            }

            SYS_FTRUNCATE => {
                proc.fds
                    .lock()
                    .ftruncate(frame.arg0_rdi as i32, frame.arg1_rsi as usize)?;
                Ok(0)
            }
            SYS_TRUNCATE => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let fd = proc.fds.lock().open(&path, 0x0002)?;
                let res = proc.fds.lock().ftruncate(fd, frame.arg1_rsi as usize);
                let _ = proc.fds.lock().close(fd);
                res?;
                Ok(0)
            }

            SYS_PREAD | SYS_PREAD_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let off = frame.arg3_r10 as usize;
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().pread(fd, &mut kbuf, off)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_PWRITE | SYS_PWRITE_NOCANCEL | SYS_GUARDED_PWRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (ubuf, len, off) = if num == SYS_GUARDED_PWRITE_NP {
                    (
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(65536),
                        frame.arg4_r8 as usize,
                    )
                } else {
                    (
                        frame.arg1_rsi,
                        (frame.arg2_rdx as usize).min(65536),
                        frame.arg3_r10 as usize,
                    )
                };
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().pwrite(fd, &kbuf, off)?;
                Ok(n as i64)
            }

            SYS_PREADV | SYS_PREADV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let mut kbuf = vec![0u8; ilen];
                    let n = proc.fds.lock().pread(fd, &mut kbuf, off)?;
                    if n > 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(base, &kbuf[..n])
                            .map_err(Errno::from_kern_return)?;
                        off += n;
                        total += n;
                    }
                    if n < ilen {
                        break;
                    }
                }
                Ok(total as i64)
            }
            SYS_PWRITEV | SYS_PWRITEV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let kbuf = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(base, ilen)
                        .map_err(Errno::from_kern_return)?;
                    let n = proc.fds.lock().pwrite(fd, &kbuf, off)?;
                    off += n;
                    total += n;
                }
                Ok(total as i64)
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
