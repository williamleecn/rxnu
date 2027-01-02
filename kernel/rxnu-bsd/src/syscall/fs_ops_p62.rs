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
                let p = proc.fds.read().get_fd_path(frame.arg0_rdi as i32)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&p, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }

            SYS_CHMOD => super::sync_sig_p72::handle_sys_chmod_p72(proc, frame),
            SYS_ACCESS | SYS_CHOWN | SYS_LCHOWN | SYS_CHFLAGS => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let follow = num != SYS_LCHOWN;
                if num == SYS_ACCESS {
                    if let Ok(canon) = proc.vfs.resolve_path_with_symlinks(&norm, true) {
                        if let Some(target_fd) = crate::vfs::parse_dev_fd_path(&canon) {
                            let amode = frame.arg1_rsi as i32;
                            if amode < 0 || (amode & !0x07) != 0 {
                                return Err(Errno::Einval);
                            }
                            proc.fds.read().stat_fd_ex(target_fd).map_err(|_| Errno::Enoent)?;
                            return Ok(0);
                        }
                    }
                }
                let st = proc.vfs.stat_path_ex(&norm, follow)?;
                if num == SYS_ACCESS {
                    let amode = frame.arg1_rsi as i32;
                    if amode < 0 || (amode & !0x07) != 0 {
                        return Err(Errno::Einval);
                    }
                    let mut rights = 0u32;
                    if (amode & 0x04) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_READ_DATA;
                    }
                    if (amode & 0x02) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_WRITE_DATA;
                    }
                    if (amode & 0x01) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_EXECUTE;
                    }
                    let (fb_u, fb_g) = proc.vfs.get_path_owner(&norm, follow).unwrap_or((0, 0));
                    let ruid = proc.ruid.load(Ordering::Acquire);
                    let rgid = proc.gid.load(Ordering::Acquire);
                    proc.vfs.phase21.kauth_acl_ext.evaluate_access(
                        &norm,
                        ruid,
                        rgid,
                        rights,
                        Some((fb_u, fb_g, st.mode & 0o7777)),
                    )?;
                    return Ok(0);
                }
                if num == SYS_CHOWN || num == SYS_LCHOWN {
                    let euid = proc.euid.load(Ordering::Acquire);
                    let target_uid = opt_ugid(frame.arg1_rsi as u32);
                    let target_gid = opt_ugid(frame.arg2_rdx as u32);
                    if euid != 0 {
                        let (cur_u, _) = proc.vfs.get_path_owner(&norm, follow).unwrap_or((0, 0));
                        if cur_u != euid || target_uid.map_or(false, |u| u != euid) {
                            return Err(Errno::Eperm);
                        }
                    }
                    proc.vfs.set_path_owner(&norm, target_uid, target_gid, follow)?;
                } else if num == SYS_CHFLAGS {
                    let flags = frame.arg1_rsi as u32;
                    let euid = proc.euid.load(Ordering::Acquire);
                    let cur_flags = proc.vfs.get_path_bsd_flags(&norm, true);
                    if euid != 0 {
                        let (cur_u, _) = proc.vfs.get_path_owner(&norm, true).unwrap_or((0, 0));
                        if cur_u != euid || ((cur_flags ^ flags) & crate::vfs::consts::SF_SETTABLE_DARWIN) != 0 {
                            return Err(Errno::Eperm);
                        }
                    }
                    proc.vfs.set_path_bsd_flags(&norm, flags, true)?;
                }
                Ok(0)
            }
            SYS_UTIMES => super::time_access_p71::handle_sys_utimes_p71(proc, frame),
            SYS_FUTIMES => super::time_access_p71::handle_sys_futimes_p71(proc, frame),
            SYS_FACCESSAT | SYS_FCHMODAT | SYS_FCHOWNAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let flag = if num == SYS_FCHOWNAT { frame.arg4_r8 as i32 } else { frame.arg3_r10 as i32 };
                const AT_EACCESS_DARWIN: i32 = 0x0010;
                const AT_RESOLVE_BENEATH_DARWIN: i32 = 0x2000;
                const AT_UNIQUE_DARWIN: i32 = 0x4000;
                let allowed_flags = AT_SYMLINK_NOFOLLOW_DARWIN
                    | AT_SYMLINK_NOFOLLOW_ANY_DARWIN
                    | AT_RESOLVE_BENEATH_DARWIN
                    | AT_UNIQUE_DARWIN
                    | if num == SYS_FACCESSAT { AT_EACCESS_DARWIN } else { 0 };
                if (flag & !allowed_flags) != 0 {
                    return Err(Errno::Einval);
                }
                let follow = (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                if num == SYS_FACCESSAT {
                    if let Ok(canon) = proc.vfs.resolve_path_with_symlinks(&norm, follow) {
                        if let Some(target_fd) = crate::vfs::parse_dev_fd_path(&canon) {
                            let amode = frame.arg2_rdx as i32;
                            if amode < 0 || (amode & !0x07) != 0 {
                                return Err(Errno::Einval);
                            }
                            proc.fds.read().stat_fd_ex(target_fd).map_err(|_| Errno::Enoent)?;
                            return Ok(0);
                        }
                    }
                }
                let st = proc.vfs.stat_path_ex(&norm, follow)?;
                if num == SYS_FACCESSAT {
                    let amode = frame.arg2_rdx as i32;
                    if amode < 0 || (amode & !0x07) != 0 {
                        return Err(Errno::Einval);
                    }
                    let mut rights = 0u32;
                    if (amode & 0x04) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_READ_DATA;
                    }
                    if (amode & 0x02) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_WRITE_DATA;
                    }
                    if (amode & 0x01) != 0 {
                        rights |= crate::kauth_acl_ext_consts::KAUTH_VNODE_EXECUTE;
                    }
                    let (fb_u, fb_g) = proc.vfs.get_path_owner(&norm, follow).unwrap_or((0, 0));
                    let use_eff = (flag & AT_EACCESS_DARWIN) != 0;
                    let uid = if use_eff { proc.euid.load(Ordering::Acquire) } else { proc.ruid.load(Ordering::Acquire) };
                    let gid = if use_eff { proc.egid.load(Ordering::Acquire) } else { proc.gid.load(Ordering::Acquire) };
                    proc.vfs.phase21.kauth_acl_ext.evaluate_access(
                        &norm,
                        uid,
                        gid,
                        rights,
                        Some((fb_u, fb_g, st.mode & 0o7777)),
                    )?;
                } else if num == SYS_FCHMODAT {
                    let euid = proc.euid.load(Ordering::Acquire);
                    let cur_flags = proc.vfs.get_path_bsd_flags(&norm, follow);
                    if (cur_flags & (crate::vfs::consts::UF_IMMUTABLE_DARWIN | crate::vfs::consts::SF_IMMUTABLE_DARWIN)) != 0 {
                        return Err(Errno::Eperm);
                    }
                    let (cur_u, _) = proc.vfs.get_path_owner(&norm, follow).unwrap_or((0, 0));
                    if euid != 0 && cur_u != euid {
                        return Err(Errno::Eperm);
                    }
                    proc.vfs.chmod_path(&norm, frame.arg2_rdx as u16, follow)?;
                    if (st.mode & 0o170000) == 0o040000 {
                        let _ = proc.vfs.set_dir_mode_override(&norm, frame.arg2_rdx as u16, follow);
                    }
                } else if num == SYS_FCHOWNAT {
                    let euid = proc.euid.load(Ordering::Acquire);
                    let target_uid = opt_ugid(frame.arg2_rdx as u32);
                    let target_gid = opt_ugid(frame.arg3_r10 as u32);
                    if euid != 0 {
                        let (cur_u, _) = proc.vfs.get_path_owner(&norm, follow).unwrap_or((0, 0));
                        if cur_u != euid || target_uid.map_or(false, |u| u != euid) {
                            return Err(Errno::Eperm);
                        }
                    }
                    proc.vfs.set_path_owner(&norm, target_uid, target_gid, follow)?;
                }
                Ok(0)
            }
            SYS_FCHMOD => super::sync_sig_p72::handle_sys_fchmod_p72(proc, frame),
            SYS_FCHOWN | SYS_FCHFLAGS => {
                let fd = frame.arg0_rdi as i32;
                let _ = proc.fds.read().stat_fd_ex(fd)?;
                if let Ok(p) = proc.fds.read().get_fd_path(fd) {
                    let euid = proc.euid.load(Ordering::Acquire);
                    if num == SYS_FCHFLAGS {
                        let flags = frame.arg1_rsi as u32;
                        let cur_flags = proc.vfs.get_path_bsd_flags(&p, false);
                        if euid != 0 {
                            let (cur_u, _) = proc.vfs.get_path_owner(&p, false).unwrap_or((0, 0));
                            if cur_u != euid || ((cur_flags ^ flags) & crate::vfs::consts::SF_SETTABLE_DARWIN) != 0 {
                                return Err(Errno::Eperm);
                            }
                        }
                        proc.vfs.set_path_bsd_flags(&p, flags, false)?;
                    } else {
                        let target_uid = opt_ugid(frame.arg1_rsi as u32);
                        let target_gid = opt_ugid(frame.arg2_rdx as u32);
                        if euid != 0 {
                            let (cur_u, _) = proc.vfs.get_path_owner(&p, false).unwrap_or((0, 0));
                            if cur_u != euid || target_uid.map_or(false, |u| u != euid) {
                                return Err(Errno::Eperm);
                            }
                        }
                        proc.vfs.set_path_owner(&p, target_uid, target_gid, false)?;
                    }
                }
                Ok(0)
            }
            SYS_FLOCK => super::fs_link_flock_pipe_p69::handle_sys_flock_p69(proc, frame),
            SYS_SYNC => super::sync_sig_p72::handle_sys_sync_p72(proc),
            SYS_FDATASYNC => super::sync_sig_p72::handle_sys_fdatasync_p72(proc, frame),
            SYS_FSYNC | SYS_FSYNC_NOCANCEL => {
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
