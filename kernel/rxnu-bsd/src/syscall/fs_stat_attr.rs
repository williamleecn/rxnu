#![forbid(unsafe_code)]

//! Darwin VFS `stat64`/`statfs64`/`getfsstat64`, `getattrlist`/`setattrlist`, `xattr`,
//! `fsgetpath`/`fsctl`, `getdirentries64`, and `dup`/`fcntl` Syscalls (including Phase LVII POSIX
//! `F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_SETLKWTIMEOUT` 24-byte `struct flock` advisory byte-range
//! record locking, Phase LX `M296` `F_PREALLOCATE(42)` / `F_PUNCHHOLE(99)` / `F_TRIM_ACTIVE_FILE(100)`,
//! and Phase LXIII `M311` `F_GETPROTECTIONCLASS(63)` / `F_SETPROTECTIONCLASS(64)` /
//! `F_GETPROTECTIONLEVEL(77)` / `F_ATTRIBUTION_TAG(107)`).

use super::*;
#[path = "fs_stat_attr_locks.rs"]
mod fcntl_locks;

use self::fcntl_locks::{
    F_GETLK_DARWIN, F_GETLKPID_DARWIN, F_OFD_GETLK_DARWIN, F_OFD_GETLKPID_DARWIN,
    F_OFD_SETLK_DARWIN, F_OFD_SETLKW_DARWIN, F_OFD_SETLKWTIMEOUT_DARWIN, F_SETLK_DARWIN,
    F_SETLKW_DARWIN, F_SETLKWTIMEOUT_DARWIN, handle_fcntl_advisory_lock,
};
use crate::vfs::fcntl_dataprotect_attrtag::{
    F_ATTRIBUTION_TAG, F_GETPROTECTIONCLASS, F_GETPROTECTIONLEVEL, F_SETPROTECTIONCLASS,
    handle_fcntl_dataprotect_or_attrtag,
};
use crate::vfs_volfs_punchhole::{
    F_PREALLOCATE_DARWIN, F_PUNCHHOLE_DARWIN, F_TRIM_ACTIVE_FILE_DARWIN,
    handle_fcntl_sparse_block_op,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

#[inline]
fn copyin_path_or_fd(proc: &BsdProcess, va_or_fd: u64, by_path: bool) -> BsdResult<String> {
    if by_path {
        copyin_cwd_path(proc, va_or_fd)
    } else {
        proc.fds.lock().get_fd_path(va_or_fd as i32)
    }
}

#[inline]
fn encode_stat64_with_overrides(
    proc: &BsdProcess,
    mut info: VfsStatInfo,
    path_ref: &str,
    follow_leaf: bool,
) -> [u8; 144] {
    if (info.mode & 0o170000) == 0o040000
        && !matches!(path_ref, "/private/var/db/mds" | "/var/db/mds")
    {
        if let Some(dir_perm) = proc.vfs.get_dir_mode_override(path_ref, follow_leaf) {
            info.mode = 0o040000 | (dir_perm & 0o7777);
        }
    }
    let dev_id = proc.vfs.fast_fsid0_for_path_ex(path_ref, follow_leaf);
    let st_fl = proc.vfs.get_path_bsd_flags(path_ref, follow_leaf);
    let owner_opt = proc.vfs.get_path_owner(path_ref, follow_leaf);
    let (uid, gid) = owner_opt.unwrap_or_else(|| {
        (
            proc.euid.load(Ordering::Acquire),
            proc.egid.load(Ordering::Acquire),
        )
    });
    let nlink = proc.vfs.effective_nlink_for_path(path_ref, info.mode);
    let mut wire = encode_darwin_stat64_info(info, path_ref, dev_id, uid, gid, st_fl);
    wire[6..8].copy_from_slice(&nlink.to_le_bytes());
    if let Some((ov_u, ov_g)) = owner_opt {
        wire[16..20].copy_from_slice(&ov_u.to_le_bytes());
        wire[20..24].copy_from_slice(&ov_g.to_le_bytes());
    }
    wire
}

impl XnuSyscallRouter {
    pub(crate) fn try_handle_fs_stat_attr_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_STAT64
            | SYS_LSTAT64
            | SYS_STAT64_EXTENDED
            | SYS_LSTAT64_EXTENDED
            | SYS_STAT
            | SYS_LSTAT
            | SYS_STAT_EXTENDED
            | SYS_LSTAT_EXTENDED => {
                let follow_leaf =
                    matches!(num, SYS_STAT64 | SYS_STAT64_EXTENDED | SYS_STAT | SYS_STAT_EXTENDED);
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let canon = proc.vfs.resolve_path_with_symlinks(&norm, follow_leaf)?;
                let info = proc.vfs.stat_path_ex(&canon, false)?;
                let wire = encode_stat64_with_overrides(proc, info, &canon, false);
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                if matches!(
                    num,
                    SYS_STAT64_EXTENDED | SYS_LSTAT64_EXTENDED | SYS_STAT_EXTENDED | SYS_LSTAT_EXTENDED
                ) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(
                        proc,
                        &canon,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    )?;
                }
                Ok(0)
            }
            SYS_FSTATAT64 | SYS_FSTATAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let flag = frame.arg3_r10 as i32;
                let follow_leaf =
                    (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let canon = proc.vfs.resolve_path_with_symlinks(&norm, follow_leaf)?;
                let info = proc.vfs.stat_path_ex(&canon, false)?;
                let wire = encode_stat64_with_overrides(proc, info, &canon, false);
                proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTAT64 | SYS_FSTAT64_EXTENDED | SYS_FSTAT | SYS_FSTAT_EXTENDED => {
                let fd = frame.arg0_rdi as i32;
                let (mut info, fd_path_opt) = {
                    let fds = proc.fds.lock();
                    (fds.stat_fd_ex(fd)?, fds.get_fd_path(fd).ok())
                };
                let canon_opt = fd_path_opt.as_deref().map(|p| {
                    let follow = (info.mode & 0o170000) != 0o120000;
                    proc.vfs
                        .resolve_path_with_symlinks(p, follow)
                        .unwrap_or_else(|_| String::from(p))
                });
                if let Some(ref cp) = canon_opt {
                    if (info.mode & 0o170000) == 0o040000 {
                        if let Ok(dir_st) = proc.vfs.stat_path_ex(cp, false) {
                            info = dir_st;
                        }
                    }
                }
                let p_ref = canon_opt.as_deref().unwrap_or("/");
                let wire = encode_stat64_with_overrides(proc, info, p_ref, false);
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                if matches!(num, SYS_FSTAT64_EXTENDED | SYS_FSTAT_EXTENDED) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(
                        proc,
                        p_ref,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    )?;
                }
                Ok(0)
            }

            SYS_STATFS64 | SYS_STATFS => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let _ = proc.vfs.stat_path_ex(&norm, true)?;
                let wire = proc.vfs.statfs_for_path(&norm).encode_statfs64();
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let fd = frame.arg0_rdi as i32;
                let p = {
                    let fds = proc.fds.lock();
                    let _ = fds.stat_fd_ex(fd)?;
                    fds.get_fd_path(fd).unwrap_or_else(|_| String::from("/"))
                };
                let wire = proc.vfs.statfs_for_path(&p).encode_statfs64();
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_GETFSSTAT64 | SYS_GETFSSTAT => {
                let raw_bufsize = frame.arg1_rsi as i32;
                if raw_bufsize < 0 {
                    return Err(Errno::Einval);
                }
                let (buf_va, bufsize) = (frame.arg0_rdi, raw_bufsize as usize);
                let mounts = proc.vfs.active_mount_entries();
                if buf_va == 0 {
                    return Ok(mounts.len() as i64);
                }
                let max_items = (bufsize / 2168).min(mounts.len());
                let mut vm = proc.task.vm.lock();
                for (i, m) in mounts.iter().take(max_items).enumerate() {
                    vm.write_user_bytes(buf_va + (i * 2168) as u64, &m.encode_statfs64())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(max_items as i64)
            }

            SYS_GETATTRLIST | SYS_FGETATTRLIST | SYS_GETATTRLISTAT => {
                let (norm, alist_va, buf_va, buf_sz, opts) = if num == SYS_GETATTRLIST {
                    (copyin_cwd_path(proc, frame.arg0_rdi)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
                } else if num == SYS_FGETATTRLIST {
                    (proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
                } else {
                    (copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?, frame.arg2_rdx, frame.arg3_r10, frame.arg4_r8 as usize, frame.arg5_r9)
                };
                let mut raw_al = [0u8; crate::vfs::attrlist::AttrListReq::SIZE];
                proc.task.vm.lock().read_user_into(alist_va, &mut raw_al).map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let packed = proc.vfs.pack_getattrlist_for_path(&norm, &alp, buf_sz, opts)?;
                let copy_len = buf_sz.min(packed.len());
                if copy_len > 0 {
                    proc.task.vm.lock().write_user_bytes(buf_va, &packed[..copy_len]).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SETATTRLIST => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                proc.vfs.apply_setattrlist_for_path(
                    proc,
                    &norm,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                    frame.arg3_r10 as usize,
                    (frame.arg4_r8 as u32 & 0x1) == 0,
                )?;
                Ok(0)
            }
            SYS_FSETATTRLIST => {
                let fd = frame.arg0_rdi as i32;
                let p_opt = {
                    let fds = proc.fds.lock();
                    let _ = fds.stat_fd_ex(fd)?;
                    fds.get_fd_path(fd).ok()
                };
                if let Some(p) = p_opt {
                    proc.vfs.apply_setattrlist_for_path(proc, &p, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, false)?;
                }
                Ok(0)
            }
            SYS_SETATTRLISTAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                proc.vfs.apply_setattrlist_for_path(
                    proc,
                    &norm,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8 as usize,
                    (frame.arg5_r9 as u32 & 0x1) == 0,
                )?;
                Ok(0)
            }
            SYS_GETATTRLISTBULK => {
                let mut raw_al = [0u8; crate::vfs::attrlist::AttrListReq::SIZE];
                proc.task.vm.lock().read_user_into(frame.arg1_rsi, &mut raw_al).map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let (packed, count) = proc.fds.lock().read_getattrlistbulk(
                    frame.arg0_rdi as i32,
                    &alp,
                    frame.arg3_r10 as usize,
                    frame.arg4_r8,
                )?;
                if !packed.is_empty() {
                    proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &packed).map_err(Errno::from_kern_return)?;
                }
                Ok(count as i64)
            }

            SYS_GETXATTR | SYS_FGETXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_GETXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let (val_va, cap, pos, opts) = (frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8 as usize, frame.arg5_r9 as i32);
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
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_SETXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let (val_va, sz, opts) = (frame.arg2_rdx, (frame.arg3_r10 as usize).min(65536), frame.arg5_r9 as i32);
                let val = if sz > 0 && val_va != 0 {
                    proc.task.vm.lock().read_user_bytes(val_va, sz).map_err(Errno::from_kern_return)?
                } else {
                    Vec::new()
                };
                proc.vfs.set_xattr(&path, &attr_name, val, opts)?;
                Ok(0)
            }
            SYS_REMOVEXATTR | SYS_FREMOVEXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_REMOVEXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                proc.vfs.remove_xattr(&path, &attr_name, frame.arg2_rdx as i32)?;
                Ok(0)
            }
            SYS_LISTXATTR | SYS_FLISTXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_LISTXATTR)?;
                let (buf_va, cap, opts) = (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10 as i32);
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

            SYS_PATHCONF | SYS_FPATHCONF => Ok(match frame.arg1_rsi as i32 {
                4 => 255,
                5 => 1024,
                6 => 16384,
                11 => 1,
                _ => 1024,
            }),
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => proc.vfs.handle_sys_fsgetpath(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as usize,
                frame.arg2_rdx,
                frame.arg3_r10,
                if num == SYS_FSGETPATH_EXT { frame.arg4_r8 } else { 0 },
            ),
            SYS_FSCTL | SYS_FFSCTL => {
                super::super::fsctl::handle_fsctl_or_ffsctl(proc, frame, num == SYS_FFSCTL)
            }

            SYS_GETDIRENTRIES64 => {
                let bufsize = (frame.arg2_rdx as usize).min(65536);
                let (bytes, base_off) = proc.fds.lock().read_direntries64(frame.arg0_rdi as i32, bufsize)?;
                let mut vm = proc.task.vm.lock();
                if !bytes.is_empty() {
                    vm.write_user_bytes(frame.arg1_rsi, &bytes).map_err(Errno::from_kern_return)?;
                }
                if frame.arg3_r10 != 0 {
                    vm.write_user_bytes(frame.arg3_r10, &base_off.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(bytes.len() as i64)
            }

            SYS_DUP => Ok(proc.fds.lock().dup_from(frame.arg0_rdi as i32, 0)? as i64),
            SYS_DUP2 => Ok(proc.fds.lock().dup2(frame.arg0_rdi as i32, frame.arg1_rsi as i32)? as i64),

            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                let (fd, cmd, arg) = (frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx);
                match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        Ok(proc.fds.lock().dup_from_ex(fd, (arg as i32).max(0), cmd == F_DUPFD_CLOEXEC)? as i64)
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
                    F_GETLK_DARWIN
                    | F_SETLK_DARWIN
                    | F_SETLKW_DARWIN
                    | F_SETLKWTIMEOUT_DARWIN
                    | F_GETLKPID_DARWIN
                    | F_OFD_SETLK_DARWIN
                    | F_OFD_SETLKW_DARWIN
                    | F_OFD_GETLK_DARWIN
                    | F_OFD_SETLKWTIMEOUT_DARWIN
                    | F_OFD_GETLKPID_DARWIN => handle_fcntl_advisory_lock(proc, fd, cmd, arg),
                    F_PREALLOCATE_DARWIN
                    | F_PUNCHHOLE_DARWIN
                    | F_TRIM_ACTIVE_FILE_DARWIN => handle_fcntl_sparse_block_op(proc, fd, cmd, arg),
                    F_GETPROTECTIONCLASS
                    | F_SETPROTECTIONCLASS
                    | F_GETPROTECTIONLEVEL
                    | F_ATTRIBUTION_TAG => handle_fcntl_dataprotect_or_attrtag(proc, fd, cmd, arg),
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
                        let p = if cmd == F_GETPATH_NOFIRMLINK { proc.vfs.getpath_nofirmlink(&raw_p) } else { raw_p };
                        let mut bytes = p.into_bytes();
                        bytes.push(0);
                        proc.task.vm.lock().write_user_bytes(arg, &bytes).map_err(Errno::from_kern_return)?;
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
                            proc.task.vm.lock().write_user_bytes(arg, &covered_end.to_le_bytes()).map_err(Errno::from_kern_return)?;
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
                        if cmd >= 40 { Ok(0) } else { Err(Errno::Einval) }
                    }
                }
            }

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled { Some(res) } else { None }
    }
}
