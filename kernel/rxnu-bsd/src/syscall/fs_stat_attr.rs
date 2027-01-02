#![forbid(unsafe_code)]

//! Darwin VFS `stat64`/`statfs64`/`getfsstat64`, `getattrlist`/`setattrlist`, `xattr`,
//! `fsgetpath`/`fsctl`, `getdirentries64`, and `dup`/`fcntl` Syscalls (including Phase LVII POSIX
//! `F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_SETLKWTIMEOUT` 24-byte `struct flock` advisory byte-range
//! record locking, Phase LX `M296` `F_PREALLOCATE(42)` / `F_PUNCHHOLE(99)` / `F_TRIM_ACTIVE_FILE(100)`,
//! Phase LXIII `M311` `F_GETPROTECTIONCLASS(63)` / `F_SETPROTECTIONCLASS(64)` /
//! `F_GETPROTECTIONLEVEL(77)` / `F_ATTRIBUTION_TAG(107)`, and Phase LXV `M321` delegated
//! `xattr`/`pathconf`/`fpathconf`/`getdirentries64`).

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
        if let Some(r) =
            super::super::fs_pathconf_p65::try_handle_xattr_pathconf_dirent(proc, num, frame)
        {
            return Some(r);
        }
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
                let norm = copyin_uncollapsed_cwd_path(proc, frame.arg0_rdi)?;
                let canon = proc.vfs.resolve_path_with_symlinks(&norm, follow_leaf)?;
                let info = if let Some(target_fd) = crate::vfs::parse_dev_fd_path(&canon) {
                    proc.fds.read().stat_fd_ex(target_fd).map_err(|_| Errno::Enoent)?
                } else {
                    proc.vfs.stat_path_ex(&canon, false)?
                };
                let wire = encode_stat64_with_overrides(proc, info, &canon, false);
                let is_leg = matches!(num, SYS_STAT | SYS_LSTAT | SYS_STAT_EXTENDED | SYS_LSTAT_EXTENDED);
                if is_leg {
                    let leg = super::super::fs_stat_legacy::encode_stat_legacy_120(&wire);
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &leg).map_err(Errno::from_kern_return)?;
                } else {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                }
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
                let norm = copyin_uncollapsed_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let flag = frame.arg3_r10 as i32;
                if (flag & AT_SYMLINK_NOFOLLOW_ANY_DARWIN) != 0 {
                    proc.vfs.check_nofollow_any_path(&norm)?;
                }
                let follow_leaf =
                    (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let canon = proc.vfs.resolve_path_with_symlinks(&norm, follow_leaf)?;
                let info = if let Some(target_fd) = crate::vfs::parse_dev_fd_path(&canon) {
                    proc.fds.read().stat_fd_ex(target_fd).map_err(|_| Errno::Enoent)?
                } else {
                    proc.vfs.stat_path_ex(&canon, false)?
                };
                let wire = encode_stat64_with_overrides(proc, info, &canon, false);
                if num == SYS_FSTATAT {
                    let leg = super::super::fs_stat_legacy::encode_stat_legacy_120(&wire);
                    proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &leg).map_err(Errno::from_kern_return)?;
                } else {
                    proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &wire).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_FSTAT64 | SYS_FSTAT64_EXTENDED | SYS_FSTAT | SYS_FSTAT_EXTENDED => {
                let fd = frame.arg0_rdi as i32;
                let (mut info, fd_path_opt) = {
                    let fds = proc.fds.read();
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
                if matches!(num, SYS_FSTAT | SYS_FSTAT_EXTENDED) {
                    let leg = super::super::fs_stat_legacy::encode_stat_legacy_120(&wire);
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &leg).map_err(Errno::from_kern_return)?;
                } else {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                }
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
                let entry = proc.vfs.statfs_for_path(&norm);
                let extra = proc
                    .vfs
                    .phase22
                    .fh_mac_mount
                    .get_mount_extflags_raw(&entry.mnton);
                let wire = super::super::fs_stat_legacy::encode_statfs64_entry_with_extflags(
                    &entry, extra,
                );
                if num == SYS_STATFS {
                    let leg = super::super::fs_stat_legacy::encode_statfs_legacy_336(&wire);
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &leg).map_err(Errno::from_kern_return)?;
                } else {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let fd = frame.arg0_rdi as i32;
                let p = {
                    let fds = proc.fds.read();
                    let _ = fds.stat_fd_ex(fd)?;
                    fds.get_fd_path(fd).unwrap_or_else(|_| String::from("/"))
                };
                let entry = proc.vfs.statfs_for_path(&p);
                let extra = proc
                    .vfs
                    .phase22
                    .fh_mac_mount
                    .get_mount_extflags_raw(&entry.mnton);
                let wire = super::super::fs_stat_legacy::encode_statfs64_entry_with_extflags(
                    &entry, extra,
                );
                if num == SYS_FSTATFS {
                    let leg = super::super::fs_stat_legacy::encode_statfs_legacy_336(&wire);
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &leg).map_err(Errno::from_kern_return)?;
                } else {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_GETFSSTAT64 | SYS_GETFSSTAT => {
                let raw_bufsize = frame.arg1_rsi as i32;
                if raw_bufsize < 0 {
                    return Err(Errno::Einval);
                }
                let wait_flags = frame.arg2_rdx as i32;
                if !crate::fh_mac_mount_consts::is_valid_getfsstat_flags(wait_flags) {
                    return Err(Errno::Einval);
                }
                let (buf_va, bufsize) = (frame.arg0_rdi, raw_bufsize as usize);
                let mounts = proc.vfs.active_mount_entries();
                if buf_va == 0 {
                    return Ok(mounts.len() as i64);
                }
                let stride = if num == SYS_GETFSSTAT { 336usize } else { 2168usize };
                let max_items = (bufsize / stride).min(mounts.len());
                let mut vm = proc.task.vm.lock();
                for (i, m) in mounts.iter().take(max_items).enumerate() {
                    let extra = proc.vfs.phase22.fh_mac_mount.get_mount_extflags_raw(&m.mnton);
                    let s64 =
                        super::super::fs_stat_legacy::encode_statfs64_entry_with_extflags(m, extra);
                    if num == SYS_GETFSSTAT {
                        let leg = super::super::fs_stat_legacy::encode_statfs_legacy_336(&s64);
                        vm.write_user_bytes(buf_va + (i * stride) as u64, &leg).map_err(Errno::from_kern_return)?;
                    } else {
                        vm.write_user_bytes(buf_va + (i * stride) as u64, &s64).map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(max_items as i64)
            }
            SYS_GETATTRLIST | SYS_FGETATTRLIST | SYS_GETATTRLISTAT => {
                let (norm, alist_va, buf_va, buf_sz, opts) = if num == SYS_GETATTRLIST {
                    (copyin_cwd_path(proc, frame.arg0_rdi)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
                } else if num == SYS_FGETATTRLIST {
                    (proc.fds.read().get_fd_path(frame.arg0_rdi as i32)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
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
                    let fds = proc.fds.read();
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
                let (packed, count) = proc.fds.read().read_getattrlistbulk(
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
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => proc.vfs.handle_sys_fsgetpath(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as usize,
                frame.arg2_rdx,
                frame.arg3_r10,
                if num == SYS_FSGETPATH_EXT { frame.arg4_r8 } else { 0 },
            ),
            SYS_FSCTL | SYS_FFSCTL => {
                let is_fd = num == SYS_FFSCTL;
                if let Some(res) = crate::graft_pgo::handle_darwin25_fsctl(proc, frame, is_fd) {
                    res
                } else {
                    super::super::fsctl::handle_fsctl_or_ffsctl(proc, frame, is_fd)
                }
            }
            SYS_DUP => super::super::fs_link_flock_pipe_p69::handle_sys_dup_p69(proc, frame),
            SYS_DUP2 => super::super::fs_link_flock_pipe_p69::handle_sys_dup2_p69(proc, frame),
            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                let (fd, cmd, arg) = (frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx);
                match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        if (arg as i32) < 0 {
                            return Err(Errno::Einval);
                        }
                        Ok(proc.fds.lock().dup_from_ex(fd, arg as i32, cmd == F_DUPFD_CLOEXEC)? as i64)
                    }
                    crate::fd_dup_close_range_p74::F_DUP2FD | crate::fd_dup_close_range_p74::F_DUP2FD_CLOEXEC => {
                        crate::fd_dup_close_range_p74::bsd_fcntl_dup2fd_p74(proc, fd, cmd, arg)
                    }
                    F_GETFD => Ok(proc.fds.read().get_cloexec_flags(fd)? as i64),
                    F_SETFD => {
                        proc.fds.lock().set_cloexec_flags(fd, arg as u32)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.read().get_fd_flags(fd)? as i64),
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
                        let _ = proc.fds.read().get_fd_flags(fd)?;
                        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .set_fd_nosigpipe(proc.pid, fd, (arg as i32) != 0);
                        Ok(0)
                    }
                    crate::macos_cli_go_py_consts::F_GETNOSIGPIPE_DARWIN => {
                        let _ = proc.fds.read().get_fd_flags(fd)?;
                        Ok(crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .get_fd_nosigpipe(proc.pid, fd) as i64)
                    }
                    F_GETPATH | F_GETPATH_NOFIRMLINK => {
                        let raw_p = proc.fds.read().get_fd_path(fd)?;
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
                        super::fs_stat_attr_fcntl::handle_fcntl_addfilesigs(proc, fd, cmd, arg)
                    }
                    F_SPECULATIVE_READ => {
                        let _ = proc.fds.read().get_fd_flags(fd)?;
                        if arg == 0 {
                            return Err(Errno::Efault);
                        }
                        let mut raw = [0u8; 24];
                        proc.task
                            .vm
                            .lock()
                            .read_user_into(arg, &mut raw)
                            .map_err(Errno::from_kern_return)?;
                        let fsr_offset = i64::from_le_bytes([
                            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                        ]);
                        let fsr_length = i64::from_le_bytes([
                            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
                        ]);
                        if fsr_offset < 0 || fsr_length < 0 {
                            return Err(Errno::Einval);
                        }
                        let foff = fsr_offset & !0x0FFF_i64;
                        let foff_delta = fsr_offset - foff;
                        let adj_len = fsr_length.checked_add(foff_delta).ok_or(Errno::Eoverflow)?;
                        let _ = foff.checked_add(adj_len).ok_or(Errno::Eoverflow)?;
                        Ok(0)
                    }
                    F_CHECK_LV
                    | F_FINDSIGS
                    | F_RDADVISE
                    | F_NOCACHE
                    | F_GLOBAL_NOCACHE
                    | F_SINGLE_WRITER => {
                        let _ = proc.fds.read().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_FULLFSYNC | F_BARRIERFSYNC => {
                        let disk_opt = proc.fds.read().fsync_target(fd)?;
                        match disk_opt {
                            Some(disk) => disk.flush_backing()?,
                            None => proc.vfs.flush_mounted_volumes()?,
                        }
                        Ok(0)
                    }
                    _ => super::fs_stat_attr_fcntl::handle_extended_fcntl_cmd(proc, fd, cmd, arg),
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
