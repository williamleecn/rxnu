#![forbid(unsafe_code)]

//! Darwin VFS Path, Open/Guarded-Open, Symlink/Readlink, Directory/Link Mutation, `chdir`/`getcwd`, and Permission/Sync Syscalls.

use super::*;
use crate::vfs::consts::{O_CREAT, O_NOFOLLOW, O_SYMLINK, RENAME_NOFOLLOW_ANY_DARWIN};

#[path = "fs_stat_attr.rs"]
mod fs_stat_attr;
#[path = "fs_stat_attr_fcntl.rs"]
pub(crate) mod fs_stat_attr_fcntl;
#[path = "fs_ops_p62.rs"]
mod fs_ops_p62;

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
    let cwd = proc.cwd.read().clone();
    resolve_cwd_path(&cwd, &raw)
}

#[inline]
fn copyin_dirfd_path(proc: &BsdProcess, dirfd: i32, va: u64) -> BsdResult<String> {
    let raw = proc.task.vm.lock().read_user_cstring(va, 1024).map_err(Errno::from_kern_return)?;
    resolve_dirfd_path(proc, dirfd, &raw)
}

#[inline]
fn copyin_uncollapsed_cwd_path(proc: &BsdProcess, va: u64) -> BsdResult<String> {
    let raw = proc.task.vm.lock().read_user_cstring(va, 1024).map_err(Errno::from_kern_return)?;
    if raw.is_empty() { return Err(Errno::Enoent); }
    if raw.starts_with("/.vol/") { return resolve_cwd_path(&proc.cwd.read(), &raw); }
    uncollapsed_dirfd_path(proc, AT_FDCWD_DARWIN, &raw)
}

#[inline]
fn copyin_uncollapsed_dirfd_path(proc: &BsdProcess, dirfd: i32, va: u64) -> BsdResult<String> {
    let raw = proc.task.vm.lock().read_user_cstring(va, 1024).map_err(Errno::from_kern_return)?;
    if raw.is_empty() { return Err(Errno::Enoent); }
    if raw.starts_with("/.vol/") { return resolve_dirfd_path(proc, dirfd, &raw); }
    uncollapsed_dirfd_path(proc, dirfd, &raw)
}

#[inline]
fn uncollapsed_dirfd_path(proc: &BsdProcess, dirfd: i32, raw: &str) -> BsdResult<String> {
    if raw.is_empty() {
        return Err(Errno::Einval);
    }
    if raw.starts_with('/') {
        return Ok(String::from(raw));
    }
    let base = if dirfd == AT_FDCWD_DARWIN {
        proc.cwd.read().clone()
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

/// XNU `bsd/sys/content_protection.h`: `PROTECTION_CLASS_DIR_NONE` (`0`) and
/// `PROTECTION_CLASS_DEFAULT` (`-1`, i.e., `0xffff_ffff` on wire — traditional `open(2)` semantics,
/// used by `containermanagerd` when creating sandboxed `.appex` container metadata files).
const PROTECTION_CLASS_DIR_NONE: i32 = 0;
const PROTECTION_CLASS_DEFAULT: i32 = -1;

fn parse_dprotected_mode_and_class(
    is_dp: bool,
    oflags: i32,
    raw_cls_or_mode: u64,
    dp_mode: u64,
) -> BsdResult<(u16, Option<i32>)> {
    if !is_dp {
        return Ok((raw_cls_or_mode as u16, None));
    }
    if (oflags & O_CREAT) == 0 {
        return Ok((dp_mode as u16, None));
    }
    let cls = raw_cls_or_mode as i32;
    if cls == PROTECTION_CLASS_DEFAULT || cls == PROTECTION_CLASS_DIR_NONE {
        return Ok((dp_mode as u16, None));
    }
    if !(1..=7).contains(&cls) {
        return Err(Errno::Einval);
    }
    Ok((dp_mode as u16, Some(cls)))
}

fn apply_dp_class_if_set(proc: &BsdProcess, fd: i32, dp_class: Option<i32>) {
    if let Some(cls) = dp_class {
        if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) {
            let _ = proc.vfs.dataprotect_attrtag.set_protection_class_for_canon(&fd_p, cls);
        }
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
                let path = resolve_ctty_alias(proc, copyin_uncollapsed_cwd_path(proc, frame.arg0_rdi)?);
                let oflags = frame.arg1_rsi as i32;
                if num == SYS_OPEN_DPROTECTED_NP && (frame.arg3_r10 & !0x3) != 0 {
                    return Err(Errno::Einval);
                }
                let (mode, dp_class) = if num == SYS_OPEN_EXTENDED {
                    (frame.arg4_r8 as u16, None)
                } else {
                    parse_dprotected_mode_and_class(num == SYS_OPEN_DPROTECTED_NP, oflags, frame.arg2_rdx, frame.arg4_r8)?
                };
                let is_dev_fd = matches!(path.as_str(), "/dev/stdin" | "/dev/stdout" | "/dev/stderr")
                    || crate::vfs::parse_dev_fd_path(&path).is_some();
                let existed = is_dev_fd
                    || (oflags & O_CREAT) == 0
                    || proc.vfs.stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0).is_ok();
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid, proc.ppid, proc.euid.load(Ordering::Acquire), &path,
                )?;
                let fd = proc.fds.lock().open_with_mode(&path, oflags, mode, proc.current_umask())?;
                apply_dp_class_if_set(proc, fd, dp_class);
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) { record_creator_owner_if_nonroot(proc, &fd_p); }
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
                    let gid = if frame.arg1_rsi != 0 { vm.read_user_u64(frame.arg1_rsi).map_err(Errno::from_kern_return)? } else { 0 };
                    (p, gid)
                };
                if raw_path.is_empty() { return Err(Errno::Enoent); }
                let uncol = if raw_path.starts_with("/.vol/") {
                    resolve_cwd_path(&proc.cwd.read(), &raw_path)?
                } else {
                    uncollapsed_dirfd_path(proc, AT_FDCWD_DARWIN, &raw_path)?
                };
                let path = resolve_ctty_alias(proc, uncol);
                let oflags = (frame.arg3_r10 as i32) | crate::vfs::consts::O_CLOEXEC;
                let is_gdp = num == SYS_GUARDED_OPEN_DPROTECTED_NP;
                if is_gdp && (frame.arg5_r9 & !0x3) != 0 {
                    return Err(Errno::Einval);
                }
                let stack_mode = if is_gdp && frame.user_rsp != 0 {
                    proc.task.vm.lock().read_user_u64(frame.user_rsp.wrapping_add(8)).unwrap_or(0o644)
                } else {
                    0o644
                };
                let (mode, dp_class) = parse_dprotected_mode_and_class(is_gdp, oflags, frame.arg4_r8, stack_mode)?;
                let is_dev_fd = matches!(path.as_str(), "/dev/stdin" | "/dev/stdout" | "/dev/stderr")
                    || crate::vfs::parse_dev_fd_path(&path).is_some();
                let existed = is_dev_fd
                    || (oflags & O_CREAT) == 0
                    || proc.vfs.stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0).is_ok();
                let fd = proc.fds.lock().open_guarded_with_mode(&path, oflags, mode, proc.current_umask(), guard_id, frame.arg2_rdx as u32)?;
                apply_dp_class_if_set(proc, fd, dp_class);
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) { record_creator_owner_if_nonroot(proc, &fd_p); }
                }
                Ok(fd as i64)
            }
            SYS_CHANGE_FDGUARD_NP => {
                let fd = frame.arg0_rdi as i32;
                let (old_g, new_g, mut fdf_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let og = if frame.arg1_rsi != 0 { vm.read_user_u64(frame.arg1_rsi).map_err(Errno::from_kern_return)? } else { 0 };
                    let ng = if frame.arg3_r10 != 0 { vm.read_user_u64(frame.arg3_r10).map_err(Errno::from_kern_return)? } else { 0 };
                    let fdf = if frame.arg5_r9 != 0 {
                        let mut b = [0u8; 4];
                        vm.read_user_into(frame.arg5_r9, &mut b).map_err(Errno::from_kern_return)?;
                        Some(i32::from_le_bytes(b))
                    } else { None };
                    (og, ng, fdf)
                };
                proc.fds.lock().apply_change_fdguard_entry(fd, old_g, frame.arg2_rdx as u32, new_g, frame.arg4_r8 as u32, fdf_opt.as_mut())?;
                if let Some(prev_fdf) = fdf_opt {
                    proc.task.vm.lock().write_user_bytes(frame.arg5_r9, &prev_fdf.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_OPENAT | SYS_OPENAT_NOCANCEL | SYS_OPENAT_DPROTECTED_NP => {
                if num == SYS_OPENAT_DPROTECTED_NP && frame.user_rsp != 0 {
                    let sp = frame.user_rsp.checked_add(8).ok_or(Errno::Efault)?;
                    let (auth_res, hw_pmap) = {
                        let mut vm = proc.task.vm.lock();
                        (vm.read_user_bytes(sp, 8), vm.uses_hardware_pmap())
                    };
                    match auth_res {
                        Ok(raw_auth) => {
                            let authfd = i32::from_le_bytes([raw_auth[0], raw_auth[1], raw_auth[2], raw_auth[3]]);
                            if authfd != -1 && authfd != 0 {
                                let _ = proc.fds.lock().get_cloexec_flags(authfd)?;
                            }
                        }
                        Err(_) if hw_pmap => return Err(Errno::Efault),
                        Err(_) => {}
                    }
                }
                let path = resolve_ctty_alias(proc, copyin_uncollapsed_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?);
                let oflags = frame.arg2_rdx as i32;
                let (mode, dp_class) = parse_dprotected_mode_and_class(num == SYS_OPENAT_DPROTECTED_NP, oflags, frame.arg3_r10, frame.arg5_r9)?;
                let is_dev_fd = matches!(path.as_str(), "/dev/stdin" | "/dev/stdout" | "/dev/stderr")
                    || crate::vfs::parse_dev_fd_path(&path).is_some();
                let existed = is_dev_fd
                    || (oflags & O_CREAT) == 0
                    || proc.vfs.stat_path_ex(&path, (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0).is_ok();
                proc.vfs.endpoint_sec.evaluate_auth_event(
                    crate::endpoint_sec_consts::ES_EVENT_TYPE_AUTH_OPEN,
                    proc.pid, proc.ppid, proc.euid.load(Ordering::Acquire), &path,
                )?;
                let fd = proc.fds.lock().open_with_mode(&path, oflags, mode, proc.current_umask())?;
                apply_dp_class_if_set(proc, fd, dp_class);
                if !existed {
                    if let Ok(fd_p) = proc.fds.lock().get_fd_path(fd) {
                        record_creator_owner_if_nonroot(proc, &fd_p);
                    }
                }
                Ok(fd as i64)
            }

            SYS_SYMLINK => super::fs_link_flock_pipe_p69::handle_sys_symlink_p69(proc, frame),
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

            SYS_READLINK => super::fs_link_flock_pipe_p69::handle_sys_readlink_p69(proc, frame),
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
            SYS_UNLINK => super::fs_link_flock_pipe_p69::handle_sys_unlink_p69(proc, frame),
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
                let cwd = proc.cwd.read().clone();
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
            _ => {
                delegated = Some(self.try_handle_fs_ops_p62_syscall(proc, num, frame, is_native));
                Ok(0)
            }
        })();
        delegated.unwrap_or(Some(res))
    }
}
