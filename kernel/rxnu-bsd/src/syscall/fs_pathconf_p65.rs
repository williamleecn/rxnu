#![forbid(unsafe_code)]

//! Phase LXV (`M321`, `v64.0.0` GA) — Extracted `xattr`, `pathconf`/`fpathconf`, and
//! `getdirentries64` Syscall Handlers keeping `fs_stat_attr.rs` strictly under `385` lines.

use super::*;

#[inline]
fn copyin_path_or_fd(proc: &BsdProcess, va_or_fd: u64, by_path: bool) -> BsdResult<String> {
    if by_path {
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_cstring(va_or_fd, 1024)
            .map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.lock().clone();
        resolve_cwd_path(&cwd, &raw)
    } else {
        proc.fds.lock().get_fd_path(va_or_fd as i32)
    }
}

pub(crate) fn try_handle_xattr_pathconf_dirent(
    proc: &Arc<BsdProcess>,
    num: u32,
    frame: &SyscallFrame,
) -> Option<BsdResult<i64>> {
    let res = match num {
        SYS_GETXATTR | SYS_FGETXATTR => (|| {
            let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_GETXATTR)?;
            let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
            let (val_va, cap, pos, opts) = (frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8 as usize, frame.arg5_r9 as i32);
            if pos != 0 && attr_name != "com.apple.ResourceFork" { return Err(Errno::Einval); }
            let data = if num == SYS_GETXATTR {
                proc.vfs.get_xattr_checked(&path, &attr_name, opts)?
            } else {
                proc.vfs.fget_xattr_checked(&proc.fds.lock(), frame.arg0_rdi as i32, &attr_name, opts)?
            };
            let slice = if pos < data.len() { &data[pos..] } else { &[] };
            if val_va == 0 { return Ok(slice.len() as i64); }
            if cap < slice.len() { return Err(Errno::Erange); }
            if !slice.is_empty() {
                proc.task.vm.lock().write_user_bytes(val_va, slice).map_err(Errno::from_kern_return)?;
            }
            Ok(slice.len() as i64)
        })(),
        SYS_SETXATTR | SYS_FSETXATTR => (|| {
            let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_SETXATTR)?;
            let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
            let (val_va, sz, pos, opts) = (
                frame.arg2_rdx,
                frame.arg3_r10 as usize,
                frame.arg4_r8 as usize,
                frame.arg5_r9 as i32,
            );
            crate::vfs::RamFs::validate_xattr_set_options(opts)?;
            if sz > 4 * 1024 * 1024 { return Err(Errno::E2big); }
            if pos != 0 && attr_name != "com.apple.ResourceFork" { return Err(Errno::Einval); }
            let val = if sz > 0 && val_va != 0 {
                proc.task.vm.lock().read_user_bytes(val_va, sz).map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            if attr_name == "com.apple.FinderInfo" {
                if val.len() != 32 { return Err(Errno::Erange); }
                if (opts & (crate::vfs::xattr_ext::XATTR_CREATE | crate::vfs::xattr_ext::XATTR_REPLACE)) == 0
                    && val.iter().all(|&b| b == 0)
                {
                    let rm_opts = opts & crate::vfs::xattr_ext::XATTR_NOFOLLOW;
                    let rm_res = if num == SYS_SETXATTR {
                        proc.vfs.remove_xattr_checked(&path, &attr_name, rm_opts)
                    } else {
                        proc.vfs.fremove_xattr_checked(&proc.fds.lock(), frame.arg0_rdi as i32, &attr_name, rm_opts)
                    };
                    return match rm_res { Ok(()) | Err(Errno::Enoattr) => Ok(0), Err(e) => Err(e) };
                }
            }
            let final_val = if pos != 0 && attr_name == "com.apple.ResourceFork" {
                let mut cur = proc.vfs.get_xattr(&path, &attr_name, opts & !0x06).unwrap_or_default();
                if cur.len() < pos + val.len() { cur.resize(pos + val.len(), 0); }
                cur[pos..pos + val.len()].copy_from_slice(&val);
                cur
            } else {
                val
            };
            if num == SYS_SETXATTR {
                proc.vfs.set_xattr_checked(&path, &attr_name, final_val, opts)?;
            } else {
                proc.vfs.fset_xattr_checked(&proc.fds.lock(), frame.arg0_rdi as i32, &attr_name, final_val, opts)?;
            }
            Ok(0)
        })(),
        SYS_REMOVEXATTR | SYS_FREMOVEXATTR => (|| {
            let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_REMOVEXATTR)?;
            let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
            if num == SYS_REMOVEXATTR {
                proc.vfs.remove_xattr_checked(&path, &attr_name, frame.arg2_rdx as i32)?;
            } else {
                proc.vfs.fremove_xattr_checked(&proc.fds.lock(), frame.arg0_rdi as i32, &attr_name, frame.arg2_rdx as i32)?;
            }
            Ok(0)
        })(),
        SYS_LISTXATTR | SYS_FLISTXATTR => (|| {
            let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_LISTXATTR)?;
            let (buf_va, cap, opts) = (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10 as i32);
            let blob = if num == SYS_LISTXATTR {
                proc.vfs.list_xattrs_checked(&path, opts)?
            } else {
                proc.vfs.flist_xattrs_checked(&proc.fds.lock(), frame.arg0_rdi as i32, opts)?
            };
            if buf_va == 0 { return Ok(blob.len() as i64); }
            if cap < blob.len() { return Err(Errno::Erange); }
            if !blob.is_empty() {
                proc.task.vm.lock().write_user_bytes(buf_va, &blob).map_err(Errno::from_kern_return)?;
            }
            Ok(blob.len() as i64)
        })(),
        SYS_PATHCONF | SYS_FPATHCONF => (|| {
            let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_PATHCONF)?;
            let name = frame.arg1_rsi as i32;
            proc.vfs.pathconf_for_path(&path, name)
        })(),
        SYS_GETDIRENTRIES64 => (|| {
            let bufsize = (frame.arg2_rdx as usize).min(65536);
            let (bytes, base_off) = proc
                .fds
                .lock()
                .read_direntries64(frame.arg0_rdi as i32, bufsize)?;
            let mut vm = proc.task.vm.lock();
            if !bytes.is_empty() {
                vm.write_user_bytes(frame.arg1_rsi, &bytes)
                    .map_err(Errno::from_kern_return)?;
            }
            if frame.arg3_r10 != 0 {
                vm.write_user_bytes(frame.arg3_r10, &base_off.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(bytes.len() as i64)
        })(),
        _ => return None,
    };
    Some(res)
}
