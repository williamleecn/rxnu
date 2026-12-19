#![forbid(unsafe_code)]

//! Darwin 24 `#381 __mac_syscall("Sandbox", ...)` `proc_info`, `containermanagerd`,
//! `user_preference` domain probe, and `rootless` xattr selector handlers.

use super::*;

pub(super) fn evaluate_darwin24_container_selector(
    proc: &BsdProcess,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    match call {
        SANDBOX_DARWIN24_PROC_GET_INFO => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 40)
                .map_err(Errno::from_kern_return)?;
            let which = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let target_pid = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            let buf_ptr = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            let buflen_ptr = u64::from_le_bytes(raw[32..40].try_into().unwrap());
            let cap = if buflen_ptr >= 0x1000 {
                let lb = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(buflen_ptr, 8)
                    .map_err(Errno::from_kern_return)?;
                u64::from_le_bytes(lb[0..8].try_into().unwrap()) as usize
            } else {
                0
            };
            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            let val_opt: Option<String> = match which {
                SANDBOX_PROC_INFO_PROFILENAME => {
                    if eff_pid == proc.pid && proc.is_sandboxed() {
                        let sb = proc.sandbox.lock();
                        if sb.active && !sb.profile_name.is_empty() {
                            Some(sb.profile_name.clone())
                        } else {
                            None
                        }
                    } else {
                        global_sandbox()
                            .pid_table
                            .lock()
                            .get(&eff_pid)
                            .filter(|s| s.active && !s.profile_name.is_empty())
                            .map(|s| s.profile_name.clone())
                    }
                }
                SANDBOX_PROC_INFO_CONTAINER => resolve_container_path_for_pid(proc, eff_pid),
                _ => None,
            };
            let Some(val) = val_opt else {
                if buflen_ptr >= 0x1000 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(buflen_ptr, &0u64.to_le_bytes());
                }
                if buf_ptr >= 0x1000 && cap >= 1 {
                    let _ = proc.task.vm.lock().write_user_bytes(buf_ptr, &[0u8]);
                }
                return Err(Errno::Enoent);
            };
            let needed = val.len() + 1;
            if buflen_ptr >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buflen_ptr, &(needed as u64).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            if buf_ptr >= 0x1000 {
                if needed > cap {
                    return Err(Errno::Enospc);
                }
                let mut out = val.into_bytes();
                out.push(0);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_ptr, &out)
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let target_pid = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let path_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            if path_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let path = proc
                .task
                .vm
                .lock()
                .read_user_cstring(path_ptr, 1024)
                .map_err(Errno::from_kern_return)?;
            let canon = canonicalize_seatbelt_path(&path);
            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            if eff_pid == proc.pid {
                proc.sandbox.lock().container_path = Some(canon.clone());
            }
            let g = global_sandbox();
            let mut tbl = g.pid_table.lock();
            let entry = tbl.entry(eff_pid).or_default();
            entry.container_path = Some(canon);
            if entry.next_ext_handle <= 0 {
                entry.next_ext_handle = 1;
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED => {
            if arg_uptr >= 0x1000 {
                let raw_res = { proc.task.vm.lock().read_user_bytes(arg_uptr, 16) };
                if let Ok(raw) = raw_res {
                    let p0 = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                    let p1 = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if p0 >= 0x1000 {
                        let _ = proc
                            .task
                            .vm
                            .lock()
                            .write_user_bytes(p0, &0u64.to_le_bytes());
                    }
                    if p1 >= 0x1000 {
                        let _ = proc
                            .task
                            .vm
                            .lock()
                            .write_user_bytes(p1, &0u64.to_le_bytes());
                    }
                }
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_REGISTER_APP_CONTAINER | SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 8)
                .map_err(Errno::from_kern_return)?;
            let fd = i64::from_le_bytes(raw[0..8].try_into().unwrap()) as i32;
            let Some(vpath) = proc.fds.lock().canonical_vnode_path_for_fd(fd) else {
                return Err(Errno::Ebadf);
            };
            let canon = canonicalize_seatbelt_path(&vpath);
            let g = global_sandbox();
            if call == SANDBOX_DARWIN24_REGISTER_APP_CONTAINER {
                g.protected_app_containers.lock().insert(canon);
            } else {
                g.protected_app_containers.lock().remove(&canon);
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 16)
                .map_err(Errno::from_kern_return)?;
            let fd = i64::from_le_bytes(raw[0..8].try_into().unwrap()) as i32;
            let out_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let Some(vpath) = proc.fds.lock().canonical_vnode_path_for_fd(fd) else {
                return Err(Errno::Ebadf);
            };
            let canon = canonicalize_seatbelt_path(&vpath);
            let is_prot = global_sandbox()
                .protected_app_containers
                .lock()
                .contains(&canon);
            if out_ptr >= 0x1000 {
                let flags: u64 = if is_prot { 1 } else { 0 };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_ptr, &flags.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_ROOTLESS_SET_STORAGE_CLASS => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 16)
                .map_err(Errno::from_kern_return)?;
            let fd = u64::from_le_bytes(raw[0..8].try_into().unwrap()) as i32;
            let class_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if class_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let storage_class = proc
                .task
                .vm
                .lock()
                .read_user_cstring(class_ptr, 128)
                .map_err(Errno::from_kern_return)?;
            if storage_class.is_empty() {
                return Err(Errno::Einval);
            }
            let path = proc.fds.lock().get_fd_path(fd)?;
            proc.vfs
                .set_xattr(&path, XATTR_APPLE_ROOTLESS, storage_class.into_bytes(), 0)?;
            Ok(0)
        }
        _ => Ok(0),
    }
}
