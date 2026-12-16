//! Wave 12 (`Phase XLVIII`, `v47.0.0` GA) & Wave 13 (`Phase XLIX`) — 100% `#![forbid(unsafe_code)]`
//! Darwin 24 (`macOS 15.2`, `Sandbox-2401.61.2`) Real `#381 __mac_syscall("Sandbox", call, arg)`
//! ABI Handlers backing `libsystem_sandbox.dylib`, `libsystem_secinit.dylib`, `/usr/libexec/secinitd`,
//! `/usr/libexec/containermanagerd`, `/Applications/Safari.app`, and `WebKit` XPC Helpers!

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sandbox::{
    apply_sandbox_state_to_process, canonicalize_seatbelt_path,
    consume_darwin24_sandbox_extension_token, global_sandbox,
    issue_darwin24_sandbox_extension_token, resolve_container_path_for_pid, ConsumedExtension,
    SandboxProcessState,
};
use crate::sandbox_consts::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// Handles real Darwin 24 `_sandbox_apply_bytecode` (`call = 0` when `[0..8] bytecode_ptr >= 0x1000`
/// and `[8..16] bytecode_len > 0`, plus optional `[16..24] container_root_ptr`, `[24..32] container_root_len`).
pub fn apply_darwin24_compiled_bytecode(
    proc: &BsdProcess,
    arg_uptr: u64,
    bytecode_ptr: u64,
    bytecode_len: u64,
) -> BsdResult<i64> {
    if bytecode_ptr < 0x1000 || bytecode_len == 0 {
        return Ok(0);
    }
    let mut container_opt: Option<String> = None;
    let raw32_res = { proc.task.vm.lock().read_user_bytes(arg_uptr, 32) };
    if let Ok(raw32) = raw32_res {
        let cptr = u64::from_le_bytes(raw32[16..24].try_into().unwrap());
        let clen = u64::from_le_bytes(raw32[24..32].try_into().unwrap()) as usize;
        if cptr >= 0x1000 && (2..=1024).contains(&clen) {
            let cp_res = { proc.task.vm.lock().read_user_cstring(cptr, 1024) };
            if let Ok(cp) = cp_res {
                if !cp.is_empty() {
                    container_opt = Some(canonicalize_seatbelt_path(&cp));
                }
            }
        }
    }
    let (prev_exts, prev_next_h, prev_cp) = {
        let sb = proc.sandbox.lock();
        (
            sb.extensions.clone(),
            sb.next_ext_handle.max(1),
            sb.container_path.clone(),
        )
    };
    let merged_cp = container_opt
        .or(prev_cp)
        .or_else(|| resolve_container_path_for_pid(proc, proc.pid));
    let state = SandboxProcessState {
        active: true,
        permissive_daemon: true,
        profile_name: String::from("com.apple.app-sandbox"),
        container_path: merged_cp,
        default_allow: true,
        pending_initial_exec: false,
        rules: Vec::new(),
        extensions: prev_exts,
        next_ext_handle: prev_next_h,
    };
    apply_sandbox_state_to_process(proc, state);
    Ok(0)
}

/// Evaluates Darwin 24 real `#381 __mac_syscall("Sandbox", call, arg)` selectors
/// (`1, 3..7, 13, 51, 66, 67, 75..77, 80, 0x105`).
pub fn evaluate_darwin24_sandbox_selector(
    proc: &BsdProcess,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    match call {
        SANDBOX_DARWIN24_INSPECT_SMEM | SANDBOX_SYSCALL_NOTE => Ok(0),
        SANDBOX_DARWIN24_CONTAINER_PATH => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 40)
                .map_err(Errno::from_kern_return)?;
            let target_pid = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let buf_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            let buf_len = u64::from_le_bytes(raw[24..32].try_into().unwrap()) as usize;
            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            let Some(cp) = resolve_container_path_for_pid(proc, eff_pid) else {
                return Err(Errno::Enoent);
            };
            if buf_ptr == 0 && buf_len == 0 {
                return Ok(0);
            }
            if buf_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            if cp.len() + 1 > buf_len {
                return Err(Errno::Enospc);
            }
            let mut out = cp.into_bytes();
            out.push(0);
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_ptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        SANDBOX_DARWIN24_EXTENSION_ISSUE => {
            if arg_uptr < 0x1000 {
                return Ok(0);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 56)
                .map_err(Errno::from_kern_return)?;
            let cls_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let data_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            let out_buf_ptr = u64::from_le_bytes(raw[32..40].try_into().unwrap());
            if cls_ptr < 0x1000 || out_buf_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let cls = proc
                .task
                .vm
                .lock()
                .read_user_cstring(cls_ptr, 128)
                .map_err(Errno::from_kern_return)?;
            let target = if data_ptr >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .read_user_cstring(data_ptr, 1024)
                    .map_err(Errno::from_kern_return)?
            } else {
                String::new()
            };
            let tok = issue_darwin24_sandbox_extension_token(&cls, &target)?;
            if tok.len() + 1 > 2048 {
                return Err(Errno::Enospc);
            }
            let mut out = tok.into_bytes();
            out.push(0);
            proc.task
                .vm
                .lock()
                .write_user_bytes(out_buf_ptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        SANDBOX_DARWIN24_EXTENSION_CONSUME => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let tok_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let out_handle_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            if tok_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let tok = proc
                .task
                .vm
                .lock()
                .read_user_cstring(tok_ptr, 2048)
                .map_err(Errno::from_kern_return)?;
            let (cls, target) = consume_darwin24_sandbox_extension_token(&tok)?;
            let handle = {
                let mut sb = proc.sandbox.lock();
                if sb.next_ext_handle <= 0 {
                    sb.next_ext_handle = 1;
                }
                let h = sb.next_ext_handle;
                sb.next_ext_handle += 1;
                sb.extensions.push(ConsumedExtension {
                    handle: h,
                    ext_class: cls,
                    target,
                });
                let snap = sb.clone();
                global_sandbox().pid_table.lock().insert(proc.pid, snap);
                h
            };
            global_sandbox()
                .extensions_consumed
                .fetch_add(1, Ordering::Relaxed);
            if out_handle_ptr >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_handle_ptr, &handle.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_EXTENSION_RELEASE | SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST => {
            if arg_uptr < 0x1000 {
                return Ok(0);
            }
            let need = if call == SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST {
                32
            } else {
                24
            };
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, need)
                .map_err(Errno::from_kern_return)?;
            let handle = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            if handle > 0 {
                let mut sb = proc.sandbox.lock();
                sb.extensions.retain(|e| e.handle != handle);
                if sb.active || sb.container_path.is_some() || !sb.extensions.is_empty() {
                    let snap = sb.clone();
                    global_sandbox().pid_table.lock().insert(proc.pid, snap);
                }
            }
            if call == SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST {
                let out_last_ptr = u64::from_le_bytes(raw[24..32].try_into().unwrap());
                if out_last_ptr >= 0x1000 {
                    let _ = proc.task.vm.lock().write_user_bytes(out_last_ptr, &[1u8]);
                }
            }
            Ok(0)
        }
        SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 32)
                .map_err(Errno::from_kern_return)?;
            let id_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let path_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if id_ptr < 0x1000 || path_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let id = proc
                .task
                .vm
                .lock()
                .read_user_cstring(id_ptr, 256)
                .map_err(Errno::from_kern_return)?;
            let path = proc
                .task
                .vm
                .lock()
                .read_user_cstring(path_ptr, 1024)
                .map_err(Errno::from_kern_return)?;
            if !id.is_empty() && !path.is_empty() {
                global_sandbox()
                    .signing_id_containers
                    .lock()
                    .insert(id, canonicalize_seatbelt_path(&path));
            }
            Ok(0)
        }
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
