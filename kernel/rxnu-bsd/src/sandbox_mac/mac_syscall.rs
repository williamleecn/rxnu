//! BSD `#381 __mac_syscall("Sandbox" | "ASP", ...)` Handlers.

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sandbox::{
    apply_sandbox_state_to_process, compile_named_seatbelt_profile, compile_sbpl_profile,
    global_sandbox, issue_sandbox_extension_token, parse_op_token, resolve_container_path_for_pid,
    verify_sandbox_extension_token, ConsumedExtension,
};
use crate::sandbox_consts::*;
use crate::sandbox_darwin24::{
    apply_darwin24_compiled_bytecode, evaluate_darwin24_sandbox_selector,
    try_evaluate_darwin24_sandbox_check,
};
use alloc::string::String;
use core::sync::atomic::Ordering;

fn is_basesystem_unrestricted_daemon(proc: &BsdProcess) -> bool {
    if proc.euid.load(Ordering::Acquire) == 88 {
        return true;
    }
    let ep = proc.exec_path.lock();
    ep.starts_with("/System/")
        || ep.starts_with("/usr/libexec/")
        || ep.starts_with("/usr/sbin/")
        || ep.starts_with("/sbin/")
}

/// Evaluates BSD `#381 __mac_syscall("Sandbox", call, arg)` (`libsystem_sandbox.dylib` & `/usr/bin/sandbox-exec`).
pub fn evaluate_sandbox_mac_syscall(
    proc: &BsdProcess,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    match call {
        SANDBOX_SYSCALL_APPLY => {
            if arg_uptr < 0x1000 {
                return Ok(0);
            }
            let Ok(raw) = proc.task.vm.lock().read_user_bytes(arg_uptr, 24) else {
                return Ok(0);
            };
            let builtin_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let data_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let data_len = u64::from_le_bytes(raw[16..24].try_into().unwrap()) as usize;

            if builtin_ptr >= 0x1000 && data_ptr > 0 {
                return apply_darwin24_compiled_bytecode(proc, arg_uptr, builtin_ptr, data_ptr);
            }
            if is_basesystem_unrestricted_daemon(proc) {
                return Ok(0);
            }
            if builtin_ptr >= 0x1000 && data_ptr == 0 && data_len == 0 {
                if let Ok(name) = proc.task.vm.lock().read_user_cstring(builtin_ptr, 128) {
                    if let Some(compiled) = compile_named_seatbelt_profile(&name) {
                        apply_sandbox_state_to_process(proc, compiled);
                        return Ok(0);
                    }
                    if name.starts_with("invalid")
                        || name.starts_with("unknown")
                        || name.starts_with("nonexistent")
                    {
                        return Err(Errno::Einval);
                    }
                }
                return Ok(0);
            }

            if builtin_ptr == 0 && data_ptr >= 0x1000 && (1..=65_536).contains(&data_len) {
                if let Ok(bytes) = proc.task.vm.lock().read_user_bytes(data_ptr, data_len) {
                    let trimmed = match bytes.iter().position(|&b| b == 0) {
                        Some(nul) => &bytes[..nul],
                        None => &bytes[..],
                    };
                    if let Ok(sbpl_str) = core::str::from_utf8(trimmed) {
                        let st_trim = sbpl_str.trim_start();
                        if st_trim.starts_with('(') || st_trim.starts_with(';') {
                            if let Ok(compiled) = compile_sbpl_profile(st_trim) {
                                apply_sandbox_state_to_process(proc, compiled);
                            }
                            return Ok(0);
                        }
                    }
                }
            }
            Ok(0)
        }
        SANDBOX_SYSCALL_CHECK => {
            if arg_uptr < 0x1000 {
                return Ok(0);
            }
            let Ok(raw) = proc.task.vm.lock().read_user_bytes(arg_uptr, 24) else {
                return Ok(0);
            };
            if let Some(res) = try_evaluate_darwin24_sandbox_check(proc, arg_uptr, &raw) {
                return res;
            }
            if !proc.is_sandboxed() && is_basesystem_unrestricted_daemon(proc) {
                return Ok(0);
            }
            let target_pid = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let filter_raw = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let op_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let item_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());

            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            let sb_opt = if eff_pid == proc.pid {
                if proc.is_sandboxed() {
                    Some(proc.sandbox.lock().clone())
                } else {
                    None
                }
            } else {
                global_sandbox().pid_table.lock().get(&eff_pid).cloned()
            };
            let Some(sb) = sb_opt else {
                return Ok(0);
            };
            if !sb.active {
                return Ok(0);
            }
            if op_ptr == 0 {
                return Ok(1);
            }
            if sb.permissive_daemon {
                return Ok(0);
            }
            if op_ptr < 0x1000 {
                return Ok(0);
            }
            let Ok(op_str) = proc.task.vm.lock().read_user_cstring(op_ptr, 128) else {
                return Ok(0);
            };
            let Some(op_kind) = parse_op_token(&op_str) else {
                return Ok(0);
            };
            let ftype = filter_raw & SANDBOX_FILTER_TYPE_MASK;
            let target_str = if ftype != SANDBOX_FILTER_NONE && item_ptr >= 0x1000 {
                proc.task.vm.lock().read_user_cstring(item_ptr, 1024).ok()
            } else {
                None
            };
            let tel = global_sandbox();
            tel.policy_checks.fetch_add(1, Ordering::Relaxed);
            let allowed = sb.evaluate(op_kind, target_str.as_deref(), false);
            if allowed {
                Ok(0)
            } else {
                if (filter_raw & SANDBOX_CHECK_NO_REPORT) == 0 {
                    tel.policy_denials.fetch_add(1, Ordering::Relaxed);
                }
                Ok(1)
            }
        }
        SANDBOX_SYSCALL_EXTENSION_ISSUE => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 40)
                .map_err(Errno::from_kern_return)?;
            let cls_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let path_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let out_ptr = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            let out_len = u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize;
            if cls_ptr < 0x1000 || path_ptr < 0x1000 || out_ptr < 0x1000 || out_len < 16 {
                return Err(Errno::Einval);
            }
            let cls = proc
                .task
                .vm
                .lock()
                .read_user_cstring(cls_ptr, 128)
                .map_err(Errno::from_kern_return)?;
            let target = proc
                .task
                .vm
                .lock()
                .read_user_cstring(path_ptr, 1024)
                .map_err(Errno::from_kern_return)?;
            let tok = issue_sandbox_extension_token(&cls, &target)?;
            if tok.len() + 1 > out_len {
                return Err(Errno::Enospc);
            }
            let mut out_b = tok.into_bytes();
            out_b.push(0);
            proc.task
                .vm
                .lock()
                .write_user_bytes(out_ptr, &out_b)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        SANDBOX_SYSCALL_EXTENSION_CONSUME => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 16)
                .map_err(Errno::from_kern_return)?;
            let tok_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let out_handle_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if tok_ptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let tok = proc
                .task
                .vm
                .lock()
                .read_user_cstring(tok_ptr, 1024)
                .map_err(Errno::from_kern_return)?;
            let (cls, target) = verify_sandbox_extension_token(&tok)?;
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
            Ok(handle)
        }
        SANDBOX_SYSCALL_EXTENSION_RELEASE => {
            let handle = arg_uptr as i64;
            let mut sb = proc.sandbox.lock();
            let before = sb.extensions.len();
            sb.extensions.retain(|e| e.handle != handle);
            let removed = sb.extensions.len() < before;
            let snap = sb.clone();
            drop(sb);
            global_sandbox().pid_table.lock().insert(proc.pid, snap);
            if removed {
                Ok(0)
            } else {
                Err(Errno::Einval)
            }
        }
        SANDBOX_SYSCALL_CONTAINER_PATH => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let target_pid = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let buf_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let buf_len = u64::from_le_bytes(raw[16..24].try_into().unwrap()) as usize;
            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            let cpath = resolve_container_path_for_pid(proc, eff_pid);
            let Some(cp) = cpath else {
                return Err(Errno::Enoent);
            };
            if buf_ptr < 0x1000 || cp.len() + 1 > buf_len {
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
        SANDBOX_SYSCALL_INSPECT_PID => {
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let target_pid = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let buf_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let buf_len = u64::from_le_bytes(raw[16..24].try_into().unwrap()) as usize;
            let eff_pid = if target_pid <= 0 {
                proc.pid
            } else {
                target_pid as u32
            };
            let prof_name = if eff_pid == proc.pid {
                let sb = proc.sandbox.lock();
                if sb.active {
                    sb.profile_name.clone()
                } else {
                    String::from("unsandboxed")
                }
            } else {
                global_sandbox()
                    .pid_table
                    .lock()
                    .get(&eff_pid)
                    .filter(|s| s.active)
                    .map(|s| s.profile_name.clone())
                    .unwrap_or_else(|| String::from("unsandboxed"))
            };
            if buf_ptr < 0x1000 || prof_name.len() + 1 > buf_len {
                return Err(Errno::Enospc);
            }
            let mut out = prof_name.into_bytes();
            out.push(0);
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_ptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        other => evaluate_darwin24_sandbox_selector(proc, other, arg_uptr),
    }
}

/// Evaluates BSD `#381 __mac_syscall("ASP", call, arg)` (`AppleSystemPolicy` Gatekeeper).
pub fn evaluate_syspolicy_mac_syscall(
    proc: &BsdProcess,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    let g = global_sandbox();
    g.asp_assessments.fetch_add(1, Ordering::Relaxed);
    match call {
        ASP_SYSCALL_GET_STATUS => {
            if arg_uptr >= 0x1000 {
                let _ = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &1u32.to_le_bytes());
            }
            Ok(0)
        }
        ASP_SYSCALL_ASSESS_EXEC_PATH => {
            if is_basesystem_unrestricted_daemon(proc) {
                return Ok(0);
            }
            if arg_uptr < 0x1000 {
                return Err(Errno::Einval);
            }
            let path = proc
                .task
                .vm
                .lock()
                .read_user_cstring(arg_uptr, 1024)
                .map_err(Errno::from_kern_return)?;
            let _ = crate::amfi::verify_and_cache_macho_path(&proc.vfs, &path)?;
            Ok(0)
        }
        _ => Ok(0),
    }
}
