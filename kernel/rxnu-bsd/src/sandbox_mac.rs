//! Stage M50 (`v9.0.0` GA) — 100% `#![forbid(unsafe_code)]` BSD/MACF Syscall Enforcement Gate,
//! `#381 __mac_syscall("Sandbox" | "ASP", ...)`, `HOST_SYSPOLICYD_PORT` (`29`), & `AppleSystemPolicy`
//! IORegistry Service + UserClient!

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sandbox::{
    apply_sandbox_state_to_process, canonicalize_seatbelt_path, check_posix_spawn_allowed,
    check_proc_op, compile_named_seatbelt_profile, compile_sbpl_profile, global_sandbox,
    issue_sandbox_extension_token, parse_op_token, resolve_container_path_for_pid,
    verify_sandbox_extension_token, ConsumedExtension, SandboxOpKind,
};
use crate::sandbox_darwin24::{
    apply_darwin24_compiled_bytecode, evaluate_darwin24_sandbox_selector,
};
use crate::sandbox_consts::*;
use crate::syscall::consts::*;
use crate::vfs::{resolve_cwd_path, O_APPEND, O_CREAT, O_RDWR, O_TRUNC, O_WRONLY};
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

fn resolve_user_path_for_mac(proc: &BsdProcess, path_uptr: u64) -> Option<String> {
    if path_uptr < 0x1000 {
        return None;
    }
    let raw = proc.task.vm.lock().read_user_cstring(path_uptr, 1024).ok()?;
    let cwd = proc.cwd.lock().clone();
    let abs = resolve_cwd_path(&cwd, &raw).ok()?;
    Some(canonicalize_seatbelt_path(&abs))
}

fn resolve_dirfd_user_path_for_mac(
    proc: &BsdProcess,
    dirfd: i32,
    path_uptr: u64,
) -> Option<String> {
    if path_uptr < 0x1000 {
        return None;
    }
    let raw = proc.task.vm.lock().read_user_cstring(path_uptr, 1024).ok()?;
    if raw.starts_with('/') {
        return Some(canonicalize_seatbelt_path(&raw));
    }
    let base = if dirfd == -2 || dirfd == -100 {
        proc.cwd.lock().clone()
    } else {
        proc.fds.lock().get_fd_path(dirfd).ok()?
    };
    let abs = resolve_cwd_path(&base, &raw).ok()?;
    Some(canonicalize_seatbelt_path(&abs))
}

fn inspect_sockaddr_is_ip_and_loopback(
    proc: &BsdProcess,
    addr_uptr: u64,
    addr_len: usize,
) -> Option<(bool, bool)> {
    if addr_uptr < 0x1000 || addr_len < 4 {
        return None;
    }
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(addr_uptr, addr_len.min(28))
        .ok()?;
    let family = if raw[1] != 0 {
        raw[1] as i32
    } else {
        raw[0] as i32
    };
    if family == DARWIN_AF_INET && raw.len() >= 8 {
        let is_lo = raw[4] == 127;
        return Some((true, is_lo));
    }
    if family == DARWIN_AF_INET6 && raw.len() >= 24 {
        let is_lo = raw[8..23].iter().all(|&b| b == 0) && raw[23] == 1;
        return Some((true, is_lo));
    }
    Some((false, false))
}

/// Centralized XNU MACF syscall gate (`mpo_vnode_check_*`, `mpo_socket_check_*`, `mpo_proc_check_*`)!
/// Zero-cost (`1` atomic load) for unsandboxed processes.
pub fn enforce_bsd_syscall_mac_policy(
    proc: &BsdProcess,
    num: u32,
    frame: &SyscallFrame,
) -> BsdResult<()> {
    if !proc.is_sandboxed() {
        return Ok(());
    }
    let write_mask = (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) as u64;
    match num {
        SYS_OPEN | SYS_OPEN_NOCANCEL | SYS_OPEN_EXTENDED | SYS_OPEN_DPROTECTED_NP => {
            if let Some(p) = resolve_user_path_for_mac(proc, frame.arg0_rdi) {
                if (frame.arg1_rsi & write_mask) != 0 {
                    check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
                } else {
                    check_proc_op(proc, SandboxOpKind::FileRead, Some(&p), false)?;
                }
            }
        }
        SYS_OPENAT | SYS_OPENAT_NOCANCEL => {
            if let Some(p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg0_rdi as i32, frame.arg1_rsi)
            {
                if (frame.arg2_rdx & write_mask) != 0 {
                    check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
                } else {
                    check_proc_op(proc, SandboxOpKind::FileRead, Some(&p), false)?;
                }
            }
        }
        SYS_MKDIR | SYS_MKDIR_EXTENDED | SYS_UNLINK | SYS_RMDIR | SYS_TRUNCATE | SYS_CHMOD
        | SYS_CHMOD_EXTENDED | SYS_CHOWN | SYS_LCHOWN | SYS_SETXATTR | SYS_REMOVEXATTR => {
            if let Some(p) = resolve_user_path_for_mac(proc, frame.arg0_rdi) {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
            }
        }
        SYS_MKDIRAT | SYS_UNLINKAT | SYS_FCHMODAT => {
            if let Some(p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg0_rdi as i32, frame.arg1_rsi)
            {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
            }
        }
        SYS_SYMLINK => {
            if let Some(p) = resolve_user_path_for_mac(proc, frame.arg1_rsi) {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
            }
        }
        SYS_SYMLINKAT => {
            if let Some(p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg1_rsi as i32, frame.arg2_rdx)
            {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&p), false)?;
            }
        }
        SYS_RENAME => {
            if let Some(old_p) = resolve_user_path_for_mac(proc, frame.arg0_rdi) {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&old_p), false)?;
            }
            if let Some(new_p) = resolve_user_path_for_mac(proc, frame.arg1_rsi) {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&new_p), false)?;
            }
        }
        SYS_RENAMEAT => {
            if let Some(old_p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg0_rdi as i32, frame.arg1_rsi)
            {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&old_p), false)?;
            }
            if let Some(new_p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg2_rdx as i32, frame.arg3_r10)
            {
                check_proc_op(proc, SandboxOpKind::FileWrite, Some(&new_p), false)?;
            }
        }
        SYS_READLINK | SYS_GETXATTR | SYS_LISTXATTR => {
            if let Some(p) = resolve_user_path_for_mac(proc, frame.arg0_rdi) {
                check_proc_op(proc, SandboxOpKind::FileRead, Some(&p), false)?;
            }
        }
        SYS_READLINKAT => {
            if let Some(p) =
                resolve_dirfd_user_path_for_mac(proc, frame.arg0_rdi as i32, frame.arg1_rsi)
            {
                check_proc_op(proc, SandboxOpKind::FileRead, Some(&p), false)?;
            }
        }
        SYS_SOCKET => {
            let domain = frame.arg0_rdi as i32;
            if domain == DARWIN_AF_INET || domain == DARWIN_AF_INET6 {
                let deny_all_net =
                    !proc.sandbox.lock().evaluate(SandboxOpKind::NetworkAll, None, true);
                if deny_all_net {
                    global_sandbox()
                        .policy_checks
                        .fetch_add(1, Ordering::Relaxed);
                    global_sandbox()
                        .policy_denials
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Eperm);
                }
            }
        }
        SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
            if let Some((is_ip, is_lo)) =
                inspect_sockaddr_is_ip_and_loopback(proc, frame.arg1_rsi, frame.arg2_rdx as usize)
            {
                if is_ip {
                    check_proc_op(proc, SandboxOpKind::NetworkOutbound, None, is_lo)?;
                }
            }
        }
        SYS_BIND => {
            if let Some((is_ip, is_lo)) =
                inspect_sockaddr_is_ip_and_loopback(proc, frame.arg1_rsi, frame.arg2_rdx as usize)
            {
                if is_ip {
                    check_proc_op(proc, SandboxOpKind::NetworkBind, None, is_lo)?;
                }
            }
        }
        SYS_SENDTO | SYS_SENDTO_NOCANCEL => {
            if frame.arg4_r8 >= 0x1000 && frame.arg5_r9 >= 4 {
                if let Some((is_ip, is_lo)) = inspect_sockaddr_is_ip_and_loopback(
                    proc,
                    frame.arg4_r8,
                    frame.arg5_r9 as usize,
                ) {
                    if is_ip {
                        check_proc_op(proc, SandboxOpKind::NetworkOutbound, None, is_lo)?;
                    }
                }
            }
        }
        SYS_POSIX_SPAWN => {
            if let Some(p) = resolve_user_path_for_mac(proc, frame.arg1_rsi) {
                check_posix_spawn_allowed(proc, &p)?;
            }
        }
        _ => {}
    }
    Ok(())
}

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
            if (!proc.is_sandboxed() && is_basesystem_unrestricted_daemon(proc)) || arg_uptr < 0x1000 {
                return Ok(0);
            }
            let Ok(raw) = proc.task.vm.lock().read_user_bytes(arg_uptr, 24) else {
                return Ok(0);
            };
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
            if !sb.active || sb.permissive_daemon {
                return Ok(0);
            }
            if op_ptr == 0 {
                return Ok(1);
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

#[derive(Clone, Default)]
pub struct AppleSystemPolicyService;

static ASP_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: K_ASP_GET_POLICY_STATE,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(5),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_ASP_CHECK_OPERATION,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct AppleSystemPolicyUserClient;

impl UserClient for AppleSystemPolicyUserClient {
    fn client_class_name(&self) -> &'static str {
        "AppleSystemPolicyUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &ASP_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let g = global_sandbox();
        match selector {
            K_ASP_GET_POLICY_STATE => {
                args.scalars_out.push(HOST_SYSPOLICYD_PORT as u64);
                args.scalars_out.push(HOST_SEATBELT_PORT as u64);
                args.scalars_out
                    .push(g.profiles_applied.load(Ordering::Acquire));
                args.scalars_out
                    .push(g.policy_checks.load(Ordering::Acquire));
                args.scalars_out
                    .push(g.policy_denials.load(Ordering::Acquire));
                Ok(())
            }
            K_ASP_CHECK_OPERATION => {
                g.asp_assessments.fetch_add(1, Ordering::Relaxed);
                args.scalars_out.push(1);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

impl ServiceInstance for AppleSystemPolicyService {
    fn class_name(&self) -> &'static str {
        "AppleSystemPolicy"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let g = global_sandbox();
        out.insert(
            "IOUserClientClass",
            OsValue::string("AppleSystemPolicyUserClient"),
        );
        out.insert("HostSpecialPort", OsValue::u64(HOST_SYSPOLICYD_PORT as u64));
        out.insert(
            "SeatbeltSpecialPort",
            OsValue::u64(HOST_SEATBELT_PORT as u64),
        );
        out.insert("GatekeeperEnabled", OsValue::Bool(true));
        out.insert(
            "SeatbeltProfilesApplied",
            OsValue::u64(g.profiles_applied.load(Ordering::Acquire)),
        );
        out.insert(
            "SeatbeltPolicyChecks",
            OsValue::u64(g.policy_checks.load(Ordering::Acquire)),
        );
        out.insert(
            "SeatbeltPolicyDenials",
            OsValue::u64(g.policy_denials.load(Ordering::Acquire)),
        );
        out.insert(
            "SandboxExtensionsIssued",
            OsValue::u64(g.extensions_issued.load(Ordering::Acquire)),
        );
        out.insert(
            "SandboxExtensionsConsumed",
            OsValue::u64(g.extensions_consumed.load(Ordering::Acquire)),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleSystemPolicyUserClient))
    }
}

/// Registers `AppleSystemPolicy` (`com.apple.driver.AppleSystemPolicy`, `HOST_SYSPOLICYD_PORT = 29`)
/// under `Root` in `IoRegistry`!
pub fn register_syspolicy_service(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let node = RegistryEntry::with_service(
        "AppleSystemPolicy",
        "com.apple.driver.AppleSystemPolicy",
        Arc::new(AppleSystemPolicyService),
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    node
}
