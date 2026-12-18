//! Stage M50 (`v9.0.0` GA) — 100% `#![forbid(unsafe_code)]` BSD/MACF Syscall Enforcement Gate,
//! `#381 __mac_syscall("Sandbox" | "ASP", ...)`, `HOST_SYSPOLICYD_PORT` (`29`), & `AppleSystemPolicy`
//! IORegistry Service + UserClient!

mod mac_syscall;
pub use mac_syscall::{evaluate_sandbox_mac_syscall, evaluate_syspolicy_mac_syscall};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sandbox::{
    canonicalize_seatbelt_path, check_posix_spawn_allowed, check_proc_op, global_sandbox,
    SandboxOpKind,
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
