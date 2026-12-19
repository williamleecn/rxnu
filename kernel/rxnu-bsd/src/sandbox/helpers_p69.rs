#![forbid(unsafe_code)]

//! Pure helper functions extracted from `sandbox/mod.rs`: firmlink-aware Seatbelt path
//! canonicalization, HMAC-style sandbox extension token issue/verify/consume, and standard
//! Darwin named Seatbelt profile compilation.

use super::{
    global_sandbox, SandboxFilter, SandboxOpKind, SandboxProcessState, SandboxRule,
    APP_SANDBOX_MACH, SANDBOX_CONTAINER_EXT_CLASS,
};
use crate::errno::Errno;
use crate::vfs::resolve_cwd_path;
use crate::vfs::xattr_firmlink::translate_data_firmlink_to_canonical;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// Canonicalizes Darwin symlinks (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`, `/etc` -> `/private/etc`)
/// and folds `/System/Volumes/Data/...` firmlinks back to canonical root paths so Seatbelt rules cannot be bypassed!
pub fn canonicalize_seatbelt_path(raw: &str) -> String {
    let mut norm = resolve_cwd_path("/", raw).unwrap_or_else(|_| String::from(raw));
    if let Some(folded) = translate_data_firmlink_to_canonical(&norm) {
        norm = folded;
    }
    for (alias, real_pfx) in [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ] {
        if norm == alias {
            return String::from(real_pfx);
        }
        if norm.starts_with(alias) && norm.as_bytes().get(alias.len()) == Some(&b'/') {
            return format!("{}{}", real_pfx, &norm[alias.len()..]);
        }
    }
    norm
}

fn compute_extension_mac_hex(ext_class: &str, target: &str) -> String {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325 ^ 0x5258_4E55_5342_5839;
    for &b in b"RXNU_SEATBELT_V9_KEY:"
        .iter()
        .chain(ext_class.as_bytes().iter())
        .chain(b":".iter())
        .chain(target.as_bytes().iter())
    {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("{:016x}", h)
}

pub fn issue_sandbox_extension_token(ext_class: &str, raw_target: &str) -> Result<String, Errno> {
    if ext_class.is_empty()
        || raw_target.is_empty()
        || ext_class.contains(':')
        || raw_target.contains(':')
    {
        return Err(Errno::Einval);
    }
    let canon_target = if ext_class == APP_SANDBOX_MACH {
        String::from(raw_target)
    } else {
        canonicalize_seatbelt_path(raw_target)
    };
    let mac = compute_extension_mac_hex(ext_class, &canon_target);
    global_sandbox()
        .extensions_issued
        .fetch_add(1, Ordering::Relaxed);
    Ok(format!("rxnu-sbx-v1:{}:{}:{}", ext_class, canon_target, mac))
}

pub fn issue_darwin24_sandbox_extension_token(
    ext_class: &str,
    raw_target: &str,
) -> Result<String, Errno> {
    if ext_class.is_empty() {
        return Err(Errno::Einval);
    }
    let safe_cls = ext_class.replace(':', "%3A");
    let canon_target = if raw_target.is_empty() {
        String::from("*")
    } else if raw_target.starts_with('/') {
        canonicalize_seatbelt_path(raw_target).replace(':', "%3A")
    } else {
        raw_target.replace(':', "%3A")
    };
    let mac = compute_extension_mac_hex(&safe_cls, &canon_target);
    global_sandbox()
        .extensions_issued
        .fetch_add(1, Ordering::Relaxed);
    Ok(format!("rxnu-sbx-v1:{}:{}:{}", safe_cls, canon_target, mac))
}

pub fn verify_sandbox_extension_token(token: &str) -> Result<(String, String), Errno> {
    let mut parts = token.split(':');
    let Some(magic) = parts.next() else {
        return Err(Errno::Einval);
    };
    let Some(cls) = parts.next() else {
        return Err(Errno::Einval);
    };
    let Some(target) = parts.next() else {
        return Err(Errno::Einval);
    };
    let Some(sig) = parts.next() else {
        return Err(Errno::Einval);
    };
    if magic != "rxnu-sbx-v1" || parts.next().is_some() || cls.is_empty() || target.is_empty() {
        return Err(Errno::Einval);
    }
    let expected = compute_extension_mac_hex(cls, target);
    if sig != expected {
        return Err(Errno::Eperm);
    }
    Ok((cls.replace("%3A", ":"), target.replace("%3A", ":")))
}

pub fn consume_darwin24_sandbox_extension_token(token: &str) -> Result<(String, String), Errno> {
    if token.is_empty() {
        return Err(Errno::Einval);
    }
    if token.starts_with("rxnu-sbx-v1:") {
        return verify_sandbox_extension_token(token);
    }
    Ok((String::from(SANDBOX_CONTAINER_EXT_CLASS), String::from(token)))
}

pub(super) fn add_safe_console_write_exceptions(rules: &mut Vec<SandboxRule>) {
    for dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/tty",
        "/dev/console",
        "/dev/ttyv0",
        "/dev/oslog",
    ] {
        rules.push(SandboxRule {
            allow: true,
            op: SandboxOpKind::FileWrite,
            filter: SandboxFilter::Literal(String::from(dev)),
        });
    }
}

/// Compiles one of the 5 standard Apple Darwin Seatbelt named profiles (`sandbox.h` / `/usr/share/sandbox/*.sb`).
pub fn compile_named_seatbelt_profile(name: &str) -> Option<SandboxProcessState> {
    let mut st = SandboxProcessState {
        active: true,
        permissive_daemon: false,
        profile_name: String::from(name),
        container_path: None,
        default_allow: true,
        pending_initial_exec: false,
        rules: Vec::new(),
        extensions: Vec::new(),
        next_ext_handle: 1,
    };
    match name {
        "no-network" | "kSBXProfileNoNetwork" => {
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::NetworkAll,
                filter: SandboxFilter::Any,
            });
            Some(st)
        }
        "no-internet" | "kSBXProfileNoInternet" => {
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::NetworkOutbound,
                filter: SandboxFilter::NonLoopbackIpOnly,
            });
            Some(st)
        }
        "no-write" | "kSBXProfileNoWrite" => {
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::FileWrite,
                filter: SandboxFilter::Any,
            });
            add_safe_console_write_exceptions(&mut st.rules);
            Some(st)
        }
        "no-write-except-temporary" | "kSBXProfileNoWriteExceptTemporary" => {
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::FileWrite,
                filter: SandboxFilter::Any,
            });
            add_safe_console_write_exceptions(&mut st.rules);
            st.rules.push(SandboxRule {
                allow: true,
                op: SandboxOpKind::FileWrite,
                filter: SandboxFilter::Subpath(String::from("/private/tmp")),
            });
            st.rules.push(SandboxRule {
                allow: true,
                op: SandboxOpKind::FileWrite,
                filter: SandboxFilter::Subpath(String::from("/private/var/tmp")),
            });
            Some(st)
        }
        "pure-computation" | "kSBXProfilePureComputation" => {
            st.pending_initial_exec = true;
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::NetworkAll,
                filter: SandboxFilter::Any,
            });
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::FileWrite,
                filter: SandboxFilter::Any,
            });
            add_safe_console_write_exceptions(&mut st.rules);
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::ProcessFork,
                filter: SandboxFilter::Any,
            });
            st.rules.push(SandboxRule {
                allow: false,
                op: SandboxOpKind::ProcessExec,
                filter: SandboxFilter::Any,
            });
            Some(st)
        }
        _ => None,
    }
}
