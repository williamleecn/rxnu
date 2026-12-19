#![forbid(unsafe_code)]

//! Seatbelt Profile Language (`SBPL`) S-Expression Compiler, Rule Evaluator & Fork/Exec MACF Hooks.

#[path = "sbpl_eval_p64.rs"]
mod sbpl_eval_p64;
pub(crate) use self::sbpl_eval_p64::check_proc_op;
pub use self::sbpl_eval_p64::{
    apply_sandbox_state_to_process, check_and_inherit_on_fork, check_and_transition_on_exec,
    check_posix_spawn_allowed, inherit_sandbox_to_child,
};

use super::*;

fn split_top_level_sexprs(src: &str) -> Result<Vec<&str>, Errno> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b';' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] != b'(' {
            return Err(Errno::Einval);
        }
        let start = i;
        let mut depth = 0i32;
        let mut in_str = false;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_str = !in_str;
            } else if !in_str {
                if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
            }
            i += 1;
        }
        if depth != 0 {
            return Err(Errno::Einval);
        }
        out.push(&src[start..i]);
    }
    Ok(out)
}

pub(crate) fn parse_op_token(tok: &str) -> Option<SandboxOpKind> {
    match tok {
        "default" => Some(SandboxOpKind::Default),
        "file*" => Some(SandboxOpKind::FileAll),
        "file-read*" | "file-read-data" | "file-read-metadata" => Some(SandboxOpKind::FileRead),
        "file-write*" | "file-write-data" | "file-write-create" | "file-write-unlink" => {
            Some(SandboxOpKind::FileWrite)
        }
        "network*" => Some(SandboxOpKind::NetworkAll),
        "network-outbound" | "network-inbound" => Some(SandboxOpKind::NetworkOutbound),
        "network-bind" => Some(SandboxOpKind::NetworkBind),
        "process*" => Some(SandboxOpKind::ProcessAll),
        "process-fork" => Some(SandboxOpKind::ProcessFork),
        "process-exec" | "process-exec*" => Some(SandboxOpKind::ProcessExec),
        "mach*" | "mach-lookup" => Some(SandboxOpKind::MachLookup),
        "sysctl-write" => Some(SandboxOpKind::SysctlWrite),
        _ => None,
    }
}

fn extract_quoted_string(expr: &str) -> Option<&str> {
    let first = expr.find('"')?;
    let rest = &expr[first + 1..];
    let second = rest.find('"')?;
    Some(&rest[..second])
}

/// Compiles an Apple Seatbelt Profile Language (`SBPL`, `(version 1) ...`) S-expression policy!
pub fn compile_sbpl_profile(sbpl: &str) -> Result<SandboxProcessState, Errno> {
    let forms = split_top_level_sexprs(sbpl)?;
    if forms.is_empty() {
        return Err(Errno::Einval);
    }
    let mut st = SandboxProcessState {
        active: true,
        permissive_daemon: false,
        profile_name: String::from("sbpl-custom"),
        container_path: None,
        default_allow: true,
        pending_initial_exec: true,
        rules: Vec::new(),
        extensions: Vec::new(),
        next_ext_handle: 1,
    };
    let mut saw_version = false;

    for form in forms {
        let inner = form[1..form.len() - 1].trim();
        if inner.starts_with("version") {
            let ver = inner["version".len()..].trim();
            if ver != "1" && ver != "2" && ver != "3" {
                return Err(Errno::Einval);
            }
            saw_version = true;
            continue;
        }
        if inner.starts_with("container") {
            if let Some(cp) = extract_quoted_string(inner) {
                st.container_path = Some(canonicalize_seatbelt_path(cp));
            }
            continue;
        }
        if inner.starts_with("import") || inner.starts_with("debug") {
            continue;
        }
        let head_tok = inner
            .split(|c: char| c.is_whitespace() || c == '(')
            .next()
            .unwrap_or("");
        if matches!(
            head_tok,
            "define"
                | "with-filter"
                | "let"
                | "let*"
                | "if"
                | "when"
                | "unless"
                | "cond"
                | "begin"
                | "set!"
                | "require-all"
                | "require-any"
                | "require-not"
                | "require-entitlement"
        ) {
            st.permissive_daemon = true;
            st.default_allow = true;
            continue;
        }
        let (allow, rest) = if let Some(r) = inner.strip_prefix("allow") {
            (true, r.trim())
        } else if let Some(r) = inner.strip_prefix("deny") {
            (false, r.trim())
        } else {
            return Err(Errno::Einval);
        };

        let first_paren = rest.find('(');
        let op_part = match first_paren {
            Some(idx) => rest[..idx].trim(),
            None => rest,
        };
        let mut ops = Vec::new();
        for tok in op_part.split_whitespace() {
            if let Some(op) = parse_op_token(tok) {
                ops.push(op);
            }
        }
        if ops.is_empty() {
            continue;
        }

        if let Some(p_idx) = first_paren {
            let sub_forms = split_top_level_sexprs(&rest[p_idx..])?;
            for sf in sub_forms {
                let sf_in = sf[1..sf.len() - 1].trim();
                let filter = if sf_in.starts_with("subpath") {
                    if let Some(p) = extract_quoted_string(sf_in) {
                        SandboxFilter::Subpath(canonicalize_seatbelt_path(p))
                    } else {
                        st.permissive_daemon = true;
                        SandboxFilter::Any
                    }
                } else if sf_in.starts_with("literal") {
                    if let Some(p) = extract_quoted_string(sf_in) {
                        SandboxFilter::Literal(canonicalize_seatbelt_path(p))
                    } else {
                        st.permissive_daemon = true;
                        SandboxFilter::Any
                    }
                } else if sf_in.starts_with("prefix") {
                    if let Some(p) = extract_quoted_string(sf_in) {
                        SandboxFilter::Prefix(canonicalize_seatbelt_path(p))
                    } else {
                        st.permissive_daemon = true;
                        SandboxFilter::Any
                    }
                } else if sf_in.starts_with("global-name") || sf_in.starts_with("local-name") {
                    if let Some(g) = extract_quoted_string(sf_in) {
                        SandboxFilter::GlobalName(String::from(g))
                    } else {
                        st.permissive_daemon = true;
                        SandboxFilter::Any
                    }
                } else {
                    if sf_in.starts_with("with-filter") || sf_in.starts_with("require-") {
                        st.permissive_daemon = true;
                    }
                    SandboxFilter::Any
                };
                for &op in &ops {
                    st.rules.push(SandboxRule {
                        allow,
                        op,
                        filter: filter.clone(),
                    });
                }
            }
        } else {
            for &op in &ops {
                if op == SandboxOpKind::Default {
                    st.default_allow = allow;
                } else {
                    st.rules.push(SandboxRule {
                        allow,
                        op,
                        filter: SandboxFilter::Any,
                    });
                }
            }
        }
    }

    if !saw_version {
        return Err(Errno::Einval);
    }
    if st.permissive_daemon {
        st.default_allow = true;
    }
    if !st.default_allow {
        for sys_ro in [
            "/usr/lib",
            "/System/Library",
            "/Library",
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/dev",
        ] {
            st.rules.insert(
                0,
                SandboxRule {
                    allow: true,
                    op: SandboxOpKind::FileRead,
                    filter: SandboxFilter::Subpath(String::from(sys_ro)),
                },
            );
        }
        add_safe_console_write_exceptions(&mut st.rules);
    }
    Ok(st)
}
