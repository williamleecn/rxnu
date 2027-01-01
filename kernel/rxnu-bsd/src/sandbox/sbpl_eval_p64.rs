#![forbid(unsafe_code)]

//! Seatbelt (`SBPL`) Rule Evaluator & Process Fork / Spawn / Exec MACF Transition Hooks.

use super::*;
use crate::errno::BsdResult;

fn op_matches_rule(query: SandboxOpKind, rule_op: SandboxOpKind) -> bool {
    if query == rule_op || rule_op == SandboxOpKind::Default {
        return true;
    }
    matches!(
        (query, rule_op),
        (
            SandboxOpKind::FileRead | SandboxOpKind::FileWrite,
            SandboxOpKind::FileAll
        ) | (
            SandboxOpKind::NetworkOutbound | SandboxOpKind::NetworkBind,
            SandboxOpKind::NetworkAll
        ) | (SandboxOpKind::NetworkAll, SandboxOpKind::NetworkOutbound)
            | (
                SandboxOpKind::ProcessFork | SandboxOpKind::ProcessExec,
                SandboxOpKind::ProcessAll
            )
    )
}

fn path_matches_subpath(canon_target: &str, base: &str) -> bool {
    if base == "/" {
        return true;
    }
    canon_target == base
        || (canon_target.starts_with(base)
            && canon_target.as_bytes().get(base.len()) == Some(&b'/'))
}

fn filter_matches(filter: &SandboxFilter, target: Option<&str>, is_loopback_ip: bool) -> bool {
    match filter {
        SandboxFilter::Any => true,
        SandboxFilter::NonLoopbackIpOnly => !is_loopback_ip,
        SandboxFilter::Literal(lit) => target.is_some_and(|t| t == lit),
        SandboxFilter::Prefix(pfx) => target.is_some_and(|t| t.starts_with(pfx.as_str())),
        SandboxFilter::Subpath(sub) => target.is_some_and(|t| path_matches_subpath(t, sub)),
        SandboxFilter::GlobalName(gn) => target.is_some_and(|t| t == gn),
    }
}

impl SandboxProcessState {
    pub fn evaluate(
        &self,
        op: SandboxOpKind,
        raw_target: Option<&str>,
        is_loopback_ip: bool,
    ) -> bool {
        if !self.active || self.permissive_daemon {
            return true;
        }
        let canon = raw_target.map(|t| {
            if op == SandboxOpKind::MachLookup {
                String::from(t)
            } else {
                canonicalize_seatbelt_path(t)
            }
        });
        self.evaluate_canonicalized(op, canon.as_deref(), is_loopback_ip)
    }

    fn evaluate_canonicalized(
        &self,
        op: SandboxOpKind,
        target_ref: Option<&str>,
        is_loopback_ip: bool,
    ) -> bool {
        if !self.active || self.permissive_daemon {
            return true;
        }
        if let Some(t) = target_ref {
            for ext in &self.extensions {
                match op {
                    SandboxOpKind::FileRead
                        if (ext.ext_class == APP_SANDBOX_READ
                            || ext.ext_class == APP_SANDBOX_READ_WRITE)
                            && path_matches_subpath(t, &ext.target) =>
                    {
                        return true;
                    }
                    SandboxOpKind::FileWrite
                        if ext.ext_class == APP_SANDBOX_READ_WRITE
                            && path_matches_subpath(t, &ext.target) =>
                    {
                        return true;
                    }
                    SandboxOpKind::MachLookup
                        if ext.ext_class == APP_SANDBOX_MACH && t == ext.target =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
        }

        let mut decision = self.default_allow;
        for rule in &self.rules {
            if op_matches_rule(op, rule.op)
                && filter_matches(&rule.filter, target_ref, is_loopback_ip)
            {
                decision = rule.allow;
            }
        }
        decision
    }
}

pub(crate) fn check_proc_op(
    proc: &BsdProcess,
    op: SandboxOpKind,
    target: Option<&str>,
    is_loopback_ip: bool,
) -> BsdResult<()> {
    if !proc.is_sandboxed() {
        return Ok(());
    }
    let tel = global_sandbox();
    tel.policy_checks.fetch_add(1, Ordering::Relaxed);
    let canon = target.and_then(|t| {
        (op != SandboxOpKind::MachLookup).then(|| canonicalize_seatbelt_path(t))
    });
    let target_ref = if op == SandboxOpKind::MachLookup {
        target
    } else {
        canon.as_deref()
    };
    let allowed = proc
        .sandbox
        .lock()
        .evaluate_canonicalized(op, target_ref, is_loopback_ip);
    if allowed {
        Ok(())
    } else {
        tel.policy_denials.fetch_add(1, Ordering::Relaxed);
        Err(Errno::Eperm)
    }
}

pub fn apply_sandbox_state_to_process(proc: &BsdProcess, mut state: SandboxProcessState) {
    let g = global_sandbox();
    if state.container_path.is_none() {
        let local_cp = { proc.sandbox.lock().container_path.clone() };
        state.container_path = local_cp.or_else(|| {
            g.pid_table
                .lock()
                .get(&proc.pid)
                .and_then(|s| s.container_path.clone())
        });
    }
    let is_act = state.active;
    *proc.sandbox.lock() = state.clone();
    proc.set_sandboxed(is_act);
    if is_act {
        g.profiles_applied.fetch_add(1, Ordering::Relaxed);
        g.pid_table.lock().insert(proc.pid, state);
    } else {
        g.pid_table.lock().remove(&proc.pid);
    }
}

pub fn check_and_inherit_on_fork(parent: &BsdProcess) -> BsdResult<Option<SandboxProcessState>> {
    if !parent.is_sandboxed() {
        return Ok(None);
    }
    check_proc_op(parent, SandboxOpKind::ProcessFork, None, false)?;
    let mut cloned = parent.sandbox.lock().clone();
    cloned.pending_initial_exec = false;
    Ok(Some(cloned))
}

pub fn check_posix_spawn_allowed(parent: &BsdProcess, exec_path: &str) -> BsdResult<()> {
    if !parent.is_sandboxed() {
        return Ok(());
    }
    check_proc_op(parent, SandboxOpKind::ProcessFork, None, false)?;
    check_proc_op(parent, SandboxOpKind::ProcessExec, Some(exec_path), false)
}

pub fn inherit_sandbox_to_child(parent: &BsdProcess, child: &BsdProcess) {
    let sid = parent.code_sig.lock().identity.clone();
    register_sandbox_pid_signing_id(child.pid, &sid);
    if parent.is_sandboxed() {
        let mut cloned = parent.sandbox.lock().clone();
        cloned.pending_initial_exec = false;
        *child.sandbox.lock() = cloned.clone();
        child.set_sandboxed(true);
        global_sandbox().pid_table.lock().insert(child.pid, cloned);
    } else {
        global_sandbox().pid_table.lock().remove(&child.pid);
    }
}

pub fn check_and_transition_on_exec(proc: &BsdProcess, exec_path: &str) -> BsdResult<()> {
    if !proc.is_sandboxed() {
        return Ok(());
    }
    let tel = global_sandbox();
    tel.policy_checks.fetch_add(1, Ordering::Relaxed);
    let canon_exec = canonicalize_seatbelt_path(exec_path);
    let mut sb = proc.sandbox.lock();
    if sb.pending_initial_exec {
        sb.pending_initial_exec = false;
        let snapshot = sb.clone();
        drop(sb);
        tel.pid_table.lock().insert(proc.pid, snapshot);
        return Ok(());
    }
    let ok = sb.evaluate_canonicalized(SandboxOpKind::ProcessExec, Some(&canon_exec), false);
    drop(sb);
    if ok {
        Ok(())
    } else {
        tel.policy_denials.fetch_add(1, Ordering::Relaxed);
        Err(Errno::Eperm)
    }
}
