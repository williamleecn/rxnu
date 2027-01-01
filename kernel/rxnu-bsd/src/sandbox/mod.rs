#![forbid(unsafe_code)]

//! Stage M50 (`v9.0.0` GA) & Wave 12 (`v47.0.0` GA) — 100% `#![forbid(unsafe_code)]` Darwin
//! Seatbelt `Sandbox` Mandatory Access Control (`MACF`) Policy Compiler & Evaluator, Firmlink-Aware
//! Path Canonicalization, Signing-ID Container Registry, and HMAC-Authenticated Sandbox Extensions.

mod helpers_p69;
#[allow(unused_imports)]
use crate::errno::Errno;
#[allow(unused_imports)]
use self::helpers_p69::add_safe_console_write_exceptions;
mod sbpl_eval;
mod sharded_tables;

pub use self::helpers_p69::{
    canonicalize_seatbelt_path, compile_named_seatbelt_profile,
    consume_darwin24_sandbox_extension_token, issue_darwin24_sandbox_extension_token,
    issue_sandbox_extension_token, verify_sandbox_extension_token,
};
pub use self::sbpl_eval::{
    apply_sandbox_state_to_process, check_and_inherit_on_fork, check_and_transition_on_exec,
    check_posix_spawn_allowed, compile_sbpl_profile, inherit_sandbox_to_child,
};
pub(crate) use self::sbpl_eval::{check_proc_op, parse_op_token};
pub use self::sharded_tables::{sandbox_pid_shard_align_bytes, SANDBOX_PID_SHARDS};
use self::sharded_tables::{ShardedPidMap, TrackedRwMap, TrackedRwSet};
pub use crate::sandbox_consts::*;
pub use crate::sandbox_darwin24::*;
pub use crate::sandbox_mac::*;

use crate::proc::BsdProcess;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxOpKind {
    Default,
    FileAll,
    FileRead,
    FileWrite,
    NetworkAll,
    NetworkOutbound,
    NetworkBind,
    ProcessAll,
    ProcessFork,
    ProcessExec,
    MachLookup,
    SysctlWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxFilter {
    Any,
    Subpath(String),
    Literal(String),
    Prefix(String),
    GlobalName(String),
    NonLoopbackIpOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRule {
    pub allow: bool,
    pub op: SandboxOpKind,
    pub filter: SandboxFilter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedExtension {
    pub handle: i64,
    pub ext_class: String,
    pub target: String,
}

#[derive(Debug, Clone, Default)]
pub struct SandboxProcessState {
    pub active: bool,
    pub permissive_daemon: bool,
    pub profile_name: String,
    pub container_path: Option<String>,
    pub default_allow: bool,
    pub pending_initial_exec: bool,
    pub rules: Vec<SandboxRule>,
    pub extensions: Vec<ConsumedExtension>,
    pub next_ext_handle: i64,
}

pub(crate) struct GlobalSandboxTelemetry {
    pub(crate) profiles_applied: AtomicU64,
    pub(crate) policy_checks: AtomicU64,
    pub(crate) policy_denials: AtomicU64,
    pub(crate) extensions_issued: AtomicU64,
    pub(crate) extensions_consumed: AtomicU64,
    pub(crate) asp_assessments: AtomicU64,
    pub(crate) pid_table: ShardedPidMap<SandboxProcessState>,
    pub(crate) pid_signing_ids: ShardedPidMap<String>,
    pub(crate) signing_id_containers: TrackedRwMap<String, String>,
    pub(crate) protected_app_containers: TrackedRwSet<String>,
}

static HAS_GLOBAL_SANDBOX: AtomicBool = AtomicBool::new(false);
static SANDBOX_ACTIVE_PID_ENTRIES: AtomicUsize = AtomicUsize::new(0);
static SANDBOX_ACTIVE_SIGNING_IDS: AtomicUsize = AtomicUsize::new(0);
static SANDBOX_ACTIVE_SIGNING_CONTAINERS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_SANDBOX: IrqRwLock<Option<Arc<GlobalSandboxTelemetry>>> = IrqRwLock::new(None);

pub(crate) fn global_sandbox() -> Arc<GlobalSandboxTelemetry> {
    if HAS_GLOBAL_SANDBOX.load(Ordering::Acquire) {
        if let Some(existing) = GLOBAL_SANDBOX.read().as_ref() {
            return Arc::clone(existing);
        }
    }
    let mut g = GLOBAL_SANDBOX.write();
    if let Some(existing) = g.as_ref() {
        return Arc::clone(existing);
    }
    let created = Arc::new(GlobalSandboxTelemetry {
        profiles_applied: AtomicU64::new(0),
        policy_checks: AtomicU64::new(0),
        policy_denials: AtomicU64::new(0),
        extensions_issued: AtomicU64::new(0),
        extensions_consumed: AtomicU64::new(0),
        asp_assessments: AtomicU64::new(0),
        pid_table: ShardedPidMap::new(&SANDBOX_ACTIVE_PID_ENTRIES),
        pid_signing_ids: ShardedPidMap::new(&SANDBOX_ACTIVE_SIGNING_IDS),
        signing_id_containers: TrackedRwMap::new(&SANDBOX_ACTIVE_SIGNING_CONTAINERS),
        protected_app_containers: TrackedRwSet::new(),
    });
    *g = Some(Arc::clone(&created));
    HAS_GLOBAL_SANDBOX.store(true, Ordering::Release);
    created
}

pub fn clear_sandbox_pid_entry(pid: u32) {
    if !HAS_GLOBAL_SANDBOX.load(Ordering::Acquire)
        || (SANDBOX_ACTIVE_PID_ENTRIES.load(Ordering::Acquire) == 0
            && SANDBOX_ACTIVE_SIGNING_IDS.load(Ordering::Acquire) == 0)
    {
        return;
    }
    let existing_opt = { GLOBAL_SANDBOX.read().as_ref().cloned() };
    if let Some(existing) = existing_opt {
        existing.pid_table.remove(pid);
        existing.pid_signing_ids.remove(pid);
    }
}

pub fn register_sandbox_pid_signing_id(pid: u32, signing_id: &str) {
    let g = global_sandbox();
    if signing_id.is_empty() {
        g.pid_signing_ids.remove(pid);
    } else {
        g.pid_signing_ids.insert(pid, String::from(signing_id));
    }
}

pub fn resolve_container_path_for_pid(proc: &BsdProcess, eff_pid: u32) -> Option<String> {
    if eff_pid == proc.pid {
        let local_cp = { proc.sandbox.lock().container_path.clone() };
        if local_cp.is_some() {
            return local_cp;
        }
    }
    let has_pid_tbl = SANDBOX_ACTIVE_PID_ENTRIES.load(Ordering::Acquire) > 0;
    let has_sid_tbl = SANDBOX_ACTIVE_SIGNING_IDS.load(Ordering::Acquire) > 0;
    let has_sc_tbl = SANDBOX_ACTIVE_SIGNING_CONTAINERS.load(Ordering::Acquire) > 0;
    if !has_pid_tbl && !has_sc_tbl {
        return None;
    }
    let g = global_sandbox();
    if has_pid_tbl {
        let tbl_cp = g.pid_table.get_cloned(eff_pid).and_then(|s| s.container_path);
        if tbl_cp.is_some() {
            return tbl_cp;
        }
    }
    if !has_sc_tbl {
        return None;
    }
    let sid = if eff_pid == proc.pid {
        let local_id = proc.code_sig.lock().identity.clone();
        if !local_id.is_empty() {
            Some(local_id)
        } else if has_sid_tbl {
            g.pid_signing_ids.get_cloned(eff_pid)
        } else {
            None
        }
    } else if has_sid_tbl {
        g.pid_signing_ids.get_cloned(eff_pid)
    } else {
        None
    };
    let sid = sid.filter(|s| !s.is_empty())?;
    g.signing_id_containers.get_cloned(&sid)
}

pub fn sandbox_telemetry_summary() -> String {
    let g = global_sandbox();
    format!(
        "profiles={} checks={} denials={} ext_issued={} ext_consumed={} syspolicyd_port={}",
        g.profiles_applied.load(Ordering::Acquire),
        g.policy_checks.load(Ordering::Acquire),
        g.policy_denials.load(Ordering::Acquire),
        g.extensions_issued.load(Ordering::Acquire),
        g.extensions_consumed.load(Ordering::Acquire),
        HOST_SYSPOLICYD_PORT
    )
}
