#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-launchd` — Stage M29 (`v4.3.0`) 100% `#![forbid(unsafe_code)]` PID 1 XPC Service Bus
//! & `LaunchDaemons/*.plist` Supervisor Engine (`RxLaunchdSupervisor`).

extern crate alloc;

pub mod consts;
pub mod domain_bootstrap_spec;
pub mod job_plist_schema;
pub mod launch_events_stream_spec;
pub mod xpc_pipe_mach_service_router;
pub mod jetsam_spawn_policy_spec;
pub mod socket_machservice_activation_spec;
pub mod launch_constraints_lwcr_eval_spec;
pub mod xpc_domain_endpoint_acl_spec;
pub mod vproc_pressured_exit_throttle_spec;
pub mod xpc_event_stream_matching_spec;
pub mod plist;
pub mod xpc_wire;

pub use consts::*;
pub use plist::{parse_launchd_plist_xml, LaunchDaemonSpec, PlistError};
pub use xpc_wire::{
    decode_xpc_dictionary, encode_xpc_dictionary, validate_xpc_v5_frame, xpc_type_name, XpcDict,
    XpcValue,
};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{BootstrapSpace, IpcPort, IpcSpace, KernReturn, MachMessage, PortName};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonRunState {
    LoadedIdle,
    Running { pid: u32 },
    Exited { last_status: i32 },
}

#[derive(Debug, Clone)]
pub struct ManagedJobStatus {
    pub spec: LaunchDaemonSpec,
    pub state: DaemonRunState,
    pub respawn_count: u32,
    pub service_ports: BTreeMap<String, PortName>,
}

/// PID 1 `rxlaunchd` Supervisor managing `LaunchDaemons/*.plist` jobs, Mach Port Set multiplexing,
/// `BootstrapSpace` XPC service registration/lookup, and `KeepAlive` crash recovery.
pub struct RxLaunchdSupervisor {
    bootstrap: Arc<BootstrapSpace>,
    ipc: IrqRwLock<IpcSpace>,
    bootstrap_recv_port: PortName,
    service_pset: PortName,
    active_jobs: AtomicUsize,
    jobs: IrqRwLock<BTreeMap<String, ManagedJobStatus>>,
}

impl RxLaunchdSupervisor {
    pub fn new(bootstrap: Arc<BootstrapSpace>) -> Arc<Self> {
        let mut ipc = IpcSpace::new(1); // PID 1!
        let pset = ipc.allocate_port_set();
        let boot_recv = ipc.allocate_receive_port();
        let _ = ipc.insert_pset_member(boot_recv, pset);
        Arc::new(Self {
            bootstrap,
            ipc: IrqRwLock::new(ipc),
            bootstrap_recv_port: boot_recv,
            service_pset: pset,
            active_jobs: AtomicUsize::new(0),
            jobs: IrqRwLock::new(BTreeMap::new()),
        })
    }

    pub fn service_port_set(&self) -> PortName {
        self.service_pset
    }

    pub fn bootstrap_receive_port(&self) -> PortName {
        self.bootstrap_recv_port
    }

    pub fn bootstrap_endpoint_arc(&self) -> Result<Arc<IpcPort>, KernReturn> {
        self.ipc.read().lookup_receive_or_send(self.bootstrap_recv_port)
    }

    #[inline]
    pub fn job_count(&self) -> usize {
        self.active_jobs.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_jobs_empty(&self) -> bool {
        self.active_jobs.load(Ordering::Acquire) == 0
    }

    /// Returns the number of registered services in the underlying `BootstrapSpace`
    /// using lock-free/shared read access.
    #[inline]
    pub fn service_count(&self) -> usize {
        self.bootstrap.len()
    }

    /// Returns `true` if `name` is registered in the underlying `BootstrapSpace`
    /// using shared `IrqRwLock::read()` access.
    #[inline]
    pub fn has_registered_service(&self, name: &str) -> bool {
        self.bootstrap.contains_service(name)
    }

    /// Returns the current `DaemonRunState` for `label` using shared `IrqRwLock::read()`
    /// access (with a lock-free `active_jobs` fast path when empty).
    pub fn job_state_for_label(&self, label: &str) -> Option<DaemonRunState> {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.jobs.read().get(label).map(|j| j.state)
    }

    pub fn list_jobs(&self) -> Vec<ManagedJobStatus> {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.jobs.read().values().cloned().collect()
    }

    /// Loads a `.plist` XML manifest, pre-allocates demand-activated Mach service ports inside
    /// `BootstrapSpace`, adds them to PID 1's `service_pset`, and returns the parsed `LaunchDaemonSpec`.
    pub fn load_plist_xml(&self, xml: &str) -> Result<LaunchDaemonSpec, PlistError> {
        let spec = parse_launchd_plist_xml(xml)?;
        let mut svc_ports = BTreeMap::new();
        {
            let mut ipc = self.ipc.write();
            for svc_name in &spec.mach_services {
                let p = ipc.allocate_receive_port();
                let _ = ipc.insert_pset_member(p, self.service_pset);
                if let Ok(port_arc) = ipc.lookup_receive_or_send(p) {
                    let _ = self.bootstrap.register(svc_name, port_arc);
                }
                svc_ports.insert(svc_name.clone(), p);
            }
        }
        let mut jobs = self.jobs.write();
        let is_new = jobs
            .insert(
                spec.label.clone(),
                ManagedJobStatus {
                    spec: spec.clone(),
                    state: DaemonRunState::LoadedIdle,
                    respawn_count: 0,
                    service_ports: svc_ports,
                },
            )
            .is_none();
        if is_new {
            self.active_jobs.fetch_add(1, Ordering::Release);
        }
        Ok(spec)
    }

    /// Returns all jobs that should be spawned right now (`RunAtLoad` when `LoadedIdle`,
    /// `KeepAlive` when `Exited`, OR on-demand when one of the job's `MachServices` ports has queued messages!).
    pub fn collect_jobs_needing_spawn(&self) -> Vec<LaunchDaemonSpec> {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let ipc = self.ipc.read();
        let g = self.jobs.read();
        let mut to_spawn = Vec::new();
        for job in g.values() {
            match job.state {
                DaemonRunState::Running { .. } => {}
                DaemonRunState::LoadedIdle => {
                    let demand_msg = job.service_ports.values().any(|&p| {
                        ipc.pending_messages_on_port_or_pset(p)
                            .map(|n| n > 0)
                            .unwrap_or(false)
                    });
                    if job.spec.run_at_load || job.spec.keep_alive || demand_msg {
                        to_spawn.push(job.spec.clone());
                    }
                }
                DaemonRunState::Exited { .. } => {
                    if job.spec.keep_alive {
                        to_spawn.push(job.spec.clone());
                    }
                }
            }
        }
        to_spawn
    }

    pub fn mark_job_running(&self, label: &str, pid: u32) {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(j) = self.jobs.write().get_mut(label) {
            if matches!(j.state, DaemonRunState::Exited { .. }) {
                j.respawn_count += 1;
            }
            j.state = DaemonRunState::Running { pid };
        }
    }

    /// Records daemon `pid` termination (`EVFILT_PROC` / `wait4` / `MACH_NOTIFY_DEAD_NAME`), returning
    /// `Some(spec)` if `KeepAlive` dictates immediate respawn!
    pub fn notify_child_exited(&self, pid: u32, exit_status: i32) -> Option<LaunchDaemonSpec> {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut g = self.jobs.write();
        for job in g.values_mut() {
            if job.state == (DaemonRunState::Running { pid }) {
                job.state = DaemonRunState::Exited {
                    last_status: exit_status,
                };
                if job.spec.keep_alive {
                    return Some(job.spec.clone());
                }
            }
        }
        None
    }

    pub fn job_status(&self, label: &str) -> Option<ManagedJobStatus> {
        if self.active_jobs.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.jobs.read().get(label).cloned()
    }

    /// Polls PID 1's `service_pset` for incoming XPC v5 bootstrap pipe requests (`look_up`, `check_in`, `list_jobs`)
    /// and posts XPC v5 dictionary replies back to the client's `local_port`!
    pub fn pump_xpc_bootstrap_requests(&self) -> usize {
        let mut handled = 0usize;
        loop {
            let dequeued = {
                let mut ipc = self.ipc.write();
                ipc.try_recv_from_port_or_pset(self.service_pset)
                    .ok()
                    .flatten()
            };
            let Some((msg, recv_member, _ctx)) = dequeued else {
                break;
            };
            if recv_member != self.bootstrap_recv_port || msg.msgh_id != XPC_PIPE_ROUTINE_MSGH_ID {
                continue;
            }
            let Some(req_dict) = decode_xpc_dictionary(&msg.payload) else {
                continue;
            };
            let routine = match req_dict.get("routine") {
                Some(XpcValue::Uint64(r)) => *r,
                _ => 0,
            };
            let mut rep_dict = XpcDict::new();
            match routine {
                BOOTSTRAP_SUBSYSTEM_ROUTINE_LOOK_UP | BOOTSTRAP_SUBSYSTEM_ROUTINE_CHECK_IN => {
                    let svc = match req_dict.get("name") {
                        Some(XpcValue::String(s)) => s.as_str(),
                        _ => "",
                    };
                    match self.bootstrap.look_up(svc) {
                        Ok(port_arc) => {
                            rep_dict.insert(String::from("error"), XpcValue::Int64(BOOTSTRAP_SUCCESS));
                            rep_dict.insert(String::from("port_kuid"), XpcValue::Uint64(port_arc.kuid()));
                        }
                        Err(_) => {
                            rep_dict.insert(
                                String::from("error"),
                                XpcValue::Int64(BOOTSTRAP_UNKNOWN_SERVICE),
                            );
                        }
                    }
                }
                BOOTSTRAP_SUBSYSTEM_ROUTINE_LIST_JOBS => {
                    let cnt = self.active_jobs.load(Ordering::Acquire) as u64;
                    rep_dict.insert(String::from("error"), XpcValue::Int64(BOOTSTRAP_SUCCESS));
                    rep_dict.insert(String::from("job_count"), XpcValue::Uint64(cnt));
                }
                _ => {
                    rep_dict.insert(String::from("error"), XpcValue::Int64(BOOTSTRAP_UNKNOWN_SERVICE));
                }
            }

            if msg.local_port != PortName::NULL {
                let reply_msg = MachMessage {
                    msgh_bits: 0x12,
                    msgh_id: XPC_PIPE_REPLY_MSGH_ID,
                    remote_port: msg.local_port,
                    local_port: PortName::NULL,
                    payload: encode_xpc_dictionary(&rep_dict),
                };
                let _ = self.ipc.write().post_message(msg.local_port, reply_msg);
            }
            handled += 1;
        }
        handled
    }
}
