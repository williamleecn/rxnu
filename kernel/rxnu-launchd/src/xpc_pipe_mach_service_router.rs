#![forbid(unsafe_code)]

//! Darwin 25 `xpc_pipe_routine` (`launchd` Domain Subsystem `700`/`800`) MachServices
//! on-demand reservation, check-in, reset-at-close, enable/disable, and kickstart state machine.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const XPC_DOMAIN_ROUTINE_BOOTSTRAP_CREATE_SERVER: u32 = 204;
pub const XPC_DOMAIN_ROUTINE_BOOTSTRAP_REGISTER: u32 = 206;
pub const XPC_DOMAIN_ROUTINE_BOOTSTRAP_LOOK_UP: u32 = 207;
pub const XPC_DOMAIN_ROUTINE_PROC_KICKSTART: u32 = 708;
pub const XPC_DOMAIN_ROUTINE_DOMAIN_ENABLE: u32 = 800;
pub const XPC_DOMAIN_ROUTINE_DOMAIN_DISABLE: u32 = 801;
pub const XPC_DOMAIN_ROUTINE_DOMAIN_LOAD: u32 = 802;
pub const XPC_DOMAIN_ROUTINE_DOMAIN_UNLOAD: u32 = 803;
pub const XPC_DOMAIN_ROUTINE_DOMAIN_LIST_SERVICES: u32 = 815;

pub const BOOTSTRAP_SUCCESS: i32 = 0;
pub const BOOTSTRAP_NOT_PRIVILEGED: i32 = 1100;
pub const BOOTSTRAP_NAME_IN_USE: i32 = 1101;
pub const BOOTSTRAP_UNKNOWN_SERVICE: i32 = 1102;
pub const BOOTSTRAP_SERVICE_ACTIVE: i32 = 1103;
pub const BOOTSTRAP_BAD_COUNT: i32 = 1104;
pub const BOOTSTRAP_NO_MEMORY: i32 = 1105;
pub const BOOTSTRAP_NO_CHILDREN: i32 = 1106;

/// Lifecycle state for a single registered MachService endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachServiceState {
    OnDemand,
    SpawnPending,
    ActiveCheckIn { port_id: u32, pid: u32 },
    ResetAtClose,
    Disabled,
}

/// Outcome of a `BOOTSTRAP_LOOK_UP` (routine `207`) query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachServiceLookupResult {
    ActivePort { port_id: u32, pid: u32 },
    SpawnRequested { job_label: String },
    AlreadyPending { job_label: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EndpointEntry {
    job_label: String,
    state: MachServiceState,
}

/// Manages `launchd` MachServices endpoint reservations and lifecycle transitions.
#[derive(Debug, Clone, Default)]
pub struct MachServiceEndpointTable {
    entries: BTreeMap<String, EndpointEntry>,
}

impl MachServiceEndpointTable {
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn state_of(&self, name: &str) -> Option<MachServiceState> {
        self.entries.get(name).map(|e| e.state)
    }

    /// Reserves an on-demand MachService endpoint for `job_label`.
    pub fn register_on_demand(&mut self, name: &str, job_label: &str) -> Result<(), i32> {
        if self.entries.contains_key(name) {
            return Err(BOOTSTRAP_NAME_IN_USE);
        }
        self.entries.insert(
            String::from(name),
            EndpointEntry {
                job_label: String::from(job_label),
                state: MachServiceState::OnDemand,
            },
        );
        Ok(())
    }

    /// Directly registers an active endpoint (`BOOTSTRAP_REGISTER = 206`).
    pub fn register_active(&mut self, name: &str, port_id: u32, pid: u32) -> Result<(), i32> {
        if self.entries.contains_key(name) {
            return Err(BOOTSTRAP_NAME_IN_USE);
        }
        self.entries.insert(
            String::from(name),
            EndpointEntry {
                job_label: String::from(name),
                state: MachServiceState::ActiveCheckIn { port_id, pid },
            },
        );
        Ok(())
    }

    /// Performs `BOOTSTRAP_LOOK_UP` (routine `207`), transitioning `OnDemand` or
    /// `ResetAtClose` endpoints into `SpawnPending` on first demand.
    pub fn look_up(&mut self, name: &str) -> Result<MachServiceLookupResult, i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        match entry.state {
            MachServiceState::OnDemand | MachServiceState::ResetAtClose => {
                entry.state = MachServiceState::SpawnPending;
                Ok(MachServiceLookupResult::SpawnRequested {
                    job_label: entry.job_label.clone(),
                })
            }
            MachServiceState::SpawnPending => Ok(MachServiceLookupResult::AlreadyPending {
                job_label: entry.job_label.clone(),
            }),
            MachServiceState::ActiveCheckIn { port_id, pid } => {
                Ok(MachServiceLookupResult::ActivePort { port_id, pid })
            }
            MachServiceState::Disabled => Err(BOOTSTRAP_UNKNOWN_SERVICE),
        }
    }

    /// Transitions a reserved endpoint to `ActiveCheckIn` once the daemon checks in.
    pub fn check_in(&mut self, name: &str, port_id: u32, pid: u32) -> Result<(), i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        match entry.state {
            MachServiceState::ActiveCheckIn { .. } => Err(BOOTSTRAP_SERVICE_ACTIVE),
            MachServiceState::Disabled => Err(BOOTSTRAP_NOT_PRIVILEGED),
            MachServiceState::OnDemand
            | MachServiceState::SpawnPending
            | MachServiceState::ResetAtClose => {
                entry.state = MachServiceState::ActiveCheckIn { port_id, pid };
                Ok(())
            }
        }
    }

    /// Handles `PROC_KICKSTART` (routine `708`): forces spawn if idle/reset,
    /// returns `Ok(false)` if already pending/active, or error if disabled/unknown.
    pub fn kickstart(&mut self, name: &str) -> Result<bool, i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        match entry.state {
            MachServiceState::OnDemand | MachServiceState::ResetAtClose => {
                entry.state = MachServiceState::SpawnPending;
                Ok(true)
            }
            MachServiceState::SpawnPending | MachServiceState::ActiveCheckIn { .. } => Ok(false),
            MachServiceState::Disabled => Err(BOOTSTRAP_NOT_PRIVILEGED),
        }
    }

    /// Marks an active endpoint as `ResetAtClose` when the daemon exits or closes its port.
    pub fn reset_at_close(&mut self, name: &str) -> Result<(), i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        match entry.state {
            MachServiceState::ActiveCheckIn { .. } | MachServiceState::SpawnPending => {
                entry.state = MachServiceState::ResetAtClose;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Handles `DOMAIN_ENABLE` (routine `800`).
    pub fn enable(&mut self, name: &str) -> Result<(), i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        if entry.state == MachServiceState::Disabled {
            entry.state = MachServiceState::OnDemand;
        }
        Ok(())
    }

    /// Handles `DOMAIN_DISABLE` (routine `801`).
    pub fn disable(&mut self, name: &str) -> Result<(), i32> {
        let Some(entry) = self.entries.get_mut(name) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        entry.state = MachServiceState::Disabled;
        Ok(())
    }

    /// Handles `DOMAIN_UNLOAD` (routine `803`).
    pub fn unload(&mut self, name: &str) -> Result<(), i32> {
        if self.entries.remove(name).is_some() {
            Ok(())
        } else {
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        }
    }

    /// Handles `DOMAIN_LIST_SERVICES` (routine `815`).
    pub fn list_services(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
}
