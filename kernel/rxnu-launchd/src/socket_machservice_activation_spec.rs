#![forbid(unsafe_code)]

//! Darwin 25 `launchd.plist(5)` `Sockets` & `MachServices` on-demand endpoint activation FSM.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const ERRNO_ENOENT: i32 = 2;
pub const ERRNO_ESRCH: i32 = 3;
pub const ERRNO_EALREADY: i32 = 37;

/// `MachServices` dictionary flags from `launchd.plist(5)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachServiceSpec {
    pub name: String,
    pub reset_at_close: bool,
    pub hide_until_check_in: bool,
    pub drain_messages_on_crash: bool,
    pub host_special_port: Option<u32>,
    pub task_special_port: Option<u32>,
}

/// Check-in lifecycle state for a managed Mach service endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachServiceState {
    PendingOnDemand,
    QueuedMessageTriggersSpawn { queued_msgs: u32 },
    CheckedInActive { owner_pid: u32 },
    CrashedOrClosed { drained: bool },
    ResetOrDrain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachServiceEndpoint {
    pub spec: MachServiceSpec,
    pub state: MachServiceState,
}

impl MachServiceEndpoint {
    pub fn new(spec: MachServiceSpec) -> Self {
        Self { spec, state: MachServiceState::PendingOnDemand }
    }

    /// Returns `true` if a client lookup is currently visible (honoring `HideUntilCheckIn`).
    pub fn is_visible_to_lookup(&self) -> bool {
        if !self.spec.hide_until_check_in {
            return true;
        }
        matches!(self.state, MachServiceState::CheckedInActive { .. })
    }

    pub fn enqueue_on_demand_message(&mut self) -> bool {
        match self.state {
            MachServiceState::PendingOnDemand => {
                self.state = MachServiceState::QueuedMessageTriggersSpawn { queued_msgs: 1 };
                true
            }
            MachServiceState::QueuedMessageTriggersSpawn { queued_msgs } => {
                self.state = MachServiceState::QueuedMessageTriggersSpawn {
                    queued_msgs: queued_msgs.saturating_add(1),
                };
                false
            }
            MachServiceState::CheckedInActive { .. } => false,
            MachServiceState::CrashedOrClosed { .. } | MachServiceState::ResetOrDrain => {
                self.state = MachServiceState::QueuedMessageTriggersSpawn { queued_msgs: 1 };
                true
            }
        }
    }

    pub fn check_in(&mut self, pid: u32) {
        self.state = MachServiceState::CheckedInActive { owner_pid: pid };
    }

    pub fn on_owner_exit_or_crash(&mut self, crashed: bool) -> MachServiceState {
        let next = if crashed && self.spec.drain_messages_on_crash {
            MachServiceState::CrashedOrClosed { drained: true }
        } else if self.spec.reset_at_close {
            MachServiceState::ResetOrDrain
        } else {
            MachServiceState::PendingOnDemand
        };
        self.state = next;
        next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockType {
    Stream,
    Dgram,
    SeqPacket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockFamily {
    IPv4,
    IPv6,
    Unix,
}

/// `Sockets` entry specification from `launchd.plist(5)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSocketSpec {
    pub name: String,
    pub sock_type: SockType,
    pub sock_passive: bool,
    pub sock_node_name: Option<String>,
    pub sock_service_name: Option<String>,
    pub sock_family: SockFamily,
    pub sock_path_name: Option<String>,
    pub sock_path_mode: Option<u16>,
    pub bonjour: Vec<String>,
}

/// Resolves a numeric or well-known `SockServiceName` to a TCP/UDP port.
pub fn resolve_service_port(service_name: &str) -> Option<u16> {
    if let Ok(port) = service_name.parse::<u16>() {
        return Some(port);
    }
    match service_name {
        "ssh" => Some(22),
        "http" => Some(80),
        "https" => Some(443),
        "ipp" => Some(631),
        "mdns" => Some(5353),
        "vnc" | "rfb" => Some(5900),
        "syslog" => Some(514),
        "domain" => Some(53),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActivatedSocketEntry {
    spec: LaunchSocketSpec,
    fds: Vec<i32>,
    claimed_by_pid: Option<u32>,
}

/// Tracks `launch_activate_socket(name)` fd ownership per job.
#[derive(Debug, Clone, Default)]
pub struct SocketActivationTable {
    entries: BTreeMap<String, ActivatedSocketEntry>,
}

impl SocketActivationTable {
    pub fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }

    pub fn register_socket(&mut self, spec: LaunchSocketSpec, fds: Vec<i32>) {
        let name = spec.name.clone();
        self.entries.insert(name, ActivatedSocketEntry { spec, fds, claimed_by_pid: None });
    }

    /// Mirrors `launch_activate_socket(3)` error semantics:
    /// - `ENOENT` if the socket name does not exist
    /// - `EALREADY` if the socket descriptors were already claimed
    /// - `ESRCH` if `caller_pid == 0`
    pub fn launch_activate_socket(&mut self, caller_pid: u32, name: &str) -> Result<Vec<i32>, i32> {
        if caller_pid == 0 {
            return Err(ERRNO_ESRCH);
        }
        let entry = self.entries.get_mut(name).ok_or(ERRNO_ENOENT)?;
        if entry.claimed_by_pid.is_some() {
            return Err(ERRNO_EALREADY);
        }
        entry.claimed_by_pid = Some(caller_pid);
        Ok(entry.fds.clone())
    }

    pub fn reset_for_pid(&mut self, pid: u32) {
        for entry in self.entries.values_mut() {
            if entry.claimed_by_pid == Some(pid) {
                entry.claimed_by_pid = None;
            }
        }
    }

    pub fn spec_of(&self, name: &str) -> Option<&LaunchSocketSpec> {
        self.entries.get(name).map(|e| &e.spec)
    }
}
