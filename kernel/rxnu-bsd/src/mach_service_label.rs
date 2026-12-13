#![forbid(unsafe_code)]

//! Stage M161 (`v31.1.0`, Phase XXXIII) — Darwin Mach Service Port Anti-Spoofing
//! Sandbox Label (`IKOT_LABELH = 22`, `ipc_service_port_label`) & `MIG 3237`
//! `mach_port_is_connection_for_service` XPC Peer Connection Authorization (`/dev/machlabel`):
//! - Bounded `SERVICE_LABEL_MAX_SLOTS` (`64`) `IKOT_LABELH` service label table allocating
//!   unique service ports `>= 0x8101` with `(domain, service_name)` uniqueness and root-only
//!   `SPL_FLAG_PLATFORM_DAEMON` enforcement
//! - Peer connection port derivation (`>= 0x9101`) structurally & cryptographically bound to
//!   its originating `IKOT_LABELH` `service_port` and sandbox `filter_policy_id`
//! - `MIG 3237` `mach_port_is_connection_for_service` anti-spoofing verification rejecting
//!   unregistered or cross-service spoofed ports with `Err(Errno::Eperm)`
//! - Automatic process-exit reaping (`on_process_exit`) and `sysctl [1, 242]`
//!   (`kern.mach_service_label_summary`).

pub use crate::mach_service_label_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

const SERVICE_PORT_UPPER_LIMIT: u32 = 0x9100;
const FNV64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Global static `/dev/machlabel` Mach Service Port Anti-Spoofing Sandbox Label instance.
pub static GLOBAL_MACH_SERVICE_LABEL: MachServiceLabelSubsystem = MachServiceLabelSubsystem::new();

#[derive(Clone)]
struct ServiceLabelSlot {
    owner_pid: u32,
    domain: u32,
    flags: u32,
    service_name: String,
    label_digest: u64,
}

#[derive(Clone, Copy)]
struct DerivedConnectionSlot {
    client_pid: u32,
    owner_pid: u32,
    bound_service_port: u32,
    filter_policy_id: u32,
    binding_tag: u64,
}

struct MachServiceLabelState {
    next_service_port: u32,
    next_conn_port: u32,
    service_labels: BTreeMap<u32, ServiceLabelSlot>,
    connections: BTreeMap<u32, DerivedConnectionSlot>,
}

impl MachServiceLabelState {
    const fn new() -> Self {
        Self {
            next_service_port: SERVICE_LABEL_PORT_BASE,
            next_conn_port: SERVICE_CONN_PORT_BASE,
            service_labels: BTreeMap::new(),
            connections: BTreeMap::new(),
        }
    }
}

#[inline]
fn fnv1a_mix_u32(mut hash: u64, val: u32) -> u64 {
    let bytes = val.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(FNV64_PRIME);
        i += 1;
    }
    hash
}

#[inline]
fn compute_label_digest(service_port: u32, domain: u32, flags: u32, service_name: &str) -> u64 {
    let mut h = FNV64_OFFSET_BASIS;
    h = fnv1a_mix_u32(h, IKOT_LABELH);
    h = fnv1a_mix_u32(h, service_port);
    h = fnv1a_mix_u32(h, domain);
    h = fnv1a_mix_u32(h, flags);
    for &b in service_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(FNV64_PRIME);
    }
    h
}

#[inline]
fn compute_conn_binding_tag(
    label_digest: u64,
    service_port: u32,
    conn_port: u32,
    filter_policy_id: u32,
) -> u64 {
    let mut h = label_digest ^ FNV64_OFFSET_BASIS.rotate_left(17);
    h = fnv1a_mix_u32(h, MIG_IS_CONNECTION_FOR_SERVICE_ID);
    h = fnv1a_mix_u32(h, service_port);
    h = fnv1a_mix_u32(h, conn_port);
    fnv1a_mix_u32(h, filter_policy_id)
}

/// Kernel-wide Stage M161 (`v31.1.0`) Darwin Mach Service Port Anti-Spoofing Sandbox Label
/// (`IKOT_LABELH = 22`, `ipc_service_port_label`) & `MIG 3237` XPC Peer Connection
/// Authorization subsystem (`/dev/machlabel`).
pub struct MachServiceLabelSubsystem {
    state: IrqRwLock<MachServiceLabelState>,
    service_labels_created: AtomicU64,
    connections_derived: AtomicU64,
    connections_verified: AtomicU64,
    spoof_rejections: AtomicU64,
}

impl Default for MachServiceLabelSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachServiceLabelSubsystem {
    /// Const-constructible `MachServiceLabelSubsystem` initialized with an empty 64-slot
    /// `IKOT_LABELH` service label table, empty derived connection table, and zeroed counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachServiceLabelState::new()),
            service_labels_created: AtomicU64::new(0),
            connections_derived: AtomicU64::new(0),
            connections_verified: AtomicU64::new(0),
            spoof_rejections: AtomicU64::new(0),
        }
    }

    /// Creates an `IKOT_LABELH` (`22`) sandbox-labeled Mach service listener port (`>= 0x8101`):
    /// - `Err(Errno::Eperm)` if `(flags & SPL_FLAG_PLATFORM_DAEMON) != 0 && caller_euid != 0`
    /// - `Err(Errno::Einval)` if `owner_pid == 0 || domain == 0 || service_name.is_empty()`
    /// - `Err(Errno::Eexist)` if `(domain, service_name)` is already registered
    /// - `Err(Errno::Enomem)` if active slots `>= SERVICE_LABEL_MAX_SLOTS` (`64`)
    /// - Allocates unique `service_port >= 0x8101`, increments `service_labels_created`,
    ///   and returns `Ok(service_port)`.
    pub fn create_labeled_service_port_raw(
        &self,
        caller_euid: u32,
        owner_pid: u32,
        domain: u32,
        flags: u32,
        service_name: &str,
    ) -> BsdResult<u32> {
        if (flags & SPL_FLAG_PLATFORM_DAEMON) != 0 && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if owner_pid == 0 || domain == 0 || service_name.is_empty() {
            return Err(Errno::Einval);
        }
        let service_port = {
            let mut st = self.state.write();
            if st
                .service_labels
                .values()
                .any(|slot| slot.domain == domain && slot.service_name == service_name)
            {
                return Err(Errno::Eexist);
            }
            if st.service_labels.len() >= SERVICE_LABEL_MAX_SLOTS {
                return Err(Errno::Enomem);
            }
            let mut candidate = if st.next_service_port < SERVICE_LABEL_PORT_BASE
                || st.next_service_port >= SERVICE_PORT_UPPER_LIMIT
            {
                SERVICE_LABEL_PORT_BASE
            } else {
                st.next_service_port
            };
            while st.service_labels.contains_key(&candidate) {
                candidate = candidate.wrapping_add(1);
                if candidate < SERVICE_LABEL_PORT_BASE || candidate >= SERVICE_PORT_UPPER_LIMIT {
                    candidate = SERVICE_LABEL_PORT_BASE;
                }
            }
            let next = candidate.wrapping_add(1);
            st.next_service_port =
                if next < SERVICE_LABEL_PORT_BASE || next >= SERVICE_PORT_UPPER_LIMIT {
                    SERVICE_LABEL_PORT_BASE
                } else {
                    next
                };
            let label_digest = compute_label_digest(candidate, domain, flags, service_name);
            st.service_labels.insert(
                candidate,
                ServiceLabelSlot {
                    owner_pid,
                    domain,
                    flags,
                    service_name: String::from(service_name),
                    label_digest,
                },
            );
            candidate
        };
        self.service_labels_created.fetch_add(1, Ordering::Relaxed);
        Ok(service_port)
    }

    /// Derives a peer XPC connection port (`>= 0x9101`) structurally and cryptographically bound
    /// to an active `IKOT_LABELH` `service_port`:
    /// - `Err(Errno::Einval)` if `client_pid == 0 || service_port == 0`
    /// - `Err(Errno::Enoent)` if `service_port` is unknown
    /// - Allocates unique `conn_port >= 0x9101`, binds `(service_port, filter_policy_id)`,
    ///   increments `connections_derived`, and returns `Ok(conn_port)`.
    pub fn derive_connection_port_raw(
        &self,
        client_pid: u32,
        service_port: u32,
        filter_policy_id: u32,
    ) -> BsdResult<u32> {
        if client_pid == 0 || service_port == 0 {
            return Err(Errno::Einval);
        }
        let conn_port = {
            let mut st = self.state.write();
            let (owner_pid, label_digest) = match st.service_labels.get(&service_port) {
                Some(svc) => (svc.owner_pid, svc.label_digest),
                None => return Err(Errno::Enoent),
            };
            let mut candidate = if st.next_conn_port < SERVICE_CONN_PORT_BASE {
                SERVICE_CONN_PORT_BASE
            } else {
                st.next_conn_port
            };
            while st.connections.contains_key(&candidate) {
                candidate = candidate.wrapping_add(1);
                if candidate < SERVICE_CONN_PORT_BASE {
                    candidate = SERVICE_CONN_PORT_BASE;
                }
            }
            let next = candidate.wrapping_add(1);
            st.next_conn_port = if next < SERVICE_CONN_PORT_BASE {
                SERVICE_CONN_PORT_BASE
            } else {
                next
            };
            let binding_tag =
                compute_conn_binding_tag(label_digest, service_port, candidate, filter_policy_id);
            st.connections.insert(
                candidate,
                DerivedConnectionSlot {
                    client_pid,
                    owner_pid,
                    bound_service_port: service_port,
                    filter_policy_id,
                    binding_tag,
                },
            );
            candidate
        };
        self.connections_derived.fetch_add(1, Ordering::Relaxed);
        Ok(conn_port)
    }

    /// Implements `MIG 3237` (`mach_port_is_connection_for_service`) XPC peer connection
    /// anti-spoofing authorization:
    /// - `Err(Errno::Einval)` if `service_port == 0 || connection_port == 0`
    /// - If `connection_port` is absent or bound to a different `service_port` (or its service
    ///   label digest no longer matches), increments `spoof_rejections` and returns `Err(Errno::Eperm)`
    /// - Otherwise increments `connections_verified` and returns `Ok(filter_policy_id)`.
    pub fn verify_connection_for_service_raw(
        &self,
        service_port: u32,
        connection_port: u32,
    ) -> BsdResult<u32> {
        if service_port == 0 || connection_port == 0 {
            return Err(Errno::Einval);
        }
        let verified_policy = {
            let st = self.state.read();
            match (
                st.connections.get(&connection_port),
                st.service_labels.get(&service_port),
            ) {
                (Some(conn), Some(svc)) if conn.bound_service_port == service_port => {
                    let live_digest =
                        compute_label_digest(service_port, svc.domain, svc.flags, &svc.service_name);
                    let expected = compute_conn_binding_tag(
                        live_digest,
                        service_port,
                        connection_port,
                        conn.filter_policy_id,
                    );
                    if svc.label_digest == live_digest && conn.binding_tag == expected {
                        Some(conn.filter_policy_id)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        match verified_policy {
            Some(policy_id) => {
                self.connections_verified.fetch_add(1, Ordering::Relaxed);
                Ok(policy_id)
            }
            None => {
                self.spoof_rejections.fetch_add(1, Ordering::Relaxed);
                Err(Errno::Eperm)
            }
        }
    }

    /// Serves a newline-terminated human-readable `/dev/machlabel` summary snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machlabel`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/machlabel` character device `ioctl` commands:
    /// - `MLABEL_IOC_ATTACH_SERVICE` (`0xC028_4A01`): `op = 1` (`create_service_port`) or
    ///   `op = 2` (`spawn_connection_port`)
    /// - `MLABEL_IOC_VERIFY_CONN` (`0xC010_4A02`): `MIG 3237` `mach_port_is_connection_for_service`.
    pub fn ioctl_dev_machlabel(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            MLABEL_IOC_ATTACH_SERVICE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MACH_SERVICE_LABEL_WIRE_LEN)?;
                let mut req = MachServiceLabelWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    MLABEL_OP_CREATE_SERVICE => {
                        let nul = req
                            .name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(req.name.len());
                        let name_str =
                            core::str::from_utf8(&req.name[..nul]).map_err(|_| Errno::Einval)?;
                        let caller_euid = proc.euid.load(Ordering::Relaxed);
                        let service_port = self.create_labeled_service_port_raw(
                            caller_euid,
                            proc.pid,
                            req.domain,
                            req.flags,
                            name_str,
                        )?;
                        req.service_port = service_port;
                        Self::write_user(proc, ptr, &req.encode())?;
                        Ok(0)
                    }
                    MLABEL_OP_SPAWN_CONNECTION => {
                        let filter_policy_id = if req.flags != 0 {
                            req.flags
                        } else {
                            req.domain
                        };
                        let conn_port = self.derive_connection_port_raw(
                            proc.pid,
                            req.service_port,
                            filter_policy_id,
                        )?;
                        req.set_out_conn_port(conn_port);
                        Self::write_user(proc, ptr, &req.encode())?;
                        Ok(0)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            MLABEL_IOC_VERIFY_CONN => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MACH_CONN_VERIFY_WIRE_LEN)?;
                let mut req = MachConnVerifyWire::decode(&raw).ok_or(Errno::Einval)?;
                let policy_id =
                    self.verify_connection_for_service_raw(req.service_port, req.connection_port)?;
                req.out_filter_policy_id = policy_id;
                req.out_verified = 1;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reaps all active `IKOT_LABELH` service ports and derived peer connection ports owned
    /// by `pid` when process `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        st.service_labels.retain(|_, slot| slot.owner_pid != pid);
        st.connections
            .retain(|_, conn| conn.client_pid != pid && conn.owner_pid != pid);
    }

    /// Returns the number of currently active `IKOT_LABELH` service port labels.
    #[inline]
    pub fn active_service_labels_count(&self) -> usize {
        self.state.read().service_labels.len()
    }

    /// Returns the cumulative count of created `IKOT_LABELH` labeled service ports.
    #[inline]
    pub fn service_labels_created_count(&self) -> u64 {
        self.service_labels_created.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of derived peer connection ports.
    #[inline]
    pub fn connections_derived_count(&self) -> u64 {
        self.connections_derived.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of `MIG 3237` verified peer connection checks.
    #[inline]
    pub fn connections_verified_count(&self) -> u64 {
        self.connections_verified.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of `MIG 3237` spoofed/unregistered peer port rejections (`EPERM`).
    #[inline]
    pub fn spoof_rejections_count(&self) -> u64 {
        self.spoof_rejections.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_service_label_summary` (`[1, 242]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "service_labels={} created={} derived={} verified={} spoof_rejects={}",
            self.active_service_labels_count(),
            self.service_labels_created_count(),
            self.connections_derived_count(),
            self.connections_verified_count(),
            self.spoof_rejections_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU subsystem hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
