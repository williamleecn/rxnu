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

#[path = "mach_service_label_p64.rs"]
mod mach_service_label_p64;

pub use crate::mach_service_label_consts::*;

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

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

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct MachServiceLabelSubsystem {
    state: ActiveTrackedRwLock<MachServiceLabelState>,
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
            state: ActiveTrackedRwLock::new(MachServiceLabelState::new(), |st| st.service_labels.len() + st.connections.len()),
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
}
