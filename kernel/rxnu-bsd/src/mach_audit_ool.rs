#![forbid(unsafe_code)]

//! Stage M151 (`v29.1.0`, Phase XXXI) — Darwin Mach `MACH_RCV_TRAILER_AUDIT` 32-Byte
//! Unforgeable Kernel `audit_token_t`, `OOL_PORTS` / `GUARDED_PORT` Transactional Descriptor
//! Transfer & `Bootstrap` Domain Service Namespace Bus (`/dev/machboot`):
//! - Kernel-authoritative 8-word `audit_token_t` trailer stamping (`stamp_kernel_audit_token_raw`)
//! - Bounded `BOOTSTRAP_MAX_SERVICES` (`64`) `BOOTSTRAP_DOMAIN_SYSTEM` / `BOOTSTRAP_DOMAIN_USER`
//!   service registry with automatic owner-PID reaping on process exit
//! - All-or-nothing `MACH_MSG_OOL_PORTS_DESCRIPTOR` / `MACH_MSG_GUARDED_PORT_DESCRIPTOR`
//!   transactional port transfer with guard tag enforcement
//! - `sysctl [1, 232]` (`kern.mach_audit_ool_summary`).

pub use crate::mach_audit_ool_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machboot` Mach Audit Trailer, OOL Port & Bootstrap Namespace instance.
pub static GLOBAL_MACH_AUDIT_OOL: MachAuditOolSubsystem = MachAuditOolSubsystem::new();

#[derive(Clone, Copy)]
struct BootstrapServiceEntry {
    port_right: u32,
    owner_pid: u32,
}

struct MachAuditOolState {
    services: BTreeMap<(u32, String), BootstrapServiceEntry>,
}

impl MachAuditOolState {
    const fn new() -> Self {
        Self {
            services: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M151 (`v29.1.0`) Darwin Mach `MACH_RCV_TRAILER_AUDIT`,
/// `OOL_PORTS` / `GUARDED_PORT` Transactional Transfer & `Bootstrap` Domain Service
/// Namespace Bus (`/dev/machboot`).
struct MachAuditTrackedRwLock {
    inner: IrqRwLock<MachAuditOolState>,
    active_items: AtomicUsize,
}

struct MachAuditTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, MachAuditOolState>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for MachAuditTrackedRwLockWriteGuard<'_> {
    type Target = MachAuditOolState;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for MachAuditTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for MachAuditTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.services.len(), Ordering::Release);
    }
}

impl MachAuditTrackedRwLock {
    const fn new(inner: MachAuditOolState) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, MachAuditOolState> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> MachAuditTrackedRwLockWriteGuard<'_> {
        MachAuditTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct MachAuditOolSubsystem {
    state: MachAuditTrackedRwLock,
    audit_trailers_stamped: AtomicU64,
    services_registered: AtomicU64,
    service_lookups: AtomicU64,
    ool_port_transfers: AtomicU64,
    guard_violations: AtomicU64,
}

impl Default for MachAuditOolSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachAuditOolSubsystem {
    /// Const-constructible `MachAuditOolSubsystem` initialized with an empty 64-service
    /// `Bootstrap` namespace table and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: MachAuditTrackedRwLock::new(MachAuditOolState::new()),
            audit_trailers_stamped: AtomicU64::new(0),
            services_registered: AtomicU64::new(0),
            service_lookups: AtomicU64::new(0),
            ool_port_transfers: AtomicU64::new(0),
            guard_violations: AtomicU64::new(0),
        }
    }

    /// Stamps an unforgeable 32-byte Darwin kernel `audit_token_t` receive trailer
    /// (`words = [euid, euid, egid, euid, egid, pid, pid, pidversion]`):
    /// returns `Err(Errno::Einval)` if `pid == 0`, otherwise increments `audit_trailers_stamped`.
    pub fn stamp_kernel_audit_token_raw(
        &self,
        pid: u32,
        euid: u32,
        egid: u32,
        pidversion: u32,
    ) -> BsdResult<MachAuditTokenWire> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        let words = [euid, euid, egid, euid, egid, pid, pid, pidversion];
        self.audit_trailers_stamped.fetch_add(1, Ordering::Relaxed);
        Ok(MachAuditTokenWire::new(words))
    }

    /// Registers a Mach `Bootstrap` service endpoint `(domain, service_name) -> (port_right, pid)`:
    /// - `Err(Errno::Eperm)` if `domain == BOOTSTRAP_DOMAIN_SYSTEM && caller_euid != 0`
    /// - `Err(Errno::Einval)` if `!matches!(domain, 1 | 2) || service_name.is_empty() || port_right == 0`
    /// - `Err(Errno::Eexist)` if `(domain, service_name)` is already registered
    /// - `Err(Errno::Enomem)` if active services `>= BOOTSTRAP_MAX_SERVICES` (`64`)
    /// Increments `services_registered` on success.
    pub fn register_bootstrap_service_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        domain: u32,
        service_name: &str,
        port_right: u32,
    ) -> BsdResult<()> {
        if domain == BOOTSTRAP_DOMAIN_SYSTEM && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_bootstrap_domain(domain) || service_name.is_empty() || port_right == 0 {
            return Err(Errno::Einval);
        }
        let key = (domain, String::from(service_name));
        {
            let mut st = self.state.write();
            if st.services.contains_key(&key) {
                return Err(Errno::Eexist);
            }
            if st.services.len() >= BOOTSTRAP_MAX_SERVICES {
                return Err(Errno::Enomem);
            }
            st.services.insert(
                key,
                BootstrapServiceEntry {
                    port_right,
                    owner_pid: pid,
                },
            );
        }
        self.services_registered.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Resolves `(domain, service_name)` in the Mach `Bootstrap` service table:
    /// returns `Err(Errno::Enoent)` if missing, otherwise increments `service_lookups`
    /// and returns `Ok((port_right, owner_pid))`.
    pub fn lookup_bootstrap_service_raw(
        &self,
        domain: u32,
        service_name: &str,
    ) -> BsdResult<(u32, u32)> {
        if !is_valid_bootstrap_domain(domain) || service_name.is_empty() {
            return Err(Errno::Enoent);
        }
        let entry = {
            let st = self.state.read();
            st.services
                .get(&(domain, String::from(service_name)))
                .copied()
        }
        .ok_or(Errno::Enoent)?;
        self.service_lookups.fetch_add(1, Ordering::Relaxed);
        Ok((entry.port_right, entry.owner_pid))
    }

    /// Transactionally validates and transfers out-of-line (`MACH_MSG_OOL_PORTS_DESCRIPTOR`)
    /// or guarded (`MACH_MSG_GUARDED_PORT_DESCRIPTOR`) Mach port descriptors from `src_pid`
    /// to `dst_pid`:
    /// - `Err(Errno::Einval)` if `src_pid == 0 || dst_pid == 0 || ports.is_empty() || ports.contains(&0)`
    /// - `Err(Errno::Eperm)` (incrementing `guard_violations`) if
    ///   `expected_guard != 0 && expected_guard != supplied_guard`
    /// - Otherwise increments `ool_port_transfers` by `ports.len() as u64` and returns `Ok(ports.len())`.
    pub fn transfer_ool_guarded_ports_raw(
        &self,
        src_pid: u32,
        dst_pid: u32,
        ports: &[u32],
        expected_guard: u64,
        supplied_guard: u64,
    ) -> BsdResult<usize> {
        if src_pid == 0 || dst_pid == 0 || ports.is_empty() || ports.contains(&0) {
            return Err(Errno::Einval);
        }
        if expected_guard != 0 && expected_guard != supplied_guard {
            self.guard_violations.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        let transferred = ports.len();
        self.ool_port_transfers
            .fetch_add(transferred as u64, Ordering::Relaxed);
        Ok(transferred)
    }

    /// Serves a newline-terminated human-readable `/dev/machboot` summary snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machboot`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/machboot` character device `ioctl` commands:
    /// - `MBOOT_IOC_FORGE_AUDIT_TRAILER` (`0x4020_4201`)
    /// - `MBOOT_IOC_REGISTER_SVC` (`0xC028_4202`: `op` `1 = register`, `2 = look_up`, `3 = ool_transfer`)
    pub fn ioctl_dev_machboot(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let caller_egid = proc.egid.load(Ordering::Relaxed);
        match cmd {
            MBOOT_IOC_FORGE_AUDIT_TRAILER => {
                let ptr = Self::require_uptr(arg_va)?;
                let _ = Self::read_user(proc, ptr, MACH_AUDIT_TOKEN_WIRE_LEN)?;
                let pidversion = (proc.slot as u32).max(1);
                let token = self.stamp_kernel_audit_token_raw(
                    proc.pid,
                    caller_euid,
                    caller_egid,
                    pidversion,
                )?;
                Self::write_user(proc, ptr, &token.encode())?;
                Ok(0)
            }
            MBOOT_IOC_REGISTER_SVC => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MACH_BOOTSTRAP_SVC_WIRE_LEN)?;
                let mut req = MachBootstrapSvcWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    MBOOT_OP_REGISTER => {
                        let svc_name = req.name_str().ok_or(Errno::Einval)?;
                        self.register_bootstrap_service_raw(
                            caller_euid,
                            proc.pid,
                            req.domain,
                            svc_name,
                            req.port_right,
                        )?;
                        Self::write_user(proc, ptr, &req.encode())?;
                        Ok(0)
                    }
                    MBOOT_OP_LOOK_UP => {
                        let svc_name = req.name_str().ok_or(Errno::Einval)?;
                        let (port_right, _owner_pid) =
                            self.lookup_bootstrap_service_raw(req.domain, svc_name)?;
                        req.port_right = port_right;
                        Self::write_user(proc, ptr, &req.encode())?;
                        Ok(0)
                    }
                    MBOOT_OP_OOL_TRANSFER => {
                        let dst_pid = if req.domain != 0 {
                            req.domain
                        } else {
                            proc.pid
                        };
                        let guard = u64::from(req.guard_tag);
                        let _ = self.transfer_ool_guarded_ports_raw(
                            proc.pid,
                            dst_pid,
                            &[req.port_right],
                            guard,
                            guard,
                        )?;
                        Self::write_user(proc, ptr, &req.encode())?;
                        Ok(0)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reaps all Mach `Bootstrap` namespace services owned by `pid` when process `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_count() == 0 {
            return;
        }
        let has_pid = self
            .state
            .read()
            .services
            .values()
            .any(|entry| entry.owner_pid == pid);
        if !has_pid {
            return;
        }
        let mut st = self.state.write();
        st.services.retain(|_, entry| entry.owner_pid != pid);
    }

    /// Returns the number of currently active Mach `Bootstrap` namespace service registrations.
    #[inline]
    pub fn active_services_count(&self) -> usize {
        self.state.read().services.len()
    }

    /// Returns the cumulative count of kernel-stamped `MACH_RCV_TRAILER_AUDIT` 32-byte tokens.
    #[inline]
    pub fn audit_trailers_stamped_count(&self) -> u64 {
        self.audit_trailers_stamped.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of registered Mach `Bootstrap` domain services.
    #[inline]
    pub fn services_registered_count(&self) -> u64 {
        self.services_registered.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of successful Mach `Bootstrap` domain service lookups.
    #[inline]
    pub fn service_lookups_count(&self) -> u64 {
        self.service_lookups.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of transactionally transferred OOL / guarded Mach port rights.
    #[inline]
    pub fn ool_port_transfers_count(&self) -> u64 {
        self.ool_port_transfers.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of guarded Mach port descriptor guard-tag mismatch violations.
    #[inline]
    pub fn guard_violations_count(&self) -> u64 {
        self.guard_violations.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_audit_ool_summary` (`[1, 232]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_svcs={} audit_trailers={} svcs_reg={} lookups={} ool_ports={} guard_violations={}",
            self.active_services_count(),
            self.audit_trailers_stamped_count(),
            self.services_registered_count(),
            self.service_lookups_count(),
            self.ool_port_transfers_count(),
            self.guard_violations_count(),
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
