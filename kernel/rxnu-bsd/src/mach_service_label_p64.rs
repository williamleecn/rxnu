#![forbid(unsafe_code)]

//! `/dev/machlabel` character-device `read_at` / `ioctl_dev_machlabel` handlers,
//! process-exit reaping, and `sysctl [1, 242]` telemetry counters.

use super::*;
use alloc::format;
use alloc::vec::Vec;

use crate::proc::BsdProcess;

impl MachServiceLabelSubsystem {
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
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        {
            let st = self.state.read();
            let has_label = st.service_labels.values().any(|slot| slot.owner_pid == pid);
            let has_conn = has_label
                || st
                    .connections
                    .values()
                    .any(|conn| conn.client_pid == pid || conn.owner_pid == pid);
            if !has_conn {
                return;
            }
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
