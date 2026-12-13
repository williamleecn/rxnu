#![forbid(unsafe_code)]

//! Stage M155 (`v30.0.0` Tricennial 155-Milestone & 31-VT-d-Domain Major Architecture GA!)
//! — Apple Darwin `TCC` (`responsible_pid` Attribution Chain) & `LightweightCodeRequirements`
//! (`LWCR` Bounded Constraint Verdict Plane `/dev/tcc`):
//! - Privileged `child_pid -> responsible_pid` Attribution Binding (`caller_euid == 0` -> `Eperm`,
//!   non-zero distinct PIDs -> `Einval`) & Bounded Cycle-Safe `TCC_MAX_RESP_CHAIN_HOPS` (`8`)
//!   Root `responsible_pid` Resolution
//! - Privileged `TCC` + `LWCR` Service Grant Installation (`caller_euid == 0` -> `Eperm`,
//!   `responsible_pid != 0 && service_mask in 1..=0xF` -> `Einval`)
//! - Kernel `TCC` + `LWCR` Verdict Evaluation (`service_id in 1..=4`, root `responsible_pid`
//!   attribution, service bit & required `LWCR` bitmask satisfaction -> `Ok(resp_pid)` or `Eperm`)
//! - Character Device `/dev/tcc` (`read_at`, `TCC_IOC_BIND_GRANT`, `TCC_IOC_EVAL_ACCESS`),
//!   `on_process_exit`, and `sysctl [1, 236]` (`kern.tcc_lwcr_v30_summary`).

pub use crate::tcc_lwcr_v30_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/tcc` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_TCC_LWCR_V30: TccLwcrV30Subsystem = TccLwcrV30Subsystem::new();

/// Read-only snapshot of an active `TCC` + `LWCR` grant keyed to a root `responsible_pid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TccGrantSnapshot {
    pub responsible_pid: u32,
    pub service_mask: u32,
    pub required_lwcr_mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TccGrantEntry {
    responsible_pid: u32,
    service_mask: u32,
    required_lwcr_mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResponsibleBinding {
    child_pid: u32,
    responsible_pid: u32,
}

struct TccPolicyTable {
    grants: Vec<TccGrantEntry>,
    resp_bindings: Vec<ResponsibleBinding>,
}

impl TccPolicyTable {
    const fn new() -> Self {
        Self {
            grants: Vec::new(),
            resp_bindings: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M155 (`v30.0.0` Tricennial GA) Apple Darwin `TCC` (`responsible_pid`
/// Attribution Chain) & `LightweightCodeRequirements` (`LWCR`) verdict engine (`/dev/tcc`).
pub struct TccLwcrV30Subsystem {
    table: IrqRwLock<TccPolicyTable>,
    grants_installed: AtomicU64,
    tcc_allows: AtomicU64,
    tcc_denials: AtomicU64,
}

impl Default for TccLwcrV30Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl TccLwcrV30Subsystem {
    /// Const-constructible `TccLwcrV30Subsystem` with empty policy tables and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(TccPolicyTable::new()),
            grants_installed: AtomicU64::new(0),
            tcc_allows: AtomicU64::new(0),
            tcc_denials: AtomicU64::new(0),
        }
    }

    /// Binds `child_pid -> responsible_pid` in the Darwin `TCC` attribution chain:
    /// - Requires root privilege (`caller_euid == 0`, otherwise `Err(Errno::Eperm)`).
    /// - Rejects `child_pid == 0 || responsible_pid == 0 || child_pid == responsible_pid`
    ///   with `Err(Errno::Einval)`.
    pub fn bind_responsible_pid_raw(
        &self,
        caller_euid: u32,
        child_pid: u32,
        responsible_pid: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if child_pid == 0 || responsible_pid == 0 || child_pid == responsible_pid {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if let Some(existing) = tbl
            .resp_bindings
            .iter_mut()
            .find(|b| b.child_pid == child_pid)
        {
            existing.responsible_pid = responsible_pid;
        } else {
            tbl.resp_bindings.push(ResponsibleBinding {
                child_pid,
                responsible_pid,
            });
        }
        Ok(())
    }

    /// Walks at most `TCC_MAX_RESP_CHAIN_HOPS` (`8`) hops along `pid -> parent_resp` without
    /// cycles and returns the root `responsible_pid`.
    pub fn resolve_responsible_pid(&self, pid: u32) -> u32 {
        if pid == 0 {
            return 0;
        }
        let tbl = self.table.read();
        let mut visited = [0u32; TCC_MAX_RESP_CHAIN_HOPS + 1];
        visited[0] = pid;
        let mut visited_len = 1usize;
        let mut curr = pid;

        for _ in 0..TCC_MAX_RESP_CHAIN_HOPS {
            let next_opt = tbl
                .resp_bindings
                .iter()
                .find(|b| b.child_pid == curr)
                .map(|b| b.responsible_pid);
            match next_opt {
                Some(next) if next != 0 && !visited[..visited_len].contains(&next) => {
                    curr = next;
                    visited[visited_len] = curr;
                    visited_len += 1;
                }
                _ => break,
            }
        }
        curr
    }

    /// Installs or updates a `TCC` service + `LWCR` constraint grant on `responsible_pid`:
    /// - Requires root privilege (`caller_euid == 0`, otherwise `Err(Errno::Eperm)`).
    /// - Validates `responsible_pid != 0`, `service_mask != 0`, and
    ///   `(service_mask & !TCC_SVC_VALID_MASK) == 0` (`!0xF`), returning `Err(Errno::Einval)`.
    /// - Clears any superseded `service_mask` bits on existing grants for `responsible_pid`,
    ///   installs the grant, and increments `grants_installed`.
    pub fn install_tcc_lwcr_grant_raw(
        &self,
        caller_euid: u32,
        responsible_pid: u32,
        service_mask: u32,
        required_lwcr_mask: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if responsible_pid == 0
            || service_mask == 0
            || (service_mask & !TCC_SVC_VALID_MASK) != 0
        {
            return Err(Errno::Einval);
        }

        {
            let mut tbl = self.table.write();
            for entry in tbl.grants.iter_mut() {
                if entry.responsible_pid == responsible_pid {
                    entry.service_mask &= !service_mask;
                }
            }
            tbl.grants.retain(|entry| entry.service_mask != 0);
            tbl.grants.push(TccGrantEntry {
                responsible_pid,
                service_mask,
                required_lwcr_mask,
            });
        }

        self.grants_installed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Evaluates Darwin `TCC` + `LWCR` access for `(caller_pid, service_id, caller_lwcr_mask)`:
    /// - Validates `caller_pid != 0` and `matches!(service_id, 1..=4)` (`Err(Errno::Einval)`).
    /// - Resolves `resp_pid = self.resolve_responsible_pid(caller_pid)`.
    /// - Checks if `resp_pid` holds an active grant covering `1 << (service_id - 1)` where
    ///   `(caller_lwcr_mask & grant.required_lwcr_mask) == grant.required_lwcr_mask`:
    ///   increments `tcc_allows` and returns `Ok(resp_pid)` on match, otherwise increments
    ///   `tcc_denials` and returns `Err(Errno::Eperm)`.
    pub fn evaluate_tcc_access_raw(
        &self,
        caller_pid: u32,
        service_id: u32,
        caller_lwcr_mask: u32,
    ) -> BsdResult<u32> {
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }
        let svc_bit = tcc_service_bit(service_id).ok_or(Errno::Einval)?;
        let resp_pid = self.resolve_responsible_pid(caller_pid);

        let allowed = {
            let tbl = self.table.read();
            tbl.grants.iter().any(|grant| {
                grant.responsible_pid == resp_pid
                    && (grant.service_mask & svc_bit) != 0
                    && (caller_lwcr_mask & grant.required_lwcr_mask) == grant.required_lwcr_mask
            })
        };

        if allowed {
            self.tcc_allows.fetch_add(1, Ordering::Relaxed);
            Ok(resp_pid)
        } else {
            self.tcc_denials.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        }
    }

    /// Serves a newline-terminated human-readable `/dev/tcc` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcc`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Apple Darwin `/dev/tcc` character device `ioctl` commands:
    /// - `TCC_IOC_BIND_GRANT` (`0xC018_5411`)
    /// - `TCC_IOC_EVAL_ACCESS` (`0xC018_5412`)
    pub fn ioctl_dev_tcc(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        match cmd {
            TCC_IOC_BIND_GRANT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, TCC_GRANT_WIRE_LEN)?;
                let req = TccGrantWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                match req.op {
                    TCC_OP_INSTALL_GRANT => {
                        let resp_pid = if req.responsible_pid != 0 {
                            req.responsible_pid
                        } else {
                            req.target_pid
                        };
                        self.install_tcc_lwcr_grant_raw(
                            caller_euid,
                            resp_pid,
                            req.service_mask,
                            req.required_lwcr_mask,
                        )?;
                    }
                    TCC_OP_BIND_RESPONSIBLE => {
                        self.bind_responsible_pid_raw(
                            caller_euid,
                            req.target_pid,
                            req.responsible_pid,
                        )?;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            TCC_IOC_EVAL_ACCESS => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, TCC_EVAL_WIRE_LEN)?;
                let mut req = TccEvalWire::decode(&raw).ok_or(Errno::Einval)?;
                let resp_pid = self.evaluate_tcc_access_raw(
                    req.caller_pid,
                    req.service_id,
                    req.caller_lwcr_mask,
                )?;
                req.out_responsible_pid = resp_pid;
                req.out_verdict = TCC_VERDICT_ALLOW;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reclaims active `TCC` grants and `responsible_pid` attribution bindings associated with `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.grants.retain(|g| g.responsible_pid != pid);
        tbl.resp_bindings
            .retain(|b| b.child_pid != pid && b.responsible_pid != pid);
    }

    /// Returns a snapshot of all currently active `TCC` + `LWCR` grants.
    pub fn snapshot_grants(&self) -> Vec<TccGrantSnapshot> {
        self.table
            .read()
            .grants
            .iter()
            .map(|g| TccGrantSnapshot {
                responsible_pid: g.responsible_pid,
                service_mask: g.service_mask,
                required_lwcr_mask: g.required_lwcr_mask,
            })
            .collect()
    }

    #[inline]
    pub fn active_grants_count(&self) -> usize {
        self.table.read().grants.len()
    }

    #[inline]
    pub fn responsible_bindings_count(&self) -> usize {
        self.table.read().resp_bindings.len()
    }

    #[inline]
    pub fn grants_installed_count(&self) -> u64 {
        self.grants_installed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tcc_allows_count(&self) -> u64 {
        self.tcc_allows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tcc_denials_count(&self) -> u64 {
        self.tcc_denials.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.tcc_lwcr_v30_summary` (`[1, 236]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_grants={} grants_installed={} allows={} denials={}",
            RXNU_V30_RELEASE_TAG,
            RXNU_V30_MILESTONE_COUNT,
            RXNU_V30_VTD_DOMAINS,
            RXNU_V30_BSD_SYSCALL_PARITY,
            RXNU_V30_BSD_SYSCALL_PARITY,
            self.active_grants_count(),
            self.grants_installed_count(),
            self.tcc_allows_count(),
            self.tcc_denials_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase31Hub` telemetry conventions.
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
