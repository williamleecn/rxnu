#![forbid(unsafe_code)]

//! Stage M165 (`v32.0.0` Major GA) — `/dev/runningboard` VFS Character Device `read_at` / `ioctl`
//! Handlers, Process Exit Cleanup, Domain Snapshots, and `sysctl [1, 246]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{EntitlementDomainSnapshot, RbsAssertionSnapshot, RunningBoardV32Subsystem};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::runningboard_v32_consts::{
    EntitlementSealWire, RbsAssertionWire, ENTITLEMENT_SEAL_WIRE_LEN, ENT_OP_GRANT_DYNAMIC,
    ENT_OP_SEAL_IRREVERSIBLE, ENT_SEAL_IRREVERSIBLE, ENT_SEAL_UNSEALED, RBS_ASSERTION_WIRE_LEN,
    RBS_IOC_ASSERTION, RBS_IOC_ENTITLEMENT_SEAL, RBS_OP_ACQUIRE, RBS_OP_INVALIDATE,
    RXNU_V32_BSD_SYSCALL_PARITY, RXNU_V32_MILESTONE_COUNT, RXNU_V32_RELEASE_TAG,
    RXNU_V32_VTD_DOMAINS,
};

impl RunningBoardV32Subsystem {
    /// Serves a newline-terminated human-readable `/dev/runningboard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/runningboard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin 24.2 `/dev/runningboard` character device `ioctl` commands:
    /// - `RBS_IOC_ASSERTION` (`0xC018_5201`)
    /// - `RBS_IOC_ENTITLEMENT_SEAL` (`0xC010_5202`)
    pub fn ioctl_dev_runningboard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        match cmd {
            RBS_IOC_ASSERTION => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, RBS_ASSERTION_WIRE_LEN)?;
                let mut req = RbsAssertionWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    RBS_OP_ACQUIRE => {
                        let target_pid = if req.target_pid != 0 {
                            req.target_pid
                        } else {
                            proc.pid
                        };
                        let (assertion_id, effective_role) = self.acquire_rbs_assertion_raw(
                            proc.pid,
                            target_pid,
                            req.role,
                            req.grant_mask,
                        )?;
                        req.target_pid = target_pid;
                        req.assertion_id = assertion_id;
                        req.out_effective_role = u32::from(effective_role);
                    }
                    RBS_OP_INVALIDATE => {
                        let effective_role =
                            self.invalidate_rbs_assertion_raw(proc.pid, req.assertion_id)?;
                        req.out_effective_role = u32::from(effective_role);
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            RBS_IOC_ENTITLEMENT_SEAL => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, ENTITLEMENT_SEAL_WIRE_LEN)?;
                let mut req = EntitlementSealWire::decode(&raw).ok_or(Errno::Einval)?;
                let target_pid = if req.target_pid != 0 {
                    req.target_pid
                } else {
                    proc.pid
                };
                match req.op {
                    ENT_OP_GRANT_DYNAMIC => {
                        let new_mask =
                            self.grant_dynamic_entitlement_raw(target_pid, req.entitlement_mask)?;
                        req.target_pid = target_pid;
                        req.entitlement_mask = new_mask;
                        req.out_sealed = if self.is_entitlement_domain_sealed(target_pid) {
                            ENT_SEAL_IRREVERSIBLE
                        } else {
                            ENT_SEAL_UNSEALED
                        };
                    }
                    ENT_OP_SEAL_IRREVERSIBLE => {
                        self.seal_entitlement_domain_raw(target_pid)?;
                        req.target_pid = target_pid;
                        req.entitlement_mask = self.entitlement_mask_for_pid(target_pid);
                        req.out_sealed = ENT_SEAL_IRREVERSIBLE;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reaps all active `RBSAssertion`s originated by or targeting `pid`, as well as `pid`'s
    /// dynamic entitlement domain record, upon process termination.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        {
            let tbl = self.table.read();
            let has_match = tbl
                .assertions
                .iter()
                .any(|a| a.originator_pid == pid || a.target_pid == pid)
                || tbl.entitlements.iter().any(|e| e.pid == pid);
            if !has_match {
                return;
            }
        }
        let mut tbl = self.table.write();
        tbl.assertions
            .retain(|a| a.originator_pid != pid && a.target_pid != pid);
        tbl.entitlements.retain(|e| e.pid != pid);
    }

    /// Returns a snapshot of all currently active `RunningBoard` assertions.
    pub fn snapshot_assertions(&self) -> Vec<RbsAssertionSnapshot> {
        self.table
            .read()
            .assertions
            .iter()
            .map(|a| RbsAssertionSnapshot {
                assertion_id: a.assertion_id,
                originator_pid: a.originator_pid,
                target_pid: a.target_pid,
                role: a.role,
                grant_mask: a.grant_mask,
            })
            .collect()
    }

    /// Returns a snapshot of all tracked per-PID dynamic entitlement domains.
    pub fn snapshot_entitlement_domains(&self) -> Vec<EntitlementDomainSnapshot> {
        self.table
            .read()
            .entitlements
            .iter()
            .map(|e| EntitlementDomainSnapshot {
                pid: e.pid,
                entitlement_mask: e.entitlement_mask,
                sealed: e.sealed,
            })
            .collect()
    }

    #[inline]
    pub fn active_assertions_count(&self) -> usize {
        self.table.read().assertions.len()
    }

    #[inline]
    pub fn assertions_acquired_count(&self) -> u64 {
        self.assertions_acquired.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn assertions_invalidated_count(&self) -> u64 {
        self.assertions_invalidated.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dynamic_grants_count(&self) -> u64 {
        self.dynamic_grants.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn domains_sealed_count(&self) -> u64 {
        self.domains_sealed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn seal_violations_count(&self) -> u64 {
        self.seal_violations.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.runningboard_v32_summary` (`[1, 246]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_asserts={} acquired={} sealed={} seal_violations={}",
            RXNU_V32_RELEASE_TAG,
            RXNU_V32_MILESTONE_COUNT,
            RXNU_V32_VTD_DOMAINS,
            RXNU_V32_BSD_SYSCALL_PARITY,
            RXNU_V32_BSD_SYSCALL_PARITY,
            self.active_assertions_count(),
            self.assertions_acquired_count(),
            self.domains_sealed_count(),
            self.seal_violations_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase33Hub` telemetry conventions.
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
