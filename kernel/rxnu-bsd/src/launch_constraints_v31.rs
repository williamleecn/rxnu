#![forbid(unsafe_code)]

//! Stage M160 (`v31.0.0` 160-Milestone & 32-VT-d-Domain Major Architecture GA!)
//! — macOS 15 Sequoia `LaunchConstraints` (Self / Parent / Responsible Process-Lineage Verdict
//! Engine) & Darwin 24.2 `GUARD_TYPE_VIRT_MEMORY` (`EXC_GUARD` VMA Region Protection
//! `/dev/launchcons`):
//! - Privileged Per-PID `LaunchConstraints` Rule Installation (`caller_euid == 0` -> `Eperm`,
//!   `target_pid != 0 && required_mask != 0` -> `Einval`)
//! - 3-Tier `Self / Parent / Responsible` Lineage Verdict Evaluation (`parent_pid == 1` satisfies
//!   `LC_REQ_PARENT_LAUNCHD`, `responsible_pid != 0`, effective requirement bitmask match)
//! - Page-Aligned Canonical User-VA `GUARD_TYPE_VIRT_MEMORY` (`5`) VMA Region Protection
//!   (`install_vma_guard_raw`, overlap-aware `check_vma_mutation_raw`, token-authenticated
//!   `uninstall_vma_guard_raw`)
//! - Character Device `/dev/launchcons` (`read_at`, `LC_IOC_EVAL_LINEAGE`, `LC_IOC_VMA_GUARD`),
//!   `on_process_exit`, and `sysctl [1, 241]` (`kern.launch_constraints_v31_summary`).

pub use crate::launch_constraints_v31_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/launchcons` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_LAUNCH_CONSTRAINTS_V31: LaunchConstraintsV31Subsystem =
    LaunchConstraintsV31Subsystem::new();

/// Read-only snapshot of an active `GUARD_TYPE_VIRT_MEMORY` protected VMA region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmaGuardSnapshot {
    pub pid: u32,
    pub base_va: u64,
    pub length: u64,
    pub guard_token: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LaunchRuleEntry {
    target_pid: u32,
    required_mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VmaGuardEntry {
    pid: u32,
    base_va: u64,
    length: u64,
    guard_token: u64,
}

struct LaunchConstraintsTable {
    launch_rules: Vec<LaunchRuleEntry>,
    vma_guards: Vec<VmaGuardEntry>,
}

impl LaunchConstraintsTable {
    const fn new() -> Self {
        Self {
            launch_rules: Vec::new(),
            vma_guards: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M160 (`v31.0.0` Major GA) macOS 15 Sequoia `LaunchConstraints` &
/// Darwin 24.2 `GUARD_TYPE_VIRT_MEMORY` (`EXC_GUARD` VMA protection) subsystem (`/dev/launchcons`).
pub struct LaunchConstraintsV31Subsystem {
    table: IrqRwLock<LaunchConstraintsTable>,
    constraint_allows: AtomicU64,
    constraint_denials: AtomicU64,
    vma_guards_installed: AtomicU64,
    vma_guard_violations: AtomicU64,
}

impl Default for LaunchConstraintsV31Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl LaunchConstraintsV31Subsystem {
    /// Const-constructible `LaunchConstraintsV31Subsystem` with empty policy/VMA tables and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(LaunchConstraintsTable::new()),
            constraint_allows: AtomicU64::new(0),
            constraint_denials: AtomicU64::new(0),
            vma_guards_installed: AtomicU64::new(0),
            vma_guard_violations: AtomicU64::new(0),
        }
    }

    /// Installs or updates a mandatory `LaunchConstraints` requirement bitmask for `target_pid`:
    /// - Requires root privilege (`caller_euid == 0`, otherwise `Err(Errno::Eperm)`).
    /// - Rejects `target_pid == 0 || required_mask == 0` with `Err(Errno::Einval)`.
    pub fn install_launch_rule_raw(
        &self,
        caller_euid: u32,
        target_pid: u32,
        required_mask: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if target_pid == 0 || required_mask == 0 {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if let Some(existing) = tbl
            .launch_rules
            .iter_mut()
            .find(|r| r.target_pid == target_pid)
        {
            existing.required_mask = required_mask;
        } else {
            tbl.launch_rules.push(LaunchRuleEntry {
                target_pid,
                required_mask,
            });
        }
        Ok(())
    }

    /// Returns any installed `LaunchConstraints` rule bitmask for `target_pid` (`0` if none).
    #[inline]
    pub fn installed_rule(&self, target_pid: u32) -> u32 {
        if target_pid == 0 {
            return 0;
        }
        self.table
            .read()
            .launch_rules
            .iter()
            .find(|r| r.target_pid == target_pid)
            .map_or(0, |r| r.required_mask)
    }

    /// Evaluates macOS 15 Sequoia `Self / Parent / Responsible` process-lineage launch constraints:
    /// - Rejects `self_pid == 0 || required_mask == 0` with `Err(Errno::Einval)`.
    /// - Combines `effective_req = required_mask | installed_rule(self_pid)`.
    /// - Automatically satisfies `LC_REQ_PARENT_LAUNCHD` in the effective actual lineage mask
    ///   when `parent_pid == 1`.
    /// - If `(effective_actual & effective_req) != effective_req || responsible_pid == 0`,
    ///   increments `constraint_denials` and returns `Err(Errno::Eperm)`.
    /// - Otherwise increments `constraint_allows` and returns `Ok(())`.
    pub fn evaluate_launch_lineage_raw(
        &self,
        self_pid: u32,
        parent_pid: u32,
        responsible_pid: u32,
        required_mask: u32,
        actual_lineage_mask: u32,
    ) -> BsdResult<()> {
        if self_pid == 0 || required_mask == 0 {
            return Err(Errno::Einval);
        }

        let effective_req = required_mask | self.installed_rule(self_pid);
        let effective_actual = if parent_pid == 1 {
            actual_lineage_mask | LC_REQ_PARENT_LAUNCHD
        } else {
            actual_lineage_mask
        };

        if (effective_actual & effective_req) != effective_req || responsible_pid == 0 {
            self.constraint_denials.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        } else {
            self.constraint_allows.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Installs a Darwin 24.2 `GUARD_TYPE_VIRT_MEMORY` (`5`) VMA guard on `[base_va, base_va + length)`:
    /// - Rejects `pid == 0`, `base_va == 0`, non-4KiB-aligned `base_va` or `length`, `length == 0`,
    ///   `guard_token == 0`, `base_va >= 0x0000_8000_0000_0000`, or overflowing/non-canonical end VA
    ///   with `Err(Errno::Einval)`.
    /// - Rejects overlapping guarded VMA ranges on the same `pid` with `Err(Errno::Eexist)`.
    /// - Records the guard and increments `vma_guards_installed`.
    pub fn install_vma_guard_raw(
        &self,
        pid: u32,
        base_va: u64,
        length: u64,
        guard_token: u64,
    ) -> BsdResult<()> {
        if pid == 0
            || base_va == 0
            || (base_va & VMA_GUARD_PAGE_MASK) != 0
            || length == 0
            || (length & VMA_GUARD_PAGE_MASK) != 0
            || guard_token == 0
            || base_va >= VMA_GUARD_USER_MAX_VA
        {
            return Err(Errno::Einval);
        }
        let end_va = base_va.checked_add(length).ok_or(Errno::Einval)?;
        if end_va > VMA_GUARD_USER_MAX_VA {
            return Err(Errno::Einval);
        }

        {
            let mut tbl = self.table.write();
            let overlaps = tbl.vma_guards.iter().any(|g| {
                let g_end = g.base_va.saturating_add(g.length);
                g.pid == pid && base_va < g_end && g.base_va < end_va
            });
            if overlaps {
                return Err(Errno::Eexist);
            }
            tbl.vma_guards.push(VmaGuardEntry {
                pid,
                base_va,
                length,
                guard_token,
            });
        }

        self.vma_guards_installed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Checks whether a VMA mutation (`munmap`, `mprotect`, `vm_deallocate`) on `[base_va, base_va + length)`
    /// violates an active `GUARD_TYPE_VIRT_MEMORY` region owned by `pid`:
    /// - Rejects `pid == 0`, `base_va == 0`, `length == 0`, or overflowing range with `Err(Errno::Einval)`.
    /// - If `[base_va, base_va + length)` overlaps any active guarded VMA on `pid` with
    ///   `supplied_token != guard_token`, increments `vma_guard_violations` and returns `Err(Errno::Eperm)`.
    /// - Otherwise returns `Ok(())`.
    pub fn check_vma_mutation_raw(
        &self,
        pid: u32,
        base_va: u64,
        length: u64,
        supplied_token: u64,
    ) -> BsdResult<()> {
        if pid == 0 || base_va == 0 || length == 0 {
            return Err(Errno::Einval);
        }
        let end_va = base_va.checked_add(length).ok_or(Errno::Einval)?;

        let violated = {
            let tbl = self.table.read();
            tbl.vma_guards.iter().any(|g| {
                let g_end = g.base_va.saturating_add(g.length);
                g.pid == pid
                    && base_va < g_end
                    && g.base_va < end_va
                    && g.guard_token != supplied_token
            })
        };

        if violated {
            self.vma_guard_violations.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        } else {
            Ok(())
        }
    }

    /// Uninstalls an active `GUARD_TYPE_VIRT_MEMORY` region at `(pid, base_va)`:
    /// - Returns `Err(Errno::Enoent)` if no guard exists at `(pid, base_va)`.
    /// - If `supplied_token != guard_token`, increments `vma_guard_violations` and returns `Err(Errno::Eperm)`.
    /// - Removes the VMA guard and returns `Ok(())`.
    pub fn uninstall_vma_guard_raw(
        &self,
        pid: u32,
        base_va: u64,
        supplied_token: u64,
    ) -> BsdResult<()> {
        let mut tbl = self.table.write();
        let idx = tbl
            .vma_guards
            .iter()
            .position(|g| g.pid == pid && g.base_va == base_va)
            .ok_or(Errno::Enoent)?;

        if tbl.vma_guards[idx].guard_token != supplied_token {
            drop(tbl);
            self.vma_guard_violations.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        tbl.vma_guards.remove(idx);
        Ok(())
    }

    /// Serves a newline-terminated human-readable `/dev/launchcons` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/launchcons`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services macOS 15 Sequoia `/dev/launchcons` character device `ioctl` commands:
    /// - `LC_IOC_EVAL_LINEAGE` (`0xC018_4701`)
    /// - `LC_IOC_VMA_GUARD` (`0xC020_4702`)
    pub fn ioctl_dev_launchcons(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        match cmd {
            LC_IOC_EVAL_LINEAGE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, LC_EVAL_WIRE_LEN)?;
                let mut req = LaunchConstraintEvalWire::decode(&raw).ok_or(Errno::Einval)?;
                self.evaluate_launch_lineage_raw(
                    req.self_pid,
                    req.parent_pid,
                    req.responsible_pid,
                    req.required_mask,
                    req.actual_lineage_mask,
                )?;
                req.out_verdict = LC_VERDICT_ALLOW;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            LC_IOC_VMA_GUARD => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, VMA_GUARD_WIRE_LEN)?;
                let req = VmaGuardWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    VMA_GUARD_OP_INSTALL => {
                        self.install_vma_guard_raw(
                            proc.pid,
                            req.base_va,
                            req.length,
                            req.guard_token,
                        )?;
                    }
                    VMA_GUARD_OP_MUNMAP_ATTEMPT => {
                        self.check_vma_mutation_raw(
                            proc.pid,
                            req.base_va,
                            req.length,
                            req.guard_token,
                        )?;
                    }
                    VMA_GUARD_OP_UNINSTALL => {
                        self.uninstall_vma_guard_raw(proc.pid, req.base_va, req.guard_token)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reclaims installed `LaunchConstraints` rules and active `GUARD_TYPE_VIRT_MEMORY` VMA guards for `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.launch_rules.retain(|r| r.target_pid != pid);
        tbl.vma_guards.retain(|g| g.pid != pid);
    }

    /// Returns a snapshot of all currently active `GUARD_TYPE_VIRT_MEMORY` VMA guards.
    pub fn snapshot_vma_guards(&self) -> Vec<VmaGuardSnapshot> {
        self.table
            .read()
            .vma_guards
            .iter()
            .map(|g| VmaGuardSnapshot {
                pid: g.pid,
                base_va: g.base_va,
                length: g.length,
                guard_token: g.guard_token,
            })
            .collect()
    }

    #[inline]
    pub fn active_vma_guards_count(&self) -> usize {
        self.table.read().vma_guards.len()
    }

    #[inline]
    pub fn active_launch_rules_count(&self) -> usize {
        self.table.read().launch_rules.len()
    }

    #[inline]
    pub fn constraint_allows_count(&self) -> u64 {
        self.constraint_allows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn constraint_denials_count(&self) -> u64 {
        self.constraint_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vma_guards_installed_count(&self) -> u64 {
        self.vma_guards_installed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vma_guard_violations_count(&self) -> u64 {
        self.vma_guard_violations.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.launch_constraints_v31_summary` (`[1, 241]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} vma_guards={} lc_allows={} lc_denials={} vma_violations={}",
            RXNU_V31_RELEASE_TAG,
            RXNU_V31_MILESTONE_COUNT,
            RXNU_V31_VTD_DOMAINS,
            RXNU_V31_BSD_SYSCALL_PARITY,
            RXNU_V31_BSD_SYSCALL_PARITY,
            self.active_vma_guards_count(),
            self.constraint_allows_count(),
            self.constraint_denials_count(),
            self.vma_guard_violations_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase32Hub` telemetry conventions.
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
