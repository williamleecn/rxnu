#![forbid(unsafe_code)]

//! `/dev/launchcons` character-device `read_at` / `ioctl_dev_launchcons` handlers,
//! process-exit cleanup, and `sysctl [1, 241]` telemetry counters.

use super::*;
use alloc::format;
use alloc::string::String;

use crate::proc::BsdProcess;

impl LaunchConstraintsV31Subsystem {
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
        if pid == 0 || self.table.active_count() == 0 {
            return;
        }
        let has_pid = {
            let tbl = self.table.read();
            tbl.launch_rules.iter().any(|r| r.target_pid == pid)
                || tbl.vma_guards.iter().any(|g| g.pid == pid)
        };
        if !has_pid {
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
