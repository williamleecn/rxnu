#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — /dev/tcc ioctl & telemetry helpers.

use super::*;

impl TccLwcrV30Subsystem {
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
        if pid == 0 || self.table.active_count() == 0 {
            return;
        }
        let has_pid = {
            let tbl = self.table.read();
            tbl.grants.iter().any(|g| g.responsible_pid == pid)
                || tbl
                    .resp_bindings
                    .iter()
                    .any(|b| b.child_pid == pid || b.responsible_pid == pid)
        };
        if !has_pid {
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
