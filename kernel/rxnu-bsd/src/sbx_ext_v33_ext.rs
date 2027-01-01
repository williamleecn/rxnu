#![forbid(unsafe_code)]

//! Stage M170 (`v33.0.0` Major GA) — `/dev/sbxext` VFS Character Device `ioctl` / `read_at`
//! Handlers, Process Exit Cleanup, Lease Snapshots, and `sysctl [1, 251]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{SbxExtLeaseSnapshot, SbxExtV33Subsystem};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sbx_ext_v33_consts::{
    DEV_SBXEXT_PATH, MACF_MULTIPLEX_WIRE_LEN, RXNU_V33_MILESTONE_COUNT, RXNU_V33_RELEASE_TAG,
    RXNU_V33_VTD_DOMAINS, RXNU_V33_XNU_BSD_SYSCALLS, SBXEXT_IOC_ISSUE_CONSUME,
    SBXEXT_IOC_MACF_EVAL, SBX_EXT_DEFAULT_HMAC_KEY, SBX_EXT_TOKEN_WIRE_LEN,
};

impl SbxExtV33Subsystem {
    /// Services VFS `/dev/sbxext` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_sbxext(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            SBXEXT_IOC_ISSUE_CONSUME => SBX_EXT_TOKEN_WIRE_LEN,
            SBXEXT_IOC_MACF_EVAL => MACF_MULTIPLEX_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == SBXEXT_IOC_MACF_EVAL => {
                let _ = Self::write_user(proc, ptr, &raw);
                Err(Errno::Eperm)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/sbxext` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/sbxext`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/sbxext` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!("dev={} {}\n", DEV_SBXEXT_PATH, self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.sbx_ext_v33_summary` (`[1, 251]`) exact `v33.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_leases={} tokens_issued={} tokens_consumed={} macf_allows={} denials={}",
            RXNU_V33_RELEASE_TAG,
            RXNU_V33_MILESTONE_COUNT,
            RXNU_V33_VTD_DOMAINS,
            RXNU_V33_XNU_BSD_SYSCALLS,
            RXNU_V33_XNU_BSD_SYSCALLS,
            self.active_leases_count(),
            self.tokens_issued_count(),
            self.tokens_consumed_count(),
            self.macf_allows_count(),
            self.denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `Sandbox Extension` leases where `pid` is the issuer, target, or consumer.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_pid_items() == 0 {
            return;
        }
        if !self.table.read().leases.iter().any(|slot| {
            slot.issuer_pid == pid || slot.target_pid == pid || slot.consumer_pid == Some(pid)
        }) {
            return;
        }
        let mut tbl = self.table.write();
        tbl.leases.retain(|slot| {
            slot.issuer_pid != pid
                && slot.target_pid != pid
                && slot.consumer_pid != Some(pid)
        });
    }

    /// Resets all active capability leases, token ID allocator, HMAC secret key, and telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.secret_key = SBX_EXT_DEFAULT_HMAC_KEY;
            tbl.next_token_id = 1;
            tbl.leases.clear();
        }
        self.tokens_issued.store(0, Ordering::Relaxed);
        self.tokens_consumed.store(0, Ordering::Relaxed);
        self.macf_allows.store(0, Ordering::Relaxed);
        self.denials.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently active `Sandbox Extension` capability delegation leases.
    pub fn snapshot_leases(&self) -> Vec<SbxExtLeaseSnapshot> {
        self.table
            .read()
            .leases
            .iter()
            .map(|s| SbxExtLeaseSnapshot {
                token_id: s.token_id,
                issuer_pid: s.issuer_pid,
                target_pid: s.target_pid,
                ext_class: s.ext_class,
                flags: s.flags,
                resource_hash: s.resource_hash,
                hmac_tag: s.hmac_tag,
                consumed_count: s.consumed_count,
                consumer_pid: s.consumer_pid,
            })
            .collect()
    }

    #[inline]
    pub fn active_leases_count(&self) -> usize {
        self.table.read().leases.len()
    }

    #[inline]
    pub fn tokens_issued_count(&self) -> u64 {
        self.tokens_issued.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tokens_consumed_count(&self) -> u64 {
        self.tokens_consumed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn macf_allows_count(&self) -> u64 {
        self.macf_allows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn denials_count(&self) -> u64 {
        self.denials.load(Ordering::Relaxed)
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
