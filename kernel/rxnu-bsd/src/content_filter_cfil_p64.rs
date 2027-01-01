#![forbid(unsafe_code)]

//! `/dev/cfil` VFS character-device `ioctl` / `read` / `poll` handlers, process-exit reaping,
//! inspection snapshots, and `sysctl kern.content_filter_v28_summary` (`[1, 226]`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    CfilAttachWire, CfilFilterInstance, CfilFilterSnapshot, CfilFlowSnapshot, CfilFlowState,
    CfilFlowVerdictWire, ContentFilterCfilSubsystem, CFIL_ATTACH_WIRE_LEN, CFIL_DETACH_WIRE_LEN,
    CFIL_FLOW_VERDICT_WIRE_LEN, CFIL_IOC_ATTACH_FILTER, CFIL_IOC_DETACH_FILTER,
    CFIL_IOC_EVAL_FLOW, RXNU_V28_BSD_SYSCALL_PARITY, RXNU_V28_MILESTONE_COUNT,
    RXNU_V28_RELEASE_TAG, RXNU_V28_VTD_DOMAINS,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

impl ContentFilterCfilSubsystem {
    /// Serves a newline-terminated human-readable `/dev/cfil` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/cfil`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Apple `NetworkExtension` `/dev/cfil` character device `ioctl` commands:
    /// - `CFIL_IOC_ATTACH_FILTER` (`0xC010_4601`)
    /// - `CFIL_IOC_EVAL_FLOW` (`0xC020_4602`)
    /// - `CFIL_IOC_DETACH_FILTER` (`0x8004_4603`)
    pub fn ioctl_dev_cfil(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            CFIL_IOC_ATTACH_FILTER => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_ATTACH_WIRE_LEN)?;
                let mut req = CfilAttachWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                req.out_kcunit = self.attach_filter_raw(
                    caller_euid,
                    proc.pid,
                    req.necp_control_unit,
                    req.flags,
                )?;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            CFIL_IOC_EVAL_FLOW => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_FLOW_VERDICT_WIRE_LEN)?;
                let req = CfilFlowVerdictWire::decode(&raw).ok_or(Errno::Einval)?;
                self.apply_flow_verdict_raw(
                    proc.pid,
                    req.kcunit,
                    req.sock_id,
                    req.verdict,
                    req.pass_offset,
                )?;
                if req.payload_bytes > 0 {
                    let _ = self.inspect_stream_chunk_raw(
                        req.kcunit,
                        req.sock_id,
                        req.payload_bytes,
                    )?;
                }
                Ok(0)
            }
            CFIL_IOC_DETACH_FILTER => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, CFIL_DETACH_WIRE_LEN)?;
                let kcunit = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.detach_filter_raw(proc.pid, kcunit)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit recovery: detaches every `ContentFilter` unit (`kcunit`) owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.table.active_pid_items() == 0 {
            return;
        }
        if !self
            .table
            .read()
            .filters
            .values()
            .any(|flt| flt.owner_pid == pid)
        {
            return;
        }
        let mut tbl = self.table.write();
        let owned_units: Vec<u32> = tbl
            .filters
            .iter()
            .filter_map(|(&kcunit, flt)| (flt.owner_pid == pid).then_some(kcunit))
            .collect();
        for kcunit in owned_units {
            tbl.filters.remove(&kcunit);
        }
    }

    /// Returns an immutable snapshot of `kcunit` if currently attached.
    pub fn inspect_filter(&self, kcunit: u32) -> Option<CfilFilterSnapshot> {
        self.table
            .read()
            .filters
            .get(&kcunit)
            .map(CfilFilterInstance::snapshot)
    }

    /// Returns an immutable snapshot of `(kcunit, sock_id)` if currently tracked.
    pub fn inspect_flow(&self, kcunit: u32, sock_id: u64) -> Option<CfilFlowSnapshot> {
        self.table
            .read()
            .filters
            .get(&kcunit)
            .and_then(|flt| flt.flows.get(&sock_id))
            .map(CfilFlowState::snapshot)
    }

    #[inline]
    pub fn active_filters_count(&self) -> usize {
        self.table.read().filters.len()
    }

    #[inline]
    pub fn tracked_flows_count(&self) -> usize {
        self.table
            .read()
            .filters
            .values()
            .map(|flt| flt.flows.len())
            .sum()
    }

    #[inline]
    pub fn filters_attached_count(&self) -> u64 {
        self.filters_attached.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn verdicts_applied_count(&self) -> u64 {
        self.verdicts_applied.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn verdict_drops_count(&self) -> u64 {
        self.verdict_drops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fast_passed_bytes_count(&self) -> u64 {
        self.fast_passed_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dropped_bytes_count(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.content_filter_v28_summary` (`[1, 226]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_filters={} tracked_flows={} filters_attached={} verdicts={} drops={} fast_pass_bytes={} dropped_bytes={}",
            RXNU_V28_RELEASE_TAG,
            RXNU_V28_MILESTONE_COUNT,
            RXNU_V28_VTD_DOMAINS,
            RXNU_V28_BSD_SYSCALL_PARITY,
            RXNU_V28_BSD_SYSCALL_PARITY,
            self.active_filters_count(),
            self.tracked_flows_count(),
            self.filters_attached_count(),
            self.verdicts_applied_count(),
            self.verdict_drops_count(),
            self.fast_passed_bytes_count(),
            self.dropped_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase29Hub` telemetry conventions.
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
