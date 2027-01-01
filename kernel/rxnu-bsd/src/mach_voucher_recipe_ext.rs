#![forbid(unsafe_code)]

//! `/dev/machvoucher` character device VFS entry points, process-exit reference teardown,
//! and `sysctl [1, 262]` (`kern.mach_voucher_recipe_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl MachVoucherRecipeSubsystem {
    /// Services Darwin `/dev/machvoucher` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machvoucher(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MVCH_IOC_CREATE_RECIPE => MACH_VOUCHER_CREATE_WIRE_LEN,
            MVCH_IOC_EXTRACT_ATTR => MACH_VOUCHER_EXTRACT_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machvoucher` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machvoucher`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machvoucher` character device status snapshot.
    pub fn format_status(&self) -> String {
        let st = self.state.read();
        format!(
            "dev={} sysctl_oid={} active_vouchers={} recipes_composed={} dedup_hits={} attr_extractions={} perm_denials={}\n",
            DEV_MACHVOUCHER_PATH,
            KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID,
            st.vouchers.len(),
            st.recipes_composed,
            st.dedup_hits,
            st.attr_extractions,
            st.perm_denials,
        )
    }

    /// Formats `sysctl kern.mach_voucher_recipe_summary` (`[1, 262]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_vouchers={} recipes_composed={} dedup_hits={} attr_extractions={} perm_denials={}",
            st.vouchers.len(),
            st.recipes_composed,
            st.dedup_hits,
            st.attr_extractions,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching RXNU `sysctl` & phase hub conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Releases all voucher references held by `pid` and reaps any voucher whose `ref_count` drops
    /// to zero from both the active table and the content-addressed deduplication index.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().vouchers.values().any(|v| v.pid_refs.contains_key(&pid)) {
            return;
        }
        let mut st = self.state.write();
        for voucher in st.vouchers.values_mut() {
            if let Some(held) = voucher.pid_refs.remove(&pid) {
                voucher.ref_count = voucher.ref_count.saturating_sub(held);
            }
        }
        st.vouchers.retain(|_, v| v.ref_count > 0);
        let active_vouchers = &st.vouchers;
        let mut stale_tuples = Vec::new();
        for (&tuple, &vid) in &st.dedup_index {
            if !active_vouchers.contains_key(&vid) {
                stale_tuples.push(tuple);
            }
        }
        for tuple in stale_tuples {
            st.dedup_index.remove(&tuple);
        }
    }

    /// Atomically clears all active Mach vouchers, resets `voucher_id` allocation back to `1`,
    /// and zeroes all composition, deduplication, extraction, and permission-denial counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachVoucherRecipeState::new();
    }

    /// Returns the number of currently active deduplicated Mach vouchers.
    #[inline]
    pub fn active_vouchers_count(&self) -> usize {
        self.state.read().vouchers.len()
    }

    /// Returns the cumulative count of `MVCH_OP_COMPOSE` operations succeeded.
    #[inline]
    pub fn recipes_composed_count(&self) -> u64 {
        self.state.read().recipes_composed
    }

    /// Returns the cumulative count of content-addressed deduplication cache hits.
    #[inline]
    pub fn dedup_hits_count(&self) -> u64 {
        self.state.read().dedup_hits
    }

    /// Returns the cumulative count of `MVCH_IOC_EXTRACT_ATTR` redemptions succeeded.
    #[inline]
    pub fn attr_extractions_count(&self) -> u64 {
        self.state.read().attr_extractions
    }

    /// Returns the cumulative count of `Eperm` privilege/reference denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns `(key_mask, ref_count)` for `voucher_id` when active.
    #[inline]
    pub fn voucher_metadata(&self, voucher_id: u32) -> Option<(u32, u32)> {
        let st = self.state.read();
        st.vouchers
            .get(&voucher_id)
            .map(|v| (v.tuple.key_mask, v.ref_count))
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
