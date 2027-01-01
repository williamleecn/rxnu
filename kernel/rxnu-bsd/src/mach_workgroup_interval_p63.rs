#![forbid(unsafe_code)]

//! `/dev/machwg` Character Device `ioctl`, VFS `read_at`, Process-Exit Cleanup, and
//! `sysctl kern.mach_workgroup_interval_summary` (`[1, 257]`) Telemetry
//! (extracted from `mach_workgroup_interval.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{MachWorkgroupIntervalState, MachWorkgroupIntervalSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::mach_workgroup_interval_consts::*;
use crate::proc::BsdProcess;

impl MachWorkgroupIntervalSubsystem {
    /// Services Darwin `/dev/machwg` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machwg(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MWG_IOC_MEMBERSHIP => MACH_WG_MEMBERSHIP_WIRE_LEN,
            MWG_IOC_FRAME_DEADLINE => MACH_WI_FRAME_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machwg` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machwg`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machwg` character device status snapshot.
    pub fn format_status(&self) -> String {
        let st = self.state.read();
        format!(
            "dev={} sysctl_oid={} active_groups={} active_members={} frames_on_time={} deadline_misses={} token_denials={}\n",
            DEV_MACHWG_PATH,
            KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID,
            st.groups.len(),
            st.total_active_members(),
            st.frames_on_time,
            st.deadline_misses,
            st.token_denials,
        )
    }

    /// Formats `sysctl kern.mach_workgroup_interval_summary` (`[1, 257]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_groups={} active_members={} frames_on_time={} deadline_misses={} token_denials={}",
            st.groups.len(),
            st.total_active_members(),
            st.frames_on_time,
            st.deadline_misses,
            st.token_denials,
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

    /// Scrubs all `(pid, tid)` thread memberships owned by `pid` across every `os_workgroup` and
    /// reaps groups whose creator process has exited once they have zero surviving members.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        {
            let st = self.state.read();
            let has_match = st.groups.values().any(|g| {
                g.members.iter().any(|&(mpid, _)| mpid == pid)
                    || (g.creator_pid == pid && (!g.creator_exited || g.members.is_empty()))
            });
            if !has_match {
                return;
            }
        }
        let mut st = self.state.write();
        for group in st.groups.values_mut() {
            group.members.retain(|&(mpid, _)| mpid != pid);
            if group.creator_pid == pid {
                group.creator_exited = true;
            }
        }
        st.groups
            .retain(|_, group| !(group.creator_exited && group.members.is_empty()));
    }

    /// Atomically clears all `os_workgroup` arenas, resets `wg_id` allocation back to
    /// `MWG_ID_BASE` (`0xD101`), and zeroes all frame/denial telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachWorkgroupIntervalState::new();
    }

    #[inline]
    pub fn active_groups_count(&self) -> usize {
        self.state.read().groups.len()
    }

    #[inline]
    pub fn active_members_count(&self) -> usize {
        self.state.read().total_active_members()
    }

    #[inline]
    pub fn frames_on_time_count(&self) -> u64 {
        self.state.read().frames_on_time
    }

    #[inline]
    pub fn deadline_misses_count(&self) -> u64 {
        self.state.read().deadline_misses
    }

    #[inline]
    pub fn token_denials_count(&self) -> u64 {
        self.state.read().token_denials
    }

    /// Returns `(wg_type, target_qos, last_frame_seq, last_elapsed_ns)` for `wg_id` when active.
    #[inline]
    pub fn group_metadata(&self, wg_id: u32) -> Option<(u32, u32, u32, u64)> {
        let st = self.state.read();
        st.groups.get(&wg_id).map(|g| {
            (
                g.wg_type,
                g.target_qos,
                g.last_frame_seq,
                g.last_elapsed_ns,
            )
        })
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
