#![forbid(unsafe_code)]

//! Stage M176 (`v34.1.0`, Phase XXXVI) — Darwin 24.2 Mach `os_workgroup` Cooperative Real-Time
//! Thread Group & Parallel `work_interval` Frame Deadline Arena (`/dev/machwg`, `sysctl [1, 257]`
//! `kern.mach_workgroup_interval_summary`):
//! - Bounded `MWG_MAX_GROUPS` (`32`) `os_workgroup` table (`wg_id >= 0xD101`) supporting
//!   `MWG_TYPE_DEFAULT` (`1`), privileged `MWG_TYPE_COREAUDIO_REALTIME` (`2`, `euid == 0`),
//!   `MWG_TYPE_METAL_FRAME` (`3`), and `MWG_TYPE_HID_COMPOSITOR` (`4`) with up to
//!   `MWG_MAX_THREADS` (`32`) cooperative `(pid, tid)` thread members per group
//! - Keyed 64-bit SipHash-2-4 `join_token` capability issuance and constant-time XOR verification
//!   (`(group.join_token ^ in_join_token) == 0`) with `token_denials` telemetry on `Eperm`
//! - Parallel `work_interval` frame deadline accounting (`MWG_IOC_FRAME_DEADLINE`) computing
//!   `budget_ns` & microsecond slack/overrun `out_delta_us`, elevating `out_coop_boosted` when
//!   `consumer_waiting != 0` and `< 25%` frame budget remains (`rem_ns * 4 < budget_ns`) or on
//!   deadline miss, plus `on_process_exit(pid)` membership & empty creator-group teardown.

pub use crate::mach_workgroup_interval_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machwg` Darwin 24.2 Mach `os_workgroup` Cooperative Real-Time Thread Group
/// & Parallel `work_interval` Frame Deadline Arena subsystem instance.
pub static GLOBAL_MACH_WORKGROUP_INTERVAL: MachWorkgroupIntervalSubsystem =
    MachWorkgroupIntervalSubsystem::new();

#[derive(Clone)]
struct ManagedWorkgroup {
    creator_pid: u32,
    creator_exited: bool,
    wg_type: u32,
    target_qos: u32,
    join_token: u64,
    members: Vec<(u32, u32)>,
    last_frame_seq: u32,
    last_elapsed_ns: u64,
}

impl ManagedWorkgroup {
    #[inline]
    fn has_pid(&self, pid: u32) -> bool {
        self.members.iter().any(|&(mpid, _)| mpid == pid)
    }
}

struct MachWorkgroupIntervalState {
    next_wg_id: u32,
    token_nonce: u64,
    groups: BTreeMap<u32, ManagedWorkgroup>,
    frames_on_time: u64,
    deadline_misses: u64,
    token_denials: u64,
}

impl MachWorkgroupIntervalState {
    const fn new() -> Self {
        Self {
            next_wg_id: MWG_ID_BASE,
            token_nonce: 0,
            groups: BTreeMap::new(),
            frames_on_time: 0,
            deadline_misses: 0,
            token_denials: 0,
        }
    }

    fn alloc_wg_id(&mut self) -> u32 {
        let mut candidate = if self.next_wg_id < MWG_ID_BASE {
            MWG_ID_BASE
        } else {
            self.next_wg_id
        };
        while self.groups.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1);
            if candidate < MWG_ID_BASE {
                candidate = MWG_ID_BASE;
            }
        }
        let next = candidate.wrapping_add(1);
        self.next_wg_id = if next < MWG_ID_BASE {
            MWG_ID_BASE
        } else {
            next
        };
        candidate
    }

    fn total_active_members(&self) -> usize {
        self.groups.values().map(|g| g.members.len()).sum()
    }
}

/// Kernel-wide Stage M176 (`v34.1.0`) Darwin 24.2 Mach `os_workgroup` Cooperative Real-Time
/// Thread Group & Parallel `work_interval` Frame Deadline Arena (`/dev/machwg`).
pub struct MachWorkgroupIntervalSubsystem {
    state: IrqRwLock<MachWorkgroupIntervalState>,
}

impl Default for MachWorkgroupIntervalSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachWorkgroupIntervalSubsystem {
    /// Const-constructible `MachWorkgroupIntervalSubsystem` initialized with an empty
    /// `os_workgroup` table (`wg_id >= 0xD101`) and zeroed frame/denial telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachWorkgroupIntervalState::new()),
        }
    }

    /// Executes `/dev/machwg` buffer-slice `ioctl` commands:
    /// - `MWG_IOC_MEMBERSHIP` (`0xC028_5701`, `40` bytes): `CREATE_GROUP` (`1`),
    ///   `JOIN_MEMBER` (`2`), `LEAVE_MEMBER` (`3`), and `DESTROY_GROUP` (`4`).
    /// - `MWG_IOC_FRAME_DEADLINE` (`0xC030_5702`, `48` bytes): parallel `work_interval`
    ///   frame deadline telemetry and `< 25%` remaining-budget cooperative QoS boost evaluation.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MWG_IOC_MEMBERSHIP => {
                self.handle_ioc_membership(caller_pid, caller_euid, arg_buf)
            }
            MWG_IOC_FRAME_DEADLINE => {
                self.handle_ioc_frame_deadline(caller_pid, caller_euid, arg_buf)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_membership(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachWorkgroupMembershipWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MWG_OP_CREATE_GROUP => {
                if caller_pid == 0
                    || !is_valid_workgroup_type(req.wg_type)
                    || !is_valid_workgroup_qos(req.target_qos)
                {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if req.wg_type == MWG_TYPE_COREAUDIO_REALTIME && caller_euid != 0 {
                    st.token_denials = st.token_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                if st.groups.len() >= MWG_MAX_GROUPS {
                    return Err(Errno::Enomem);
                }

                let wg_id = st.alloc_wg_id();
                st.token_nonce = st.token_nonce.wrapping_add(1);
                let join_token = compute_workgroup_join_token(
                    MWG_TOKEN_BOOT_K0,
                    MWG_TOKEN_BOOT_K1,
                    wg_id,
                    caller_pid,
                    req.wg_type,
                    st.token_nonce,
                );

                let mut members = Vec::new();
                if req.tid != 0 {
                    members.push((caller_pid, req.tid));
                }
                let out_member_count = members.len() as u32;
                st.groups.insert(
                    wg_id,
                    ManagedWorkgroup {
                        creator_pid: caller_pid,
                        creator_exited: false,
                        wg_type: req.wg_type,
                        target_qos: req.target_qos,
                        join_token,
                        members,
                        last_frame_seq: 0,
                        last_elapsed_ns: 0,
                    },
                );
                drop(st);

                req.wg_id = wg_id;
                req.join_token = join_token;
                req.out_member_count = out_member_count;
                req.out_effective_qos = req.target_qos;
                arg_buf[..MACH_WG_MEMBERSHIP_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_WG_MEMBERSHIP_WIRE_LEN)
            }
            MWG_OP_JOIN_MEMBER => {
                if caller_pid == 0 || req.tid == 0 {
                    return Err(Errno::Einval);
                }
                let mut st = self.state.write();
                let expected_token = st
                    .groups
                    .get(&req.wg_id)
                    .ok_or(Errno::Enoent)?
                    .join_token;
                if !constant_time_token_eq(expected_token, req.join_token) {
                    st.token_denials = st.token_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let (out_member_count, out_effective_qos) = {
                    let group = st.groups.get_mut(&req.wg_id).ok_or(Errno::Enoent)?;
                    let member_key = (caller_pid, req.tid);
                    if !group.members.contains(&member_key) {
                        if group.members.len() >= MWG_MAX_THREADS {
                            return Err(Errno::Enomem);
                        }
                        group.members.push(member_key);
                    }
                    (group.members.len() as u32, group.target_qos)
                };
                drop(st);

                req.out_member_count = out_member_count;
                req.out_effective_qos = out_effective_qos;
                arg_buf[..MACH_WG_MEMBERSHIP_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_WG_MEMBERSHIP_WIRE_LEN)
            }
            MWG_OP_LEAVE_MEMBER => {
                let mut st = self.state.write();
                let out_member_count = {
                    let group = st.groups.get_mut(&req.wg_id).ok_or(Errno::Enoent)?;
                    let pos = group
                        .members
                        .iter()
                        .position(|&m| m == (caller_pid, req.tid))
                        .ok_or(Errno::Enoent)?;
                    group.members.remove(pos);
                    group.members.len() as u32
                };
                drop(st);

                req.out_member_count = out_member_count;
                req.out_effective_qos = 0;
                arg_buf[..MACH_WG_MEMBERSHIP_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_WG_MEMBERSHIP_WIRE_LEN)
            }
            MWG_OP_DESTROY_GROUP => {
                let mut st = self.state.write();
                let creator_pid = st
                    .groups
                    .get(&req.wg_id)
                    .ok_or(Errno::Enoent)?
                    .creator_pid;
                if creator_pid != caller_pid && caller_euid != 0 {
                    st.token_denials = st.token_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                st.groups.remove(&req.wg_id);
                drop(st);

                req.out_member_count = 0;
                req.out_effective_qos = 0;
                arg_buf[..MACH_WG_MEMBERSHIP_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_WG_MEMBERSHIP_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    fn handle_ioc_frame_deadline(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachWorkIntervalFrameWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.frame_seq == 0 {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if !st.groups.contains_key(&req.wg_id) {
            return Err(Errno::Enoent);
        }
        if req.deadline_ns <= req.start_ns || req.finish_ns < req.start_ns {
            return Err(Errno::Einval);
        }

        let authorized = {
            let group = &st.groups[&req.wg_id];
            caller_pid == group.creator_pid || group.has_pid(caller_pid) || caller_euid == 0
        };
        if !authorized {
            st.token_denials = st.token_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        let budget_ns = req.deadline_ns - req.start_ns;
        let elapsed_ns = req.finish_ns - req.start_ns;

        if req.finish_ns <= req.deadline_ns {
            let rem_ns = req.deadline_ns - req.finish_ns;
            req.out_on_time = 1;
            req.out_delta_us = (rem_ns / 1000) as u32;
            req.out_coop_boosted = if req.consumer_waiting != 0
                && (rem_ns as u128) * 4 < (budget_ns as u128)
            {
                1
            } else {
                0
            };
            st.frames_on_time = st.frames_on_time.saturating_add(1);
        } else {
            let over_ns = req.finish_ns - req.deadline_ns;
            req.out_on_time = 0;
            req.out_delta_us = (over_ns / 1000) as u32;
            req.out_coop_boosted = u32::from(req.consumer_waiting != 0);
            st.deadline_misses = st.deadline_misses.saturating_add(1);
        }

        if let Some(group) = st.groups.get_mut(&req.wg_id) {
            group.last_frame_seq = req.frame_seq;
            group.last_elapsed_ns = elapsed_ns;
        }
        drop(st);

        arg_buf[..MACH_WI_FRAME_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(MACH_WI_FRAME_WIRE_LEN)
    }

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
        if pid == 0 {
            return;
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

    /// Returns the number of currently active `os_workgroup` arenas.
    #[inline]
    pub fn active_groups_count(&self) -> usize {
        self.state.read().groups.len()
    }

    /// Returns the total number of active member threads across all `os_workgroup` arenas.
    #[inline]
    pub fn active_members_count(&self) -> usize {
        self.state.read().total_active_members()
    }

    /// Returns the cumulative count of on-time `work_interval` frames (`finish_ns <= deadline_ns`).
    #[inline]
    pub fn frames_on_time_count(&self) -> u64 {
        self.state.read().frames_on_time
    }

    /// Returns the cumulative count of missed `work_interval` deadlines (`finish_ns > deadline_ns`).
    #[inline]
    pub fn deadline_misses_count(&self) -> u64 {
        self.state.read().deadline_misses
    }

    /// Returns the cumulative count of `Eperm` token/privilege denials.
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
