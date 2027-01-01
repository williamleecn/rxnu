#![forbid(unsafe_code)]

//! Stage M176 (`v34.1.0`, Phase XXXVI) — Darwin 24.2 Mach `os_workgroup` Cooperative Real-Time
//! Thread Group & Parallel `work_interval` Frame Deadline Arena (`/dev/machwg`, `sysctl [1, 257]`
//! `kern.mach_workgroup_interval_summary`).

#[path = "mach_workgroup_interval_p63.rs"]
mod mach_workgroup_interval_p63;

pub use crate::mach_workgroup_interval_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
    state: ActivePidRwLock<MachWorkgroupIntervalState>,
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
            state: ActivePidRwLock::new(MachWorkgroupIntervalState::new()),
        }
    }

    /// Executes `/dev/machwg` buffer-slice `ioctl` commands:
    /// - `MWG_IOC_MEMBERSHIP` (`0xC028_5701`, `40` bytes)
    /// - `MWG_IOC_FRAME_DEADLINE` (`0xC030_5702`, `48` bytes)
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
}

trait PidItemCount {
    fn active_pid_item_count(&self) -> usize;
}

struct ActivePidRwLock<T: PidItemCount> {
    lock: IrqRwLock<T>,
    active_pid_items: core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> ActivePidRwLock<T> {
    const fn new(inner: T) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(core::sync::atomic::Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> ActivePidWriteGuard<'_, T> {
        ActivePidWriteGuard {
            guard: self.lock.write(),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct ActivePidWriteGuard<'a, T: PidItemCount> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> core::ops::Deref for ActivePidWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T: PidItemCount> core::ops::DerefMut for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T: PidItemCount> Drop for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let count = self.guard.active_pid_item_count();
        self.active_pid_items
            .store(count, core::sync::atomic::Ordering::Release);
    }
}

impl PidItemCount for MachWorkgroupIntervalState {
    #[inline]
    fn active_pid_item_count(&self) -> usize {
        self.groups.values().filter(|g| (g.creator_pid != 0 && !g.creator_exited) || g.members.iter().any(|&(mpid, _)| mpid != 0)).count()
    }
}
