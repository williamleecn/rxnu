#![forbid(unsafe_code)]

//! Stage M67 (`v12.2.0` / `M320`) / Wave 8 — `WorkIntervalEntry` & `WorkloopCtlRecord` Records
//! and sharded `#499 work_interval_ctl` (`NOTIFY`, `JOIN`, `GET_FLAGS`, `SET_NAME`,
//! `SET_WORKLOAD_ID`, `START`, `UPDATE`, `FINISH`) Handlers.

use alloc::collections::BTreeSet;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use super::WorkIntervalSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::work_interval_consts::*;

static NEXT_WORK_INTERVAL_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct WorkIntervalEntry {
    pub wi_id: u64,
    pub creator_pid: u32,
    pub create_flags: u32,
    pub port_name: u32,
    pub port_kuid: u64,
    pub name: String,
    pub workload_id: String,
    pub workload_id_flags: u32,
    pub joined_tids: BTreeSet<u64>,
    pub frames_notified: u64,
    pub frames_on_time: u64,
    pub deadline_misses: u64,
    pub total_active_ns: u64,
    pub last_next_start: u64,
}

#[derive(Debug, Clone)]
pub struct WorkloopCtlRecord {
    pub pid: u32,
    pub wl_id: u64,
    pub flags: i32,
    pub sched_pri: i32,
    pub sched_pol: i32,
    pub cpu_percent: i32,
    pub cpu_refillms: i32,
    pub wi_id: Option<u64>,
    pub bound_tid: Option<u64>,
}

impl WorkIntervalSubsystem {
    pub(super) fn wi_ctl_notify(
        &self,
        proc: &BsdProcess,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < WORK_INTERVAL_NOTIFICATION_SIZE {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, WORK_INTERVAL_NOTIFICATION_SIZE)
            .map_err(Errno::from_kern_return)?;
        let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let finish = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let deadline = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let next_start = u64::from_le_bytes(raw[24..32].try_into().unwrap());

        let (missed, joined_tids) = {
            let mut g = self.interval_shard(wi_id_arg).write();
            let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
            if ent.creator_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            ent.frames_notified += 1;
            ent.total_active_ns = ent
                .total_active_ns
                .saturating_add(finish.saturating_sub(start));
            ent.last_next_start = next_start;
            let is_miss = deadline > 0 && finish > deadline;
            if is_miss {
                ent.deadline_misses += 1;
            } else {
                ent.frames_on_time += 1;
            }
            let tids: alloc::vec::Vec<u64> = ent.joined_tids.iter().copied().collect();
            (is_miss, tids)
        };
        self.notifications_total.fetch_add(1, Ordering::Relaxed);
        if missed {
            self.deadline_misses_total.fetch_add(1, Ordering::Relaxed);
            for tid in joined_tids {
                note_thread_interactive_wakeup(tid);
            }
        } else {
            self.on_time_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(0)
    }

    pub(super) fn wi_ctl_join(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        // `port == 0` (`wi_id_arg == 0 && (arg_va == 0 || *arg_va == 0)`) => `work_interval_leave()`!
        let port_or_id = if arg_va != 0 && arg_len >= 4 {
            let b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_va, 4)
                .map_err(Errno::from_kern_return)?;
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
        } else {
            wi_id_arg
        };
        if port_or_id == 0 {
            self.leave_thread(caller_tid);
            return Ok(0);
        }
        let resolved_wi = u32::try_from(port_or_id)
            .ok()
            .and_then(|p| self.resolve_port_to_wi_id(proc, p))
            .unwrap_or(port_or_id);
        let cflags = {
            let mut g = self.interval_shard(resolved_wi).write();
            let ent = g.get_mut(&resolved_wi).ok_or(Errno::Enoent)?;
            if (ent.create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                return Err(Errno::Einval);
            }
            ent.joined_tids.insert(caller_tid);
            if ent.workload_id_flags == 0 {
                ent.workload_id_flags = WORK_INTERVAL_WORKLOAD_ID_ALREADY_JOINED;
            }
            ent.create_flags
        };
        self.apply_join_membership(caller_tid, resolved_wi, cflags);
        self.joins_total.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    pub(super) fn wi_ctl_get_flags(
        &self,
        proc: &BsdProcess,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < 4 {
            return Err(Errno::Einval);
        }
        let port = wi_id_arg as u32;
        let wi_id = self
            .resolve_port_to_wi_id(proc, port)
            .ok_or(Errno::Einval)?;
        let cflags = self
            .interval_shard(wi_id)
            .read()
            .get(&wi_id)
            .map(|e| e.create_flags)
            .ok_or(Errno::Einval)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &cflags.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    pub(super) fn wi_ctl_set_name(
        &self,
        proc: &BsdProcess,
        wi_id_arg: u64,
        arg_va: u64,
    ) -> BsdResult<i64> {
        if arg_va == 0 {
            return Err(Errno::Einval);
        }
        let name = proc
            .task
            .vm
            .lock()
            .read_user_cstring(arg_va, WORK_INTERVAL_NAME_MAX)
            .map_err(Errno::from_kern_return)?;
        let mut g = self.interval_shard(wi_id_arg).write();
        let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
        ent.name = name;
        Ok(0)
    }

    pub(super) fn wi_ctl_set_workload_id(
        &self,
        proc: &BsdProcess,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE)
            .map_err(Errno::from_kern_return)?;
        let req_flags = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if (req_flags & !WORK_INTERVAL_SET_WORKLOAD_ID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let name_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let wlid = if name_ptr != 0 {
            proc.task
                .vm
                .lock()
                .read_user_cstring(name_ptr, WORK_INTERVAL_WORKLOAD_ID_NAME_MAX)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let (out_flags, cflags) = {
            let mut g = self.interval_shard(wi_id_arg).write();
            let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
            if (ent.workload_id_flags & WORK_INTERVAL_WORKLOAD_ID_ALREADY_JOINED) != 0 {
                return Err(Errno::Einval);
            }
            if ent.workload_id_flags == 0 {
                ent.workload_id = wlid;
                ent.workload_id_flags = req_flags | WORK_INTERVAL_WORKLOAD_ID_HAS_ID;
            }
            (ent.workload_id_flags, ent.create_flags)
        };
        let mut out = [0u8; WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE];
        out[0..4].copy_from_slice(&out_flags.to_le_bytes());
        out[4..8].copy_from_slice(&cflags.to_le_bytes());
        out[8..16].copy_from_slice(&raw[8..16]);
        out[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        out[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &out)
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    pub(super) fn wi_ctl_instance_start(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < WORK_INTERVAL_INSTANCE_DATA_SIZE {
            return Err(Errno::Einval);
        }
        {
            let g = self.interval_shard(wi_id_arg).read();
            let ent = g.get(&wi_id_arg).ok_or(Errno::Einval)?;
            if ent.creator_pid != proc.pid && !ent.joined_tids.contains(&caller_tid) {
                return Err(Errno::Eperm);
            }
        }
        let inst_id = NEXT_WORK_INTERVAL_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va + 8, &inst_id.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        note_thread_interactive_wakeup(caller_tid);
        Ok(0)
    }

    pub(super) fn wi_ctl_instance_update(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < WORK_INTERVAL_INSTANCE_DATA_SIZE {
            return Err(Errno::Einval);
        }
        let g = self.interval_shard(wi_id_arg).read();
        let ent = g.get(&wi_id_arg).ok_or(Errno::Einval)?;
        if ent.creator_pid != proc.pid && !ent.joined_tids.contains(&caller_tid) {
            return Err(Errno::Eperm);
        }
        Ok(0)
    }

    pub(super) fn wi_ctl_instance_finish(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        wi_id_arg: u64,
        arg_va: u64,
        arg_len: usize,
    ) -> BsdResult<i64> {
        if arg_va == 0 || arg_len < WORK_INTERVAL_INSTANCE_DATA_SIZE {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, 40)
            .map_err(Errno::from_kern_return)?;
        let start = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let finish = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        let deadline = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let missed = {
            let mut g = self.interval_shard(wi_id_arg).write();
            let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
            if ent.creator_pid != proc.pid && !ent.joined_tids.contains(&caller_tid) {
                return Err(Errno::Eperm);
            }
            ent.frames_notified += 1;
            ent.total_active_ns = ent
                .total_active_ns
                .saturating_add(finish.saturating_sub(start));
            let is_miss = deadline > 0 && finish > deadline;
            if is_miss {
                ent.deadline_misses += 1;
            } else {
                ent.frames_on_time += 1;
            }
            is_miss
        };
        self.notifications_total.fetch_add(1, Ordering::Relaxed);
        if missed {
            self.deadline_misses_total.fetch_add(1, Ordering::Relaxed);
        } else {
            self.on_time_total.fetch_add(1, Ordering::Relaxed);
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va + 8, &0u64.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }
}
