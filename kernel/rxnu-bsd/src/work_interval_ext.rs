#![forbid(unsafe_code)]

//! Stage M67 (`v12.2.0`) / Wave 8 — `#530 kqueue_workloop_ctl` Dynamic QoS Workloop Binding,
//! Per-Process Sharded Work-Interval Cleanup, & `sysctl kern.work_interval_summary` (`[1, 148]`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::{WorkIntervalSubsystem, WorkloopCtlRecord};
use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::proc::BsdProcess;
use crate::sched::ulock_consts::BASEPRI_USER_INTERACTIVE;
use crate::sched::ulock_turnstile::set_thread_qos_override_priority;
use crate::work_interval_consts::*;

impl WorkIntervalSubsystem {
    /// Handles `#530 kqueue_workloop_ctl(cmd, options, addr, sz)`.
    pub fn handle_kqueue_workloop_ctl(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cmd = frame.arg0_rdi;
        let options = frame.arg1_rsi;
        let addr_va = frame.arg2_rdx;
        let sz = frame.arg3_r10 as usize;

        match cmd {
            KQ_WORKLOOP_CREATE => {
                if addr_va == 0 || sz == 0 {
                    self.workloop_creates.fetch_add(1, Ordering::Relaxed);
                    return Ok(0);
                }
                if sz < KQUEUE_WORKLOOP_PARAMS_SIZE {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, KQUEUE_WORKLOOP_PARAMS_SIZE)
                    .map_err(Errno::from_kern_return)?;
                let flags = i32::from_le_bytes(raw[4..8].try_into().unwrap());
                let wl_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                let sched_pri = i32::from_le_bytes(raw[16..20].try_into().unwrap());
                let sched_pol = i32::from_le_bytes(raw[20..24].try_into().unwrap());
                let cpu_percent = i32::from_le_bytes(raw[24..28].try_into().unwrap());
                let cpu_refillms = i32::from_le_bytes(raw[28..32].try_into().unwrap());
                let wi_port = u32::from_le_bytes(raw[32..36].try_into().unwrap());

                if wl_id == 0 {
                    return Err(Errno::Einval);
                }
                let wi_id = if (flags & KQ_WORKLOOP_CREATE_WORK_INTERVAL) != 0 && wi_port != 0 {
                    Some(
                        self.port_shard(proc.pid, wi_port)
                            .read()
                            .get(&(proc.pid, wi_port))
                            .copied()
                            .ok_or(Errno::Einval)?,
                    )
                } else {
                    None
                };

                let bound_tid = if (flags & KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD) != 0 {
                    if (flags & KQ_WORKLOOP_CREATE_SCHED_PRI) != 0 && sched_pri > 0 {
                        set_thread_qos_override_priority(
                            caller_tid,
                            (sched_pri.clamp(1, BASEPRI_USER_INTERACTIVE as i32)) as u8,
                        );
                    }
                    if let Some(wid) = wi_id {
                        let cflags = self
                            .interval_shard(wid)
                            .write()
                            .get_mut(&wid)
                            .map(|e| {
                                e.joined_tids.insert(caller_tid);
                                e.create_flags
                            })
                            .unwrap_or(0);
                        self.apply_join_membership(caller_tid, wid, cflags);
                    }
                    Some(caller_tid)
                } else {
                    None
                };

                proc.workloop_kqueues
                    .lock()
                    .entry(wl_id)
                    .or_insert_with(|| {
                        let created = KqueueInstance::new();
                        proc.vfs.register_kqueue_watcher_for_pid(proc.pid, &created);
                        created
                    });
                let prev = self.workloop_shard(proc.pid, wl_id).write().insert(
                    (proc.pid, wl_id),
                    WorkloopCtlRecord {
                        pid: proc.pid,
                        wl_id,
                        flags,
                        sched_pri,
                        sched_pol,
                        cpu_percent,
                        cpu_refillms,
                        wi_id,
                        bound_tid,
                    },
                );
                if prev.is_none() {
                    self.active_workloops.fetch_add(1, Ordering::Relaxed);
                }
                self.workloop_creates.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            KQ_WORKLOOP_DESTROY => {
                let wl_id = if addr_va != 0 && sz >= 16 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(addr_va, 16)
                        .map_err(Errno::from_kern_return)?;
                    u64::from_le_bytes(raw[8..16].try_into().unwrap())
                } else {
                    options
                };
                if wl_id != 0 {
                    proc.workloop_kqueues.lock().remove(&wl_id);
                    if let Some(rec) = self
                        .workloop_shard(proc.pid, wl_id)
                        .write()
                        .remove(&(proc.pid, wl_id))
                    {
                        self.active_workloops.fetch_sub(1, Ordering::Relaxed);
                        if let Some(btid) = rec.bound_tid {
                            set_thread_qos_override_priority(btid, 0);
                        }
                    }
                }
                self.workloop_destroys.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        let mut removed_kuids = Vec::new();
        let mut removed_wi = 0u64;
        if self.active_intervals.load(Ordering::Acquire) > 0 {
            for shard in &self.intervals {
                if !shard.0.read().values().any(|e| e.creator_pid == pid) {
                    continue;
                }
                shard.0.write().retain(|_, e| {
                    if e.creator_pid == pid {
                        if e.port_kuid != 0 {
                            removed_kuids.push(e.port_kuid);
                        }
                        removed_wi += 1;
                        false
                    } else {
                        true
                    }
                });
            }
            if removed_wi > 0 {
                self.active_intervals.fetch_sub(removed_wi, Ordering::Relaxed);
            }
            for k in removed_kuids {
                self.port_kuid_shard(k).write().remove(&k);
            }
        }
        for shard in &self.port_map {
            if !shard.0.read().keys().any(|&(p, _)| p == pid) {
                continue;
            }
            shard.0.write().retain(|&(p, _), _| p != pid);
        }
        if self.active_workloops.load(Ordering::Acquire) > 0 {
            let mut removed_wl = 0u64;
            for shard in &self.workloops {
                if !shard.0.read().keys().any(|&(p, _)| p == pid) {
                    continue;
                }
                let mut g = shard.0.write();
                let before = g.len();
                g.retain(|&(p, _), _| p != pid);
                removed_wl += (before - g.len()) as u64;
            }
            if removed_wl > 0 {
                self.active_workloops.fetch_sub(removed_wl, Ordering::Relaxed);
            }
        }
    }

    /// Formats `sysctl kern.work_interval_summary` (`[1, 148]`).
    pub fn telemetry_summary(&self) -> String {
        let active_wi = self.active_intervals.load(Ordering::Acquire);
        let active_wl = self.active_workloops.load(Ordering::Acquire);
        format!(
            "active_wi={} created={} destroyed={} joins={} leaves={} notifications={} on_time={} deadline_misses={} active_workloops={} wl_creates={} wl_destroys={}",
            active_wi,
            self.created_total.load(Ordering::Relaxed),
            self.destroyed_total.load(Ordering::Relaxed),
            self.joins_total.load(Ordering::Relaxed),
            self.leaves_total.load(Ordering::Relaxed),
            self.notifications_total.load(Ordering::Relaxed),
            self.on_time_total.load(Ordering::Relaxed),
            self.deadline_misses_total.load(Ordering::Relaxed),
            active_wl,
            self.workloop_creates.load(Ordering::Relaxed),
            self.workloop_destroys.load(Ordering::Relaxed),
        )
    }
}
