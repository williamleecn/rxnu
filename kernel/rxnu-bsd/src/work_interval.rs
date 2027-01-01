#![forbid(unsafe_code)]

//! Stage M67 (`v12.2.0`) / Wave 8 — Darwin 25 `work_interval_ctl` (`#499`) Realtime Audio/UI
//! Frame Deadline Telemetry (`CARenderServer` 60Hz frame pacing) & `kqueue_workloop_ctl` (`#530`)
//! Dynamic QoS Workloop Binding Subsystem backed by 16 64B-aligned `IrqRwLock` shards.

#[path = "work_interval_ext.rs"]
mod work_interval_ext;
#[path = "work_interval_p64.rs"]
mod work_interval_p64;
pub use work_interval_p64::*;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KernelObject};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::sched::ulock_consts::{BASEPRI_USER_INITIATED, BASEPRI_USER_INTERACTIVE, MAXPRI_USER};
use crate::sched::ulock_turnstile::set_thread_qos_override_priority;
use crate::work_interval_consts::*;

#[inline]
const fn wi_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
pub(super) const fn wi_shard_index(key: u64) -> usize {
    (wi_splitmix64(key) as usize) & (WORK_INTERVAL_SHARDS - 1)
}

#[inline]
pub(super) const fn wi_port_key(pid: u32, port_name: u32) -> u64 {
    ((pid as u64) << 32) | (port_name as u64)
}

#[inline]
pub(super) const fn wi_workloop_key(pid: u32, wl_id: u64) -> u64 {
    (pid as u64).rotate_left(32) ^ wl_id
}

#[repr(align(64))]
pub(super) struct AlignedWiShard<T>(pub(super) IrqRwLock<T>);

impl<K, V> AlignedWiShard<BTreeMap<K, V>> {
    const fn new_map() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

macro_rules! wi_shard_array {
    () => {
        [
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
            AlignedWiShard::new_map(),
        ]
    };
}

/// Returns the cache-line alignment (in bytes) of a single `WorkIntervalSubsystem` shard.
pub const fn work_interval_shard_align() -> usize {
    core::mem::align_of::<AlignedWiShard<BTreeMap<u64, WorkIntervalEntry>>>()
}

/// Returns the number of `IrqRwLock` shards per map in `WorkIntervalSubsystem`.
pub const fn work_interval_shard_count() -> usize {
    WORK_INTERVAL_SHARDS
}

pub struct WorkIntervalSubsystem {
    intervals: [AlignedWiShard<BTreeMap<u64, WorkIntervalEntry>>; WORK_INTERVAL_SHARDS],
    port_map: [AlignedWiShard<BTreeMap<(u32, u32), u64>>; WORK_INTERVAL_SHARDS],
    port_kuid_map: [AlignedWiShard<BTreeMap<u64, u64>>; WORK_INTERVAL_SHARDS],
    thread_membership: [AlignedWiShard<BTreeMap<u64, u64>>; WORK_INTERVAL_SHARDS],
    workloops: [AlignedWiShard<BTreeMap<(u32, u64), WorkloopCtlRecord>>; WORK_INTERVAL_SHARDS],
    next_id: AtomicU64,
    active_intervals: AtomicU64,
    active_workloops: AtomicU64,
    created_total: AtomicU64,
    destroyed_total: AtomicU64,
    joins_total: AtomicU64,
    leaves_total: AtomicU64,
    notifications_total: AtomicU64,
    on_time_total: AtomicU64,
    deadline_misses_total: AtomicU64,
    workloop_creates: AtomicU64,
    workloop_destroys: AtomicU64,
}

impl Default for WorkIntervalSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn interval_qos_boost_prio(create_flags: u32) -> u8 {
    match create_flags & WORK_INTERVAL_TYPE_MASK {
        WORK_INTERVAL_TYPE_COREAUDIO => MAXPRI_USER,
        WORK_INTERVAL_TYPE_COREANIMATION
        | WORK_INTERVAL_TYPE_FRAME_COMPOSITOR
        | WORK_INTERVAL_TYPE_HID_DELIVERY
        | WORK_INTERVAL_TYPE_ARKIT => BASEPRI_USER_INTERACTIVE,
        WORK_INTERVAL_TYPE_CA_CLIENT | WORK_INTERVAL_TYPE_COREMEDIA => BASEPRI_USER_INITIATED,
        _ => 0,
    }
}

impl WorkIntervalSubsystem {
    pub const fn new() -> Self {
        Self {
            intervals: wi_shard_array!(),
            port_map: wi_shard_array!(),
            port_kuid_map: wi_shard_array!(),
            thread_membership: wi_shard_array!(),
            workloops: wi_shard_array!(),
            next_id: AtomicU64::new(0x100),
            active_intervals: AtomicU64::new(0),
            active_workloops: AtomicU64::new(0),
            created_total: AtomicU64::new(0),
            destroyed_total: AtomicU64::new(0),
            joins_total: AtomicU64::new(0),
            leaves_total: AtomicU64::new(0),
            notifications_total: AtomicU64::new(0),
            on_time_total: AtomicU64::new(0),
            deadline_misses_total: AtomicU64::new(0),
            workloop_creates: AtomicU64::new(0),
            workloop_destroys: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(super) fn interval_shard(&self, wi_id: u64) -> &IrqRwLock<BTreeMap<u64, WorkIntervalEntry>> {
        &self.intervals[wi_shard_index(wi_id)].0
    }

    #[inline]
    pub(super) fn port_shard(&self, pid: u32, port_name: u32) -> &IrqRwLock<BTreeMap<(u32, u32), u64>> {
        &self.port_map[wi_shard_index(wi_port_key(pid, port_name))].0
    }

    #[inline]
    pub(super) fn port_kuid_shard(&self, kuid: u64) -> &IrqRwLock<BTreeMap<u64, u64>> {
        &self.port_kuid_map[wi_shard_index(kuid)].0
    }

    #[inline]
    pub(super) fn thread_shard(&self, tid: u64) -> &IrqRwLock<BTreeMap<u64, u64>> {
        &self.thread_membership[wi_shard_index(tid)].0
    }

    #[inline]
    pub(super) fn workloop_shard(
        &self,
        pid: u32,
        wl_id: u64,
    ) -> &IrqRwLock<BTreeMap<(u32, u64), WorkloopCtlRecord>> {
        &self.workloops[wi_shard_index(wi_workloop_key(pid, wl_id))].0
    }

    #[inline]
    pub fn active_count(&self) -> u64 {
        self.active_intervals.load(Ordering::Acquire)
    }

    #[inline]
    pub fn notify_count(&self) -> u64 {
        self.notifications_total.load(Ordering::Acquire)
    }

    #[inline]
    pub fn join_count(&self) -> u64 {
        self.joins_total.load(Ordering::Acquire)
    }

    fn apply_join_membership(&self, tid: u64, wi_id: u64, create_flags: u32) {
        let prev_opt = self.thread_shard(tid).write().insert(tid, wi_id);
        if let Some(prev_wi) = prev_opt {
            if prev_wi != wi_id {
                if let Some(old) = self.interval_shard(prev_wi).write().get_mut(&prev_wi) {
                    old.joined_tids.remove(&tid);
                }
            }
        }
        let boost = interval_qos_boost_prio(create_flags);
        if boost > 0 {
            set_thread_qos_override_priority(tid, boost);
        }
        note_thread_interactive_wakeup(tid);
    }

    fn leave_thread(&self, tid: u64) {
        let prev_opt = self.thread_shard(tid).write().remove(&tid);
        if let Some(prev_wi) = prev_opt {
            if let Some(wi) = self.interval_shard(prev_wi).write().get_mut(&prev_wi) {
                wi.joined_tids.remove(&tid);
            }
            set_thread_qos_override_priority(tid, 0);
            self.leaves_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn resolve_port_to_wi_id(&self, proc: &BsdProcess, raw_port: u32) -> Option<u64> {
        if raw_port == 0 {
            return None;
        }
        if let Some(&wi_id) = self.port_shard(proc.pid, raw_port).read().get(&(proc.pid, raw_port)) {
            return Some(wi_id);
        }
        let kuid = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(rxnu_mach::PortName(raw_port))
            .ok()
            .map(|p| p.kuid())?;
        self.port_kuid_shard(kuid).read().get(&kuid).copied()
    }

    /// Handles `#499 work_interval_ctl(operation, work_interval_id, arg, len)`.
    pub fn handle_work_interval_ctl(
        &self,
        proc: &BsdProcess,
        caller_tid: u64,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let wi_id_arg = frame.arg1_rsi;
        let arg_va = frame.arg2_rdx;
        let arg_len = frame.arg3_r10 as usize;

        match op {
            WORK_INTERVAL_OPERATION_CREATE => {
                if arg_va == 0 || arg_len < 8 {
                    return Err(Errno::Einval);
                }
                let create_flags = wi_id_arg as u32;
                let wi_id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let mut joined = BTreeSet::new();
                if (create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                    joined.insert(caller_tid);
                }
                let entry = WorkIntervalEntry {
                    wi_id,
                    creator_pid: proc.pid,
                    create_flags,
                    port_name: 0,
                    port_kuid: 0,
                    name: String::new(),
                    workload_id: String::new(),
                    workload_id_flags: 0,
                    joined_tids: joined,
                    frames_notified: 0,
                    frames_on_time: 0,
                    deadline_misses: 0,
                    total_active_ns: 0,
                    last_next_start: 0,
                };
                if self.interval_shard(wi_id).write().insert(wi_id, entry).is_none() {
                    self.active_intervals.fetch_add(1, Ordering::Relaxed);
                }
                if (create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                    self.apply_join_membership(caller_tid, wi_id, create_flags);
                    self.joins_total.fetch_add(1, Ordering::Relaxed);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wi_id.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                self.created_total.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_CREATE2 => {
                if arg_va == 0 || arg_len < WORK_INTERVAL_CREATE_PARAMS_SIZE {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, WORK_INTERVAL_CREATE_PARAMS_SIZE)
                    .map_err(Errno::from_kern_return)?;
                let create_flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
                let wi_id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let joinable = (create_flags & WORK_INTERVAL_FLAG_JOINABLE) != 0;
                let (port_name, port_kuid) = if joinable {
                    let port = IpcPort::new_kobject(KernelObject::Host);
                    let kuid = port.kuid();
                    let pn = proc
                        .task
                        .ipc
                        .lock()
                        .insert_send_right(port)
                        .map_err(Errno::from_kern_return)?
                        .raw();
                    (pn, kuid)
                } else {
                    (0, 0)
                };
                let mut joined = BTreeSet::new();
                if !joinable {
                    joined.insert(caller_tid);
                }
                let entry = WorkIntervalEntry {
                    wi_id,
                    creator_pid: proc.pid,
                    create_flags,
                    port_name,
                    port_kuid,
                    name: String::new(),
                    workload_id: String::new(),
                    workload_id_flags: 0,
                    joined_tids: joined,
                    frames_notified: 0,
                    frames_on_time: 0,
                    deadline_misses: 0,
                    total_active_ns: 0,
                    last_next_start: 0,
                };
                if self.interval_shard(wi_id).write().insert(wi_id, entry).is_none() {
                    self.active_intervals.fetch_add(1, Ordering::Relaxed);
                }
                if joinable {
                    self.port_shard(proc.pid, port_name)
                        .write()
                        .insert((proc.pid, port_name), wi_id);
                    self.port_kuid_shard(port_kuid).write().insert(port_kuid, wi_id);
                } else {
                    self.apply_join_membership(caller_tid, wi_id, create_flags);
                    self.joins_total.fetch_add(1, Ordering::Relaxed);
                }
                let mut out = [0u8; WORK_INTERVAL_CREATE_PARAMS_SIZE];
                out[0..8].copy_from_slice(&wi_id.to_le_bytes());
                out[8..12].copy_from_slice(&port_name.to_le_bytes());
                out[12..16].copy_from_slice(&create_flags.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                self.created_total.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_DESTROY => {
                let removed = {
                    let mut g = self.interval_shard(wi_id_arg).write();
                    match g.get(&wi_id_arg) {
                        Some(e) if e.creator_pid == proc.pid => g.remove(&wi_id_arg),
                        Some(_) => return Err(Errno::Eperm),
                        None => return Err(Errno::Einval),
                    }
                };
                if let Some(ent) = removed {
                    self.active_intervals.fetch_sub(1, Ordering::Relaxed);
                    if ent.port_name != 0 {
                        self.port_shard(proc.pid, ent.port_name)
                            .write()
                            .remove(&(proc.pid, ent.port_name));
                    }
                    if ent.port_kuid != 0 {
                        self.port_kuid_shard(ent.port_kuid)
                            .write()
                            .remove(&ent.port_kuid);
                    }
                    if (ent.create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                        self.leave_thread(caller_tid);
                    }
                    self.destroyed_total.fetch_add(1, Ordering::Relaxed);
                }
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_NOTIFY => self.wi_ctl_notify(proc, wi_id_arg, arg_va, arg_len),
            WORK_INTERVAL_OPERATION_JOIN => {
                self.wi_ctl_join(proc, caller_tid, wi_id_arg, arg_va, arg_len)
            }
            WORK_INTERVAL_OPERATION_START => {
                self.wi_ctl_instance_start(proc, caller_tid, wi_id_arg, arg_va, arg_len)
            }
            WORK_INTERVAL_OPERATION_UPDATE => {
                self.wi_ctl_instance_update(proc, caller_tid, wi_id_arg, arg_va, arg_len)
            }
            WORK_INTERVAL_OPERATION_FINISH => {
                self.wi_ctl_instance_finish(proc, caller_tid, wi_id_arg, arg_va, arg_len)
            }
            WORK_INTERVAL_OPERATION_GET_FLAGS => {
                self.wi_ctl_get_flags(proc, wi_id_arg, arg_va, arg_len)
            }
            WORK_INTERVAL_OPERATION_SET_NAME => self.wi_ctl_set_name(proc, wi_id_arg, arg_va),
            WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID => {
                self.wi_ctl_set_workload_id(proc, wi_id_arg, arg_va, arg_len)
            }
            _ => Err(Errno::Einval),
        }
    }
}
