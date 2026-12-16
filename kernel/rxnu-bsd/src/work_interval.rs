//! Stage M67 (`v12.2.0`) — Darwin `work_interval_ctl` (`#499`) Realtime Audio/UI Frame Deadline
//! Telemetry & `kqueue_workloop_ctl` (`#530`) Dynamic QoS Workloop Binding Subsystem.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KernelObject};

use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::proc::BsdProcess;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::sched::ulock_consts::{BASEPRI_USER_INITIATED, BASEPRI_USER_INTERACTIVE, MAXPRI_USER};
use crate::sched::ulock_turnstile::set_thread_qos_override_priority;
use crate::work_interval_consts::*;

static NEXT_WORK_INTERVAL_ID: AtomicU64 = AtomicU64::new(0x100);

#[derive(Debug, Clone)]
pub struct WorkIntervalEntry {
    pub wi_id: u64,
    pub creator_pid: u32,
    pub create_flags: u32,
    pub port_name: u32,
    pub port_kuid: u64,
    pub name: String,
    pub workload_id: String,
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

pub struct WorkIntervalSubsystem {
    intervals: IrqSpinLock<BTreeMap<u64, WorkIntervalEntry>>,
    port_map: IrqSpinLock<BTreeMap<(u32, u32), u64>>,
    port_kuid_map: IrqSpinLock<BTreeMap<u64, u64>>,
    thread_membership: IrqSpinLock<BTreeMap<u64, u64>>,
    workloops: IrqSpinLock<BTreeMap<(u32, u64), WorkloopCtlRecord>>,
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
    pub fn new() -> Self {
        Self {
            intervals: IrqSpinLock::new(BTreeMap::new()),
            port_map: IrqSpinLock::new(BTreeMap::new()),
            port_kuid_map: IrqSpinLock::new(BTreeMap::new()),
            thread_membership: IrqSpinLock::new(BTreeMap::new()),
            workloops: IrqSpinLock::new(BTreeMap::new()),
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

    fn apply_join_membership(&self, tid: u64, wi_id: u64, create_flags: u32) {
        if let Some(prev_wi) = self.thread_membership.lock().insert(tid, wi_id) {
            if prev_wi != wi_id {
                if let Some(old) = self.intervals.lock().get_mut(&prev_wi) {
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
        if let Some(prev_wi) = self.thread_membership.lock().remove(&tid) {
            if let Some(wi) = self.intervals.lock().get_mut(&prev_wi) {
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
        if let Some(&wi_id) = self.port_map.lock().get(&(proc.pid, raw_port)) {
            return Some(wi_id);
        }
        let kuid = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(rxnu_mach::PortName(raw_port))
            .ok()
            .map(|p| p.kuid())?;
        self.port_kuid_map.lock().get(&kuid).copied()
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
                let wi_id = NEXT_WORK_INTERVAL_ID.fetch_add(1, Ordering::Relaxed);
                let mut joined = BTreeSet::new();
                if (create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                    joined.insert(caller_tid);
                }
                self.intervals.lock().insert(
                    wi_id,
                    WorkIntervalEntry {
                        wi_id,
                        creator_pid: proc.pid,
                        create_flags,
                        port_name: 0,
                        port_kuid: 0,
                        name: String::new(),
                        workload_id: String::new(),
                        joined_tids: joined,
                        frames_notified: 0,
                        frames_on_time: 0,
                        deadline_misses: 0,
                        total_active_ns: 0,
                        last_next_start: 0,
                    },
                );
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
                let wi_id = NEXT_WORK_INTERVAL_ID.fetch_add(1, Ordering::Relaxed);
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
                self.intervals.lock().insert(
                    wi_id,
                    WorkIntervalEntry {
                        wi_id,
                        creator_pid: proc.pid,
                        create_flags,
                        port_name,
                        port_kuid,
                        name: String::new(),
                        workload_id: String::new(),
                        joined_tids: joined,
                        frames_notified: 0,
                        frames_on_time: 0,
                        deadline_misses: 0,
                        total_active_ns: 0,
                        last_next_start: 0,
                    },
                );
                if joinable {
                    self.port_map.lock().insert((proc.pid, port_name), wi_id);
                    self.port_kuid_map.lock().insert(port_kuid, wi_id);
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
                    let mut g = self.intervals.lock();
                    match g.get(&wi_id_arg) {
                        Some(e) if e.creator_pid == proc.pid => g.remove(&wi_id_arg),
                        Some(_) => return Err(Errno::Eperm),
                        None => return Err(Errno::Einval),
                    }
                };
                if let Some(ent) = removed {
                    if ent.port_name != 0 {
                        self.port_map.lock().remove(&(proc.pid, ent.port_name));
                    }
                    if ent.port_kuid != 0 {
                        self.port_kuid_map.lock().remove(&ent.port_kuid);
                    }
                    if (ent.create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                        self.leave_thread(caller_tid);
                    }
                    self.destroyed_total.fetch_add(1, Ordering::Relaxed);
                }
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_NOTIFY => {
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
                    let mut g = self.intervals.lock();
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
            WORK_INTERVAL_OPERATION_JOIN => {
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
                    let mut g = self.intervals.lock();
                    let ent = g.get_mut(&resolved_wi).ok_or(Errno::Enoent)?;
                    if (ent.create_flags & WORK_INTERVAL_FLAG_JOINABLE) == 0 {
                        return Err(Errno::Einval);
                    }
                    ent.joined_tids.insert(caller_tid);
                    ent.create_flags
                };
                self.apply_join_membership(caller_tid, resolved_wi, cflags);
                self.joins_total.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_GET_FLAGS => {
                if arg_va == 0 || arg_len < 4 {
                    return Err(Errno::Einval);
                }
                let port = wi_id_arg as u32;
                let wi_id = self
                    .resolve_port_to_wi_id(proc, port)
                    .ok_or(Errno::Einval)?;
                let cflags = self
                    .intervals
                    .lock()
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
            WORK_INTERVAL_OPERATION_SET_NAME => {
                if arg_va == 0 {
                    return Err(Errno::Einval);
                }
                let name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(arg_va, WORK_INTERVAL_NAME_MAX)
                    .map_err(Errno::from_kern_return)?;
                let mut g = self.intervals.lock();
                let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
                ent.name = name;
                Ok(0)
            }
            WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID => {
                if arg_va == 0 || arg_len < WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE)
                    .map_err(Errno::from_kern_return)?;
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
                let cflags = {
                    let mut g = self.intervals.lock();
                    let ent = g.get_mut(&wi_id_arg).ok_or(Errno::Einval)?;
                    ent.workload_id = wlid;
                    ent.create_flags
                };
                let mut out = [0u8; WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE];
                out[0..4].copy_from_slice(&raw[0..4]);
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
            _ => Err(Errno::Einval),
        }
    }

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
                        self.port_map
                            .lock()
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
                            .intervals
                            .lock()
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
                self.workloops.lock().insert(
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
                    if let Some(rec) = self.workloops.lock().remove(&(proc.pid, wl_id)) {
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
        let mut removed_kuids = alloc::vec::Vec::new();
        self.intervals.lock().retain(|_, e| {
            if e.creator_pid == pid {
                if e.port_kuid != 0 {
                    removed_kuids.push(e.port_kuid);
                }
                false
            } else {
                true
            }
        });
        if !removed_kuids.is_empty() {
            let mut km = self.port_kuid_map.lock();
            for k in removed_kuids {
                km.remove(&k);
            }
        }
        self.port_map.lock().retain(|&(p, _), _| p != pid);
        self.workloops.lock().retain(|&(p, _), _| p != pid);
    }

    /// Formats `sysctl kern.work_interval_summary` (`[1, 148]`).
    pub fn telemetry_summary(&self) -> String {
        let active_wi = self.intervals.lock().len();
        let active_wl = self.workloops.lock().len();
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
