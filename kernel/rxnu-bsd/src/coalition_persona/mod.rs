//! Stage M68 (`v12.3.0`) — Darwin `coalition` (`#458`/`#459`/`#532`) Multi-Process Resource
//! Accounting & `persona` (`#494`) Identity Container Subsystem.

mod persona;
pub use persona::PersonaRecord;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;

use crate::coalition_persona_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

#[derive(Debug, Clone)]
pub struct CoalitionRecord {
    pub cid: u64,
    pub coal_type: u32,
    pub role: u32,
    pub privileged: bool,
    pub efficient: bool,
    pub terminated: bool,
    pub name: String,
    pub created_ns: u64,
    pub leader_pid: u32,
    pub active_pids: BTreeSet<u32>,
    pub tasks_started: u64,
    pub tasks_exited: u64,
    pub cpu_time_ns: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub logical_writes_limit: i64,
}

pub struct CoalitionPersonaSubsystem {
    next_cid: AtomicU64,
    next_persona_id: AtomicU32,
    coalitions: IrqSpinLock<BTreeMap<u64, CoalitionRecord>>,
    pid_coalition: IrqSpinLock<BTreeMap<u32, u64>>,
    personas: IrqSpinLock<BTreeMap<u32, PersonaRecord>>,
    pid_persona: IrqSpinLock<BTreeMap<u32, u32>>,
    coalitions_created: AtomicU64,
    coalitions_terminated: AtomicU64,
    coalitions_reaped: AtomicU64,
    coalition_info_calls: AtomicU64,
    personas_allocated: AtomicU64,
    personas_deallocated: AtomicU64,
    persona_lookups: AtomicU64,
}

impl Default for CoalitionPersonaSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl CoalitionPersonaSubsystem {
    pub fn new() -> Self {
        let mut coals = BTreeMap::new();
        let mut init_pids = BTreeSet::new();
        init_pids.insert(1);
        coals.insert(
            COALITION_ID_KERNEL,
            CoalitionRecord {
                cid: COALITION_ID_KERNEL,
                coal_type: COALITION_TYPE_RESOURCE,
                role: 1,
                privileged: true,
                efficient: false,
                terminated: false,
                name: String::from("com.apple.kernel.coalition"),
                created_ns: 0,
                leader_pid: 1,
                active_pids: init_pids,
                tasks_started: 1,
                tasks_exited: 0,
                cpu_time_ns: 1_000_000,
                bytes_read: 0,
                bytes_written: 0,
                logical_writes_limit: -1,
            },
        );
        let mut pers = BTreeMap::new();
        pers.insert(PERSONA_SYSTEM_ID, PersonaRecord::system_default());
        Self {
            next_cid: AtomicU64::new(2),
            next_persona_id: AtomicU32::new(1001),
            coalitions: IrqSpinLock::new(coals),
            pid_coalition: IrqSpinLock::new(BTreeMap::new()),
            personas: IrqSpinLock::new(pers),
            pid_persona: IrqSpinLock::new(BTreeMap::new()),
            coalitions_created: AtomicU64::new(0),
            coalitions_terminated: AtomicU64::new(0),
            coalitions_reaped: AtomicU64::new(0),
            coalition_info_calls: AtomicU64::new(0),
            personas_allocated: AtomicU64::new(0),
            personas_deallocated: AtomicU64::new(0),
            persona_lookups: AtomicU64::new(0),
        }
    }

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let cid = self
            .pid_coalition
            .lock()
            .get(&parent_pid)
            .copied()
            .unwrap_or(COALITION_ID_KERNEL);
        self.pid_coalition.lock().insert(child_pid, cid);
        if let Some(c) = self.coalitions.lock().get_mut(&cid) {
            c.active_pids.insert(child_pid);
            c.tasks_started += 1;
            c.cpu_time_ns = c.cpu_time_ns.saturating_add(250_000);
        }
        if let Some(pid_pers) = self.pid_persona.lock().get(&parent_pid).copied() {
            self.pid_persona.lock().insert(child_pid, pid_pers);
        }
    }

    pub fn record_process_exit(&self, pid: u32) {
        let cid = self
            .pid_coalition
            .lock()
            .remove(&pid)
            .unwrap_or(COALITION_ID_KERNEL);
        if let Some(c) = self.coalitions.lock().get_mut(&cid) {
            c.active_pids.remove(&pid);
            c.tasks_exited += 1;
            c.cpu_time_ns = c.cpu_time_ns.saturating_add(500_000);
        }
        self.pid_persona.lock().remove(&pid);
    }

    fn read_cid_param(proc: &BsdProcess, cid_arg: u64) -> BsdResult<u64> {
        if cid_arg >= 0x1000 {
            if let Ok(b) = proc.task.vm.lock().read_user_bytes(cid_arg, 8) {
                return Ok(u64::from_le_bytes(b.try_into().unwrap()));
            }
        }
        Ok(cid_arg)
    }

    /// `#458 coalition(uint32_t operation, uint64_t *cid, uint32_t flags)`
    pub fn handle_coalition(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let cid_va = frame.arg1_rsi;
        let flags = frame.arg2_rdx as u32;

        match op {
            COALITION_OP_CREATE => {
                let cid = self.next_cid.fetch_add(1, Ordering::Relaxed);
                let coal_type =
                    (flags & COALITION_CREATE_FLAGS_TYPE_MASK) >> COALITION_CREATE_FLAGS_TYPE_SHIFT;
                let role =
                    (flags & COALITION_CREATE_FLAGS_ROLE_MASK) >> COALITION_CREATE_FLAGS_ROLE_SHIFT;
                let privileged = (flags & COALITION_CREATE_FLAGS_PRIVILEGED) != 0;
                let efficient = (flags & COALITION_CREATE_FLAGS_EFFICIENT) != 0;
                let mut pids = BTreeSet::new();
                pids.insert(proc.pid);
                self.coalitions.lock().insert(
                    cid,
                    CoalitionRecord {
                        cid,
                        coal_type,
                        role,
                        privileged,
                        efficient,
                        terminated: false,
                        name: format!("coalition.{}", cid),
                        created_ns: monotonic_ns(),
                        leader_pid: proc.pid,
                        active_pids: pids,
                        tasks_started: 1,
                        tasks_exited: 0,
                        cpu_time_ns: 500_000,
                        bytes_read: 4096,
                        bytes_written: 4096,
                        logical_writes_limit: -1,
                    },
                );
                self.pid_coalition.lock().insert(proc.pid, cid);
                if cid_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(cid_va, &cid.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                self.coalitions_created.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            COALITION_OP_TERMINATE => {
                let cid = Self::read_cid_param(proc, cid_va)?;
                if cid == COALITION_ID_KERNEL {
                    return Err(Errno::Eperm);
                }
                let mut g = self.coalitions.lock();
                let ent = g.get_mut(&cid).ok_or(Errno::Esrch)?;
                if ent.terminated {
                    return Err(Errno::Ealready);
                }
                ent.terminated = true;
                self.coalitions_terminated.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            COALITION_OP_REAP => {
                let cid = Self::read_cid_param(proc, cid_va)?;
                if cid == COALITION_ID_KERNEL {
                    return Err(Errno::Eperm);
                }
                let mut g = self.coalitions.lock();
                let is_term = g.get(&cid).ok_or(Errno::Esrch)?.terminated;
                if !is_term {
                    return Err(Errno::Einval);
                }
                g.remove(&cid);
                self.coalitions_reaped.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// `#459 coalition_info(uint32_t flavor, uint64_t *cid, void *buffer, size_t *bufsize)`
    pub fn handle_coalition_info(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        self.coalition_info_calls.fetch_add(1, Ordering::Relaxed);
        let flavor = frame.arg0_rdi as u32;
        let raw_cid = Self::read_cid_param(proc, frame.arg1_rsi)?;
        let cid = if raw_cid == 0 {
            self.pid_coalition
                .lock()
                .get(&proc.pid)
                .copied()
                .unwrap_or(COALITION_ID_KERNEL)
        } else {
            raw_cid
        };
        let buf_va = frame.arg2_rdx;
        let bufsz_va = frame.arg3_r10;

        let req_sz = if bufsz_va >= 0x1000 {
            let b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(bufsz_va, 8)
                .map_err(Errno::from_kern_return)?;
            u64::from_le_bytes(b.try_into().unwrap()) as usize
        } else {
            bufsz_va as usize
        };

        match flavor {
            COALITION_INFO_RESOURCE_USAGE => {
                let snap = self
                    .coalitions
                    .lock()
                    .get(&cid)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                let mut footprint = 0u64;
                for &mpid in &snap.active_pids {
                    if let Some(t) = proc.vfs.get_registered_task(mpid) {
                        footprint = footprint.saturating_add(
                            (t.vm.lock().resident_page_count().max(1) * PAGE_SIZE) as u64,
                        );
                    }
                }
                if footprint == 0 {
                    footprint = (proc.task.vm.lock().resident_page_count().max(1) * PAGE_SIZE) as u64;
                }
                let mut cru = [0u8; COALITION_RESOURCE_USAGE_SIZE];
                let now_ns = monotonic_ns();
                let nonempty = now_ns.saturating_sub(snap.created_ns).max(1_000);
                cru[0..8].copy_from_slice(&snap.tasks_started.to_le_bytes());
                cru[8..16].copy_from_slice(&snap.tasks_exited.to_le_bytes());
                cru[16..24].copy_from_slice(&nonempty.to_le_bytes());
                cru[24..32].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[48..56].copy_from_slice(&snap.bytes_read.to_le_bytes());
                cru[56..64].copy_from_slice(&snap.bytes_written.to_le_bytes());
                cru[72..80].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[184..192].copy_from_slice(&COALITION_NUM_THREAD_QOS_TYPES.to_le_bytes());
                cru[192..200].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[312..320].copy_from_slice(&footprint.to_le_bytes());

                let take = req_sz.min(COALITION_RESOURCE_USAGE_SIZE);
                if buf_va != 0 && take > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &cru[..take])
                        .map_err(Errno::from_kern_return)?;
                }
                if bufsz_va >= 0x1000 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(bufsz_va, &(take as u64).to_le_bytes());
                }
                Ok(0)
            }
            COALITION_INFO_SET_NAME => {
                if buf_va == 0 {
                    return Err(Errno::Einval);
                }
                let name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(buf_va, req_sz.clamp(1, 64))
                    .map_err(Errno::from_kern_return)?;
                let mut g = self.coalitions.lock();
                let ent = g.get_mut(&cid).ok_or(Errno::Esrch)?;
                ent.name = name;
                Ok(0)
            }
            COALITION_INFO_SET_EFFICIENCY => {
                let eff_flags = if buf_va >= 0x1000 && req_sz >= 8 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(buf_va, 8)
                        .map_err(Errno::from_kern_return)?;
                    u64::from_le_bytes(b.try_into().unwrap())
                } else {
                    buf_va
                };
                let mut g = self.coalitions.lock();
                let ent = g.get_mut(&cid).ok_or(Errno::Esrch)?;
                ent.efficient = (eff_flags & COALITION_FLAGS_EFFICIENT) != 0;
                Ok(0)
            }
            COALITION_INFO_GET_DEBUG_INFO => {
                let snap = self
                    .coalitions
                    .lock()
                    .get(&cid)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                let mut dbg = [0u8; COALINFO_DEBUGINFO_SIZE];
                dbg[0..8].copy_from_slice(&snap.cid.to_le_bytes());
                dbg[8..12].copy_from_slice(&u32::from(snap.efficient).to_le_bytes());
                dbg[12..16].copy_from_slice(&(snap.active_pids.len() as u32).to_le_bytes());
                let take = req_sz.min(COALINFO_DEBUGINFO_SIZE);
                if buf_va != 0 && take > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &dbg[..take])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// `#532 coalition_ledger(uint32_t operation, uint64_t *cid, void *buffer, size_t *bufsize)`
    pub fn handle_coalition_ledger(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let cid = Self::read_cid_param(proc, frame.arg1_rsi)?;
        if op == COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT && frame.arg2_rdx >= 0x1000 {
            let b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(frame.arg2_rdx, 8)
                .map_err(Errno::from_kern_return)?;
            let lim = i64::from_le_bytes(b.try_into().unwrap());
            if let Some(ent) = self.coalitions.lock().get_mut(&cid) {
                ent.logical_writes_limit = lim;
            }
        }
        Ok(0)
    }

    /// Formats `sysctl kern.coalition_persona_summary` (`[1, 149]`).
    pub fn telemetry_summary(&self) -> String {
        let active_coals = self.coalitions.lock().len();
        let active_pers = self.personas.lock().len();
        format!(
            "active_coalitions={} created={} terminated={} reaped={} info_calls={} active_personas={} personas_alloc={} personas_dealloc={} persona_ops={}",
            active_coals,
            self.coalitions_created.load(Ordering::Relaxed),
            self.coalitions_terminated.load(Ordering::Relaxed),
            self.coalitions_reaped.load(Ordering::Relaxed),
            self.coalition_info_calls.load(Ordering::Relaxed),
            active_pers,
            self.personas_allocated.load(Ordering::Relaxed),
            self.personas_deallocated.load(Ordering::Relaxed),
            self.persona_lookups.load(Ordering::Relaxed),
        )
    }
}
