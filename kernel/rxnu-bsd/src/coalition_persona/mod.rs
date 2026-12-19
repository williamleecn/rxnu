#![forbid(unsafe_code)]

//! Stage M68 (`v12.3.0`) — Darwin `coalition` (`#458`/`#459`/`#532`) Multi-Process Resource
//! Accounting & `persona` (`#494`) Identity Container Subsystem.

mod coalition_p65;

pub use persona::PersonaRecord;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use crate::coalition_persona_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

mod persona;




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
}
