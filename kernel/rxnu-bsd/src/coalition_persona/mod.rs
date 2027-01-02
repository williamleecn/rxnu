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
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use crate::coalition_persona_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

mod persona;

#[inline]
pub fn coalition_shard_index_u64(key: u64) -> usize {
    let mut h = key;
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (COALITION_PERSONA_SHARDS - 1)
}

#[inline]
pub fn coalition_shard_index_u32(key: u32) -> usize {
    coalition_shard_index_u64(key as u64)
}

#[repr(align(64))]
struct AlignedCoalitionShard(IrqRwLock<BTreeMap<u64, CoalitionRecord>>);

impl AlignedCoalitionShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct AlignedPidCoalitionShard(IrqRwLock<BTreeMap<u32, u64>>);

impl AlignedPidCoalitionShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct AlignedPersonaShard(IrqRwLock<BTreeMap<u32, PersonaRecord>>);

impl AlignedPersonaShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct AlignedPidPersonaShard(IrqRwLock<BTreeMap<u32, u32>>);

impl AlignedPidPersonaShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// Returns the alignment (in bytes) of a single coalition shard (guaranteed `>= 64`).
pub const fn coalition_shard_align() -> usize {
    core::mem::align_of::<AlignedCoalitionShard>()
}

/// Returns the alignment (in bytes) of a single pid-to-coalition shard (guaranteed `>= 64`).
pub const fn pid_coalition_shard_align() -> usize {
    core::mem::align_of::<AlignedPidCoalitionShard>()
}

/// Returns the alignment (in bytes) of a single persona shard (guaranteed `>= 64`).
pub const fn persona_shard_align() -> usize {
    core::mem::align_of::<AlignedPersonaShard>()
}

/// Returns the alignment (in bytes) of a single pid-to-persona shard (guaranteed `>= 64`).
pub const fn pid_persona_shard_align() -> usize {
    core::mem::align_of::<AlignedPidPersonaShard>()
}

macro_rules! shard_array_16 {
    ($ty:ident) => {
        [
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
        ]
    };
}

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
    coalitions: [AlignedCoalitionShard; COALITION_PERSONA_SHARDS],
    pid_coalition: [AlignedPidCoalitionShard; COALITION_PERSONA_SHARDS],
    personas: [AlignedPersonaShard; COALITION_PERSONA_SHARDS],
    pid_persona: [AlignedPidPersonaShard; COALITION_PERSONA_SHARDS],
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
        let mut init_pids = BTreeSet::new();
        init_pids.insert(1);
        let sub = Self {
            next_cid: AtomicU64::new(2),
            next_persona_id: AtomicU32::new(1001),
            coalitions: shard_array_16!(AlignedCoalitionShard),
            pid_coalition: shard_array_16!(AlignedPidCoalitionShard),
            personas: shard_array_16!(AlignedPersonaShard),
            pid_persona: shard_array_16!(AlignedPidPersonaShard),
            coalitions_created: AtomicU64::new(0),
            coalitions_terminated: AtomicU64::new(0),
            coalitions_reaped: AtomicU64::new(0),
            coalition_info_calls: AtomicU64::new(0),
            personas_allocated: AtomicU64::new(0),
            personas_deallocated: AtomicU64::new(0),
            persona_lookups: AtomicU64::new(0),
        };
        sub.coalition_shard(COALITION_ID_KERNEL).write().insert(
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
        sub.persona_shard(PERSONA_SYSTEM_ID)
            .write()
            .insert(PERSONA_SYSTEM_ID, PersonaRecord::system_default());
        sub
    }

    #[inline]
    pub(super) fn coalition_shard(&self, cid: u64) -> &IrqRwLock<BTreeMap<u64, CoalitionRecord>> {
        &self.coalitions[coalition_shard_index_u64(cid)].0
    }

    #[inline]
    pub(super) fn pid_coalition_shard(&self, pid: u32) -> &IrqRwLock<BTreeMap<u32, u64>> {
        &self.pid_coalition[coalition_shard_index_u32(pid)].0
    }

    #[inline]
    pub(super) fn persona_shard(&self, persona_id: u32) -> &IrqRwLock<BTreeMap<u32, PersonaRecord>> {
        &self.personas[coalition_shard_index_u32(persona_id)].0
    }

    #[inline]
    pub(super) fn pid_persona_shard(&self, pid: u32) -> &IrqRwLock<BTreeMap<u32, u32>> {
        &self.pid_persona[coalition_shard_index_u32(pid)].0
    }

    pub fn coalition_shard_counts(&self) -> [usize; COALITION_PERSONA_SHARDS] {
        let mut out = [0usize; COALITION_PERSONA_SHARDS];
        for (i, s) in self.coalitions.iter().enumerate() {
            out[i] = s.0.read().len();
        }
        out
    }

    pub fn persona_shard_counts(&self) -> [usize; COALITION_PERSONA_SHARDS] {
        let mut out = [0usize; COALITION_PERSONA_SHARDS];
        for (i, s) in self.personas.iter().enumerate() {
            out[i] = s.0.read().len();
        }
        out
    }

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let cid = self
            .pid_coalition_shard(parent_pid)
            .read()
            .get(&parent_pid)
            .copied()
            .unwrap_or(COALITION_ID_KERNEL);
        self.pid_coalition_shard(child_pid)
            .write()
            .insert(child_pid, cid);
        if let Some(c) = self.coalition_shard(cid).write().get_mut(&cid) {
            c.active_pids.insert(child_pid);
            c.tasks_started += 1;
            c.cpu_time_ns = c.cpu_time_ns.saturating_add(250_000);
        }
        if let Some(pid_pers) = self
            .pid_persona_shard(parent_pid)
            .read()
            .get(&parent_pid)
            .copied()
        {
            self.pid_persona_shard(child_pid)
                .write()
                .insert(child_pid, pid_pers);
        }
    }

    pub fn record_process_exit(&self, pid: u32) {
        let cid = if self.pid_coalition_shard(pid).read().contains_key(&pid) {
            self.pid_coalition_shard(pid)
                .write()
                .remove(&pid)
                .unwrap_or(COALITION_ID_KERNEL)
        } else {
            COALITION_ID_KERNEL
        };
        if self.coalition_shard(cid).read().contains_key(&cid) {
            if let Some(c) = self.coalition_shard(cid).write().get_mut(&cid) {
                c.active_pids.remove(&pid);
                c.tasks_exited += 1;
                c.cpu_time_ns = c.cpu_time_ns.saturating_add(500_000);
            }
        }
        if self.pid_persona_shard(pid).read().contains_key(&pid) {
            self.pid_persona_shard(pid).write().remove(&pid);
        }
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
                self.coalition_shard(cid).write().insert(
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
                self.pid_coalition_shard(proc.pid)
                    .write()
                    .insert(proc.pid, cid);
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
                let mut g = self.coalition_shard(cid).write();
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
                let mut g = self.coalition_shard(cid).write();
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
