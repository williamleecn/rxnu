//! Stage M63 (`v11.3.0`) — Darwin Turnstile Transitive Priority-Inheritance Engine & Full `ulock`
//! Subsystem (`#515 __ulock_wait`, `#544 __ulock_wait2`, `#516 __ulock_wake`,
//! `xnu/bsd/kern/sys_ulock.c` & `xnu/osfmk/kern/turnstile.c`).
//!
//! Capabilities:
//! - Complete XNU `UL_COMPARE_AND_WAIT` (`1`), `UL_UNFAIR_LOCK` (`2`), `UL_COMPARE_AND_WAIT_SHARED` (`3`),
//!   `UL_UNFAIR_LOCK64_SHARED` (`4`), `UL_COMPARE_AND_WAIT64` (`5`), and `UL_COMPARE_AND_WAIT64_SHARED` (`6`).
//! - Physical-frame Turnstile keying (`(1 << 63) | phys_addr`) for shared opcodes (`3`, `4`, `6`) across
//!   isolated `CR3` processes, and `(pid << 48) | uaddr` for process-local opcodes (`1`, `2`, `5`).
//! - Cycle-safe (`<= TURNSTILE_MAX_HOP` hops) transitive Turnstile priority inheritance (`H -> M -> L`)
//!   with automatic priority demotion on `__ulock_wake`, timeout, or thread exit.
//! - `ULF_WAIT_ADAPTIVE_SPIN` bounded on-core owner adaptive spin before blocking.
//! - Priority-ordered single-thread wakeup (highest effective priority first, FIFO tie-break),
//!   `ULF_WAKE_ALL`, `ULF_WAKE_THREAD`, `ULF_DEADLINE`, and `ULF_NO_ERRNO`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::sched::ulock_consts::*;
use crate::sched::wait_sig::try_block_task_or_restore;
use crate::sched::{SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED};

#[derive(Debug, Clone, Copy)]
pub struct ThreadPriRecord {
    pub base_prio: u8,
    pub qos_tier: u8,
    pub qos_override_prio: u8,
    pub turnstile_boost_prio: u8,
    pub nice: i8,
    pub blocked_on_key: Option<u64>,
}

impl Default for ThreadPriRecord {
    fn default() -> Self {
        Self {
            base_prio: BASEPRI_DEFAULT,
            qos_tier: THREAD_QOS_LEGACY,
            qos_override_prio: 0,
            turnstile_boost_prio: 0,
            nice: 0,
            blocked_on_key: None,
        }
    }
}

impl ThreadPriRecord {
    #[inline]
    pub fn effective_prio(&self) -> u8 {
        self.base_prio
            .max(self.qos_override_prio)
            .max(self.turnstile_boost_prio)
    }
}

#[derive(Debug, Clone, Default)]
struct TurnstileEntry {
    owner_tid: Option<u64>,
    waiters: Vec<u64>,
}

#[derive(Default)]
struct TurnstileEngine {
    threads: BTreeMap<u64, ThreadPriRecord>,
    turnstiles: BTreeMap<u64, TurnstileEntry>,
    turnstiles_created: u64,
    pi_promotions: u64,
    pi_transitive_hops: u64,
    pi_demotions: u64,
    prio_wakes: u64,
    max_boosted_prio: u8,
}

impl TurnstileEngine {
    #[inline]
    fn effective_of(&self, tid: u64) -> u8 {
        self.threads
            .get(&tid)
            .map_or(BASEPRI_DEFAULT, ThreadPriRecord::effective_prio)
    }

    /// Cycle-safe fixed-point relaxation (`<= TURNSTILE_MAX_HOP`) recomputing transitive Turnstile boosts.
    fn recompute_inheritance(&mut self) {
        let prev_boosts: Vec<(u64, u8)> = self
            .threads
            .iter()
            .filter_map(|(&tid, r)| {
                if r.turnstile_boost_prio > 0 {
                    Some((tid, r.turnstile_boost_prio))
                } else {
                    None
                }
            })
            .collect();

        for rec in self.threads.values_mut() {
            rec.turnstile_boost_prio = 0;
        }

        // Collect snapshot keys to avoid borrow conflict while mutating `self.threads`.
        let active_edges: Vec<(u64, Option<u64>, Vec<u64>)> = self
            .turnstiles
            .iter()
            .filter(|(_, ts)| !ts.waiters.is_empty())
            .map(|(&k, ts)| (k, ts.owner_tid, ts.waiters.clone()))
            .collect();

        for hop in 0..TURNSTILE_MAX_HOP {
            let mut changed = false;
            for &(_key, owner_opt, ref waiters) in &active_edges {
                let Some(owner_tid) = owner_opt else {
                    continue;
                };
                let max_waiter = waiters
                    .iter()
                    .map(|&wtid| self.effective_of(wtid))
                    .max()
                    .unwrap_or(0);
                let owner_cur_eff = self.effective_of(owner_tid);
                if max_waiter > owner_cur_eff {
                    let rec = self.threads.entry(owner_tid).or_default();
                    rec.turnstile_boost_prio = rec.turnstile_boost_prio.max(max_waiter);
                    if max_waiter > self.max_boosted_prio {
                        self.max_boosted_prio = max_waiter;
                    }
                    if hop == 0 {
                        self.pi_promotions += 1;
                    } else {
                        self.pi_transitive_hops += 1;
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        for (tid, old_boost) in prev_boosts {
            let new_boost = self
                .threads
                .get(&tid)
                .map_or(0, |r| r.turnstile_boost_prio);
            if new_boost < old_boost {
                self.pi_demotions += 1;
            }
        }
    }
}

static GLOBAL_TURNSTILE_ENGINE: IrqRwLock<TurnstileEngine> = IrqRwLock::new(TurnstileEngine {
    threads: BTreeMap::new(),
    turnstiles: BTreeMap::new(),
    turnstiles_created: 0,
    pi_promotions: 0,
    pi_transitive_hops: 0,
    pi_demotions: 0,
    prio_wakes: 0,
    max_boosted_prio: 0,
});

static ULOCK_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
static ULOCK_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_SPINS: AtomicU64 = AtomicU64::new(0);
static ULOCK_ADAPTIVE_HITS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn qos_tier_to_base_priority(qos: u8, rel_prio: i32) -> u8 {
    let top = match qos {
        THREAD_QOS_MAINTENANCE => MAXPRI_THROTTLE,
        THREAD_QOS_BACKGROUND => BASEPRI_BACKGROUND,
        THREAD_QOS_UTILITY => BASEPRI_UTILITY,
        THREAD_QOS_USER_INITIATED => BASEPRI_USER_INITIATED,
        THREAD_QOS_USER_INTERACTIVE => BASEPRI_USER_INTERACTIVE,
        _ => BASEPRI_DEFAULT,
    };
    let delta = rel_prio.clamp(-15, 16);
    (top as i32 + delta).clamp(1, MAXPRI_USER as i32) as u8
}

#[inline]
pub fn thread_effective_priority(tid: u64) -> u8 {
    GLOBAL_TURNSTILE_ENGINE.read().effective_of(tid)
}

pub fn thread_priority_snapshot(tid: u64) -> ThreadPriRecord {
    GLOBAL_TURNSTILE_ENGINE
        .read()
        .threads
        .get(&tid)
        .copied()
        .unwrap_or_default()
}

pub fn set_thread_qos_and_base_priority(tid: u64, qos_tier: u8, base_prio: u8, nice: i8) {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let rec = eng.threads.entry(tid).or_default();
    rec.qos_tier = qos_tier;
    rec.base_prio = base_prio.clamp(1, MAXPRI_USER);
    rec.nice = nice;
    eng.recompute_inheritance();
}

pub fn set_thread_qos_override_priority(tid: u64, override_prio: u8) {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let rec = eng.threads.entry(tid).or_default();
    rec.qos_override_prio = override_prio.min(MAXPRI_USER);
    eng.recompute_inheritance();
}

pub fn register_turnstile_waiter(key: u64, waiter_tid: u64, owner_tid: Option<u64>) {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    if !eng.turnstiles.contains_key(&key) {
        eng.turnstiles_created += 1;
    }
    let ts = eng.turnstiles.entry(key).or_default();
    if let Some(own) = owner_tid {
        if own != waiter_tid {
            ts.owner_tid = Some(own);
        }
    }
    if !ts.waiters.contains(&waiter_tid) {
        ts.waiters.push(waiter_tid);
    }
    eng.threads.entry(waiter_tid).or_default().blocked_on_key = Some(key);
    eng.recompute_inheritance();
}

/// Pops one (`!wake_all`) or all (`wake_all`) waiters from `key` in descending `effective_priority()` order
/// (FIFO tie-break), updates or clears Turnstile ownership, and recomputes transitive PI demotions.
pub fn pop_turnstile_waiters_priority_ordered(
    key: u64,
    wake_all: bool,
    target_tid: Option<u64>,
) -> Vec<u64> {
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    let mut selected = Vec::new();

    if let Some(want_tid) = target_tid {
        if let Some(ts) = eng.turnstiles.get_mut(&key) {
            if let Some(pos) = ts.waiters.iter().position(|&w| w == want_tid) {
                ts.waiters.remove(pos);
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(want_tid)
                };
                selected.push(want_tid);
            }
        }
    } else if wake_all {
        if let Some(ts) = eng.turnstiles.get_mut(&key) {
            selected = ts.waiters.drain(..).collect();
            ts.owner_tid = None;
        }
        // Sort woken list highest-priority first so highest-priority threads enter runqueue first.
        selected.sort_by(|&a, &b| eng.effective_of(b).cmp(&eng.effective_of(a)));
    } else {
        // Find highest effective-priority waiter (earliest index wins ties => strict FIFO within band!).
        let best_opt = eng.turnstiles.get(&key).and_then(|ts| {
            let mut best: Option<(usize, u64, u8)> = None;
            for (idx, &wtid) in ts.waiters.iter().enumerate() {
                let prio = eng.effective_of(wtid);
                if best.map_or(true, |(_, _, bprio)| prio > bprio) {
                    best = Some((idx, wtid, prio));
                }
            }
            best
        });
        if let Some((pos, wtid, _)) = best_opt {
            if let Some(ts) = eng.turnstiles.get_mut(&key) {
                ts.waiters.remove(pos);
                // Handoff Turnstile ownership to the highest-priority woken waiter if peers still wait!
                ts.owner_tid = if ts.waiters.is_empty() {
                    None
                } else {
                    Some(wtid)
                };
            }
            selected.push(wtid);
            eng.prio_wakes += 1;
        }
    }

    for &wtid in &selected {
        if let Some(r) = eng.threads.get_mut(&wtid) {
            if r.blocked_on_key == Some(key) {
                r.blocked_on_key = None;
            }
        }
    }
    if eng
        .turnstiles
        .get(&key)
        .is_some_and(|ts| ts.waiters.is_empty())
    {
        eng.turnstiles.remove(&key);
    }
    eng.recompute_inheritance();
    selected
}

/// Cleans up a thread from any Turnstile wait queue or ownership on timeout or thread exit.
pub fn detach_turnstile_thread(tid: u64, timed_out: bool) {
    if timed_out {
        ULOCK_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    let mut eng = GLOBAL_TURNSTILE_ENGINE.write();
    if let Some(rec) = eng.threads.get_mut(&tid) {
        rec.blocked_on_key = None;
    }
    eng.turnstiles.retain(|_, ts| {
        ts.waiters.retain(|&w| w != tid);
        if ts.owner_tid == Some(tid) {
            ts.owner_tid = None;
        }
        !ts.waiters.is_empty()
    });
    eng.recompute_inheritance();
}

#[inline]
fn is_valid_ulock_opcode(op: u32) -> bool {
    matches!(
        op,
        UL_COMPARE_AND_WAIT
            | UL_UNFAIR_LOCK
            | UL_COMPARE_AND_WAIT_SHARED
            | UL_UNFAIR_LOCK64_SHARED
            | UL_COMPARE_AND_WAIT64
            | UL_COMPARE_AND_WAIT64_SHARED
    )
}

#[inline]
fn is_shared_ulock_opcode(op: u32) -> bool {
    matches!(
        op,
        UL_COMPARE_AND_WAIT_SHARED | UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT64_SHARED
    )
}

#[inline]
fn is_64bit_ulock_opcode(op: u32) -> bool {
    matches!(
        op,
        UL_UNFAIR_LOCK64_SHARED | UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED
    )
}

#[inline]
fn ulock_err_action(errno: Errno, no_errno: bool) -> SyscallAction {
    if no_errno {
        SyscallAction::ReturnToUser(-(errno.code() as i64))
    } else {
        SyscallAction::ReturnBsdError(errno.code())
    }
}

pub fn resolve_ulock_key(proc: &BsdProcess, op_flags: u64, uaddr: u64) -> u64 {
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    if is_shared_ulock_opcode(op) {
        let mut vm = proc.task.vm.lock();
        // Ensure lazy shared/CoW page is faulted in before physical address translation.
        let _ = vm.read_user_bytes(uaddr, 1);
        if let Some(phys) = vm.shared_backing_key(uaddr) {
            return (1u64 << 63) | phys;
        }
    }
    ((proc.pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF)
}

fn resolve_unfair_lock_owner_tid(
    proc: &BsdProcess,
    caller_tid: u64,
    sched_opt: Option<&SchedulerInner>,
    op: u32,
    raw_val: u64,
) -> Option<u64> {
    if op != UL_UNFAIR_LOCK && op != UL_UNFAIR_LOCK64_SHARED {
        return None;
    }
    let owner_word = raw_val as u32;
    let owner_pid_hint = (raw_val >> 32) as u32;
    if (owner_word & !0x3) == 0 {
        return None;
    }
    let port_name = PortName(owner_word | 0x3);
    if owner_pid_hint == 0 || owner_pid_hint == proc.pid {
        if let Ok(p) = proc.task.ipc.lock().lookup_receive_or_send(port_name) {
            if let KernelObject::Thread { tid, .. } = p.kobject() {
                if *tid != caller_tid {
                    return Some(*tid);
                }
            }
        }
    }
    // For cross-process `UL_UNFAIR_LOCK64_SHARED`, resolve against peer tasks' IPC spaces!
    if op == UL_UNFAIR_LOCK64_SHARED {
        if let Some(sched) = sched_opt {
            for t in &sched.tasks {
                if t.tid == caller_tid || matches!(t.state, SchedProcState::Exited(_)) {
                    continue;
                }
                if owner_pid_hint != 0 && t.proc.pid != owner_pid_hint {
                    continue;
                }
                if let Ok(p) = t.proc.task.ipc.lock().lookup_receive_or_send(port_name) {
                    if let KernelObject::Thread { tid, .. } = p.kobject() {
                        if *tid == t.tid {
                            return Some(t.tid);
                        }
                    }
                }
            }
        }
    }
    None
}

fn count_ulock_waiters(sched: &SchedulerInner, key: u64) -> usize {
    sched
        .tasks
        .iter()
        .filter(|t| matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key))
        .count()
}

fn check_ulock_memory_matches(
    proc: &BsdProcess,
    op: u32,
    uaddr: u64,
    expected: u64,
) -> Result<bool, Errno> {
    let align_mask = if is_64bit_ulock_opcode(op) { 7u64 } else { 3u64 };
    if uaddr == 0 || (uaddr & align_mask) != 0 {
        return Err(Errno::Einval);
    }
    let mut vm = proc.task.vm.lock();
    if is_64bit_ulock_opcode(op) {
        let b = vm.read_user_bytes(uaddr, 8).map_err(|_| Errno::Efault)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()) == expected)
    } else {
        let b = vm.read_user_bytes(uaddr, 4).map_err(|_| Errno::Efault)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == (expected as u32))
    }
}

pub(crate) fn handle_ulock_wait(frame: &SyscallFrame, is_wait2: bool) -> SyscallAction {
    ULOCK_WAIT_CALLS.fetch_add(1, Ordering::Relaxed);
    let op_flags = frame.arg0_rdi;
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    let no_errno = (op_flags & ULF_NO_ERRNO) != 0;
    if !is_valid_ulock_opcode(op) {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    let (proc, cur_tid) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return ulock_err_action(Errno::Esrch, no_errno);
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.tasks[cur].proc), sched.tasks[cur].tid)
    };

    let uaddr = frame.arg1_rsi;
    let expected = frame.arg2_rdx;
    let matched = match check_ulock_memory_matches(&proc, op, uaddr, expected) {
        Ok(m) => m,
        Err(e) => return ulock_err_action(e, no_errno),
    };
    let key = resolve_ulock_key(&proc, op_flags, uaddr);

    if !matched {
        let rem = GLOBAL_PREEMPT_SCHED
            .lock()
            .as_ref()
            .map_or(0, |s| count_ulock_waiters(s, key));
        return SyscallAction::ReturnToUser(rem as i64);
    }

    // Bounded adaptive spin (`ULF_WAIT_ADAPTIVE_SPIN`) when lock owner is currently running on another core!
    if (op_flags & ULF_WAIT_ADAPTIVE_SPIN) != 0 {
        let owner_on_core = {
            let g = GLOBAL_PREEMPT_SCHED.lock();
            if let Some(sched) = g.as_ref() {
                resolve_unfair_lock_owner_tid(&proc, cur_tid, Some(sched), op, expected).is_some_and(|otid| {
                    otid != cur_tid
                        && sched
                            .tasks
                            .iter()
                            .any(|t| t.tid == otid && t.state == SchedProcState::Running)
                })
            } else {
                false
            }
        };
        if owner_on_core {
            ULOCK_ADAPTIVE_SPINS.fetch_add(1, Ordering::Relaxed);
            for _ in 0..ULOCK_ADAPTIVE_SPIN_LIMIT {
                core::hint::spin_loop();
                if let Ok(false) = check_ulock_memory_matches(&proc, op, uaddr, expected) {
                    ULOCK_ADAPTIVE_HITS.fetch_add(1, Ordering::Relaxed);
                    let rem = GLOBAL_PREEMPT_SCHED
                        .lock()
                        .as_ref()
                        .map_or(0, |s| count_ulock_waiters(s, key));
                    return SyscallAction::ReturnToUser(rem as i64);
                }
            }
        }
    }

    let deadline_ns = if is_wait2 {
        let t_arg = frame.arg3_r10;
        if t_arg == 0 {
            None
        } else if (op_flags & ULF_DEADLINE) != 0 {
            Some(t_arg)
        } else {
            Some(monotonic_ns().saturating_add(t_arg))
        }
    } else {
        let us = frame.arg3_r10 as u32 as u64;
        if us > 0 {
            Some(monotonic_ns().saturating_add(us.saturating_mul(1_000)))
        } else {
            None
        }
    };

    let gs_now = current_syscall_user_gs_base();
    let cr3 = proc.cr3_phys();
    let saved = frame.to_saved_ring3_context(0, cr3, gs_now);

    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return SyscallAction::ReturnToUser(0);
    };
    if !check_ulock_memory_matches(&proc, op, uaddr, expected).unwrap_or(false) {
        return SyscallAction::ReturnToUser(count_ulock_waiters(sched, key) as i64);
    }

    let cur = sched.active_idx();
    let waiter_tid = sched.tasks[cur].tid;
    let owner_tid = resolve_unfair_lock_owner_tid(&proc, waiter_tid, Some(sched), op, expected);
    register_turnstile_waiter(key, waiter_tid, owner_tid);

    let st = SchedProcState::BlockedUlock {
        key,
        deadline_ns,
        no_errno,
    };
    if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, deadline_ns.is_some()) {
        return act;
    }
    detach_turnstile_thread(waiter_tid, false);
    let rem = count_ulock_waiters(sched, key);
    SyscallAction::ReturnToUser(rem as i64)
}

pub(crate) fn handle_ulock_wake(frame: &SyscallFrame) -> SyscallAction {
    ULOCK_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);
    let op_flags = frame.arg0_rdi;
    let op = (op_flags & UL_OPCODE_MASK) as u32;
    let no_errno = (op_flags & ULF_NO_ERRNO) != 0;
    if !is_valid_ulock_opcode(op) {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return ulock_err_action(Errno::Esrch, no_errno);
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };

    let uaddr = frame.arg1_rsi;
    let wake_all = (op_flags & ULF_WAKE_ALL) != 0;
    let wake_thread_flag = (op_flags & ULF_WAKE_THREAD) != 0;
    if wake_all && wake_thread_flag {
        return ulock_err_action(Errno::Einval, no_errno);
    }

    let target_tid = if wake_thread_flag {
        let pname = PortName(frame.arg2_rdx as u32);
        let resolved = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(pname)
            .ok()
            .and_then(|p| match p.kobject() {
                KernelObject::Thread { tid, .. } => Some(*tid),
                _ => None,
            });
        match resolved {
            Some(tid) => Some(tid),
            None => return ulock_err_action(Errno::Esrch, no_errno),
        }
    } else {
        None
    };

    let key = resolve_ulock_key(&proc, op_flags, uaddr);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return SyscallAction::ReturnToUser(0);
    };

    let total_waiters = count_ulock_waiters(sched, key);
    if total_waiters == 0 {
        let _ = pop_turnstile_waiters_priority_ordered(key, true, None);
        return ulock_err_action(Errno::Enoent, no_errno);
    }

    let ordered_tids = pop_turnstile_waiters_priority_ordered(key, wake_all, target_tid);
    let mut woken = 0usize;
    let rem_after_one = total_waiters.saturating_sub(1) as u64;

    if !ordered_tids.is_empty() {
        for want_tid in ordered_tids {
            if let Some(t) = sched.tasks.iter_mut().find(|t| {
                t.tid == want_tid
                    && matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key)
            }) {
                t.ctx.rax = if wake_all { 0 } else { rem_after_one };
                t.ctx.rflags &= !1u64;
                t.state = SchedProcState::Ready;
                woken += 1;
                if !wake_all {
                    break;
                }
            }
        }
    } else if target_tid.is_none() {
        // Fallback scan if a waiter was placed directly in `BlockedUlock` without Turnstile registration
        let mut best_pos: Option<(usize, u8)> = None;
        for (idx, t) in sched.tasks.iter().enumerate() {
            if matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key) {
                let p = thread_effective_priority(t.tid);
                if wake_all {
                    best_pos = Some((idx, p));
                    break;
                }
                if best_pos.map_or(true, |(_, bp)| p > bp) {
                    best_pos = Some((idx, p));
                }
            }
        }
        if wake_all {
            for t in &mut sched.tasks {
                if matches!(t.state, SchedProcState::BlockedUlock { key: k, .. } if k == key) {
                    t.ctx.rax = 0;
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    woken += 1;
                }
            }
        } else if let Some((pos, _)) = best_pos {
            sched.tasks[pos].ctx.rax = rem_after_one;
            sched.tasks[pos].ctx.rflags &= !1u64;
            sched.tasks[pos].state = SchedProcState::Ready;
            woken = 1;
        }
    }

    if woken == 0 {
        return ulock_err_action(Errno::Enoent, no_errno);
    }
    sched.notify_idle_aps_if_ready();
    SyscallAction::ReturnToUser(0)
}

/// Handles Darwin `#96 setpriority(which, who, prio)`.
pub fn handle_sys_setpriority(proc: &BsdProcess, tid: u64, frame: &SyscallFrame) -> Result<i64, Errno> {
    let which = frame.arg0_rdi as i32;
    let prio = frame.arg2_rdx as i32;
    match which {
        PRIO_DARWIN_THREAD | PRIO_DARWIN_PROCESS | PRIO_DARWIN_BG => {
            if prio != 0 {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
            } else {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
            }
            Ok(0)
        }
        PRIO_PROCESS | PRIO_PGRP | PRIO_USER => {
            let clamped_nice = prio.clamp(-20, 20) as i8;
            let base = (BASEPRI_DEFAULT as i32 - clamped_nice as i32).clamp(4, MAXPRI_USER as i32) as u8;
            let _ = proc;
            set_thread_qos_and_base_priority(tid, THREAD_QOS_LEGACY, base, clamped_nice);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}

/// Handles Darwin `#100 getpriority(which, who)`.
pub fn handle_sys_getpriority(_proc: &BsdProcess, tid: u64, frame: &SyscallFrame) -> Result<i64, Errno> {
    let which = frame.arg0_rdi as i32;
    let snap = thread_priority_snapshot(tid);
    match which {
        PRIO_DARWIN_THREAD | PRIO_DARWIN_PROCESS | PRIO_DARWIN_BG => {
            Ok(i64::from(snap.qos_tier == THREAD_QOS_BACKGROUND))
        }
        PRIO_PROCESS | PRIO_PGRP | PRIO_USER => Ok(snap.nice as i64),
        _ => Err(Errno::Einval),
    }
}

/// Handles Darwin `#478 bsdthread_ctl(cmd, arg1, arg2, arg3)`.
pub fn handle_sys_bsdthread_ctl(
    proc: &BsdProcess,
    caller_tid: u64,
    frame: &SyscallFrame,
) -> Result<i64, Errno> {
    let cmd = frame.arg0_rdi;
    let arg1 = frame.arg1_rsi;
    let arg2 = frame.arg2_rdx;
    let arg3 = frame.arg3_r10;

    let resolve_target_tid = |port_or_zero: u64| -> u64 {
        if port_or_zero == 0 {
            return caller_tid;
        }
        let pname = PortName(port_or_zero as u32);
        if let Ok(p) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
            if let KernelObject::Thread { tid, .. } = p.kobject() {
                return *tid;
            }
        }
        caller_tid
    };

    match cmd {
        BSDTHREAD_CTL_QOS_MAX_PARALLELISM => Ok(online_cpu_count().max(1) as i64),
        BSDTHREAD_CTL_SET_QOS => {
            let target_tid = resolve_target_tid(arg1);
            let qos = ((arg2 & 0xFF) as u8).min(THREAD_QOS_USER_INTERACTIVE);
            let rel_prio = arg3 as i32;
            let base = qos_tier_to_base_priority(qos, rel_prio);
            set_thread_qos_and_base_priority(target_tid, qos, base, 0);
            Ok(0)
        }
        BSDTHREAD_CTL_SET_SELF => {
            let qos = ((arg1 & 0xFF) as u8).min(THREAD_QOS_USER_INTERACTIVE);
            if qos > 0 {
                let base = qos_tier_to_base_priority(qos, 0);
                set_thread_qos_and_base_priority(caller_tid, qos, base, 0);
            }
            Ok(0)
        }
        BSDTHREAD_CTL_GET_QOS => {
            let target_tid = resolve_target_tid(arg1);
            let snap = thread_priority_snapshot(target_tid);
            let packed = ((snap.effective_prio() as i64) << 24)
                | ((snap.turnstile_boost_prio as i64) << 16)
                | ((snap.base_prio as i64) << 8)
                | (snap.qos_tier as i64);
            Ok(packed)
        }
        BSDTHREAD_CTL_QOS_OVERRIDE_START
        | BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH
        | BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_ADD => {
            let target_tid = resolve_target_tid(arg1);
            let raw = (arg2 & 0xFF) as u8;
            let ovr = if raw <= THREAD_QOS_USER_INTERACTIVE && raw > 0 {
                qos_tier_to_base_priority(raw, 0)
            } else {
                raw.clamp(BASEPRI_DEFAULT, MAXPRI_USER)
            };
            set_thread_qos_override_priority(target_tid, ovr);
            Ok(0)
        }
        BSDTHREAD_CTL_QOS_OVERRIDE_END
        | BSDTHREAD_CTL_QOS_OVERRIDE_RESET
        | BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_RESET => {
            let target_tid = resolve_target_tid(arg1);
            set_thread_qos_override_priority(target_tid, 0);
            Ok(0)
        }
        _ => Ok(0),
    }
}

/// Formats `sysctl kern.ulock_turnstile_summary` (`[1, 144]`).
pub fn ulock_turnstile_telemetry_summary() -> String {
    let eng = GLOBAL_TURNSTILE_ENGINE.read();
    format!(
        "waits={} wakes={} timeouts={} adaptive_spins={} adaptive_hits={} active_turnstiles={} turnstiles_created={} pi_promotions={} pi_transitive_hops={} pi_demotions={} prio_wakes={} max_boosted_prio={}",
        ULOCK_WAIT_CALLS.load(Ordering::Relaxed),
        ULOCK_WAKE_CALLS.load(Ordering::Relaxed),
        ULOCK_TIMEOUTS.load(Ordering::Relaxed),
        ULOCK_ADAPTIVE_SPINS.load(Ordering::Relaxed),
        ULOCK_ADAPTIVE_HITS.load(Ordering::Relaxed),
        eng.turnstiles.len(),
        eng.turnstiles_created,
        eng.pi_promotions,
        eng.pi_transitive_hops,
        eng.pi_demotions,
        eng.prio_wakes,
        eng.max_boosted_prio,
    )
}
