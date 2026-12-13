#![forbid(unsafe_code)]

//! Stage M136 (`v26.1.0`, Phase XXVIII) — Darwin Mach `mk_timer` (`Trap #91..#95` `IKOT_TIMER`
//! Critical/Leeway Deadline Port Delivery), Stateful `semaphore` (`MIG 3418/3419`,
//! `Trap #33..#39`), `lock_set` (`MIG 3426/3427`, `MIG 617000..617005`) & `Trap #61 thread_switch`
//! + `sysctl kern.mk_timer_sem_summary` (`[1, 217]`) Subsystem.

pub use crate::mk_timer_sem_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Active Darwin `IKOT_TIMER` (`mk_timer`) kernel timer record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct MkTimerRecord {
    owner_pid: u32,
    notify_port: u32,
    armed: bool,
    flags: u64,
    deadline_ns: u64,
    leeway_ns: u64,
}

/// Active Darwin Mach `semaphore_t` synchronization object.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct SemaphoreRecord {
    owner_pid: u32,
    policy: i32,
    count: i32,
}

/// Active Darwin Mach `lock_set_t` array of up to `64` handoff-capable locks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct LockSetRecord {
    owner_pid: u32,
    locks: u32,
    last_handoff_pid: u32,
    owner_tids: [u64; LOCK_SET_MAX_LOCKS as usize],
}

/// Protected mutable tables for `mk_timer`, `semaphore`, and `lock_set` objects.
struct MkTimerSemInner {
    timers: BTreeMap<u32, MkTimerRecord>,
    semaphores: BTreeMap<u32, SemaphoreRecord>,
    lock_sets: BTreeMap<u32, LockSetRecord>,
    next_timer_id: u32,
    next_sem_id: u32,
    next_lock_set_id: u32,
}

impl MkTimerSemInner {
    const fn new() -> Self {
        Self {
            timers: BTreeMap::new(),
            semaphores: BTreeMap::new(),
            lock_sets: BTreeMap::new(),
            next_timer_id: MK_TIMER_SEM_INITIAL_ID,
            next_sem_id: MK_TIMER_SEM_INITIAL_ID,
            next_lock_set_id: MK_TIMER_SEM_INITIAL_ID,
        }
    }
}

/// Kernel-wide Stage M136 (`v26.1.0`) Darwin Mach `mk_timer` (`IKOT_TIMER`), Stateful
/// `semaphore`, `lock_set` Ownership Handoff, and `thread_switch` Subsystem
/// (`sysctl [1, 217]` `kern.mk_timer_sem_summary`).
pub struct MkTimerSemSubsystem {
    inner: IrqRwLock<MkTimerSemInner>,
    timers_created: AtomicU64,
    timers_armed: AtomicU64,
    critical_arms: AtomicU64,
    timers_canceled: AtomicU64,
    sems_created: AtomicU64,
    sem_ops: AtomicU64,
    lock_sets_created: AtomicU64,
    lock_handoffs: AtomicU64,
    thread_switches: AtomicU64,
}

impl Default for MkTimerSemSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MkTimerSemSubsystem {
    /// Creates an empty, const-initialized `MkTimerSemSubsystem`.
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(MkTimerSemInner::new()),
            timers_created: AtomicU64::new(0),
            timers_armed: AtomicU64::new(0),
            critical_arms: AtomicU64::new(0),
            timers_canceled: AtomicU64::new(0),
            sems_created: AtomicU64::new(0),
            sem_ops: AtomicU64::new(0),
            lock_sets_created: AtomicU64::new(0),
            lock_handoffs: AtomicU64::new(0),
            thread_switches: AtomicU64::new(0),
        }
    }

    /// Allocates a new monotonic `mk_timer` (`timer_id >= 1`, `IKOT_TIMER`) delivering deadline
    /// notifications to `notify_port` (`Einval` if `notify_port == 0`).
    pub fn timer_create_raw(&self, pid: u32, notify_port: u32) -> BsdResult<u32> {
        if notify_port == 0 {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let timer_id = guard.next_timer_id;
        guard.next_timer_id = timer_id.saturating_add(1);
        guard.timers.insert(
            timer_id,
            MkTimerRecord {
                owner_pid: pid,
                notify_port,
                armed: false,
                flags: MK_TIMER_NORMAL,
                deadline_ns: 0,
                leeway_ns: 0,
            },
        );
        drop(guard);

        self.timers_created.fetch_add(1, Ordering::Relaxed);
        Ok(timer_id)
    }

    /// Arms an existing `mk_timer` owned by `pid` with `flags` (`MK_TIMER_NORMAL` /
    /// `MK_TIMER_CRITICAL`), `deadline_ns`, and `leeway_ns` (`Enoent` if missing or wrong `pid`,
    /// `Einval` if `(flags & !1) != 0 || deadline_ns == 0`).
    pub fn timer_arm_leeway_raw(
        &self,
        pid: u32,
        timer_id: u32,
        flags: u64,
        deadline_ns: u64,
        leeway_ns: u64,
    ) -> BsdResult<()> {
        let mut guard = self.inner.write();
        let rec = match guard.timers.get_mut(&timer_id) {
            Some(r) if r.owner_pid == pid => r,
            _ => return Err(Errno::Enoent),
        };
        if (flags & !1) != 0 || deadline_ns == 0 {
            return Err(Errno::Einval);
        }
        rec.armed = true;
        rec.flags = flags;
        rec.deadline_ns = deadline_ns;
        rec.leeway_ns = leeway_ns;
        drop(guard);

        self.timers_armed.fetch_add(1, Ordering::Relaxed);
        if flags == MK_TIMER_CRITICAL {
            self.critical_arms.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Arms an existing `mk_timer` owned by `pid` under `MK_TIMER_NORMAL` (`0` leeway).
    #[inline]
    pub fn timer_arm_raw(&self, pid: u32, timer_id: u32, deadline_ns: u64) -> BsdResult<()> {
        self.timer_arm_leeway_raw(pid, timer_id, MK_TIMER_NORMAL, deadline_ns, 0)
    }

    /// Cancels (disarms) `timer_id` owned by `pid` (`Enoent` if missing or wrong `pid`),
    /// incrementing `timers_canceled` and returning the previous armed `deadline_ns` (or `0`).
    pub fn timer_cancel_raw(&self, pid: u32, timer_id: u32) -> BsdResult<u64> {
        let mut guard = self.inner.write();
        let rec = match guard.timers.get_mut(&timer_id) {
            Some(r) if r.owner_pid == pid => r,
            _ => return Err(Errno::Enoent),
        };
        let prev_deadline = if rec.armed { rec.deadline_ns } else { 0 };
        rec.armed = false;
        rec.flags = MK_TIMER_NORMAL;
        rec.deadline_ns = 0;
        rec.leeway_ns = 0;
        drop(guard);

        self.timers_canceled.fetch_add(1, Ordering::Relaxed);
        Ok(prev_deadline)
    }

    /// Destroys `timer_id` owned by `pid` (`Enoent` if missing or wrong `pid`).
    pub fn timer_destroy_raw(&self, pid: u32, timer_id: u32) -> BsdResult<()> {
        let mut guard = self.inner.write();
        match guard.timers.get(&timer_id) {
            Some(r) if r.owner_pid == pid => {
                guard.timers.remove(&timer_id);
                Ok(())
            }
            _ => Err(Errno::Enoent),
        }
    }

    /// Inspects `(owner_pid, notify_port, armed, flags, deadline_ns, leeway_ns)` for `timer_id`.
    #[inline]
    pub fn inspect_timer(&self, timer_id: u32) -> Option<(u32, u32, bool, u64, u64, u64)> {
        self.inner.read().timers.get(&timer_id).map(|r| {
            (
                r.owner_pid,
                r.notify_port,
                r.armed,
                r.flags,
                r.deadline_ns,
                r.leeway_ns,
            )
        })
    }

    /// Creates a stateful Mach `semaphore` (`MIG 3418`, `sem_id >= 1`) owned by `pid` with
    /// `policy` (`SYNC_POLICY_FIFO = 0` or `SYNC_POLICY_FIXED_PRIORITY = 1`) and `init_val >= 0`.
    pub fn semaphore_create_raw(&self, pid: u32, policy: i32, init_val: i32) -> BsdResult<u32> {
        if !matches!(policy, 0 | 1) || init_val < 0 {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let sem_id = guard.next_sem_id;
        guard.next_sem_id = sem_id.saturating_add(1);
        guard.semaphores.insert(
            sem_id,
            SemaphoreRecord {
                owner_pid: pid,
                policy,
                count: init_val,
            },
        );
        drop(guard);

        self.sems_created.fetch_add(1, Ordering::Relaxed);
        Ok(sem_id)
    }

    /// Signals `sem_id` (`Trap #33`), incrementing semaphore count and `sem_ops` (`Enoent` if missing).
    pub fn semaphore_signal_raw(&self, sem_id: u32) -> BsdResult<i32> {
        let mut guard = self.inner.write();
        let rec = guard.semaphores.get_mut(&sem_id).ok_or(Errno::Enoent)?;
        rec.count = rec.count.saturating_add(1);
        let new_count = rec.count;
        drop(guard);

        self.sem_ops.fetch_add(1, Ordering::Relaxed);
        Ok(new_count)
    }

    /// Attempts a non-blocking wait on `sem_id` (`Trap #36`/`#38`): if `count > 0`, decrements
    /// `count`, increments `sem_ops`, and returns `Ok(true)`; otherwise returns `Ok(false)`.
    pub fn semaphore_trywait_raw(&self, sem_id: u32) -> BsdResult<bool> {
        let mut guard = self.inner.write();
        let rec = guard.semaphores.get_mut(&sem_id).ok_or(Errno::Enoent)?;
        if rec.count > 0 {
            rec.count -= 1;
            drop(guard);
            self.sem_ops.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Destroys `sem_id` owned by `pid` (`MIG 3419`, `Enoent` if missing or wrong `pid`).
    pub fn semaphore_destroy_raw(&self, pid: u32, sem_id: u32) -> BsdResult<()> {
        let mut guard = self.inner.write();
        match guard.semaphores.get(&sem_id) {
            Some(r) if r.owner_pid == pid => {
                guard.semaphores.remove(&sem_id);
                Ok(())
            }
            _ => Err(Errno::Enoent),
        }
    }

    /// Returns `(owner_pid, policy, count)` for an active `sem_id`, if present.
    #[inline]
    pub fn inspect_semaphore(&self, sem_id: u32) -> Option<(u32, i32, i32)> {
        self.inner
            .read()
            .semaphores
            .get(&sem_id)
            .map(|r| (r.owner_pid, r.policy, r.count))
    }

    /// Creates a Mach `lock_set` (`MIG 3426`, `lock_set_id >= 1`) with `locks` in `1..=64`.
    pub fn lock_set_create_raw(&self, pid: u32, locks: u32) -> BsdResult<u32> {
        if !(LOCK_SET_MIN_LOCKS..=LOCK_SET_MAX_LOCKS).contains(&locks) {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let lock_set_id = guard.next_lock_set_id;
        guard.next_lock_set_id = lock_set_id.saturating_add(1);
        guard.lock_sets.insert(
            lock_set_id,
            LockSetRecord {
                owner_pid: pid,
                locks,
                last_handoff_pid: pid,
                owner_tids: [0u64; LOCK_SET_MAX_LOCKS as usize],
            },
        );
        drop(guard);

        self.lock_sets_created.fetch_add(1, Ordering::Relaxed);
        Ok(lock_set_id)
    }

    /// Acquires or hands off lock `lock_idx` inside `lock_set_id` (`MIG 617000..617005`) to
    /// `new_owner_tid` (`Enoent` if `lock_set_id` is missing, `Einval` if `lock_idx >= locks ||
    /// new_owner_tid == 0`), incrementing `lock_handoffs`.
    pub fn lock_acquire_handoff_raw(
        &self,
        pid: u32,
        lock_set_id: u32,
        lock_idx: u32,
        new_owner_tid: u64,
    ) -> BsdResult<()> {
        let mut guard = self.inner.write();
        let rec = guard.lock_sets.get_mut(&lock_set_id).ok_or(Errno::Enoent)?;
        if lock_idx >= rec.locks || new_owner_tid == 0 {
            return Err(Errno::Einval);
        }
        rec.owner_tids[lock_idx as usize] = new_owner_tid;
        rec.last_handoff_pid = pid;
        drop(guard);

        self.lock_handoffs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Destroys `lock_set_id` owned by `pid` (`MIG 3427`, `Enoent` if missing or wrong `pid`).
    pub fn lock_set_destroy_raw(&self, pid: u32, lock_set_id: u32) -> BsdResult<()> {
        let mut guard = self.inner.write();
        match guard.lock_sets.get(&lock_set_id) {
            Some(r) if r.owner_pid == pid => {
                guard.lock_sets.remove(&lock_set_id);
                Ok(())
            }
            _ => Err(Errno::Enoent),
        }
    }

    /// Returns `(owner_pid, locks, last_handoff_pid, current_lock_owner_tid)` for `(lock_set_id, lock_idx)`.
    #[inline]
    pub fn inspect_lock_owner(
        &self,
        lock_set_id: u32,
        lock_idx: u32,
    ) -> Option<(u32, u32, u32, u64)> {
        let guard = self.inner.read();
        let rec = guard.lock_sets.get(&lock_set_id)?;
        if lock_idx >= rec.locks {
            return None;
        }
        Some((
            rec.owner_pid,
            rec.locks,
            rec.last_handoff_pid,
            rec.owner_tids[lock_idx as usize],
        ))
    }

    /// Records a `Trap #61 thread_switch(thread_name, option, option_time)` scheduler hint.
    pub fn thread_switch_raw(
        &self,
        _thread_name: u32,
        option: i32,
        _option_time: u32,
    ) -> BsdResult<()> {
        if !matches!(
            option,
            SWITCH_OPTION_NONE | SWITCH_OPTION_DEPRESS | SWITCH_OPTION_WAIT
        ) {
            return Err(Errno::Einval);
        }
        self.thread_switches.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Decodes a 24-byte `MkTimerSemCtlWire` submitted via `sysctl [1, 217]` `newp`/`newlen`
    /// and dispatches `MKSEM_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = MkTimerSemCtlWire::decode(raw).ok_or(Errno::Einval)?;
        match wire.op {
            MKSEM_OP_TIMER_CREATE_ARM_LEEWAY => {
                let notify_port = if wire.handle_id != 0 {
                    wire.handle_id
                } else {
                    1
                };
                let flags = wire.arg0 as u64;
                let leeway_ns = wire.arg1 as u64;
                let deadline_ns = wire.deadline_ns;
                if (flags & !1) != 0 || deadline_ns == 0 {
                    return Err(Errno::Einval);
                }
                let timer_id = self.timer_create_raw(pid, notify_port)?;
                self.timer_arm_leeway_raw(pid, timer_id, flags, deadline_ns, leeway_ns)
            }
            MKSEM_OP_TIMER_FIRE_OR_CANCEL => {
                let timer_id = if wire.handle_id != 0 {
                    wire.handle_id
                } else {
                    self.inner
                        .read()
                        .timers
                        .iter()
                        .rev()
                        .find_map(|(&id, rec)| (rec.owner_pid == pid).then_some(id))
                        .ok_or(Errno::Enoent)?
                };
                self.timer_cancel_raw(pid, timer_id).map(|_| ())
            }
            MKSEM_OP_SEM_LIFECYCLE => {
                let sem_id = if wire.handle_id != 0 {
                    if !self.inner.read().semaphores.contains_key(&wire.handle_id) {
                        return Err(Errno::Enoent);
                    }
                    wire.handle_id
                } else {
                    let policy = wire.arg0 as i32;
                    let init_val = wire.arg1 as i32;
                    self.semaphore_create_raw(pid, policy, init_val)?
                };
                self.semaphore_signal_raw(sem_id)?;
                let _ = self.semaphore_trywait_raw(sem_id)?;
                Ok(())
            }
            MKSEM_OP_LOCKSET_HANDOFF => {
                if wire.handle_id != 0 {
                    let lock_idx = wire.arg0;
                    let new_owner_tid = if wire.deadline_ns != 0 {
                        wire.deadline_ns
                    } else {
                        wire.arg1 as u64
                    };
                    self.lock_acquire_handoff_raw(pid, wire.handle_id, lock_idx, new_owner_tid)
                } else {
                    let locks = if wire.arg0 != 0 { wire.arg0 } else { 4 };
                    let (lock_idx, new_owner_tid) = if wire.deadline_ns != 0 {
                        (wire.arg1, wire.deadline_ns)
                    } else {
                        let tid = if wire.arg1 != 0 {
                            wire.arg1 as u64
                        } else {
                            (pid as u64).max(1)
                        };
                        (0, tid)
                    };
                    let lock_set_id = self.lock_set_create_raw(pid, locks)?;
                    self.lock_acquire_handoff_raw(pid, lock_set_id, lock_idx, new_owner_tid)
                }
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all `mk_timer`, `semaphore`, and `lock_set` objects owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        let mut guard = self.inner.write();
        guard.timers.retain(|_, rec| rec.owner_pid != pid);
        guard.semaphores.retain(|_, rec| rec.owner_pid != pid);
        guard.lock_sets.retain(|_, rec| rec.owner_pid != pid);
    }

    /// Returns the number of currently active `mk_timer` objects.
    #[inline]
    pub fn active_timers_count(&self) -> usize {
        self.inner.read().timers.len()
    }

    /// Returns the number of currently active Mach `semaphore` objects.
    #[inline]
    pub fn active_semaphores_count(&self) -> usize {
        self.inner.read().semaphores.len()
    }

    /// Returns the number of currently active Mach `lock_set` objects.
    #[inline]
    pub fn active_lock_sets_count(&self) -> usize {
        self.inner.read().lock_sets.len()
    }

    /// Returns cumulative `mk_timer` objects created since boot.
    #[inline]
    pub fn timers_created_count(&self) -> u64 {
        self.timers_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative `mk_timer` arm / leeway-arm operations since boot.
    #[inline]
    pub fn timers_armed_count(&self) -> u64 {
        self.timers_armed.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MK_TIMER_CRITICAL` timer arm operations since boot.
    #[inline]
    pub fn critical_arms_count(&self) -> u64 {
        self.critical_arms.load(Ordering::Relaxed)
    }

    /// Returns cumulative `mk_timer` cancel operations since boot.
    #[inline]
    pub fn timers_canceled_count(&self) -> u64 {
        self.timers_canceled.load(Ordering::Relaxed)
    }

    /// Returns cumulative Mach `semaphore` objects created since boot.
    #[inline]
    pub fn sems_created_count(&self) -> u64 {
        self.sems_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative `semaphore_signal` + consumed `semaphore_trywait` operations since boot.
    #[inline]
    pub fn sem_ops_count(&self) -> u64 {
        self.sem_ops.load(Ordering::Relaxed)
    }

    /// Returns cumulative Mach `lock_set` objects created since boot.
    #[inline]
    pub fn lock_sets_created_count(&self) -> u64 {
        self.lock_sets_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative `lock_set` ownership handoffs since boot.
    #[inline]
    pub fn lock_handoffs_count(&self) -> u64 {
        self.lock_handoffs.load(Ordering::Relaxed)
    }

    /// Returns cumulative `Trap #61 thread_switch` invocations since boot.
    #[inline]
    pub fn thread_switches_count(&self) -> u64 {
        self.thread_switches.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mk_timer_sem_summary` (`[1, 217]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_timers={} active_sems={} active_locksets={} timers_armed={} critical_arms={} sem_ops={} lock_handoffs={}",
            self.active_timers_count(),
            self.active_semaphores_count(),
            self.active_lock_sets_count(),
            self.timers_armed_count(),
            self.critical_arms_count(),
            self.sem_ops_count(),
            self.lock_handoffs_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.mk_timer_sem_summary` (`[1, 217]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
