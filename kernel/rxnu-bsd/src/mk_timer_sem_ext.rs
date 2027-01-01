#![forbid(unsafe_code)]

//! Stage M136 (`v26.1.0`, Phase XXVIII) — `MkTimerSemSubsystem` `sysctl [1, 217]` Wire Dispatcher,
//! Process Exit Cleanup, and Telemetry Summary Formatting.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use super::MkTimerSemSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::mk_timer_sem_consts::{
    MkTimerSemCtlWire, MKSEM_OP_LOCKSET_HANDOFF, MKSEM_OP_SEM_LIFECYCLE,
    MKSEM_OP_TIMER_CREATE_ARM_LEEWAY, MKSEM_OP_TIMER_FIRE_OR_CANCEL,
};

impl MkTimerSemSubsystem {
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
        if self.inner.active_pid_items() == 0 {
            return;
        }
        {
            let guard = self.inner.read();
            let has_owned = guard.timers.values().any(|rec| rec.owner_pid == pid)
                || guard.semaphores.values().any(|rec| rec.owner_pid == pid)
                || guard.lock_sets.values().any(|rec| rec.owner_pid == pid);
            if !has_owned {
                return;
            }
        }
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
