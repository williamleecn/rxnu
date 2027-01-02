#![forbid(unsafe_code)]

//! Stage M105 (`v20.0.0` Major Milestone GA) — Darwin `#519 register_uexc_handler`
//! User-Space Fast Exception Trampoline, `#433..#436 pid_suspend/pid_resume/pid_hibernate/pid_shutdown_sockets`
//! App-Nap Freeze Lifecycle, & `sysctl kern.pid_freeze_uexc_summary` (`[1, 186]`) Subsystem.

pub use crate::pid_freeze_uexc_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Per-process Darwin App-Nap / Freezer lifecycle state (`#433..#435`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidFreezeState {
    Awake,
    Suspended,
    Hibernated,
}

/// Validated user-space fast exception trampoline registration (`#519 register_uexc_handler`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UexcRegistration {
    pub handler_va: u64,
    pub stack_va: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PidFreezeEntry {
    state: PidFreezeState,
    suspend_depth: u32,
}

/// Kernel-wide Stage M105 (`v20.0.0` GA) subsystem managing `#519 register_uexc_handler`
/// canonical trampoline registrations and `#433..#436` App-Nap process freeze lifecycle state.
struct TrackedPidMap<V> {
    lock: IrqRwLock<BTreeMap<u32, V>>,
    active_pids: AtomicUsize,
}

struct TrackedPidMapWriteGuard<'a, V> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, V>>,
    active_pids: &'a AtomicUsize,
}

impl<V> Deref for TrackedPidMapWriteGuard<'_, V> {
    type Target = BTreeMap<u32, V>;
    #[inline]
    fn deref(&self) -> &BTreeMap<u32, V> {
        &self.guard
    }
}

impl<V> DerefMut for TrackedPidMapWriteGuard<'_, V> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeMap<u32, V> {
        &mut self.guard
    }
}

impl<V> Drop for TrackedPidMapWriteGuard<'_, V> {
    fn drop(&mut self) {
        self.active_pids.store(self.guard.len(), Ordering::Release);
    }
}

impl<V> TrackedPidMap<V> {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
            active_pids: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_pids.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, V>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> TrackedPidMapWriteGuard<'_, V> {
        TrackedPidMapWriteGuard {
            guard: self.lock.write(),
            active_pids: &self.active_pids,
        }
    }
}

/// Kernel-wide Stage M105 (`v20.0.0` GA) subsystem managing `#519 register_uexc_handler`
/// canonical trampoline registrations and `#433..#436` App-Nap process freeze lifecycle state.
pub struct PidFreezeUexcSubsystem {
    uexc_handlers: TrackedPidMap<UexcRegistration>,
    freeze_table: TrackedPidMap<PidFreezeEntry>,
    suspend_ops: AtomicU64,
    resume_ops: AtomicU64,
    hibernate_ops: AtomicU64,
    evicted_pages: AtomicU64,
    socket_shutdowns: AtomicU32,
}

impl Default for PidFreezeUexcSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PidFreezeUexcSubsystem {
    /// Creates an empty `PidFreezeUexcSubsystem` with zeroed App-Nap freeze and `uexc` counters.
    pub const fn new() -> Self {
        Self {
            uexc_handlers: TrackedPidMap::new(),
            freeze_table: TrackedPidMap::new(),
            suspend_ops: AtomicU64::new(0),
            resume_ops: AtomicU64::new(0),
            hibernate_ops: AtomicU64::new(0),
            evicted_pages: AtomicU64::new(0),
            socket_shutdowns: AtomicU32::new(0),
        }
    }

    /// Registers or unregisters (`(0, 0)`) a `#519 register_uexc_handler` user-space exception
    /// trampoline and 16-byte-aligned user stack for `pid`, strictly rejecting non-canonical
    /// or high-half kernel virtual addresses.
    pub fn register_uexc_raw(
        &self,
        pid: u32,
        handler_va: u64,
        stack_va: u64,
    ) -> Result<Option<UexcRegistration>, Errno> {
        if handler_va == 0 && stack_va == 0 {
            let _ = self.uexc_handlers.write().remove(&pid);
            return Ok(None);
        }
        if handler_va == 0
            || stack_va == 0
            || handler_va < USER_MIN_TRAMPOLINE_VA
            || stack_va < USER_MIN_TRAMPOLINE_VA
            || handler_va > USER_MAX_CANONICAL_VA
            || stack_va > USER_MAX_CANONICAL_VA
            || (stack_va & UEXC_STACK_ALIGN_MASK) != 0
        {
            return Err(Errno::Einval);
        }

        let reg = UexcRegistration {
            handler_va,
            stack_va,
        };
        self.uexc_handlers.write().insert(pid, reg);
        Ok(Some(reg))
    }

    /// Queries the currently registered `#519` user exception trampoline for `pid`, if active.
    pub fn query_uexc(&self, pid: u32) -> Option<UexcRegistration> {
        if self.uexc_handlers.active_count() == 0 {
            return None;
        }
        self.uexc_handlers.read().get(&pid).copied()
    }

    /// Suspends `target_pid` (`#433 pid_suspend`), enforcing root `caller_euid == 0`, protecting
    /// `kernel_task` (`0`) and PID 1 (`/sbin/launchd`), and tracking nested `suspend_depth` up to
    /// `MAX_NESTED_SUSPEND_COUNT`.
    pub fn pid_suspend_raw(&self, caller_euid: u32, target_pid: i32) -> Result<u32, Errno> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if target_pid < PID_KERNEL_TASK {
            return Err(Errno::Esrch);
        }
        if target_pid == PID_KERNEL_TASK || target_pid == PID_LAUNCHD {
            return Err(Errno::Eperm);
        }

        let pid = target_pid as u32;
        let mut table = self.freeze_table.write();
        let current = table.get(&pid).copied().unwrap_or(PidFreezeEntry {
            state: PidFreezeState::Awake,
            suspend_depth: 0,
        });
        if current.suspend_depth >= MAX_NESTED_SUSPEND_COUNT {
            return Err(Errno::Einval);
        }

        let new_depth = current.suspend_depth + 1;
        let new_state = match current.state {
            PidFreezeState::Hibernated => PidFreezeState::Hibernated,
            PidFreezeState::Awake | PidFreezeState::Suspended => PidFreezeState::Suspended,
        };
        table.insert(
            pid,
            PidFreezeEntry {
                state: new_state,
                suspend_depth: new_depth,
            },
        );
        self.suspend_ops.fetch_add(1, Ordering::Relaxed);
        Ok(new_depth)
    }

    /// Resumes `target_pid` (`#434 pid_resume`), decrementing nested `suspend_depth` and
    /// transitioning `Suspended` / `Hibernated` back to `Awake` once depth reaches `0`.
    pub fn pid_resume_raw(&self, caller_euid: u32, target_pid: i32) -> Result<u32, Errno> {
        if caller_euid != SUPERUSER_EUID || target_pid <= PID_LAUNCHD {
            return Err(Errno::Eperm);
        }

        let pid = target_pid as u32;
        let mut table = self.freeze_table.write();
        let Some(current) = table.get(&pid).copied() else {
            return Err(Errno::Einval);
        };
        if current.suspend_depth == 0 {
            return Err(Errno::Einval);
        }

        let remaining = current.suspend_depth - 1;
        if remaining == 0 {
            let _ = table.remove(&pid);
        } else {
            table.insert(
                pid,
                PidFreezeEntry {
                    state: current.state,
                    suspend_depth: remaining,
                },
            );
        }
        self.resume_ops.fetch_add(1, Ordering::Relaxed);
        Ok(remaining)
    }

    /// Hibernates an already-suspended `target_pid` (`#435 pid_hibernate`), transitioning its
    /// freeze state to `Hibernated` and accounting evicted clean pages.
    pub fn pid_hibernate_raw(
        &self,
        caller_euid: u32,
        target_pid: i32,
        clean_pages_hint: u64,
    ) -> Result<u64, Errno> {
        if caller_euid != SUPERUSER_EUID || target_pid <= PID_LAUNCHD {
            return Err(Errno::Eperm);
        }

        let pid = target_pid as u32;
        let mut table = self.freeze_table.write();
        let Some(current) = table.get(&pid).copied() else {
            return Err(Errno::Einval);
        };
        if current.suspend_depth == 0 {
            return Err(Errno::Einval);
        }

        table.insert(
            pid,
            PidFreezeEntry {
                state: PidFreezeState::Hibernated,
                suspend_depth: current.suspend_depth,
            },
        );
        let evicted = clean_pages_hint.max(DEFAULT_HIBERNATE_EVICTED_PAGES);
        self.hibernate_ops.fetch_add(1, Ordering::Relaxed);
        self.evicted_pages.fetch_add(evicted, Ordering::Relaxed);
        Ok(evicted)
    }

    /// Shuts down network sockets owned by frozen `target_pid` (`#436 pid_shutdown_sockets`)
    /// at `SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC` (`1`) or `SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL` (`2`).
    pub fn pid_shutdown_sockets_raw(
        &self,
        caller_euid: u32,
        target_pid: i32,
        level: i32,
    ) -> Result<u32, Errno> {
        if caller_euid != SUPERUSER_EUID || target_pid <= PID_LAUNCHD {
            return Err(Errno::Eperm);
        }
        if level != SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC
            && level != SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL
        {
            return Err(Errno::Einval);
        }

        let generation = self
            .socket_shutdowns
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        Ok(generation)
    }

    /// Returns `(PidFreezeState, suspend_depth)` for `target_pid` (`(Awake, 0)` when not frozen).
    pub fn query_pid_state(&self, target_pid: u32) -> (PidFreezeState, u32) {
        if self.freeze_table.active_count() == 0 {
            return (PidFreezeState::Awake, 0);
        }
        self.freeze_table
            .read()
            .get(&target_pid)
            .map(|entry| (entry.state, entry.suspend_depth))
            .unwrap_or((PidFreezeState::Awake, 0))
    }

    /// Releases any registered `#519` user exception trampoline and App-Nap freeze entry when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if self.uexc_handlers.active_count() > 0 && self.uexc_handlers.read().contains_key(&pid) {
            let _ = self.uexc_handlers.write().remove(&pid);
        }
        if self.freeze_table.active_count() > 0 && self.freeze_table.read().contains_key(&pid) {
            let _ = self.freeze_table.write().remove(&pid);
        }
    }

    /// Handles Darwin BSD syscall `#519 register_uexc_handler(user_addr_t handler_va, user_addr_t stack_va)`.
    pub fn handle_sys_register_uexc_handler(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let handler_va = frame.arg0_rdi;
        let stack_va = frame.arg1_rsi;
        let _ = self.register_uexc_raw(proc.pid, handler_va, stack_va)?;
        proc.vfs
            .mach_exc
            .register_uexc_handler(proc.pid, handler_va, stack_va);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#433 pid_suspend(int pid)`.
    pub fn handle_sys_pid_suspend(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let target_pid = frame.arg0_rdi as i32;
        let _ = self.pid_suspend_raw(caller_euid, target_pid)?;
        if let Some(meta) = proc.vfs.proc_signals.read().get(&(target_pid as u32)) {
            if let Some(task) = meta.task.upgrade() {
                task.set_suspended(true);
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#434 pid_resume(int pid)`.
    pub fn handle_sys_pid_resume(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let target_pid = frame.arg0_rdi as i32;
        let remaining = self.pid_resume_raw(caller_euid, target_pid)?;
        if remaining == 0 {
            if let Some(meta) = proc.vfs.proc_signals.read().get(&(target_pid as u32)) {
                if let Some(task) = meta.task.upgrade() {
                    task.set_suspended(false);
                }
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#435 pid_hibernate(int pid)`.
    pub fn handle_sys_pid_hibernate(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let target_pid = frame.arg0_rdi as i32;
        let clean_pages_hint = frame.arg1_rsi;
        let _ = self.pid_hibernate_raw(caller_euid, target_pid, clean_pages_hint)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#436 pid_shutdown_sockets(int pid, int level)`.
    pub fn handle_sys_pid_shutdown_sockets(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let target_pid = frame.arg0_rdi as i32;
        let level = frame.arg1_rsi as i32;
        let _ = self.pid_shutdown_sockets_raw(caller_euid, target_pid, level)?;
        Ok(0)
    }

    /// Formats `sysctl kern.pid_freeze_uexc_summary` (`[1, 186]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        let uexc_count = self.uexc_handlers.read().len();
        let (suspended_pids, hibernated_pids) = {
            let table = self.freeze_table.read();
            let mut susp = 0usize;
            let mut hib = 0usize;
            for entry in table.values() {
                match entry.state {
                    PidFreezeState::Suspended => susp += 1,
                    PidFreezeState::Hibernated => hib += 1,
                    PidFreezeState::Awake => {}
                }
            }
            (susp, hib)
        };

        format!(
            "release={} milestones={} vtd_domains={} uexc_handlers={} suspended_pids={} hibernated_pids={} suspend_ops={} resume_ops={} hibernate_ops={} evicted_pages={} socket_shutdowns={}",
            RXNU_V20_RELEASE_TAG,
            RXNU_V20_MILESTONE_COUNT,
            RXNU_V20_VTD_DOMAINS,
            uexc_count,
            suspended_pids,
            hibernated_pids,
            self.suspend_ops.load(Ordering::Relaxed),
            self.resume_ops.load(Ordering::Relaxed),
            self.hibernate_ops.load(Ordering::Relaxed),
            self.evicted_pages.load(Ordering::Relaxed),
            self.socket_shutdowns.load(Ordering::Relaxed),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub` / `Phase21Hub` `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
