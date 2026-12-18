#![forbid(unsafe_code)]

//! Stage M118 (`v22.3.0`) — Darwin Thread Signal/Cancellation State Machine
//! (`#331 __disable_threadsignal`, `#332 __pthread_markcancel`, `#333 __pthread_canceled`),
//! Per-Thread Working Directory (`#348 __pthread_chdir`, `#349 __pthread_fchdir`),
//! `#61 chroot` Root Jail Ledger & `sysctl kern.pthread_cwd_cancel_summary` (`[1, 199]`) Subsystem.

pub use crate::pthread_cwd_cancel_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallFrame};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::UNBLOCKABLE_SIG_MASK;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ThreadCancelState {
    signals_disabled: bool,
    cancel_enabled: bool,
    cancel_pending: bool,
}

impl ThreadCancelState {
    const fn new_default() -> Self {
        Self {
            signals_disabled: false,
            cancel_enabled: true,
            cancel_pending: false,
        }
    }
}

impl Default for ThreadCancelState {
    fn default() -> Self {
        Self::new_default()
    }
}

/// Kernel-wide Stage M118 (`v22.3.0`) subsystem implementing Darwin's per-thread signal
/// suppression & POSIX cancellation state machine (`#331..#333`), per-thread working directory
/// overrides (`#348 __pthread_chdir`, `#349 __pthread_fchdir`), and `#61 chroot` root jail ledger.
pub struct PthreadCwdCancelSubsystem {
    /// Keyed by `(pid, thread_or_port_key)` storing signal-disable and cancellation state.
    thread_states: IrqRwLock<BTreeMap<(u32, u64), ThreadCancelState>>,
    /// Keyed by `(pid, tid) -> canonical_dir` per-thread working directory overrides.
    thread_cwds: IrqRwLock<BTreeMap<(u32, u64), String>>,
    /// Keyed by `pid -> canonical_root_dir` `#61 chroot` root jail ledger.
    chroots_by_pid: IrqRwLock<BTreeMap<u32, String>>,
    disable_sig_calls: AtomicU64,
    markcancel_calls: AtomicU64,
    canceled_calls: AtomicU64,
    thread_chdir_calls: AtomicU64,
    chroot_calls: AtomicU64,
}

impl Default for PthreadCwdCancelSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PthreadCwdCancelSubsystem {
    /// Constructs an empty `PthreadCwdCancelSubsystem` with zeroed maps and telemetry counters.
    pub const fn new() -> Self {
        Self {
            thread_states: IrqRwLock::new(BTreeMap::new()),
            thread_cwds: IrqRwLock::new(BTreeMap::new()),
            chroots_by_pid: IrqRwLock::new(BTreeMap::new()),
            disable_sig_calls: AtomicU64::new(0),
            markcancel_calls: AtomicU64::new(0),
            canceled_calls: AtomicU64::new(0),
            thread_chdir_calls: AtomicU64::new(0),
            chroot_calls: AtomicU64::new(0),
        }
    }

    #[inline]
    fn resolve_active_tid(proc: &BsdProcess) -> u64 {
        let gs = current_syscall_user_gs_base();
        if gs != 0 {
            if let Some(t) = proc
                .threads
                .lock()
                .iter()
                .find(|t| t.active && t.user_gs_base == gs)
            {
                return t.tid;
            }
        }
        if let Some(tid) = crate::sched::with_global_preempt_sched(|opt| {
            opt.as_ref().and_then(|s| {
                let router_tid = s
                    .router
                    .current_active_process()
                    .filter(|p| p.pid == proc.pid)
                    .and_then(|_| s.router.current_active_tid());
                router_tid.or_else(|| {
                    s.tasks
                        .get(s.active_idx())
                        .filter(|t| t.proc.pid == proc.pid)
                        .map(|t| t.tid)
                })
            })
        }) {
            return tid;
        }
        proc.main_tid()
    }

    /// Sets `signals_disabled = disable` for `(pid, tid)` (`#331 __disable_threadsignal`).
    pub fn disable_threadsignal_raw(&self, pid: u32, tid: u64, disable: bool) {
        self.thread_states
            .write()
            .entry((pid, tid))
            .or_default()
            .signals_disabled = disable;
        self.disable_sig_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns whether thread signals are currently disabled for `(pid, tid)` (default `false`).
    #[inline]
    pub fn is_threadsignal_disabled(&self, pid: u32, tid: u64) -> bool {
        self.thread_states
            .read()
            .get(&(pid, tid))
            .map(|s| s.signals_disabled)
            .unwrap_or(false)
    }

    /// Marks `(pid, target_key)` as having a deferred cancellation pending (`#332 __pthread_markcancel`).
    pub fn markcancel_raw(&self, pid: u32, target_key: u64) -> BsdResult<()> {
        if target_key == 0 {
            return Err(Errno::Einval);
        }
        self.thread_states
            .write()
            .entry((pid, target_key))
            .or_default()
            .cancel_pending = true;
        self.markcancel_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Evaluates XNU `bsd/kern/pthread_shims.c` `#333 __pthread_canceled(int action)` for `(pid, tid)`.
    pub fn pthread_canceled_raw(
        &self,
        pid: u32,
        tid: u64,
        port_key_opt: Option<u64>,
        action: i32,
    ) -> BsdResult<()> {
        self.canceled_calls.fetch_add(1, Ordering::Relaxed);
        match action {
            PTHREAD_CANCELED_ENABLE => {
                self.thread_states
                    .write()
                    .entry((pid, tid))
                    .or_default()
                    .cancel_enabled = true;
                Ok(())
            }
            PTHREAD_CANCELED_DISABLE => {
                self.thread_states
                    .write()
                    .entry((pid, tid))
                    .or_default()
                    .cancel_enabled = false;
                Ok(())
            }
            PTHREAD_CANCELED_QUERY => {
                let states = self.thread_states.read();
                let cancel_enabled = states
                    .get(&(pid, tid))
                    .map(|s| s.cancel_enabled)
                    .unwrap_or(true);
                if !cancel_enabled {
                    return Err(Errno::Einval);
                }
                let pending_on_tid = states
                    .get(&(pid, tid))
                    .map(|s| s.cancel_pending)
                    .unwrap_or(false);
                let pending_on_port = port_key_opt
                    .filter(|&pk| pk != 0)
                    .and_then(|pk| states.get(&(pid, pk)))
                    .map(|s| s.cancel_pending)
                    .unwrap_or(false);
                if pending_on_tid || pending_on_port {
                    Ok(())
                } else {
                    Err(Errno::Einval)
                }
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Stores a canonical per-`(pid, tid)` working directory override without mutating process `cwd`.
    pub fn set_thread_cwd_raw(&self, pid: u32, tid: u64, norm_dir: &str) -> BsdResult<()> {
        if norm_dir.is_empty() || !norm_dir.starts_with('/') || norm_dir.len() > PTHREAD_PATH_MAX {
            return Err(Errno::Einval);
        }
        let canonical_dir = normalize_vfs_path(norm_dir)?;
        self.thread_cwds
            .write()
            .insert((pid, tid), canonical_dir);
        self.thread_chdir_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Clears any per-`(pid, tid)` working directory override (`#349 __pthread_fchdir(-1)`).
    pub fn clear_thread_cwd_raw(&self, pid: u32, tid: u64) {
        self.thread_cwds.write().remove(&(pid, tid));
        self.thread_chdir_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Resolves the effective working directory for `(pid, tid)`, preferring a per-thread override.
    pub fn effective_cwd(&self, pid: u32, tid: u64, proc_cwd: &str) -> String {
        self.thread_cwds
            .read()
            .get(&(pid, tid))
            .cloned()
            .unwrap_or_else(|| String::from(proc_cwd))
    }

    /// Queries the explicit per-thread working directory override for `(pid, tid)`, if active.
    #[inline]
    pub fn thread_cwd_override(&self, pid: u32, tid: u64) -> Option<String> {
        self.thread_cwds.read().get(&(pid, tid)).cloned()
    }

    /// Records a `#61 chroot` root jail directory for `pid`, requiring superuser `caller_euid == 0`.
    pub fn chroot_raw(&self, caller_euid: u32, pid: u32, norm_dir: &str) -> BsdResult<()> {
        if caller_euid != CHROOT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if norm_dir.is_empty() || !norm_dir.starts_with('/') || norm_dir.len() > PTHREAD_PATH_MAX {
            return Err(Errno::Einval);
        }
        let canonical_jail = normalize_vfs_path(norm_dir)?;
        self.chroots_by_pid.write().insert(pid, canonical_jail);
        self.chroot_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the active `#61 chroot` jail root configured for `pid`, if any.
    #[inline]
    pub fn chroot_jail_for_pid(&self, pid: u32) -> Option<String> {
        self.chroots_by_pid.read().get(&pid).cloned()
    }

    /// Clamps `resolved_path` so that a chrooted `pid` cannot escape above its configured jail root.
    pub fn clamp_to_chroot(&self, pid: u32, resolved_path: &str) -> String {
        let candidate = if resolved_path.starts_with('/') {
            normalize_vfs_path(resolved_path).unwrap_or_else(|_| String::from(PTHREAD_ROOT_DIR))
        } else {
            let prefixed = format!("/{}", resolved_path);
            normalize_vfs_path(&prefixed).unwrap_or_else(|_| String::from(PTHREAD_ROOT_DIR))
        };

        let jails = self.chroots_by_pid.read();
        let Some(jail) = jails.get(&pid) else {
            return candidate;
        };
        if jail == PTHREAD_ROOT_DIR {
            return candidate;
        }
        let within_jail = candidate == *jail
            || (candidate.starts_with(jail.as_str())
                && candidate.as_bytes().get(jail.len()) == Some(&b'/'));
        if within_jail {
            return candidate;
        }
        let is_jail_ancestor = candidate == PTHREAD_ROOT_DIR
            || (jail.starts_with(candidate.as_str())
                && jail.as_bytes().get(candidate.len()) == Some(&b'/'));
        if is_jail_ancestor {
            jail.clone()
        } else {
            format!("{}{}", jail, candidate)
        }
    }

    /// Reclaims all per-thread signal/cancel state, CWD overrides, and chroot jail entries on exit.
    pub fn on_process_exit(&self, pid: u32) {
        self.thread_states.write().retain(|&(p, _), _| p != pid);
        self.thread_cwds.write().retain(|&(p, _), _| p != pid);
        self.chroots_by_pid.write().remove(&pid);
    }

    #[inline]
    pub fn active_thread_cwds_count(&self) -> usize {
        self.thread_cwds.read().len()
    }

    #[inline]
    pub fn active_chroots_count(&self) -> usize {
        self.chroots_by_pid.read().len()
    }

    #[inline]
    pub fn disable_sig_calls_count(&self) -> u64 {
        self.disable_sig_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn markcancel_calls_count(&self) -> u64 {
        self.markcancel_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn canceled_calls_count(&self) -> u64 {
        self.canceled_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn thread_chdir_calls_count(&self) -> u64 {
        self.thread_chdir_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn chroot_calls_count(&self) -> u64 {
        self.chroot_calls.load(Ordering::Relaxed)
    }

    fn resolve_user_dir_path(
        &self,
        proc: &BsdProcess,
        tid: u64,
        path_va: u64,
    ) -> BsdResult<String> {
        if path_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, PTHREAD_PATH_MAX)
            .map_err(Errno::from_kern_return)?;
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let proc_cwd = proc.cwd.lock().clone();
        let base_cwd = self.effective_cwd(proc.pid, tid, &proc_cwd);
        let cwd_norm = resolve_cwd_path(&base_cwd, &raw_path)?;
        let clamped_norm = self.clamp_to_chroot(proc.pid, &cwd_norm);
        let symlink_resolved = proc.vfs.resolve_path_with_symlinks(&clamped_norm, true)?;
        let final_dir = self.clamp_to_chroot(proc.pid, &symlink_resolved);
        let st = proc.vfs.stat_path_ex(&final_dir, true)?;
        if (st.mode & PTHREAD_S_IFMT_MASK) != PTHREAD_S_IFDIR_MODE {
            return Err(Errno::Enotdir);
        }
        Ok(final_dir)
    }

    fn resolve_open_dir_fd_path(&self, proc: &BsdProcess, fd: i32) -> BsdResult<String> {
        if fd < 0 {
            return Err(Errno::Ebadf);
        }
        let dir_path = {
            let fds = proc.fds.lock();
            let (is_dir, _) = fds.stat_fd(fd)?;
            if !is_dir {
                return Err(Errno::Enotdir);
            }
            fds.get_fd_path(fd)?
        };
        let resolved = proc.vfs.resolve_path_with_symlinks(&dir_path, true)?;
        Ok(self.clamp_to_chroot(proc.pid, &resolved))
    }

    /// Handles Darwin BSD syscall `#331 __disable_threadsignal(int value)` for explicit `tid`,
    /// scoping signal suppression strictly to `tid` without masking sibling threads!
    pub fn handle_sys_disable_threadsignal_for_tid(
        &self,
        proc: &BsdProcess,
        tid: u64,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let disable = frame.arg0_rdi != 0;
        if disable {
            let main_tid = proc.main_tid();
            let mut sigs = proc.signals.lock();
            if tid != main_tid {
                let main_mask = sigs.blocked_mask_for_thread(main_tid);
                sigs.set_blocked_mask_for_thread(main_tid, true, main_mask);
            }
            sigs.set_blocked_mask_for_thread(tid, tid == main_tid, !UNBLOCKABLE_SIG_MASK);
        }
        self.disable_threadsignal_raw(proc.pid, tid, disable);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#331 __disable_threadsignal(int value)`.
    pub fn handle_sys_disable_threadsignal(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let tid = Self::resolve_active_tid(proc);
        self.handle_sys_disable_threadsignal_for_tid(proc, tid, frame)
    }

    /// Handles Darwin BSD syscall `#332 __pthread_markcancel(int thread_port)`.
    pub fn handle_sys_pthread_markcancel(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let target_key = frame.arg0_rdi;
        self.markcancel_raw(proc.pid, target_key)?;

        let active_tid = Self::resolve_active_tid(proc);
        let self_port_key = proc.thread_self_port.raw() as u64;
        let matches_other_tid = proc
            .threads
            .lock()
            .iter()
            .any(|t| t.active && t.tid == target_key && t.tid != active_tid);
        let is_self_alias = (!matches_other_tid
            && (target_key as u32) == PTHREAD_SELF_PORT_SENTINEL)
            || (self_port_key != 0 && target_key == self_port_key)
            || target_key == active_tid;

        if is_self_alias {
            let mut states = self.thread_states.write();
            states
                .entry((proc.pid, active_tid))
                .or_default()
                .cancel_pending = true;
            if self_port_key != 0 {
                states
                    .entry((proc.pid, self_port_key))
                    .or_default()
                    .cancel_pending = true;
            }
        } else if target_key <= (u32::MAX as u64) {
            let maybe_tid = proc
                .task
                .ipc
                .lock()
                .lookup_any_port(PortName(target_key as u32))
                .ok()
                .and_then(|port| match port.kobject() {
                    KernelObject::Thread { tid, pid } if *pid == proc.pid => Some(*tid),
                    _ => None,
                });
            if let Some(resolved_tid) = maybe_tid {
                self.thread_states
                    .write()
                    .entry((proc.pid, resolved_tid))
                    .or_default()
                    .cancel_pending = true;
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#333 __pthread_canceled(int action)`.
    pub fn handle_sys_pthread_canceled(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let action = frame.arg0_rdi as i32;
        let tid = Self::resolve_active_tid(proc);
        let self_port = proc.thread_self_port.raw();
        let port_key_opt = (self_port != 0 && tid == proc.main_tid()).then_some(self_port as u64);
        self.pthread_canceled_raw(proc.pid, tid, port_key_opt, action)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#348 __pthread_chdir(const char *path)`.
    pub fn handle_sys_pthread_chdir(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let tid = Self::resolve_active_tid(proc);
        let norm_dir = self.resolve_user_dir_path(proc, tid, frame.arg0_rdi)?;
        self.set_thread_cwd_raw(proc.pid, tid, &norm_dir)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#349 __pthread_fchdir(int fd)`.
    pub fn handle_sys_pthread_fchdir(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let tid = Self::resolve_active_tid(proc);
        if fd == PTHREAD_FCHDIR_RESET_FD {
            self.clear_thread_cwd_raw(proc.pid, tid);
            return Ok(0);
        }
        let norm_dir = self.resolve_open_dir_fd_path(proc, fd)?;
        self.set_thread_cwd_raw(proc.pid, tid, &norm_dir)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#61 chroot(const char *dirname)`.
    pub fn handle_sys_chroot(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != CHROOT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let tid = Self::resolve_active_tid(proc);
        let norm_dir = self.resolve_user_dir_path(proc, tid, frame.arg0_rdi)?;
        self.chroot_raw(caller_euid, proc.pid, &norm_dir)?;
        Ok(0)
    }

    /// Formats `sysctl kern.pthread_cwd_cancel_summary` (`[1, 199]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "thread_cwds={} chroots={} disable_sig_calls={} markcancel_calls={} canceled_calls={} thread_chdir_calls={} chroot_calls={}",
            self.active_thread_cwds_count(),
            self.active_chroots_count(),
            self.disable_sig_calls_count(),
            self.markcancel_calls_count(),
            self.canceled_calls_count(),
            self.thread_chdir_calls_count(),
            self.chroot_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
