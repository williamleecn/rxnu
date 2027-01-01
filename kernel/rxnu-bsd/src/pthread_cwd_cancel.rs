#![forbid(unsafe_code)]

//! Stage M118 (`v22.3.0`) — Darwin Thread Signal/Cancellation State Machine
//! (`#331 __disable_threadsignal`, `#332 __pthread_markcancel`, `#333 __pthread_canceled`),
//! Per-Thread Working Directory (`#348 __pthread_chdir`, `#349 __pthread_fchdir`),
//! `#61 chroot` Root Jail Ledger & `sysctl kern.pthread_cwd_cancel_summary` (`[1, 199]`) Subsystem.

#[path = "pthread_cwd_cancel_p63.rs"]
mod pthread_cwd_cancel_p63;

pub use crate::pthread_cwd_cancel_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::current_syscall_user_gs_base;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::normalize_vfs_path;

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
struct CountedWriteGuard<'a, T> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active: &'a AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for CountedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.guard
    }
}

impl<T> core::ops::DerefMut for CountedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.guard
    }
}

impl<T> Drop for CountedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active.store((self.len_fn)(&*self.guard), Ordering::Release);
    }
}

struct CountedRwLock<T> {
    inner: IrqRwLock<T>,
    active: AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> CountedRwLock<T> {
    const fn new(val: T, len_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            active: AtomicUsize::new(0),
            len_fn,
        }
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> CountedWriteGuard<'_, T> {
        CountedWriteGuard {
            guard: self.inner.write(),
            active: &self.active,
            len_fn: self.len_fn,
        }
    }
}

fn thread_states_len(m: &BTreeMap<(u32, u64), ThreadCancelState>) -> usize { m.len() }
fn thread_cwds_len(m: &BTreeMap<(u32, u64), String>) -> usize { m.len() }
fn chroots_len(m: &BTreeMap<u32, String>) -> usize { m.len() }

pub struct PthreadCwdCancelSubsystem {
    /// Keyed by `(pid, thread_or_port_key)` storing signal-disable and cancellation state.
    thread_states: CountedRwLock<BTreeMap<(u32, u64), ThreadCancelState>>,
    /// Keyed by `(pid, tid) -> canonical_dir` per-thread working directory overrides.
    thread_cwds: CountedRwLock<BTreeMap<(u32, u64), String>>,
    /// Keyed by `pid -> canonical_root_dir` `#61 chroot` root jail ledger.
    chroots_by_pid: CountedRwLock<BTreeMap<u32, String>>,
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
            thread_states: CountedRwLock::new(BTreeMap::new(), thread_states_len),
            thread_cwds: CountedRwLock::new(BTreeMap::new(), thread_cwds_len),
            chroots_by_pid: CountedRwLock::new(BTreeMap::new(), chroots_len),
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
        if self.thread_states.active() == 0 {
            return false;
        }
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
        if self.thread_cwds.active() > 0 && self.thread_cwds.read().contains_key(&(pid, tid)) {
            self.thread_cwds.write().remove(&(pid, tid));
        }
        self.thread_chdir_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Resolves the effective working directory for `(pid, tid)`, preferring a per-thread override.
    pub fn effective_cwd(&self, pid: u32, tid: u64, proc_cwd: &str) -> String {
        if self.thread_cwds.active() == 0 {
            return String::from(proc_cwd);
        }
        self.thread_cwds
            .read()
            .get(&(pid, tid))
            .cloned()
            .unwrap_or_else(|| String::from(proc_cwd))
    }

    /// Queries the explicit per-thread working directory override for `(pid, tid)`, if active.
    #[inline]
    pub fn thread_cwd_override(&self, pid: u32, tid: u64) -> Option<String> {
        if self.thread_cwds.active() == 0 {
            return None;
        }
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
        if self.chroots_by_pid.active() == 0 {
            return None;
        }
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
        if self.chroots_by_pid.active() == 0 {
            return candidate;
        }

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
        if self.thread_states.active() > 0 {
            let has_any = self
                .thread_states
                .read()
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some();
            if has_any {
                self.thread_states.write().retain(|&(p, _), _| p != pid);
            }
        }
        if self.thread_cwds.active() > 0 {
            let has_any = self
                .thread_cwds
                .read()
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some();
            if has_any {
                self.thread_cwds.write().retain(|&(p, _), _| p != pid);
            }
        }
        if self.chroots_by_pid.active() > 0 && self.chroots_by_pid.read().contains_key(&pid) {
            self.chroots_by_pid.write().remove(&pid);
        }
    }

    #[inline]
    pub fn active_thread_cwds_count(&self) -> usize {
        self.thread_cwds.active()
    }

    #[inline]
    pub fn active_chroots_count(&self) -> usize {
        self.chroots_by_pid.active()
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
}
