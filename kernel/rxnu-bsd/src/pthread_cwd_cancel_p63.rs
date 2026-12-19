#![forbid(unsafe_code)]

//! BSD `#331/#332/#333` thread cancellation, `#348/#349` per-thread `chdir`/`fchdir`,
//! `#61 chroot` syscall handlers, and `sysctl [1, 199]` summary formatter.

use super::*;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::{KernelObject, PortName};

use crate::signal::UNBLOCKABLE_SIG_MASK;
use crate::vfs::resolve_cwd_path;

impl PthreadCwdCancelSubsystem {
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
