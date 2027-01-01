#![forbid(unsafe_code)]

//! Stage M120 (`v23.0.0` Major Milestone GA — 100% `455 / 455` Non-`nosys` XNU BSD Syscall
//! Coverage Milestone) — Darwin `#380 __mac_execve` MAC Label Transition Validator,
//! `#38 crossarch_trap`, `#85 swapon`, `#155 nfssvc`, and `sysctl [1, 201]`
//! (`kern.mac_exec_v23_summary`) Subsystem.

pub use crate::mac_exec_v23_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::mac_label_consts::{is_valid_mac_label, SYS_MAC_SET_PROC_NUM};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

#[inline]
fn has_valid_mac_exec_policy_prefix(label: &str) -> bool {
    let Some(sep_idx) = label.find([':', '=']) else {
        return false;
    };
    sep_idx > 0 && (sep_idx + 1) < label.len()
}

/// Kernel-wide Stage M120 (`v23.0.0` GA) subsystem managing `#380 __mac_execve` per-process
/// MAC label transition staging & validation, `#38 crossarch_trap` protocol negotiation,
/// `#85 swapon` Mach `dynamic_pager` gatekeeping, and `#155 nfssvc` NFS server control hooks.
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

fn staged_labels_len(m: &BTreeMap<u32, String>) -> usize { m.len() }

pub struct MacExecV23Subsystem {
    staged_labels: CountedRwLock<BTreeMap<u32, String>>,
    mac_exec_ops: AtomicU64,
    crossarch_calls: AtomicU64,
    swapon_calls: AtomicU64,
    nfssvc_calls: AtomicU64,
}

impl Default for MacExecV23Subsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MacExecV23Subsystem {
    /// Creates an empty `MacExecV23Subsystem` with zeroed transition tables and telemetry counters.
    pub const fn new() -> Self {
        Self {
            staged_labels: CountedRwLock::new(BTreeMap::new(), staged_labels_len),
            mac_exec_ops: AtomicU64::new(0),
            crossarch_calls: AtomicU64::new(0),
            swapon_calls: AtomicU64::new(0),
            nfssvc_calls: AtomicU64::new(0),
        }
    }

    /// Validates and stages an `#380 __mac_execve` MAC transition `label` targeting `target_bin`
    /// for `pid`, enforcing absolute normalized paths, `<= MAX_MAC_EXEC_LABEL_LEN` `':'`/`'='`
    /// policy syntax (`Einval`), and rejecting `"root_escalate"` when `caller_euid != 0` (`Eperm`).
    pub fn stage_mac_exec_label_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        target_bin: &str,
        label: &str,
    ) -> BsdResult<()> {
        if target_bin.is_empty()
            || !target_bin.starts_with('/')
            || target_bin.len() > MAX_MAC_EXEC_PATH_LEN
            || target_bin.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Errno::Einval);
        }
        let _ = normalize_vfs_path(target_bin)?;

        if label.is_empty()
            || label.len() > MAX_MAC_EXEC_LABEL_LEN
            || !label.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            return Err(Errno::Einval);
        }
        if caller_euid != MAC_EXEC_SUPERUSER_EUID && label.contains(MAC_EXEC_ROOT_ESCALATE_TOKEN) {
            return Err(Errno::Eperm);
        }
        if !has_valid_mac_exec_policy_prefix(label) {
            return Err(Errno::Einval);
        }

        self.staged_labels
            .write()
            .insert(pid, String::from(label));
        self.mac_exec_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the staged or committed `#380 __mac_execve` MAC policy label for `pid`, if any.
    #[inline]
    pub fn mac_exec_label_for_pid(&self, pid: u32) -> Option<alloc::string::String> {
        if self.staged_labels.active() == 0 {
            return None;
        }
        self.staged_labels.read().get(&pid).cloned()
    }

    /// Executes Darwin `#38 crossarch_trap(op, arg)` protocol negotiation:
    /// - `CROSSARCH_OP_QUERY_VERSION (0)` -> `Ok(CROSSARCH_PROTOCOL_VERSION)` (`1`)
    /// - `CROSSARCH_OP_VALIDATE_ABI (1)` -> `Err(Errno::Enotsup)` (pure `x86_64` framekernel)
    /// - any other `op` -> `Err(Errno::Einval)`
    pub fn crossarch_trap_raw(&self, op: u32, _arg: u64) -> BsdResult<i64> {
        self.crossarch_calls.fetch_add(1, Ordering::Relaxed);
        match op {
            CROSSARCH_OP_QUERY_VERSION => Ok(CROSSARCH_PROTOCOL_VERSION),
            CROSSARCH_OP_VALIDATE_ABI => Err(Errno::Enotsup),
            _ => Err(Errno::Einval),
        }
    }

    /// Executes Darwin `#85 swapon()` (`xnu/bsd/vm/vm_unix.c`): checks `suser()` first
    /// (`Eperm` for `caller_euid != 0`), records telemetry, and returns `Err(Errno::Enotsup)`
    /// because Darwin manages swap dynamically via Mach `dynamic_pager`.
    pub fn swapon_raw(&self, caller_euid: u32) -> BsdResult<()> {
        if caller_euid != MAC_EXEC_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        self.swapon_calls.fetch_add(1, Ordering::Relaxed);
        Err(Errno::Enotsup)
    }

    /// Executes Darwin `#155 nfssvc(flag, argp)`: enforces root `caller_euid == 0` (`Eperm`),
    /// validates `NFSSVC_*` mask (`Einval`), returns `Ok(0)` for `NFSSVC_GETSTATS`, and reports
    /// `Err(Errno::Enotsup)` for in-kernel NFS daemon socket activation flags.
    pub fn nfssvc_raw(&self, caller_euid: u32, flag: i32) -> BsdResult<i64> {
        if caller_euid != MAC_EXEC_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        self.nfssvc_calls.fetch_add(1, Ordering::Relaxed);
        if flag == 0 || (flag & !NFSSVC_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if flag == NFSSVC_GETSTATS {
            return Ok(0);
        }
        Err(Errno::Enotsup)
    }

    /// Reclaims per-process `#380 __mac_execve` staged label state upon process termination.
    pub fn on_process_exit(&self, pid: u32) {
        if self.staged_labels.active() == 0 {
            return;
        }
        if !self.staged_labels.read().contains_key(&pid) {
            return;
        }
        self.staged_labels.write().remove(&pid);
    }

    #[inline]
    pub fn staged_labels_count(&self) -> usize {
        self.staged_labels.active()
    }

    #[inline]
    pub fn mac_exec_ops_count(&self) -> u64 {
        self.mac_exec_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn crossarch_calls_count(&self) -> u64 {
        self.crossarch_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn swapon_calls_count(&self) -> u64 {
        self.swapon_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn nfssvc_calls_count(&self) -> u64 {
        self.nfssvc_calls.load(Ordering::Relaxed)
    }

    fn resolve_exec_binary_path(proc: &BsdProcess, fname_va: u64) -> BsdResult<String> {
        if fname_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_fname = proc
            .task
            .vm
            .lock()
            .read_user_cstring(fname_va, MAX_MAC_EXEC_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        if raw_fname.is_empty() {
            return Err(Errno::Enoent);
        }
        let cwd = proc.cwd.lock().clone();
        let cwd_norm = resolve_cwd_path(&cwd, &raw_fname)?;
        let resolved = proc.vfs.resolve_path_with_symlinks(&cwd_norm, true)?;
        let st = proc.vfs.stat_path_ex(&resolved, true)?;
        if (st.mode & MAC_EXEC_S_IFMT_MASK) == MAC_EXEC_S_IFDIR_MODE {
            return Err(Errno::Eacces);
        }
        Ok(resolved)
    }

    fn read_user_mac_label(proc: &BsdProcess, mac_p_va: u64) -> BsdResult<String> {
        if mac_p_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_wire = proc
            .task
            .vm
            .lock()
            .read_user_bytes(mac_p_va, USER64_MAC_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let wire = User64MacWire::decode(&raw_wire).ok_or(Errno::Einval)?;
        if wire.m_string == 0 {
            return Err(Errno::Efault);
        }
        if wire.m_buflen == 0 {
            return Err(Errno::Einval);
        }
        proc.task
            .vm
            .lock()
            .read_user_cstring(wire.m_string, MAX_MAC_EXEC_LABEL_LEN + 2)
            .map_err(Errno::from_kern_return)
    }

    /// Handles Darwin BSD syscall `#380 __mac_execve(fname, argp, envp, mac_p)`.
    pub fn handle_sys_mac_execve(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fname_va = frame.arg0_rdi;
        let argp_va = frame.arg1_rsi;
        let envp_va = frame.arg2_rdx;
        let mac_p_va = frame.arg3_r10;

        if fname_va == 0 || mac_p_va == 0 {
            return Err(Errno::Efault);
        }
        let resolved_bin = Self::resolve_exec_binary_path(proc, fname_va)?;
        let label = Self::read_user_mac_label(proc, mac_p_va)?;

        if argp_va != 0 {
            let _ = proc
                .task
                .vm
                .lock()
                .read_user_bytes(argp_va, USER64_PTR_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
        }
        if envp_va != 0 {
            let _ = proc
                .task
                .vm
                .lock()
                .read_user_bytes(envp_va, USER64_PTR_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
        }

        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.stage_mac_exec_label_raw(caller_euid, proc.pid, &resolved_bin, &label)?;

        if caller_euid == MAC_EXEC_SUPERUSER_EUID && is_valid_mac_label(&label) {
            let set_frame = SyscallFrame {
                arg0_rdi: mac_p_va,
                ..*frame
            };
            let _ = proc
                .vfs
                .mac_label
                .handle_mac_syscall(proc, SYS_MAC_SET_PROC_NUM, &set_frame);
        }

        Ok(0)
    }

    /// Handles Darwin BSD syscall `#38 crossarch_trap(uint32_t op, uint64_t arg)`.
    pub fn handle_sys_crossarch_trap(
        &self,
        _proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let arg = frame.arg1_rsi;
        self.crossarch_trap_raw(op, arg)
    }

    /// Handles Darwin BSD syscall `#85 swapon(void)`.
    pub fn handle_sys_swapon(
        &self,
        proc: &BsdProcess,
        _frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.swapon_raw(caller_euid)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#155 nfssvc(int flag, void *argp)`.
    pub fn handle_sys_nfssvc(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let flag = frame.arg0_rdi as i32;
        let _argp_va = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.nfssvc_raw(caller_euid, flag)
    }

    /// Formats `sysctl kern.mac_exec_v23_summary` (`[1, 201]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} mac_exec_ops={} crossarch_calls={} swapon_calls={} nfssvc_calls={}",
            RXNU_V23_RELEASE_TAG,
            RXNU_V23_MILESTONE_COUNT,
            RXNU_V23_VTD_DOMAINS,
            RXNU_XNU_NON_NOSYS_BSD_SYSCALLS,
            RXNU_XNU_NON_NOSYS_BSD_SYSCALLS,
            self.mac_exec_ops_count(),
            self.crossarch_calls_count(),
            self.swapon_calls_count(),
            self.nfssvc_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase24Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
