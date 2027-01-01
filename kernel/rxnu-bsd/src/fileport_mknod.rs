#![forbid(unsafe_code)]

//! Stage M116 (`v22.1.0`, Phase XXIV) & Phase LVII (`v56.0.0`) — Darwin Mach `fileport` Handle
//! Bridge (`#430 fileport_makeport`, `#431 fileport_makefd` with shared `fileglob`/`OpenFile`
//! byte cursor), Classic Special Node Syscalls (`#14 mknod`, `#132 mkfifo` — strictly on `RamFs`,
//! zero APFS coupling), & `sysctl kern.fileport_mknod_summary` (`[1, 197]`) Subsystem.

pub use crate::fileport_mknod_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KObjectOps, KernelObject, MACH_PORT_NULL, PortName};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{FD_CLOEXEC, FdEntry, RamFs, VfsEntry, normalize_vfs_path, resolve_cwd_path};

/// Mach `IKOT_FILEPORT` kernel object wrapping a cloned `FdEntry` (sharing the underlying
/// `Arc<OpenFile>` `fileglob` cursor/flags while stripping descriptor-local `FD_CLOEXEC`
/// and guard metadata) together with `(origin_pid, origin_fd)` provenance.
pub struct TrackedFileportKObject {
    pub desc: FdEntry,
    pub origin_pid: u32,
    pub origin_fd: i32,
}

impl TrackedFileportKObject {
    /// Returns the canonical Darwin Mach fileport class name (`"AppleMachFileport"`).
    #[inline]
    pub fn class_name(&self) -> &'static str {
        FILEPORT_KOBJECT_CLASS_NAME
    }

    /// Upcasts `self` to `&dyn Any` for type-safe `TrackedFileportKObject` downcasting.
    #[inline]
    pub fn as_any(&self) -> &dyn Any {
        self
    }

    /// Reads the live shared `fileglob` (`OpenFile`) byte offset (`fg_offset`).
    #[inline]
    pub fn shared_offset(&self) -> usize {
        self.desc.file.offset()
    }

    /// Returns `true` when `other` shares the identical underlying `Arc<OpenFile>` (`fileglob`).
    #[inline]
    pub fn shares_open_file(&self, other: &FdEntry) -> bool {
        Arc::ptr_eq(&self.desc.file, &other.file)
    }
}

impl rio_kit::ServiceInstance for TrackedFileportKObject {
    fn class_name(&self) -> &'static str {
        FILEPORT_KOBJECT_CLASS_NAME
    }
}

impl KObjectOps for TrackedFileportKObject {
    fn type_name(&self) -> &'static str {
        FILEPORT_KOBJECT_CLASS_NAME
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Kernel-wide Stage M116 (`v22.1.0`) Darwin Mach `fileport` Handle Bridge
/// (`#430 fileport_makeport`, `#431 fileport_makefd`) & Classic Special Node Subsystem
/// (`#14 mknod`, `#132 mkfifo` on `RamFs`) with `sysctl [1, 197]` telemetry.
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

fn tracked_ports_len(v: &Vec<(u32, u32)>) -> usize { v.len() }

pub struct FileportMknodSubsystem {
    tracked_ports: CountedRwLock<Vec<(u32, u32)>>,
    special_nodes: IrqRwLock<BTreeMap<String, (u16, u32)>>,
    makeport_calls: AtomicU64,
    makefd_calls: AtomicU64,
    mknod_calls: AtomicU64,
    mkfifo_calls: AtomicU64,
}

impl Default for FileportMknodSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl FileportMknodSubsystem {
    /// Creates an empty `FileportMknodSubsystem` with zeroed trackers and telemetry counters.
    pub const fn new() -> Self {
        Self {
            tracked_ports: CountedRwLock::new(Vec::new(), tracked_ports_len),
            special_nodes: IrqRwLock::new(BTreeMap::new()),
            makeport_calls: AtomicU64::new(0),
            makefd_calls: AtomicU64::new(0),
            mknod_calls: AtomicU64::new(0),
            mkfifo_calls: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record_tracked_fileport(&self, pid: u32, port_raw: u32) {
        let mut tracked = self.tracked_ports.write();
        if tracked.iter().any(|&(p, pr)| p == pid && pr == port_raw) {
            return;
        }
        if tracked.len() >= MAX_TRACKED_FILEPORTS {
            let _ = tracked.remove(0);
        }
        tracked.push((pid, port_raw));
    }

    #[inline]
    fn remove_tracked_fileport(&self, pid: u32, port_raw: u32) {
        if self.tracked_ports.active() == 0 {
            return;
        }
        if !self
            .tracked_ports
            .read()
            .iter()
            .any(|&(p, pr)| p == pid && pr == port_raw)
        {
            return;
        }
        self.tracked_ports
            .write()
            .retain(|&(p, pr)| !(p == pid && pr == port_raw));
    }

    #[inline]
    fn validate_new_target_path(vfs: &RamFs, norm_path: &str) -> BsdResult<String> {
        if norm_path.is_empty() || !norm_path.starts_with('/') {
            return Err(Errno::Einval);
        }
        if norm_path == "/" {
            return Err(Errno::Eexist);
        }
        let canonical = normalize_vfs_path(norm_path)?;
        if canonical == "/" || vfs.lookup_ex(&canonical, false).is_ok() {
            return Err(Errno::Eexist);
        }
        Ok(canonical)
    }

    fn resolve_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
        if path_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, FILEPORT_PATH_MAX)
            .map_err(Errno::from_kern_return)?;
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let cwd = proc.cwd.lock().clone();
        resolve_cwd_path(&cwd, &raw_path)
    }

    /// Exports open descriptor `fd` in `proc` as a Mach `fileport` send right (`#430 fileport_makeport`):
    /// - Enforces `GUARD_FILEPORT` via `GuardedFdSubsystem::check_fileport` (`Eperm`).
    /// - Rejects `VfsEntry::Kqueue(_)` (`Einval`, matching XNU `fileport_makeport`).
    /// - Shares the live `Arc<OpenFile>` (`fileglob`) cursor/flags while stripping descriptor-local
    ///   `FD_CLOEXEC` and guard attributes on the stored `FdEntry`.
    pub fn makeport_for_proc(&self, proc: &BsdProcess, fd: i32) -> BsdResult<u32> {
        let mut desc = proc.fds.lock().clone_fd_entry(fd)?;
        proc.vfs.guarded_fd.check_fileport(proc.pid, fd, &desc)?;
        if matches!(desc.file.entry, VfsEntry::Kqueue(_)) {
            return Err(Errno::Einval);
        }
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;

        let fp_port = IpcPort::new_kobject(KernelObject::IoService(Arc::new(
            TrackedFileportKObject {
                desc,
                origin_pid: proc.pid,
                origin_fd: fd,
            },
        )));
        let pname = proc
            .task
            .ipc
            .lock()
            .insert_send_right(fp_port)
            .map_err(Errno::from_kern_return)?;
        let port_raw = pname.raw();
        self.record_tracked_fileport(proc.pid, port_raw);
        self.makeport_calls.fetch_add(1, Ordering::Relaxed);
        Ok(port_raw)
    }

    /// Reconstitutes a new lowest-available file descriptor (with `FD_CLOEXEC` cleared and
    /// shared `Arc<OpenFile>` `fileglob` cursor preserved) in `proc` from Mach `fileport`
    /// send right `port_raw` (`#431 fileport_makefd`).
    pub fn makefd_for_proc(&self, proc: &BsdProcess, port_raw: u32) -> BsdResult<i32> {
        if port_raw == MACH_PORT_NULL {
            return Err(Errno::Einval);
        }
        let port = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(PortName(port_raw))
            .map_err(|_| Errno::Einval)?;
        let KernelObject::IoService(ref kobj) = *port.kobject() else {
            return Err(Errno::Einval);
        };
        let fp = kobj
            .as_any()
            .downcast_ref::<TrackedFileportKObject>()
            .ok_or(Errno::Einval)?;

        let mut cloned_desc = fp.desc.clone();
        cloned_desc.fd_flags &= !FD_CLOEXEC;
        cloned_desc.guard_id = 0;
        cloned_desc.guard_flags = 0;

        let new_fd = proc.fds.lock().install_any_free_fd(cloned_desc)?;
        self.makefd_calls.fetch_add(1, Ordering::Relaxed);
        Ok(new_fd)
    }

    /// Creates a special or regular filesystem node on `RamFs` (`#14 mknod`, zero APFS touches):
    /// - `S_IFCHR_MODE | S_IFBLK_MODE`: requires `caller_euid == 0` (`Eperm`).
    /// - `S_IFIFO_MODE`, `S_IFREG_MODE` (including `ftype == 0`), and `S_IFSOCK_MODE`: permitted for any caller.
    /// - Any other `S_IFMT` bits: rejected with `Einval`.
    pub fn mknod_raw(
        &self,
        vfs: &RamFs,
        caller_euid: u32,
        norm_path: &str,
        mode: u16,
        dev: u32,
    ) -> BsdResult<()> {
        let canonical = Self::validate_new_target_path(vfs, norm_path)?;
        let raw_ftype = mode & S_IFMT_MODE;
        let ftype = if raw_ftype == 0 {
            S_IFREG_MODE
        } else {
            raw_ftype
        };
        let perms = mode & S_PERMS_MODE_MASK;

        match ftype {
            S_IFCHR_MODE | S_IFBLK_MODE => {
                if caller_euid != MKNOD_SUPERUSER_EUID {
                    return Err(Errno::Eperm);
                }
                let full_mode = ftype | perms;
                vfs.insert_file_with_mode(&canonical, full_mode, Vec::new())?;
                self.special_nodes.write().insert(canonical, (full_mode, dev));
                self.mknod_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            S_IFIFO_MODE => {
                let full_mode = S_IFIFO_MODE | perms;
                vfs.insert_file_with_mode(&canonical, full_mode, Vec::new())?;
                self.special_nodes.write().insert(canonical, (full_mode, 0));
                self.mknod_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            S_IFREG_MODE | S_IFSOCK_MODE => {
                let full_mode = ftype | perms;
                vfs.insert_file_with_mode(&canonical, full_mode, Vec::new())?;
                if ftype == S_IFSOCK_MODE {
                    self.special_nodes.write().insert(canonical, (full_mode, 0));
                }
                self.mknod_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Creates a named pipe / FIFO node at `norm_path` on `RamFs` (`#132 mkfifo`, zero APFS touches).
    pub fn mkfifo_raw(&self, vfs: &RamFs, norm_path: &str, perm_mode: u16) -> BsdResult<()> {
        let canonical = Self::validate_new_target_path(vfs, norm_path)?;
        let full_mode = S_IFIFO_MODE | (perm_mode & S_PERMS_MODE_MASK);
        vfs.insert_file_with_mode(&canonical, full_mode, Vec::new())?;
        self.special_nodes.write().insert(canonical, (full_mode, 0));
        self.mkfifo_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Looks up recorded `(mode, dev)` metadata for a special node created via `mknod_raw` / `mkfifo_raw`.
    #[inline]
    pub fn lookup_special_node(&self, norm_path: &str) -> Option<(u16, u32)> {
        self.special_nodes.read().get(norm_path).copied()
    }

    /// Reclaims tracked `(pid, port_name)` fileport records when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if self.tracked_ports.active() == 0 {
            return;
        }
        if !self
            .tracked_ports
            .read()
            .iter()
            .any(|&(owner_pid, _)| owner_pid == pid)
        {
            return;
        }
        self.tracked_ports
            .write()
            .retain(|&(owner_pid, _)| owner_pid != pid);
    }

    #[inline]
    pub fn active_fileports_count(&self) -> usize {
        self.tracked_ports.active()
    }

    #[inline]
    pub fn makeport_calls_count(&self) -> u64 {
        self.makeport_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn makefd_calls_count(&self) -> u64 {
        self.makefd_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mknod_calls_count(&self) -> u64 {
        self.mknod_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mkfifo_calls_count(&self) -> u64 {
        self.mkfifo_calls.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#430 fileport_makeport(int fd, mach_port_name_t *portnamep)`.
    pub fn handle_sys_fileport_makeport(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let out_port_va = frame.arg1_rsi;
        if out_port_va == 0 {
            return Err(Errno::Efault);
        }
        let port_raw = self.makeport_for_proc(proc, fd)?;
        if let Err(err) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(out_port_va, &port_raw.to_le_bytes())
            .map_err(Errno::from_kern_return)
        {
            self.remove_tracked_fileport(proc.pid, port_raw);
            return Err(err);
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#431 fileport_makefd(mach_port_name_t port)`.
    pub fn handle_sys_fileport_makefd(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let new_fd = self.makefd_for_proc(proc, port_raw)?;
        Ok(new_fd as i64)
    }

    /// Handles Darwin BSD syscall `#14 mknod(const char *path, mode_t mode, dev_t dev)`.
    pub fn handle_sys_mknod(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let mode = frame.arg1_rsi as u16;
        let dev = frame.arg2_rdx as u32;
        let norm_path = Self::resolve_user_path(proc, path_va)?;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        self.mknod_raw(&proc.vfs, caller_euid, &norm_path, mode, dev)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#132 mkfifo(const char *path, mode_t mode)`.
    pub fn handle_sys_mkfifo(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let mode = frame.arg1_rsi as u16;
        let norm_path = Self::resolve_user_path(proc, path_va)?;
        self.mkfifo_raw(&proc.vfs, &norm_path, mode & S_PERMS_MODE_MASK)?;
        Ok(0)
    }

    /// Formats `sysctl kern.fileport_mknod_summary` (`[1, 197]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_fileports={} makeport_calls={} makefd_calls={} mknod_calls={} mkfifo_calls={}",
            self.active_fileports_count(),
            self.makeport_calls_count(),
            self.makefd_calls_count(),
            self.mknod_calls_count(),
            self.mkfifo_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU subsystem telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
