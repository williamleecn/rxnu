#![forbid(unsafe_code)]

//! Stage M95 (`v18.0.0` GA) — macOS 15 Sequoia `#549 graftdmg` / `#555 ungraftdmg` Cryptex/Image
//! Overlay Graft Mounts (strictly on `RamFs`, zero APFS coupling), `#553 mkfifoat` / `#554 mknodat`
//! Relative Special-Node Creation, & `#493 grab_pgo_data` Binary LLVM Raw PGO Profile Exporter +
//! `sysctl kern.graft_pgo_summary` (`[1, 176]`) Subsystem.

pub use crate::graft_pgo_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path, VfsEntry};

/// Active `RamFs` Cryptex / System-Content image overlay graft descriptor registered via `#549 graftdmg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraftMountRecord {
    pub mountdir: String,
    pub backing_path: String,
    pub graft_type: u32,
    pub pid: u32,
}

/// Resolves a relative or absolute user pathname against `AT_FDCWD_DARWIN` (`-2`) or an open `dirfd`.
fn resolve_at_path(proc: &BsdProcess, dirfd: i32, raw_path: &str) -> BsdResult<String> {
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN {
        let cwd = proc.cwd.lock().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    match proc.vfs.lookup_ex(&base, true)? {
        VfsEntry::Directory(_) => resolve_cwd_path(&base, raw_path),
        _ => Err(Errno::Enotdir),
    }
}

/// Formats the canonical `.graft_manifest` synthetic marker path inside `mountdir`.
#[inline]
fn graft_manifest_path(mountdir: &str) -> String {
    format!(
        "{}/{}",
        mountdir.trim_end_matches('/'),
        GRAFT_MANIFEST_FILENAME
    )
}

/// Kernel-wide `RamFs` Cryptex/Image Overlay Graft Mount (`#549` / `#555`), Relative Special-Node
/// Registry (`#553` / `#554`), and LLVM Raw PGO Binary Profile Exporter (`#493`) backed by `IrqRwLock`.
pub struct GraftPgoSubsystem {
    grafts: IrqRwLock<BTreeMap<String, GraftMountRecord>>,
    special_nodes: IrqRwLock<BTreeMap<String, (u32, u32)>>,
    active_grafts: AtomicU64,
    active_special_nodes: AtomicUsize,
    active_pgo_sessions: AtomicUsize,
    graft_ops: AtomicU64,
    ungraft_ops: AtomicU64,
    fifo_nodes_created: AtomicU64,
    special_nodes_created: AtomicU64,
    pgo_exports: AtomicU64,
}

impl Default for GraftPgoSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl GraftPgoSubsystem {
    /// Creates an empty `GraftPgoSubsystem` with zeroed graft, special-node, and PGO telemetry counters.
    pub const fn new() -> Self {
        Self {
            grafts: IrqRwLock::new(BTreeMap::new()),
            special_nodes: IrqRwLock::new(BTreeMap::new()),
            active_grafts: AtomicU64::new(0),
            active_special_nodes: AtomicUsize::new(0),
            active_pgo_sessions: AtomicUsize::new(0),
            graft_ops: AtomicU64::new(0),
            ungraft_ops: AtomicU64::new(0),
            fifo_nodes_created: AtomicU64::new(0),
            special_nodes_created: AtomicU64::new(0),
            pgo_exports: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_grafts_count(&self) -> u64 {
        self.active_grafts.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_special_nodes_count(&self) -> usize {
        self.active_special_nodes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_pgo_sessions_count(&self) -> usize {
        self.active_pgo_sessions.load(Ordering::Acquire)
    }

    #[inline]
    pub fn graft_ops_count(&self) -> u64 {
        self.graft_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ungraft_ops_count(&self) -> u64 {
        self.ungraft_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fifo_nodes_created_count(&self) -> u64 {
        self.fifo_nodes_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn special_nodes_created_count(&self) -> u64 {
        self.special_nodes_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pgo_exports_count(&self) -> u64 {
        self.pgo_exports.load(Ordering::Relaxed)
    }

    /// Looks up an active `GraftMountRecord` keyed by canonical `mountdir`.
    #[inline]
    pub fn lookup_graft(&self, mountdir: &str) -> Option<GraftMountRecord> {
        if self.active_grafts.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.grafts.read().get(mountdir).cloned()
    }

    /// Looks up recorded `(mode, dev)` metadata for a FIFO or character/block special node.
    #[inline]
    pub fn lookup_special_node(&self, path: &str) -> Option<(u32, u32)> {
        if self.active_special_nodes.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.special_nodes.read().get(path).copied()
    }

    /// Handles Darwin BSD syscall `#549 graftdmg(int dmg_fd, const char *mountdir, uint32_t graft_type, const void *gda)`.
    pub fn handle_sys_graftdmg(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (dmg_fd, mountdir_va, graft_type, _gda_va) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi,
            frame.arg2_rdx as u32,
            frame.arg3_r10,
        );

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_graftdmg_type(graft_type) {
            return Err(Errno::Einval);
        }

        let backing_path = proc.fds.lock().get_fd_path(dmg_fd)?;
        if mountdir_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_mountdir = proc
            .task
            .vm
            .lock()
            .read_user_cstring(mountdir_va, GRAFT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        if !raw_mountdir.starts_with('/') {
            return Err(Errno::Enoent);
        }
        let mountdir = normalize_vfs_path(&raw_mountdir)?;
        if proc.vfs.lookup_ex(&mountdir, true).is_err() {
            return Err(Errno::Enoent);
        }

        {
            let mut grafts = self.grafts.write();
            if grafts.contains_key(&mountdir) {
                return Err(Errno::Ebusy);
            }
            if grafts.len() >= GRAFTDMG_MAX_MOUNTS {
                return Err(Errno::Enospc);
            }
            grafts.insert(
                mountdir.clone(),
                GraftMountRecord {
                    mountdir: mountdir.clone(),
                    backing_path: backing_path.clone(),
                    graft_type,
                    pid: proc.pid,
                },
            );
            self.active_grafts
                .store(grafts.len() as u64, Ordering::Release);
        }

        let manifest_path = graft_manifest_path(&mountdir);
        let manifest_body = format!(
            "graft_type={} backing={} pid={}\n",
            graft_type, backing_path, proc.pid
        )
        .into_bytes();
        if let Err(err) = proc.vfs.insert_file_with_mode(
            &manifest_path,
            GRAFT_MANIFEST_FILE_MODE,
            manifest_body,
        ) {
            let mut grafts = self.grafts.write();
            let _ = grafts.remove(&mountdir);
            self.active_grafts
                .store(grafts.len() as u64, Ordering::Release);
            return Err(err);
        }

        self.graft_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#555 ungraftdmg(const char *mountdir, uint64_t flags)`.
    pub fn handle_sys_ungraftdmg(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (mountdir_va, flags) = (frame.arg0_rdi, frame.arg1_rsi);

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if (flags & !UNGRAFTDMG_FLAG_FORCE) != 0 {
            return Err(Errno::Einval);
        }
        if mountdir_va == 0 {
            return Err(Errno::Efault);
        }

        let raw_mountdir = proc
            .task
            .vm
            .lock()
            .read_user_cstring(mountdir_va, GRAFT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        if !raw_mountdir.starts_with('/') {
            return Err(Errno::Einval);
        }
        let mountdir = normalize_vfs_path(&raw_mountdir)?;

        {
            let mut grafts = self.grafts.write();
            if grafts.remove(&mountdir).is_none() {
                return Err(Errno::Einval);
            }
            self.active_grafts
                .store(grafts.len() as u64, Ordering::Release);
        }

        let manifest_path = graft_manifest_path(&mountdir);
        let _ = proc.vfs.unlink(&manifest_path);
        self.ungraft_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#553 mkfifoat(int dirfd, const char *path, mode_t mode)`.
    pub fn handle_sys_mkfifoat(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (dirfd, path_va, mode) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi,
            frame.arg2_rdx as u32,
        );

        if path_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, GRAFT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        let full_path = resolve_at_path(proc, dirfd, &raw_path)?;

        if proc.vfs.lookup_ex(&full_path, false).is_ok()
            || (self.active_special_nodes.load(Ordering::Acquire) != 0
                && self.special_nodes.read().contains_key(&full_path))
        {
            return Err(Errno::Eexist);
        }

        proc.vfs
            .insert_file_with_mode(&full_path, (mode & S_PERMS_MASK) as u16, Vec::new())?;
        let fifo_mode = S_IFIFO_MODE | (mode & S_PERMS_MASK);
        if self
            .special_nodes
            .write()
            .insert(full_path, (fifo_mode, 0))
            .is_none()
        {
            self.active_special_nodes.fetch_add(1, Ordering::AcqRel);
        }
        self.fifo_nodes_created.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#554 mknodat(int dirfd, const char *path, mode_t mode, dev_t dev)`.
    pub fn handle_sys_mknodat(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (dirfd, path_va, mode, dev) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi,
            frame.arg2_rdx as u32,
            frame.arg3_r10 as u32,
        );

        if (mode & S_IFMT_MASK) != S_IFIFO_MODE && proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_mknod_type(mode) {
            return Err(Errno::Einval);
        }
        if path_va == 0 {
            return Err(Errno::Efault);
        }

        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, GRAFT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        let full_path = resolve_at_path(proc, dirfd, &raw_path)?;

        if proc.vfs.lookup_ex(&full_path, false).is_ok()
            || (self.active_special_nodes.load(Ordering::Acquire) != 0
                && self.special_nodes.read().contains_key(&full_path))
        {
            return Err(Errno::Eexist);
        }

        proc.vfs
            .insert_file_with_mode(&full_path, (mode & S_PERMS_MASK) as u16, Vec::new())?;
        if self
            .special_nodes
            .write()
            .insert(full_path, (mode, dev))
            .is_none()
        {
            self.active_special_nodes.fetch_add(1, Ordering::AcqRel);
        }
        self.special_nodes_created.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#493 grab_pgo_data(uuid_t *uuid, int flags, unsigned char *buffer, ssize_t size)`.
    pub fn handle_sys_grab_pgo_data(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (uuid_va, flags, buf_va, size) = (
            frame.arg0_rdi,
            frame.arg1_rsi as i32,
            frame.arg2_rdx,
            frame.arg3_r10 as isize,
        );

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if flags != 0 || size < 0 {
            return Err(Errno::Einval);
        }
        if buf_va == 0 && size == 0 {
            return Ok(PGO_EXPORT_WIRE_LEN as i64);
        }
        if (size as usize) < PGO_EXPORT_WIRE_LEN || buf_va == 0 {
            return Err(Errno::Einval);
        }

        let uuid = if uuid_va != 0 {
            let raw_uuid = proc
                .task
                .vm
                .lock()
                .read_user_bytes(uuid_va, PGO_UUID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let mut parsed = [0u8; PGO_UUID_WIRE_LEN];
            parsed.copy_from_slice(&raw_uuid[..PGO_UUID_WIRE_LEN]);
            parsed
        } else {
            DEFAULT_KERNEL_PGO_UUID
        };

        let counter0 = self
            .graft_ops
            .load(Ordering::Relaxed)
            .saturating_add(self.ungraft_ops.load(Ordering::Relaxed))
            .saturating_add(self.fifo_nodes_created.load(Ordering::Relaxed))
            .saturating_add(self.special_nodes_created.load(Ordering::Relaxed))
            .saturating_add(1);
        let counter1 = self.pgo_exports.load(Ordering::Relaxed).saturating_add(1);
        let sample = PgoSampleWire::new(uuid, counter0, counter1).encode();

        proc.task
            .vm
            .lock()
            .write_user_bytes(buf_va, &sample)
            .map_err(Errno::from_kern_return)?;
        self.pgo_exports.fetch_add(1, Ordering::Relaxed);
        Ok(PGO_EXPORT_WIRE_LEN as i64)
    }

    /// Formats `sysctl kern.graft_pgo_summary` (`[1, 176]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "active_grafts={} graft_ops={} ungraft_ops={} fifos={} special_nodes={} pgo_exports={}",
            self.active_grafts.load(Ordering::Acquire),
            self.graft_ops.load(Ordering::Relaxed),
            self.ungraft_ops.load(Ordering::Relaxed),
            self.fifo_nodes_created.load(Ordering::Relaxed),
            self.special_nodes_created.load(Ordering::Relaxed),
            self.pgo_exports.load(Ordering::Relaxed),
        )
    }
}
