#![forbid(unsafe_code)]

//! Stage M115 (`v22.0.0` Major Milestone GA), Phase LVII (`M282a`, `v56.0.0` GA) & Phase LVIII
//! (`M287c`) — Generic & Live Read-Write APFS (`332`-Byte `apfs_mount_args`) Dynamic VFS Mount
//! Lifecycle (`#167 mount`, `#526 fmount`, `#159 unmount`, `#164 funmount`) with Firmlink Folding
//! & `MNT_UPDATE` `EROFS` Validation, Darwin `#152 setprivexec`, `#535 objc_bp_assist_cfg_np`,
//! Classic System V `#252 msgsys` / `#253 shmsys` Multiplexers, and `sysctl [1, 196]`.

pub use crate::mount_privexec_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sysv_msg_sendfile_consts::{
    SYS_MSGCTL_NUM, SYS_MSGGET_NUM, SYS_MSGRCV_NUM, SYS_MSGSND_NUM,
};
use crate::vfs::xattr_firmlink::translate_data_firmlink_to_canonical;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

/// Wire length in bytes of Darwin's `#pragma pack(4)` `struct apfs_mount_args` (`0x14C = 332`).
pub const APFS_MOUNT_ARGS_WIRE_LEN: usize = 332;

/// Darwin `APFS_MOUNT_FILESYSTEM` mode (`mount_mode == 1`) in `struct apfs_mount_args`.
pub const APFS_MOUNT_FILESYSTEM: u16 = 1;

#[inline]
fn normalize_mount_table_dir(norm_dir: &str) -> BsdResult<String> {
    let canonical = normalize_vfs_path(norm_dir)?;
    if let Some(folded) = translate_data_firmlink_to_canonical(&canonical) {
        Ok(folded)
    } else {
        Ok(canonical)
    }
}

/// Decoded header of Darwin's 332-byte (`0x14C`) `#pragma pack(4)` `struct apfs_mount_args`:
/// - `+0x00`: `fspec_va: u64` (C-string pointer, e.g. `"/dev/disk5"` or `"/dev/rdisk5"`)
/// - `+0x08`: `apfs_flags: u64`
/// - `+0x10`: `mount_mode: u16` (`1 = APFS_MOUNT_FILESYSTEM`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApfsMountArgsWire {
    pub fspec_va: u64,
    pub apfs_flags: u64,
    pub mount_mode: u16,
}

impl ApfsMountArgsWire {
    pub const SIZE: usize = APFS_MOUNT_ARGS_WIRE_LEN;

    #[inline]
    pub const fn new_filesystem(fspec_va: u64, apfs_flags: u64) -> Self {
        Self {
            fspec_va,
            apfs_flags,
            mount_mode: APFS_MOUNT_FILESYSTEM,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; APFS_MOUNT_ARGS_WIRE_LEN] {
        let mut out = [0u8; APFS_MOUNT_ARGS_WIRE_LEN];
        out[0..8].copy_from_slice(&self.fspec_va.to_le_bytes());
        out[8..16].copy_from_slice(&self.apfs_flags.to_le_bytes());
        out[16..18].copy_from_slice(&self.mount_mode.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < APFS_MOUNT_ARGS_WIRE_LEN {
            return None;
        }
        Some(Self {
            fspec_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            apfs_flags: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            mount_mode: u16::from_le_bytes([raw[16], raw[17]]),
        })
    }
}

struct DynamicMountTable {
    next_fsid0: i32,
    entries: BTreeMap<String, DynamicMountRecord>,
}

/// Kernel-wide Stage M115 (`v22.0.0` GA), Phase LVII (`v56.0.0` GA) & Phase LVIII (`M287c`)
/// subsystem managing the VFS dynamic mount table (`#167 mount`, `#526 fmount`, `#159 unmount`,
/// `#164 funmount`), per-process Darwin `#152 setprivexec` & `#535 objc_bp_assist_cfg_np` state,
/// and classic System V `#252 msgsys` / `#253 shmsys` syscall multiplexers.
pub struct MountPrivexecSubsystem {
    mounts: IrqRwLock<DynamicMountTable>,
    privexec_by_pid: IrqRwLock<BTreeMap<u32, bool>>,
    objc_bp_by_pid: IrqRwLock<BTreeMap<u32, ObjcBpAssistCfgWire>>,
    mount_ops: AtomicU64,
    unmount_ops: AtomicU64,
    privexec_ops: AtomicU64,
    objc_bp_cfgs: AtomicU64,
    sysv_mux_calls: AtomicU64,
}

impl Default for MountPrivexecSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MountPrivexecSubsystem {
    /// Creates an empty `MountPrivexecSubsystem` with zeroed dynamic mount state and telemetry.
    pub const fn new() -> Self {
        Self {
            mounts: IrqRwLock::new(DynamicMountTable {
                next_fsid0: DYNAMIC_MOUNT_FSID0_BASE,
                entries: BTreeMap::new(),
            }),
            privexec_by_pid: IrqRwLock::new(BTreeMap::new()),
            objc_bp_by_pid: IrqRwLock::new(BTreeMap::new()),
            mount_ops: AtomicU64::new(0),
            unmount_ops: AtomicU64::new(0),
            privexec_ops: AtomicU64::new(0),
            objc_bp_cfgs: AtomicU64::new(0),
            sysv_mux_calls: AtomicU64::new(0),
        }
    }

    fn rollback_mount_entry(&self, norm_dir: &str) {
        if let Ok(canonical_dir) = normalize_mount_table_dir(norm_dir) {
            self.mounts.write().entries.remove(&canonical_dir);
        }
    }

    /// Registers or updates (`MNT_UPDATE`) a generic VFS dynamic mount at `norm_dir`.
    pub fn mount_raw(
        &self,
        caller_euid: u32,
        fstype: &str,
        norm_dir: &str,
        flags: i32,
    ) -> BsdResult<i32> {
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if fstype.is_empty()
            || fstype.len() > MAX_MOUNT_FSTYPE_LEN
            || !fstype.is_ascii()
            || fstype.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Errno::Einval);
        }
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir)?;
        let stored_flags = flags & !MNT_CMDFLAGS_MASK;

        if (flags & MNT_UPDATE) != 0 {
            let mut g = self.mounts.write();
            if let Some(rec) = g.entries.get_mut(&canonical_dir) {
                rec.flags = stored_flags;
                let fsid0 = rec.fsid0;
                drop(g);
                self.mount_ops.fetch_add(1, Ordering::Relaxed);
                return Ok(fsid0);
            }
            drop(g);
            if canonical_dir == "/" {
                self.mount_ops.fetch_add(1, Ordering::Relaxed);
                return Ok(0);
            }
            return Err(Errno::Enoent);
        }

        if canonical_dir == "/" {
            return Err(Errno::Ebusy);
        }

        let fsid0 = {
            let mut g = self.mounts.write();
            if g.entries.contains_key(&canonical_dir) {
                return Err(Errno::Ebusy);
            }
            if g.entries.len() >= MAX_DYNAMIC_VFS_MOUNTS {
                return Err(Errno::Enospc);
            }
            let assigned = g.next_fsid0;
            g.next_fsid0 = g.next_fsid0.wrapping_add(1).max(1);
            g.entries.insert(
                canonical_dir.clone(),
                DynamicMountRecord {
                    fstype: String::from(fstype),
                    mount_point: canonical_dir,
                    flags: stored_flags,
                    fsid0: assigned,
                },
            );
            assigned
        };

        self.mount_ops.fetch_add(1, Ordering::Relaxed);
        Ok(fsid0)
    }

    /// Unmounts an active generic VFS dynamic mount at `norm_dir`, protecting system root `"/"` (`Ebusy`).
    pub fn unmount_raw(&self, caller_euid: u32, norm_dir: &str, _flags: i32) -> BsdResult<()> {
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir)?;
        if canonical_dir == "/" {
            return Err(Errno::Ebusy);
        }
        let removed = self.mounts.write().entries.remove(&canonical_dir);
        if removed.is_none() {
            return Err(Errno::Einval);
        }
        self.unmount_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Looks up the active `DynamicMountRecord` mounted at `norm_dir`, if present.
    pub fn lookup_dynamic_mount(&self, norm_dir: &str) -> Option<DynamicMountRecord> {
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return None;
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir).ok()?;
        self.mounts.read().entries.get(&canonical_dir).cloned()
    }

    /// Sets the Darwin `#152 setprivexec` flag (`flag != 0`) for `pid`, returning previous `0` or `1`.
    pub fn setprivexec_raw(&self, pid: u32, flag: i32) -> i32 {
        let enabled = flag != 0;
        let prev = {
            let mut map = self.privexec_by_pid.write();
            if enabled {
                map.insert(pid, true).unwrap_or(false)
            } else {
                map.remove(&pid).unwrap_or(false)
            }
        };
        self.privexec_ops.fetch_add(1, Ordering::Relaxed);
        if prev {
            1
        } else {
            0
        }
    }

    /// Queries the current Darwin `privexec` state (`0` or `1`) for `pid`.
    #[inline]
    pub fn get_privexec(&self, pid: u32) -> i32 {
        if self
            .privexec_by_pid
            .read()
            .get(&pid)
            .copied()
            .unwrap_or(false)
        {
            1
        } else {
            0
        }
    }

    /// Validates and records `#535 objc_bp_assist_cfg_np` Objective-C branch-prediction assist metadata for `pid`.
    pub fn configure_objc_bp_assist_raw(
        &self,
        pid: u32,
        cfg: ObjcBpAssistCfgWire,
    ) -> BsdResult<()> {
        if cfg.version != OBJC_BP_ASSIST_CFG_VERSION_V1
            || cfg.isa_mask == 0
            || cfg.bp_table_va >= OBJC_BP_USER_CANONICAL_VA_LIMIT
        {
            return Err(Errno::Einval);
        }
        self.objc_bp_by_pid.write().insert(pid, cfg);
        self.objc_bp_cfgs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the stored `#535 objc_bp_assist_cfg_np` descriptor for `pid`, if configured.
    #[inline]
    pub fn get_objc_bp_assist_cfg(&self, pid: u32) -> Option<ObjcBpAssistCfgWire> {
        self.objc_bp_by_pid.read().get(&pid).copied()
    }

    /// Reclaims per-process `setprivexec` and `objc_bp_assist_cfg_np` state upon process termination.
    pub fn on_process_exit(&self, pid: u32) {
        self.privexec_by_pid.write().remove(&pid);
        self.objc_bp_by_pid.write().remove(&pid);
    }

    #[inline]
    pub fn active_mounts_count(&self) -> usize {
        self.mounts.read().entries.len()
    }

    #[inline]
    pub fn mount_ops_count(&self) -> u64 {
        self.mount_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unmount_ops_count(&self) -> u64 {
        self.unmount_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn privexec_ops_count(&self) -> u64 {
        self.privexec_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn objc_bp_cfgs_count(&self) -> u64 {
        self.objc_bp_cfgs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sysv_mux_calls_count(&self) -> u64 {
        self.sysv_mux_calls.load(Ordering::Relaxed)
    }

    fn read_fstype_cstr(proc: &BsdProcess, type_va: u64) -> BsdResult<String> {
        if type_va == 0 {
            return Err(Errno::Efault);
        }
        proc.task
            .vm
            .lock()
            .read_user_cstring(type_va, MAX_MOUNT_FSTYPE_LEN + 2)
            .map_err(Errno::from_kern_return)
    }

    fn resolve_user_vfs_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
        if path_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, MAX_MOUNT_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let cwd = proc.cwd.lock().clone();
        let cwd_norm = resolve_cwd_path(&cwd, &raw_path)?;
        proc.vfs.resolve_path_with_symlinks(&cwd_norm, true)
    }

    fn resolve_open_dir_fd_path(proc: &BsdProcess, fd: i32) -> BsdResult<String> {
        let dir_path = {
            let fds = proc.fds.lock();
            let (is_dir, _) = fds.stat_fd(fd)?;
            if !is_dir {
                return Err(Errno::Enotdir);
            }
            fds.get_fd_path(fd)?
        };
        proc.vfs.resolve_path_with_symlinks(&dir_path, true)
    }

    fn copyin_apfs_mount_args(
        proc: &BsdProcess,
        data_va: u64,
        require_fspec: bool,
    ) -> BsdResult<(ApfsMountArgsWire, Option<String>)> {
        let mut vm = proc.task.vm.lock();
        let raw = vm
            .read_user_bytes(data_va, APFS_MOUNT_ARGS_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let decoded = ApfsMountArgsWire::decode(&raw).ok_or(Errno::Einval)?;
        if decoded.mount_mode != 0 && decoded.mount_mode != APFS_MOUNT_FILESYSTEM {
            return Err(Errno::Einval);
        }
        if decoded.fspec_va == 0 {
            if require_fspec {
                return Err(Errno::Efault);
            }
            return Ok((decoded, None));
        }
        let fs_str = vm
            .read_user_cstring(decoded.fspec_va, MAX_MOUNT_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        Ok((decoded, Some(fs_str)))
    }

    fn execute_mount_common(
        &self,
        proc: &BsdProcess,
        caller_euid: u32,
        fstype: &str,
        norm_dir: &str,
        flags: i32,
        data_va: u64,
    ) -> BsdResult<i64> {
        let folded_dir = normalize_mount_table_dir(norm_dir)?;

        if fstype == "apfs" && (flags & MNT_UPDATE) == 0 && data_va != 0 {
            let (args, fspec_opt) = Self::copyin_apfs_mount_args(proc, data_va, true)?;
            let fspec = fspec_opt.ok_or(Errno::Efault)?;
            let eff_flags = flags | ((args.apfs_flags as i32) & MNT_RDONLY);
            let fsid0 = self.mount_raw(caller_euid, fstype, &folded_dir, eff_flags)?;
            if let Err(err) = proc.vfs.mount_dynamic_native_apfs_from_fspec_with_owner(
                &fspec,
                &folded_dir,
                eff_flags,
                fsid0,
                caller_euid,
            ) {
                self.rollback_mount_entry(&folded_dir);
                return Err(err);
            }
            return Ok(0);
        }

        if fstype == "apfs" && (flags & MNT_UPDATE) != 0 {
            let eff_flags = if data_va != 0 {
                let (args, _) = Self::copyin_apfs_mount_args(proc, data_va, false)?;
                flags | ((args.apfs_flags as i32) & MNT_RDONLY)
            } else {
                flags
            };
            let vfs_updated = proc
                .vfs
                .update_dynamic_apfs_mount_flags(&folded_dir, eff_flags & !MNT_CMDFLAGS_MASK)?;
            return match self.mount_raw(caller_euid, fstype, &folded_dir, eff_flags) {
                Ok(_) => Ok(0),
                Err(Errno::Enoent) if vfs_updated => {
                    self.mount_ops.fetch_add(1, Ordering::Relaxed);
                    Ok(0)
                }
                Err(e) => Err(e),
            };
        }

        let _ = self.mount_raw(caller_euid, fstype, &folded_dir, flags)?;
        Ok(0)
    }

    fn execute_unmount_common(
        &self,
        proc: &BsdProcess,
        caller_euid: u32,
        norm_dir: &str,
        flags: i32,
    ) -> BsdResult<i64> {
        let folded_dir = normalize_mount_table_dir(norm_dir)?;
        if folded_dir == "/" {
            return Err(Errno::Ebusy);
        }
        let dyn_unmounted = proc.vfs.unmount_dynamic_apfs_volume(&folded_dir)?;
        match self.unmount_raw(caller_euid, &folded_dir, flags) {
            Ok(()) => Ok(0),
            Err(Errno::Einval) if dyn_unmounted => {
                self.unmount_ops.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    /// Handles Darwin BSD syscall `#167 mount(const char *type, const char *dir, int flags, void *data)`.
    pub fn handle_sys_mount(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let type_va = frame.arg0_rdi;
        let dir_va = frame.arg1_rsi;
        let flags = frame.arg2_rdx as i32;
        let data_va = frame.arg3_r10;

        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let fstype = Self::read_fstype_cstr(proc, type_va)?;
        let norm_dir = Self::resolve_user_vfs_path(proc, dir_va)?;
        let folded_dir = normalize_mount_table_dir(&norm_dir)?;
        let st = proc
            .vfs
            .stat_path_ex(&norm_dir, true)
            .or_else(|_| proc.vfs.stat_path_ex(&folded_dir, true))?;
        if (st.mode & MOUNT_S_IFMT_MASK) != MOUNT_S_IFDIR_MODE {
            return Err(Errno::Enotdir);
        }
        self.execute_mount_common(proc, caller_euid, &fstype, &folded_dir, flags, data_va)
    }

    /// Handles Darwin BSD syscall `#526 fmount(const char *type, int fd, int flags, void *data)`.
    pub fn handle_sys_fmount(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let type_va = frame.arg0_rdi;
        let fd = frame.arg1_rsi as i32;
        let flags = frame.arg2_rdx as i32;
        let data_va = frame.arg3_r10;

        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let fstype = Self::read_fstype_cstr(proc, type_va)?;
        let norm_dir = Self::resolve_open_dir_fd_path(proc, fd)?;
        let folded_dir = normalize_mount_table_dir(&norm_dir)?;
        self.execute_mount_common(proc, caller_euid, &fstype, &folded_dir, flags, data_va)
    }

    /// Handles Darwin BSD syscall `#159 unmount(const char *path, int flags)`.
    pub fn handle_sys_unmount(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let flags = frame.arg1_rsi as i32;

        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let norm_dir = Self::resolve_user_vfs_path(proc, path_va)?;
        self.execute_unmount_common(proc, caller_euid, &norm_dir, flags)
    }

    /// Handles Darwin BSD syscall `#164 funmount(int fd, int flags)`.
    pub fn handle_sys_funmount(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let flags = frame.arg1_rsi as i32;

        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let norm_dir = Self::resolve_open_dir_fd_path(proc, fd)?;
        self.execute_unmount_common(proc, caller_euid, &norm_dir, flags)
    }

    /// Handles Darwin BSD syscall `#152 setprivexec(int flag)`.
    pub fn handle_sys_setprivexec(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let flag = frame.arg0_rdi as i32;
        Ok(self.setprivexec_raw(proc.pid, flag) as i64)
    }

    /// Handles Darwin BSD syscall `#535 objc_bp_assist_cfg_np(const struct objc_bp_assist_cfg *cfg)`.
    pub fn handle_sys_objc_bp_assist_cfg_np(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cfg_va = frame.arg0_rdi;
        if cfg_va == 0 {
            return Err(Errno::Efault);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(cfg_va, ObjcBpAssistCfgWire::SIZE)
            .map_err(Errno::from_kern_return)?;
        let cfg = ObjcBpAssistCfgWire::decode(&raw).ok_or(Errno::Einval)?;
        self.configure_objc_bp_assist_raw(proc.pid, cfg)?;
        Ok(0)
    }

    /// Handles classic System V `#252 msgsys(int which, ...)` multiplexer (`0 = msgctl, 2 = msgget, 3 = msgsnd, 4 = msgrcv`).
    pub fn handle_sys_msgsys(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let which = frame.arg0_rdi as u32;
        let target_num = match which {
            MSGSYS_WHICH_MSGCTL => SYS_MSGCTL_NUM,
            MSGSYS_WHICH_MSGGET => SYS_MSGGET_NUM,
            MSGSYS_WHICH_MSGSND => SYS_MSGSND_NUM,
            MSGSYS_WHICH_MSGRCV => SYS_MSGRCV_NUM,
            _ => return Err(Errno::Einval),
        };
        let shifted = SyscallFrame {
            arg0_rdi: frame.arg1_rsi,
            arg1_rsi: frame.arg2_rdx,
            arg2_rdx: frame.arg3_r10,
            arg3_r10: frame.arg4_r8,
            arg4_r8: frame.arg5_r9,
            arg5_r9: 0,
            ..*frame
        };
        let ret = proc
            .vfs
            .phase20
            .sysv_msg_sendfile
            .handle_sysv_msg_syscall(proc, target_num, &shifted)?;
        self.sysv_mux_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ret)
    }

    /// Handles classic System V `#253 shmsys(int which, ...)` multiplexer (`0 = shmat, 2 = shmdt, 3 = shmget, 4 = shmctl`).
    pub fn handle_sys_shmsys(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let which = frame.arg0_rdi as u32;
        let ret = match which {
            SHMSYS_WHICH_SHMAT => proc
                .vfs
                .sysv_shm
                .shmat(
                    proc,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx,
                    frame.arg3_r10 as i32,
                )
                .map(|va| va as i64)?,
            SHMSYS_WHICH_SHMDT => proc
                .vfs
                .sysv_shm
                .shmdt(proc, frame.arg1_rsi)
                .map(|()| 0i64)?,
            SHMSYS_WHICH_SHMGET => proc
                .vfs
                .sysv_shm
                .shmget(
                    proc,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx as usize,
                    frame.arg3_r10 as i32,
                )
                .map(|id| id as i64)?,
            SHMSYS_WHICH_SHMCTL => proc
                .vfs
                .sysv_shm
                .shmctl(
                    proc,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx as i32,
                    frame.arg3_r10,
                )
                .map(|()| 0i64)?,
            _ => return Err(Errno::Einval),
        };
        self.sysv_mux_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ret)
    }

    /// Formats `sysctl kern.mount_privexec_summary` (`[1, 196]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} active_mounts={} mount_ops={} unmount_ops={} privexec_ops={} objc_bp_cfgs={} sysv_mux_calls={}",
            RXNU_V22_RELEASE_TAG,
            RXNU_V22_MILESTONE_COUNT,
            RXNU_V22_VTD_DOMAINS,
            self.active_mounts_count(),
            self.mount_ops_count(),
            self.unmount_ops_count(),
            self.privexec_ops_count(),
            self.objc_bp_cfgs_count(),
            self.sysv_mux_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase23Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
