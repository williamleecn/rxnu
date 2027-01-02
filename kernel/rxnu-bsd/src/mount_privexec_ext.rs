//! BSD syscall entry points (`#167 mount`, `#526 fmount`, `#159 unmount`, `#164 funmount`,
//! `#152 setprivexec`, `#535 objc_bp_assist_cfg_np`), System V `#252 msgsys` / `#253 shmsys`
//! multiplexers, and `sysctl [1, 196]` summary formatters for `MountPrivexecSubsystem`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sysv_msg_sendfile_consts::{
    SYS_MSGCTL_NUM, SYS_MSGGET_NUM, SYS_MSGRCV_NUM, SYS_MSGSND_NUM,
};
use crate::vfs::resolve_cwd_path;

use super::{
    normalize_mount_table_dir, ApfsMountArgsWire, MountPrivexecSubsystem, ObjcBpAssistCfgWire,
    APFS_MOUNT_ARGS_WIRE_LEN, APFS_MOUNT_FILESYSTEM, MAX_MOUNT_FSTYPE_LEN, MAX_MOUNT_PATH_LEN,
    MNT_CMDFLAGS_MASK, MNT_RDONLY, MNT_UPDATE, MOUNT_SUPERUSER_EUID, MOUNT_S_IFDIR_MODE,
    MOUNT_S_IFMT_MASK, MSGSYS_WHICH_MSGCTL, MSGSYS_WHICH_MSGGET, MSGSYS_WHICH_MSGRCV,
    MSGSYS_WHICH_MSGSND, RXNU_V22_MILESTONE_COUNT, RXNU_V22_RELEASE_TAG, RXNU_V22_VTD_DOMAINS,
    SHMSYS_WHICH_SHMAT, SHMSYS_WHICH_SHMCTL, SHMSYS_WHICH_SHMDT, SHMSYS_WHICH_SHMGET,
};

impl MountPrivexecSubsystem {
    fn rollback_mount_entry(&self, norm_dir: &str) {
        if let Ok(canonical_dir) = normalize_mount_table_dir(norm_dir) {
            self.mounts.write().entries.remove(&canonical_dir);
        }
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
        let cwd = proc.cwd.read().clone();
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

        if fstype == "hfs" && (flags & MNT_UPDATE) == 0 && data_va != 0 {
            let fspec = {
                let mut vm = proc.task.vm.lock();
                let ptr_raw = vm
                    .read_user_bytes(data_va, 8)
                    .map_err(Errno::from_kern_return)?;
                let fspec_va = u64::from_le_bytes(ptr_raw[0..8].try_into().unwrap());
                if fspec_va == 0 {
                    return Err(Errno::Efault);
                }
                vm.read_user_cstring(fspec_va, MAX_MOUNT_PATH_LEN)
                    .map_err(Errno::from_kern_return)?
            };
            let eff_flags = flags | MNT_RDONLY;
            let fsid0 = self.mount_raw(caller_euid, fstype, &folded_dir, eff_flags)?;
            if let Err(err) = proc.vfs.mount_dynamic_hfs_from_fspec_with_owner(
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
        let dyn_apfs_unmounted = proc.vfs.unmount_dynamic_apfs_volume(&folded_dir)?;
        let dyn_hfs_unmounted = proc.vfs.unmount_dynamic_hfs_volume(&folded_dir)?;
        let dyn_unmounted = dyn_apfs_unmounted || dyn_hfs_unmounted;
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
