#![forbid(unsafe_code)]

//! Stage M98 (`v18.3.0`) BSD Syscall Handlers (`#462 clonefileat`, `#517 fclonefileat`,
//! `#479 openbyid_np`, `#293 identitysvc`, `#445 usrctl`) & `sysctl [1, 179]` Telemetry Summary.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{resolve_cwd_path, VfsEntry, O_CREAT};
use crate::vfs_clone_usrctl_consts::*;

use super::VfsCloneUsrctlSubsystem;

/// Resolves a relative or absolute user pathname against `AT_FDCWD_DARWIN` (`-2`) or an open `dirfd`.
fn resolve_at_path(proc: &BsdProcess, dirfd: i32, raw_path: &str) -> BsdResult<String> {
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN {
        let cwd = proc.cwd.read().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    match proc.vfs.lookup_ex(&base, true)? {
        VfsEntry::Directory(_) => resolve_cwd_path(&base, raw_path),
        _ => Err(Errno::Enotdir),
    }
}

impl VfsCloneUsrctlSubsystem {
    /// Handles Darwin BSD syscall `#462 clonefileat(int src_dirfd, const char *src, int dst_dirfd, const char *dst, uint32_t flags)`.
    pub fn handle_sys_clonefileat(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (src_dirfd, src_va, dst_dirfd, dst_va, flags) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi,
            frame.arg2_rdx as i32,
            frame.arg3_r10,
            frame.arg4_r8 as u32,
        );

        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if src_va == 0 || dst_va == 0 {
            return Err(Errno::Efault);
        }

        let (raw_src, raw_dst) = {
            let mut vm = proc.task.vm.lock();
            let s = vm
                .read_user_cstring(src_va, CLONE_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            let d = vm
                .read_user_cstring(dst_va, CLONE_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            (s, d)
        };

        let src_path = resolve_at_path(proc, src_dirfd, &raw_src)?;
        let dst_path = resolve_at_path(proc, dst_dirfd, &raw_dst)?;
        let bytes = self.execute_clone_paths(proc, &src_path, &dst_path, flags)?;

        self.clone_ops.fetch_add(1, Ordering::Relaxed);
        self.cloned_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#517 fclonefileat(int src_fd, int dst_dirfd, const char *dst, uint32_t flags)`.
    pub fn handle_sys_fclonefileat(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (src_fd, dst_dirfd, dst_va, flags) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi as i32,
            frame.arg2_rdx,
            frame.arg3_r10 as u32,
        );

        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if dst_va == 0 {
            return Err(Errno::Efault);
        }

        let src_path = proc.fds.lock().get_fd_path(src_fd)?;
        let raw_dst = proc
            .task
            .vm
            .lock()
            .read_user_cstring(dst_va, CLONE_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        let dst_path = resolve_at_path(proc, dst_dirfd, &raw_dst)?;
        let bytes = self.execute_clone_paths(proc, &src_path, &dst_path, flags)?;

        self.fclone_ops.fetch_add(1, Ordering::Relaxed);
        self.cloned_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#479 openbyid_np(const fsid_t *fsid, const fsobj_id_t *objid, int oflags)`.
    pub fn handle_sys_openbyid_np(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (fsid_va, objid_va, oflags) = (frame.arg0_rdi, frame.arg1_rsi, frame.arg2_rdx as i32);

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if fsid_va == 0 || objid_va == 0 || (oflags & O_CREAT) != 0 {
            return Err(Errno::Einval);
        }

        let (raw_fsid, raw_objid) = {
            let mut vm = proc.task.vm.lock();
            let f = vm
                .read_user_bytes(fsid_va, OPENBYID_FSID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let o = vm
                .read_user_bytes(objid_va, OPENBYID_OBJID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            (f, o)
        };

        let _fsid = OpenByIdFsidWire::decode(&raw_fsid).ok_or(Errno::Einval)?;
        let objid = u64::from_le_bytes([
            raw_objid[0],
            raw_objid[1],
            raw_objid[2],
            raw_objid[3],
            raw_objid[4],
            raw_objid[5],
            raw_objid[6],
            raw_objid[7],
        ]);
        if objid == 0 {
            return Err(Errno::Einval);
        }

        let target_path = self.resolve_vfs_path_by_objid(proc, objid)?;
        let fd = proc.fds.lock().open(&target_path, oflags)?;
        self.openbyid_ops.fetch_add(1, Ordering::Relaxed);
        Ok(fd as i64)
    }

    /// Handles Darwin BSD syscall `#293 identitysvc(int opcode, void *message)`.
    pub fn handle_sys_identitysvc(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (opcode, msg_va) = (frame.arg0_rdi as i32, frame.arg1_rsi);

        if proc.task.is_single_user_null_bootstrap() {
            match opcode {
                0 | 4 | 0x10 | 0x20 => {
                    self.identity_ops.fetch_add(1, Ordering::Relaxed);
                    return Ok(0);
                }
                0x08 => {
                    if msg_va != 0 {
                        let mut sizes = [0u8; 8];
                        sizes[0..4].copy_from_slice(&500u32.to_le_bytes());
                        sizes[4..8].copy_from_slice(&250u32.to_le_bytes());
                        let _ = proc.task.vm.lock().write_user_bytes(msg_va, &sizes);
                    }
                    self.identity_ops.fetch_add(1, Ordering::Relaxed);
                    return Ok(0);
                }
                _ => {}
            }
        }

        if msg_va == 0 {
            return Err(Errno::Einval);
        }
        if !matches!(
            opcode,
            IDENTITYSVC_OP_MAP_UID_TO_UUID | IDENTITYSVC_OP_MAP_UUID_TO_UID
        ) {
            return Err(Errno::Einval);
        }

        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(msg_va, IDENTITYSVC_MSG_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let mut msg = IdentitySvcMsgWire::decode(&raw).ok_or(Errno::Einval)?;

        match opcode {
            IDENTITYSVC_OP_MAP_UID_TO_UUID => {
                msg.uuid = darwin_uid_to_uuid(msg.uid);
            }
            IDENTITYSVC_OP_MAP_UUID_TO_UID => {
                msg.uid = darwin_uuid_to_uid(&msg.uuid).ok_or(Errno::Einval)?;
            }
            _ => return Err(Errno::Einval),
        }

        let wire = msg.encode();
        proc.task
            .vm
            .lock()
            .write_user_bytes(msg_va, &wire)
            .map_err(Errno::from_kern_return)?;
        self.identity_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#445 usrctl(uint32_t flags)`.
    pub fn handle_sys_usrctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let flags = frame.arg0_rdi as u32;
        if (flags & !USRCTL_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }

        self.usrctl_flags.store(flags as u64, Ordering::Release);
        self.usrctl_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "clone_ops={} fclone_ops={} cloned_bytes={} openbyid_ops={} identity_ops={} usrctl_ops={} usrctl_flags=0x{:x}",
            self.clone_ops.load(Ordering::Relaxed),
            self.fclone_ops.load(Ordering::Relaxed),
            self.cloned_bytes.load(Ordering::Relaxed),
            self.openbyid_ops.load(Ordering::Relaxed),
            self.identity_ops.load(Ordering::Relaxed),
            self.usrctl_ops.load(Ordering::Relaxed),
            self.usrctl_flags.load(Ordering::Acquire),
        )
    }
}
