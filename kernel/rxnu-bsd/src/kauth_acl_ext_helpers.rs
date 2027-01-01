#![forbid(unsafe_code)]

//! BSD Extended ACL / `xsecurity` syscall handlers (`#277..#284`, `#291`, `#292`),
//! user-VM copy helpers, and `sysctl [1, 183]` summary formatters for `KauthAclExtSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{resolve_cwd_path, VfsEntry, O_CREAT};

use super::{
    read_u32_le, KauthAclExtSubsystem, KauthFileSec, ProcessUmaskExt, ACCESSX_DESCRIPTOR_SIZE,
    ACCESSX_MAX_TABLESIZE, KAUTH_ACE_SIZE, KAUTH_ACL_MAX_ENTRIES, KAUTH_DEFAULT_FILE_MODE,
    KAUTH_DEFAULT_NONROOT_GID, KAUTH_DEFAULT_UMASK, KAUTH_FILESEC_HDR_SIZE, KAUTH_FILESEC_MAGIC,
    KAUTH_FILESEC_NOACL, KAUTH_FILESEC_NONE, KAUTH_FILESEC_REMOVEACL, KAUTH_ID_UNCHANGED,
    KAUTH_MODE_UNCHANGED, KAUTH_PATH_MAX_LEN, KAUTH_POSIX_PERMS_MASK, KAUTH_POSIX_UMASK_BITS,
    KAUTH_SIZE_T_WIRE_LEN, KAUTH_SYS_ROOT_FILE_MODE, KAUTH_S_IFDIR, KAUTH_S_IFMT,
};

#[inline]
fn vm_read_bytes(proc: &BsdProcess, va: u64, len: usize) -> BsdResult<Vec<u8>> {
    proc.task.vm.lock().read_user_bytes(va, len).map_err(Errno::from_kern_return)
}

#[inline]
fn vm_write_bytes(proc: &BsdProcess, va: u64, data: &[u8]) -> BsdResult<()> {
    proc.task.vm.lock().write_user_bytes(va, data).map_err(Errno::from_kern_return)
}

#[inline]
fn parent_vfs_dir(norm_path: &str) -> &str {
    match norm_path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &norm_path[..idx],
    }
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    if path_va == 0 { return Err(Errno::Efault); }
    let raw = proc.task.vm.lock().read_user_cstring(path_va, KAUTH_PATH_MAX_LEN).map_err(Errno::from_kern_return)?;
    if raw.is_empty() { return Err(Errno::Enoent); }
    let cwd = proc.cwd.lock().clone();
    resolve_cwd_path(&cwd, &raw)
}

fn read_user_filesec(proc: &BsdProcess, xsec_va: u64) -> BsdResult<KauthFileSec> {
    let hdr = vm_read_bytes(proc, xsec_va, KAUTH_FILESEC_HDR_SIZE)?;
    if read_u32_le(&hdr, 0) != KAUTH_FILESEC_MAGIC { return Err(Errno::Einval); }
    let entry_count = read_u32_le(&hdr, 36);
    if entry_count == KAUTH_FILESEC_NOACL || entry_count == 0 {
        return KauthFileSec::parse_from_bytes(&hdr);
    }
    let count = entry_count as usize;
    if count > KAUTH_ACL_MAX_ENTRIES { return Err(Errno::Einval); }
    let full = vm_read_bytes(proc, xsec_va, KAUTH_FILESEC_HDR_SIZE + count * KAUTH_ACE_SIZE)?;
    KauthFileSec::parse_from_bytes(&full)
}

impl KauthAclExtSubsystem {
    fn resolve_create_ids_and_fsec(&self, proc: &BsdProcess, raw_uid: u32, raw_gid: u32, xsec_va: u64) -> BsdResult<(u32, u32, Option<KauthFileSec>)> {
        let (caller_uid, caller_gid) = (proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire));
        let eff_uid = if raw_uid == KAUTH_ID_UNCHANGED { caller_uid } else { raw_uid };
        let eff_gid = if raw_gid == KAUTH_ID_UNCHANGED { caller_gid } else { raw_gid };
        if caller_uid != 0 && eff_uid != caller_uid { return Err(Errno::Eperm); }
        let filesec = if xsec_va == KAUTH_FILESEC_NONE {
            self.process_default_filesec(proc.pid)
        } else if xsec_va == KAUTH_FILESEC_REMOVEACL {
            None
        } else {
            Some(read_user_filesec(proc, xsec_va)?)
        };
        Ok((eff_uid, eff_gid, filesec))
    }

    fn vfs_fallback_attrs(&self, proc: &BsdProcess, norm_path: &str, follow_leaf: bool) -> BsdResult<(u32, u32, u16)> {
        let st = proc.vfs.stat_path_ex(norm_path, follow_leaf)?;
        if let Some(attr) = self.get_path_security(norm_path) {
            return Ok((attr.uid, attr.gid, attr.mode));
        }
        let mut perm = st.mode & KAUTH_POSIX_PERMS_MASK;
        let is_dir = (st.mode & KAUTH_S_IFMT) == KAUTH_S_IFDIR;
        if is_dir && !matches!(norm_path, "/private/var/db/mds" | "/var/db/mds") {
            if let Some(dir_perm) = proc.vfs.get_dir_mode_override(norm_path, follow_leaf) {
                perm = dir_perm & KAUTH_POSIX_PERMS_MASK;
            }
        }
        if let Some((ov_uid, ov_gid)) = proc.vfs.get_path_owner(norm_path, follow_leaf) {
            return Ok((ov_uid, ov_gid, perm));
        }
        if let Some(vf_uid) = crate::syscall::darwin_var_folder_owner_uid(norm_path) {
            return Ok((vf_uid, vf_uid, perm));
        }
        let is_dir_or_root = is_dir || st.mode == KAUTH_SYS_ROOT_FILE_MODE;
        let def_uid = if is_dir_or_root { 0 } else { proc.euid.load(Ordering::Acquire) };
        let def_gid = if is_dir_or_root { 0 } else { proc.egid.load(Ordering::Acquire) };
        Ok((def_uid, def_gid, perm))
    }

    /// Handles `#278 umask_extended(int newmask, user_addr_t xsecurity)`.
    pub fn handle_sys_umask_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (newmask, xsec_va) = ((frame.arg0_rdi as u16) & KAUTH_POSIX_UMASK_BITS, frame.arg1_rsi);
        let default_filesec = if xsec_va == KAUTH_FILESEC_NONE || xsec_va == KAUTH_FILESEC_REMOVEACL {
            None
        } else {
            let parsed = read_user_filesec(proc, xsec_va)?;
            self.filesec_sets.fetch_add(1, Ordering::Relaxed);
            Some(parsed)
        };
        let mut map = self.write_umask_shard(proc.pid);
        let old = map.get(&proc.pid).map(|u| u.umask).unwrap_or(KAUTH_DEFAULT_UMASK);
        map.insert(proc.pid, ProcessUmaskExt { umask: newmask, default_filesec });
        Ok(old as i64)
    }

    /// Handles `#292 mkdir_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_mkdir_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let raw_mode = (frame.arg3_r10 as u16) & KAUTH_POSIX_PERMS_MASK;
        let (eff_uid, eff_gid, filesec) =
            self.resolve_create_ids_and_fsec(proc, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg4_r8)?;
        proc.vfs.mkdir(&norm_path)?;
        let _ = proc.vfs.chmod_path(&norm_path, raw_mode, false);
        self.set_path_security(&norm_path, eff_uid, eff_gid, raw_mode, filesec);
        Ok(0)
    }

    /// Handles `#291 mkfifo_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_mkfifo_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        if !matches!(proc.vfs.lookup_ex(parent_vfs_dir(&norm_path), true)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }
        if proc.vfs.lookup_ex(&norm_path, false).is_ok() { return Err(Errno::Eexist); }
        let raw_mode = (frame.arg3_r10 as u16) & KAUTH_POSIX_PERMS_MASK;
        let (eff_uid, eff_gid, filesec) =
            self.resolve_create_ids_and_fsec(proc, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg4_r8)?;
        proc.vfs.insert_file_with_mode(&norm_path, raw_mode, Vec::new())?;
        self.set_path_security(&norm_path, eff_uid, eff_gid, raw_mode, filesec);
        Ok(0)
    }

    fn apply_chmod_extended_on_path(&self, proc: &BsdProcess, norm_path: &str, raw_uid: u32, raw_gid: u32, raw_mode: i32, xsec_va: u64, follow_leaf: bool) -> BsdResult<()> {
        let (cur_uid, cur_gid, cur_mode) = self.vfs_fallback_attrs(proc, norm_path, follow_leaf)?;
        let caller_uid = proc.euid.load(Ordering::Acquire);
        if caller_uid != 0 && (caller_uid != cur_uid || (raw_uid != KAUTH_ID_UNCHANGED && raw_uid != cur_uid)) {
            return Err(Errno::Eperm);
        }
        let new_uid = if raw_uid == KAUTH_ID_UNCHANGED { cur_uid } else { raw_uid };
        let new_gid = if raw_gid == KAUTH_ID_UNCHANGED { cur_gid } else { raw_gid };
        let new_mode = if raw_mode == KAUTH_MODE_UNCHANGED { cur_mode } else { (raw_mode as u16) & KAUTH_POSIX_PERMS_MASK };

        if xsec_va == KAUTH_FILESEC_NONE {
            self.update_posix_attrs_preserving_acl(norm_path, new_uid, new_gid, new_mode);
        } else if xsec_va == KAUTH_FILESEC_REMOVEACL {
            let _ = self.remove_path_acl(norm_path);
            self.update_posix_attrs_preserving_acl(norm_path, new_uid, new_gid, new_mode);
        } else {
            let fsec = read_user_filesec(proc, xsec_va)?;
            self.set_path_security(norm_path, new_uid, new_gid, new_mode, Some(fsec));
        }
        if raw_mode != KAUTH_MODE_UNCHANGED {
            let _ = proc.vfs.chmod_path(norm_path, new_mode, follow_leaf);
        }
        Ok(())
    }

    /// Handles `#282 chmod_extended(user_addr_t path, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_chmod_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let raw_norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let norm_path = proc.vfs.resolve_path_with_symlinks(&raw_norm, true)?;
        self.apply_chmod_extended_on_path(proc, &norm_path, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg3_r10 as i32, frame.arg4_r8, true)?;
        Ok(0)
    }

    /// Handles `#283 fchmod_extended(int fd, uid_t uid, gid_t gid, int mode, user_addr_t xsecurity)`.
    pub fn handle_sys_fchmod_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let fd_path = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
        let norm_path = proc.vfs.resolve_path_with_symlinks(&fd_path, false).unwrap_or(fd_path);
        self.apply_chmod_extended_on_path(proc, &norm_path, frame.arg1_rsi as u32, frame.arg2_rdx as u32, frame.arg3_r10 as i32, frame.arg4_r8, false)?;
        Ok(0)
    }

    /// Helper for `#279/#280/#281` `stat_extended/lstat_extended/fstat_extended` `xsecurity` readout.
    pub fn handle_sys_xsecurity_readout(&self, proc: &BsdProcess, norm_path: &str, xsecurity_va: u64, xsecurity_size_va: u64) -> BsdResult<()> {
        if xsecurity_size_va == 0 {
            return if xsecurity_va == 0 { Ok(()) } else { Err(Errno::Einval) };
        }
        let raw_cap = vm_read_bytes(proc, xsecurity_size_va, KAUTH_SIZE_T_WIRE_LEN)?;
        let buf_cap = u64::from_le_bytes([raw_cap[0], raw_cap[1], raw_cap[2], raw_cap[3], raw_cap[4], raw_cap[5], raw_cap[6], raw_cap[7]]) as usize;

        let Some(fsec_bytes) = self.get_path_filesec_bytes(norm_path) else {
            return vm_write_bytes(proc, xsecurity_size_va, &0u64.to_le_bytes());
        };
        let req_len = fsec_bytes.len();
        vm_write_bytes(proc, xsecurity_size_va, &(req_len as u64).to_le_bytes())?;
        if buf_cap < req_len { return Err(Errno::Erange); }
        if xsecurity_va == 0 { return Err(Errno::Efault); }
        vm_write_bytes(proc, xsecurity_va, &fsec_bytes)
    }

    /// Attaches or updates `xsecurity` metadata on `#277 open_extended`.
    pub fn handle_sys_open_extended_xsec(&self, proc: &BsdProcess, norm_path: &str, frame: &SyscallFrame) -> BsdResult<()> {
        let (flags, raw_uid, raw_gid, raw_mode, xsec_va) = (
            frame.arg1_rsi as i32, frame.arg2_rdx as u32, frame.arg3_r10 as u32,
            (frame.arg4_r8 as u16) & KAUTH_POSIX_PERMS_MASK, frame.arg5_r9,
        );
        let resolved = proc.vfs.resolve_path_with_symlinks(norm_path, true).unwrap_or_else(|_| String::from(norm_path));
        if xsec_va == KAUTH_FILESEC_REMOVEACL {
            let _ = self.remove_path_acl(&resolved);
            return Ok(());
        }
        if xsec_va == KAUTH_FILESEC_NONE && ((flags & O_CREAT) == 0 || self.get_path_security(&resolved).is_some()) {
            return Ok(());
        }
        let (eff_uid, eff_gid, filesec) = self.resolve_create_ids_and_fsec(proc, raw_uid, raw_gid, xsec_va)?;
        if filesec.is_none() && raw_uid == KAUTH_ID_UNCHANGED && raw_gid == KAUTH_ID_UNCHANGED && raw_mode == 0 {
            return Ok(());
        }
        let eff_mode = if raw_mode != 0 {
            let _ = proc.vfs.chmod_path(&resolved, raw_mode, false);
            raw_mode
        } else {
            proc.vfs.stat_path_ex(&resolved, false).map(|st| st.mode & KAUTH_POSIX_PERMS_MASK).unwrap_or(KAUTH_DEFAULT_FILE_MODE)
        };
        self.set_path_security(&resolved, eff_uid, eff_gid, eff_mode, filesec);
        Ok(())
    }

    /// Handles `#284 access_extended(user_addr_t entries, size_t size, user_addr_t results, uid_t uid)`.
    pub fn handle_sys_access_extended(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (entries_va, size, results_va, req_uid) = (frame.arg0_rdi, frame.arg1_rsi as usize, frame.arg2_rdx, frame.arg3_r10 as u32);
        if entries_va == 0 || results_va == 0 { return Err(Errno::Efault); }
        if size > ACCESSX_MAX_TABLESIZE { return Err(Errno::Enomem); }
        if size < ACCESSX_DESCRIPTOR_SIZE + 2 { return Err(Errno::Einval); }

        const KAUTH_UID_NONE_DARWIN: u32 = !0u32 - 100;
        let is_self_uid = req_uid == 0 || req_uid == KAUTH_ID_UNCHANGED || req_uid == KAUTH_UID_NONE_DARWIN;
        let (caller_euid, caller_ruid, caller_egid) = (
            proc.euid.load(Ordering::Acquire), proc.ruid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire),
        );
        let (check_uid, check_gid) = if caller_euid == 0 {
            if is_self_uid { (0, caller_egid) } else { (req_uid, KAUTH_DEFAULT_NONROOT_GID) }
        } else if is_self_uid || req_uid == caller_euid {
            (caller_euid, caller_egid)
        } else if req_uid == caller_ruid {
            (caller_ruid, proc.gid.load(Ordering::Acquire))
        } else {
            return Err(Errno::Eperm);
        };

        let raw_buf = vm_read_bytes(proc, entries_va, size)?;
        let base_cwd = proc.cwd.lock().clone();
        let results = self.evaluate_accessx_batch_with_flags(
            &base_cwd,
            &raw_buf,
            check_uid,
            check_gid,
            |p| self.vfs_fallback_attrs(proc, p, true).ok(),
            |p| proc.vfs.get_path_bsd_flags(p, true),
        )?;

        let mut out_bytes = Vec::with_capacity(results.len() * 4);
        for code in results { out_bytes.extend_from_slice(&code.to_le_bytes()); }
        vm_write_bytes(proc, results_va, &out_bytes)?;
        Ok(0)
    }

    /// Formats `sysctl kern.kauth_acl_ext_summary` (`[1, 183]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "acl_nodes={} filesec_sets={} filesec_gets={} accessx_calls={} ace_permits={} ace_denies={}",
            self.acl_nodes.load(Ordering::Acquire),
            self.filesec_sets.load(Ordering::Relaxed),
            self.filesec_gets.load(Ordering::Relaxed),
            self.accessx_calls.load(Ordering::Relaxed),
            self.ace_permits.load(Ordering::Relaxed),
            self.ace_denies.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn telemetry_summary(&self) -> String { self.format_summary() }
}
