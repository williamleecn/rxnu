#![forbid(unsafe_code)]

//! Stage M112 (`v21.2.0`) — Generic `RamFs` VFS UID/GID Quota Governance (`#165 quotactl`:
//! `QCMD` / `DqBlk64Wire`), Directory Iteration (`#196 getdirentries` / `#222 getdirentriesattr`),
//! Bounded FIFO/LRU Whiteout File Deletion & Recovery (`#226 delete` / `#205 undelete`), and
//! `sysctl kern.vfs_quota_summary` (`[1, 193]`) Subsystem.

pub use crate::vfs_quota_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::attrlist::AttrListReq;
use crate::vfs::attrlist_consts::ATTR_CMN_RETURNED_ATTRS;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path, RamFs, VfsEntry};

/// Stashed regular-file snapshot inside the bounded 32-entry whiteout recovery table.
#[derive(Clone)]
struct WhiteoutStashEntry {
    path: String,
    mode: u16,
    bytes: Vec<u8>,
}

#[inline]
const fn is_valid_quota_type(qtype: i32) -> bool {
    qtype == USRQUOTA || qtype == GRPQUOTA
}

fn read_user_cstr(proc: &BsdProcess, va: u64, max_len: usize) -> BsdResult<String> {
    if va == 0 {
        return Err(Errno::Efault);
    }
    proc.task
        .vm
        .lock()
        .read_user_cstring(va, max_len)
        .map_err(Errno::from_kern_return)
}

fn read_resolved_user_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
    let raw = read_user_cstr(proc, path_va, VFS_QUOTA_PATH_MAX)?;
    if raw.is_empty() {
        return Err(Errno::Enoent);
    }
    let cwd = proc.cwd.lock().clone();
    resolve_cwd_path(&cwd, &raw)
}

/// Kernel-wide Stage M112 Generic `RamFs` VFS UID/GID Quota Governance (`#165 quotactl`),
/// `#196 getdirentries` / `#222 getdirentriesattr`, `#226 delete` / `#205 undelete` Whiteout
/// Recovery, & `sysctl kern.vfs_quota_summary` (`[1, 193]`) Subsystem.
pub struct VfsQuotaSubsystem {
    quota_enabled: [AtomicBool; MAXQUOTAS],
    quotas: IrqRwLock<BTreeMap<(i32, u32), DqBlk64Wire>>,
    whiteouts: IrqRwLock<Vec<WhiteoutStashEntry>>,
    quotactl_calls: AtomicU64,
    quota_denials: AtomicU64,
    direntries_calls: AtomicU64,
    whiteout_deletes: AtomicU64,
    undeletes: AtomicU64,
}

impl Default for VfsQuotaSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsQuotaSubsystem {
    /// Constructs an empty `VfsQuotaSubsystem` with disabled user/group quotas and zeroed counters.
    pub const fn new() -> Self {
        Self {
            quota_enabled: [AtomicBool::new(false), AtomicBool::new(false)],
            quotas: IrqRwLock::new(BTreeMap::new()),
            whiteouts: IrqRwLock::new(Vec::new()),
            quotactl_calls: AtomicU64::new(0),
            quota_denials: AtomicU64::new(0),
            direntries_calls: AtomicU64::new(0),
            whiteout_deletes: AtomicU64::new(0),
            undeletes: AtomicU64::new(0),
        }
    }

    /// Enables quota enforcement for `qtype` (`USRQUOTA = 0` or `GRPQUOTA = 1`).
    pub fn quota_on_raw(&self, caller_euid: u32, qtype: i32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        self.quota_enabled[qtype as usize].store(true, Ordering::Release);
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Disables quota enforcement for `qtype` (`USRQUOTA = 0` or `GRPQUOTA = 1`).
    pub fn quota_off_raw(&self, caller_euid: u32, qtype: i32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        self.quota_enabled[qtype as usize].store(false, Ordering::Release);
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns `true` when quota enforcement is currently active for `qtype`.
    #[inline]
    pub fn is_quota_enabled(&self, qtype: i32) -> bool {
        match qtype {
            USRQUOTA => self.quota_enabled[0].load(Ordering::Acquire),
            GRPQUOTA => self.quota_enabled[1].load(Ordering::Acquire),
            _ => false,
        }
    }

    /// Installs or replaces the `DqBlk64Wire` quota entry for `(qtype, id)` (superuser only).
    pub fn set_quota_raw(
        &self,
        caller_euid: u32,
        qtype: i32,
        id: u32,
        dq: DqBlk64Wire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        let record = DqBlk64Wire { dqb_id: id, ..dq };
        self.quotas.write().insert((qtype, id), record);
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Updates current usage fields (`Q_SETUSE`) for `(qtype, id)` (superuser only).
    pub fn set_use_raw(
        &self,
        caller_euid: u32,
        qtype: i32,
        id: u32,
        dq: DqBlk64Wire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        let mut map = self.quotas.write();
        if let Some(existing) = map.get_mut(&(qtype, id)) {
            existing.dqb_curbytes = dq.dqb_curbytes;
            existing.dqb_curinodes = dq.dqb_curinodes;
            existing.dqb_btime = dq.dqb_btime;
            existing.dqb_itime = dq.dqb_itime;
        } else {
            map.insert((qtype, id), DqBlk64Wire { dqb_id: id, ..dq });
        }
        drop(map);
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the stored `DqBlk64Wire` quota record for `(qtype, id)`.
    pub fn get_quota_raw(
        &self,
        caller_euid: u32,
        caller_egid: u32,
        qtype: i32,
        id: u32,
    ) -> BsdResult<DqBlk64Wire> {
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        let allowed = caller_euid == 0
            || (qtype == USRQUOTA && caller_euid == id)
            || (qtype == GRPQUOTA && caller_egid == id);
        if !allowed {
            return Err(Errno::Eperm);
        }
        let record = self
            .quotas
            .read()
            .get(&(qtype, id))
            .copied()
            .ok_or(Errno::Esrch)?;
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(record)
    }

    /// Enforces byte and inode hard limits when `is_quota_enabled(qtype)` is active and an entry
    /// exists for `(qtype, id)`, returning `Err(Errno::Enospc)` on overrun or charging usage.
    pub fn check_and_charge_write_raw(
        &self,
        qtype: i32,
        id: u32,
        add_bytes: u64,
        add_inodes: u32,
    ) -> BsdResult<()> {
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        if !self.is_quota_enabled(qtype) {
            return Ok(());
        }
        let mut map = self.quotas.write();
        if let Some(dq) = map.get_mut(&(qtype, id)) {
            let next_bytes = dq.dqb_curbytes.checked_add(add_bytes);
            let next_inodes = dq.dqb_curinodes.checked_add(add_inodes);
            let bytes_exceeded = dq.dqb_bhardlimit > 0
                && match next_bytes {
                    Some(nb) => nb > dq.dqb_bhardlimit,
                    None => true,
                };
            let inodes_exceeded = dq.dqb_ihardlimit > 0
                && match next_inodes {
                    Some(ni) => ni > dq.dqb_ihardlimit,
                    None => true,
                };
            if bytes_exceeded || inodes_exceeded {
                self.quota_denials.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Enospc);
            }
            dq.dqb_curbytes = next_bytes.unwrap_or(u64::MAX);
            dq.dqb_curinodes = next_inodes.unwrap_or(u32::MAX);
        }
        Ok(())
    }

    /// Stashes a regular `RamFs` file's `(mode, bytes)` into the bounded 32-entry FIFO/LRU
    /// whiteout table and unlinks it from `vfs` (`#226 delete`).
    pub fn whiteout_delete_raw(&self, vfs: &RamFs, norm_path: &str) -> BsdResult<usize> {
        let canonical = normalize_vfs_path(norm_path)?;
        let (mode, bytes) = match vfs.lookup_ex(&canonical, false)? {
            VfsEntry::RegularFile { buf, mode, .. } => (mode, buf.lock().clone()),
            _ => return Err(Errno::Einval),
        };
        let stashed_len = bytes.len();
        vfs.unlink(&canonical)?;
        vfs.ubc.invalidate_file(&canonical);

        {
            let mut stash = self.whiteouts.write();
            if let Some(pos) = stash.iter().position(|e| e.path == canonical) {
                let _ = stash.remove(pos);
            }
            while stash.len() >= MAX_WHITEOUT_STASH {
                let _ = stash.remove(0);
            }
            stash.push(WhiteoutStashEntry {
                path: canonical,
                mode,
                bytes,
            });
        }

        self.whiteout_deletes.fetch_add(1, Ordering::Relaxed);
        Ok(stashed_len)
    }

    /// Restores a previously whiteout-deleted regular file back into `vfs` (`#205 undelete`).
    pub fn undelete_raw(&self, vfs: &RamFs, norm_path: &str) -> BsdResult<usize> {
        let canonical = normalize_vfs_path(norm_path)?;
        if vfs.lookup_ex(&canonical, false).is_ok() {
            return Err(Errno::Eexist);
        }
        let entry = {
            let mut stash = self.whiteouts.write();
            let pos = stash
                .iter()
                .position(|e| e.path == canonical)
                .ok_or(Errno::Enoent)?;
            stash.remove(pos)
        };
        let restored_len = entry.bytes.len();
        vfs.insert_file_with_mode(&canonical, entry.mode, entry.bytes)?;
        let _ = vfs.chmod_path(&canonical, entry.mode, false);
        vfs.ubc.invalidate_file(&canonical);

        self.undeletes.fetch_add(1, Ordering::Relaxed);
        Ok(restored_len)
    }

    #[inline]
    pub fn active_quotas_count(&self) -> usize {
        self.quotas.read().len()
    }

    #[inline]
    pub fn quotactl_calls_count(&self) -> u64 {
        self.quotactl_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn quota_denials_count(&self) -> u64 {
        self.quota_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn direntries_calls_count(&self) -> u64 {
        self.direntries_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn whiteout_deletes_count(&self) -> u64 {
        self.whiteout_deletes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn undeletes_count(&self) -> u64 {
        self.undeletes.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#165 quotactl(const char *path, int cmd, int uid, caddr_t arg)`.
    pub fn handle_sys_quotactl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let full_cmd = frame.arg1_rsi as i32;
        let id = frame.arg2_rdx as u32;
        let addr_va = frame.arg3_r10;

        let norm_path = read_resolved_user_path(proc, path_va)?;
        let resolved = proc.vfs.resolve_path_with_symlinks(&norm_path, true)?;
        let _ = proc.vfs.lookup_ex(&resolved, false)?;

        let (cmd, qtype) = split_qcmd(full_cmd);
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let caller_egid = proc.egid.load(Ordering::Acquire);

        match cmd {
            Q_QUOTAON => {
                self.quota_on_raw(caller_euid, qtype)?;
                Ok(0)
            }
            Q_QUOTAOFF => {
                self.quota_off_raw(caller_euid, qtype)?;
                Ok(0)
            }
            Q_SETQUOTA => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, DQBLK64_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let dq = DqBlk64Wire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_quota_raw(caller_euid, qtype, id, dq)?;
                Ok(0)
            }
            Q_SETUSE => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, DQBLK64_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let dq = DqBlk64Wire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_use_raw(caller_euid, qtype, id, dq)?;
                Ok(0)
            }
            Q_GETQUOTA => {
                if addr_va == 0 {
                    return Err(Errno::Efault);
                }
                let dq = self.get_quota_raw(caller_euid, caller_egid, qtype, id)?;
                let wire = dq.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(addr_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            Q_SYNC => {
                if !is_valid_quota_type(qtype) {
                    return Err(Errno::Einval);
                }
                self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            Q_QUOTASTAT => {
                if !is_valid_quota_type(qtype) {
                    return Err(Errno::Einval);
                }
                let status: i32 = if self.is_quota_enabled(qtype) { 1 } else { 0 };
                if addr_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(addr_va, &status.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles Darwin BSD syscall `#196 getdirentries(int fd, char *buf, u_int count, long *basep)`.
    pub fn handle_sys_getdirentries(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let buf_va = frame.arg1_rsi;
        let nbytes = frame.arg2_rdx as usize;
        let basep_va = frame.arg3_r10;

        if nbytes > 0 && buf_va == 0 {
            return Err(Errno::Efault);
        }
        let (bytes, base_off) = proc.fds.lock().read_direntries64(fd, nbytes)?;
        if !bytes.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &bytes)
                .map_err(Errno::from_kern_return)?;
        }
        if basep_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(basep_va, &base_off.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        self.direntries_calls.fetch_add(1, Ordering::Relaxed);
        Ok(bytes.len() as i64)
    }

    /// Handles Darwin BSD syscall `#222 getdirentriesattr(int fd, struct attrlist *alist, void *attrbuf, size_t attrbufsize, u_long *count, u_long *basep, ...)`.
    pub fn handle_sys_getdirentriesattr(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let alist_va = frame.arg1_rsi;
        let attrbuf_va = frame.arg2_rdx;
        let attrbuf_sz = frame.arg3_r10 as usize;
        let count_va = frame.arg4_r8;
        let basep_va = frame.arg5_r9;

        if alist_va == 0 || attrbuf_va == 0 || count_va == 0 {
            return Err(Errno::Efault);
        }
        if attrbuf_sz == 0 {
            return Err(Errno::Einval);
        }

        let count_raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(count_va, 4)
            .map_err(Errno::from_kern_return)?;
        let _req_count =
            u32::from_le_bytes([count_raw[0], count_raw[1], count_raw[2], count_raw[3]]);

        let alist_raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(alist_va, AttrListReq::SIZE)
            .map_err(Errno::from_kern_return)?;
        let mut alp = AttrListReq::decode(&alist_raw)?;
        if (alp.commonattr | alp.dirattr | alp.fileattr | alp.forkattr) != 0 && alp.volattr == 0 {
            alp.commonattr |= ATTR_CMN_RETURNED_ATTRS;
        }

        let (packed, actual_count) =
            proc.fds.lock().read_getattrlistbulk(fd, &alp, attrbuf_sz, 0)?;

        if !packed.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(attrbuf_va, &packed)
                .map_err(Errno::from_kern_return)?;
        }
        let actual_u32 = actual_count as u32;
        proc.task
            .vm
            .lock()
            .write_user_bytes(count_va, &actual_u32.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        if basep_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(basep_va, &0u32.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }

        self.direntries_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#226 delete(user_addr_t path)`.
    pub fn handle_sys_delete(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let _ = self.whiteout_delete_raw(&proc.vfs, &norm)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#205 undelete(user_addr_t path)`.
    pub fn handle_sys_undelete(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let norm = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let _ = self.undelete_raw(&proc.vfs, &norm)?;
        Ok(0)
    }

    /// Formats `sysctl kern.vfs_quota_summary` (`[1, 193]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "usr_quota_on={} grp_quota_on={} active_quotas={} quotactl_calls={} quota_denials={} direntries_calls={} whiteouts={} undeletes={}",
            u8::from(self.is_quota_enabled(USRQUOTA)),
            u8::from(self.is_quota_enabled(GRPQUOTA)),
            self.active_quotas_count(),
            self.quotactl_calls_count(),
            self.quota_denials_count(),
            self.direntries_calls_count(),
            self.whiteout_deletes_count(),
            self.undeletes_count(),
        )
    }

    /// Alias returning the `sysctl kern.vfs_quota_summary` (`[1, 193]`) telemetry summary string.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
