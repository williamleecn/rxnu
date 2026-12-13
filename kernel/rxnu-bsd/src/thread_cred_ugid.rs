#![forbid(unsafe_code)]

//! Stage M117 (`v22.2.0`) — Darwin Per-Thread Kauth Identity Override (`#285 settid`,
//! `#286 gettid`, `#311 settid_with_pid`, `#287..#290 setsgroups/getsgroups/setwgroups/getwgroups`),
//! `#327 issetugid` `P_SUGID` Taint State Machine, & `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`).

pub use crate::thread_cred_ugid_consts::*;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallFrame};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Kernel-wide Stage M117 (`v22.2.0`) Darwin Per-Thread Kauth Identity Override
/// (`UT_SETUID` `#285 settid`, `#286 gettid`, `#311 settid_with_pid`), Per-Thread
/// Supplementary & Workgroup 128-bit GUID Vector Store (`#287..#290`), and Per-Process
/// `P_SUGID` Credential Taint State Machine (`#327 issetugid`).
pub struct ThreadCredUgidSubsystem {
    /// Active per-`(pid, tid)` Kauth thread identity overrides (`UT_SETUID`).
    overrides: IrqRwLock<BTreeMap<(u32, u64), ThreadIdentityOverride>>,
    /// Per-`(pid, tid, is_workgroup)` 16-byte-aligned GUID vectors (`false` = sgroups, `true` = wgroups).
    guid_groups: IrqRwLock<BTreeMap<(u32, u64, bool), Vec<u8>>>,
    /// Set of PIDs carrying the `P_SUGID` credential taint bit (`#327 issetugid == 1`).
    tainted_pids: IrqRwLock<BTreeSet<u32>>,
    active_overrides: AtomicUsize,
    tainted_count: AtomicUsize,
    settid_calls: AtomicU64,
    gettid_calls: AtomicU64,
    group_ops: AtomicU64,
    issetugid_calls: AtomicU64,
}

impl Default for ThreadCredUgidSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadCredUgidSubsystem {
    /// Constructs an empty `ThreadCredUgidSubsystem` with zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            overrides: IrqRwLock::new(BTreeMap::new()),
            guid_groups: IrqRwLock::new(BTreeMap::new()),
            tainted_pids: IrqRwLock::new(BTreeSet::new()),
            active_overrides: AtomicUsize::new(0),
            tainted_count: AtomicUsize::new(0),
            settid_calls: AtomicU64::new(0),
            gettid_calls: AtomicU64::new(0),
            group_ops: AtomicU64::new(0),
            issetugid_calls: AtomicU64::new(0),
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
        proc.main_tid()
    }

    /// Evaluates Darwin `#285 settid(uid_t uid, gid_t gid)` per-`(pid, tid)` override semantics
    /// matching XNU `bsd/kern/kern_prot.c` (`UT_SETUID` no-nesting & `KAUTH_UID_NONE` revert).
    pub fn settid_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        tid: u64,
        uid: u32,
        gid: u32,
    ) -> BsdResult<()> {
        if uid == KAUTH_UID_NONE && gid == KAUTH_GID_NONE {
            {
                let mut map = self.overrides.write();
                if map.remove(&(pid, tid)).is_none() {
                    return Err(Errno::Eperm);
                }
                self.active_overrides.store(map.len(), Ordering::Release);
            }
            self.settid_calls.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }

        {
            let mut map = self.overrides.write();
            if map.contains_key(&(pid, tid)) {
                return Err(Errno::Eperm);
            }
            if (uid == KAUTH_UID_NONE) ^ (gid == KAUTH_GID_NONE) {
                return Err(Errno::Einval);
            }
            map.insert(
                (pid, tid),
                ThreadIdentityOverride {
                    uid,
                    gid,
                    assumed_pid: None,
                },
            );
            self.active_overrides.store(map.len(), Ordering::Release);
        }

        self.settid_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Evaluates Darwin `#286 gettid` for `(pid, tid)`, incrementing `gettid_calls` and returning
    /// `Ok((uid, gid))` when an override is active or `Err(Errno::Esrch)` when none is installed.
    pub fn gettid_raw(&self, pid: u32, tid: u64) -> BsdResult<(u32, u32)> {
        self.gettid_calls.fetch_add(1, Ordering::Relaxed);
        let map = self.overrides.read();
        let ov = map.get(&(pid, tid)).ok_or(Errno::Esrch)?;
        Ok((ov.uid, ov.gid))
    }

    /// Read-only inspection of the full `ThreadIdentityOverride` for `(pid, tid)` without
    /// mutating syscall telemetry counters.
    #[inline]
    pub fn get_override(&self, pid: u32, tid: u64) -> Option<ThreadIdentityOverride> {
        self.overrides.read().get(&(pid, tid)).copied()
    }

    /// Evaluates Darwin `#311 settid_with_pid(pid_t pid, int assume)` for `(pid, tid)`.
    pub fn settid_with_pid_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        tid: u64,
        target_pid: u32,
        target_creds: Option<(u32, u32)>,
        assume: i32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }

        if assume == 0 {
            {
                let mut map = self.overrides.write();
                if map.remove(&(pid, tid)).is_none() {
                    return Err(Errno::Eperm);
                }
                self.active_overrides.store(map.len(), Ordering::Release);
            }
            self.settid_calls.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        if target_pid == 0 {
            return Err(Errno::Einval);
        }

        {
            let mut map = self.overrides.write();
            if map.contains_key(&(pid, tid)) {
                return Err(Errno::Eperm);
            }
            let (uid, gid) = target_creds.ok_or(Errno::Esrch)?;
            map.insert(
                (pid, tid),
                ThreadIdentityOverride {
                    uid,
                    gid,
                    assumed_pid: Some(target_pid),
                },
            );
            self.active_overrides.store(map.len(), Ordering::Release);
        }

        self.settid_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Stores a 16-byte-aligned GUID vector (`<= 256` bytes) for `#287 setsgroups` (`is_workgroup = false`)
    /// or `#289 setwgroups` (`is_workgroup = true`).
    pub fn set_guid_groups_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        tid: u64,
        is_workgroup: bool,
        raw_bytes: &[u8],
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if raw_bytes.len() > MAX_GUID_GROUPS_BUF_BYTES || raw_bytes.len() % GUID_WIRE_BYTES != 0 {
            return Err(Errno::Einval);
        }
        {
            let mut groups = self.guid_groups.write();
            if raw_bytes.is_empty() {
                groups.remove(&(pid, tid, is_workgroup));
            } else {
                groups.insert((pid, tid, is_workgroup), raw_bytes.to_vec());
            }
        }
        self.group_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Reads the stored GUID vector for `#288 getsgroups` (`is_workgroup = false`)
    /// or `#290 getwgroups` (`is_workgroup = true`), incrementing `group_ops`.
    pub fn get_guid_groups_raw(&self, pid: u32, tid: u64, is_workgroup: bool) -> Vec<u8> {
        self.group_ops.fetch_add(1, Ordering::Relaxed);
        self.guid_groups
            .read()
            .get(&(pid, tid, is_workgroup))
            .cloned()
            .unwrap_or_default()
    }

    /// Marks `pid` with the `P_SUGID` credential taint bit (`#327 issetugid() -> 1`).
    pub fn mark_issetugid_tainted(&self, pid: u32) {
        let mut set = self.tainted_pids.write();
        set.insert(pid);
        self.tainted_count.store(set.len(), Ordering::Release);
    }

    /// Clears `pid`'s `P_SUGID` taint across a non-setugid `execve` boundary.
    pub fn clear_issetugid_on_exec(&self, pid: u32) {
        let mut set = self.tainted_pids.write();
        set.remove(&pid);
        self.tainted_count.store(set.len(), Ordering::Release);
    }

    /// Propagates `P_SUGID` taint from `parent_pid` to `child_pid` across `fork`.
    pub fn inherit_issetugid_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.tainted_pids.read().contains(&parent_pid) {
            self.mark_issetugid_tainted(child_pid);
        }
    }

    /// Non-counting check whether `pid` currently carries `P_SUGID` taint.
    #[inline]
    pub fn is_pid_tainted(&self, pid: u32) -> bool {
        self.tainted_pids.read().contains(&pid)
    }

    /// Evaluates Darwin `#327 issetugid()` for `pid`, incrementing `issetugid_calls`
    /// and returning `1` if tainted or `0` otherwise.
    pub fn issetugid_raw(&self, pid: u32) -> i32 {
        self.issetugid_calls.fetch_add(1, Ordering::Relaxed);
        if self.tainted_pids.read().contains(&pid) {
            1
        } else {
            0
        }
    }

    /// Reclaims per-thread identity override and GUID groups when `(pid, tid)` terminates.
    pub fn on_thread_exit(&self, pid: u32, tid: u64) {
        {
            let mut map = self.overrides.write();
            if map.remove(&(pid, tid)).is_some() {
                self.active_overrides.store(map.len(), Ordering::Release);
            }
        }
        {
            let mut groups = self.guid_groups.write();
            groups.remove(&(pid, tid, false));
            groups.remove(&(pid, tid, true));
        }
    }

    /// Reclaims all per-thread identity overrides, GUID group vectors, and `P_SUGID` taint state
    /// owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        {
            let mut map = self.overrides.write();
            map.retain(|&(p, _), _| p != pid);
            self.active_overrides.store(map.len(), Ordering::Release);
        }
        {
            let mut groups = self.guid_groups.write();
            groups.retain(|&(p, _, _), _| p != pid);
        }
        {
            let mut set = self.tainted_pids.write();
            if set.remove(&pid) {
                self.tainted_count.store(set.len(), Ordering::Release);
            }
        }
    }

    #[inline]
    pub fn active_overrides_count(&self) -> usize {
        self.active_overrides.load(Ordering::Acquire)
    }

    #[inline]
    pub fn tainted_pids_count(&self) -> usize {
        self.tainted_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn settid_calls_count(&self) -> u64 {
        self.settid_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn gettid_calls_count(&self) -> u64 {
        self.gettid_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn group_ops_count(&self) -> u64 {
        self.group_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn issetugid_calls_count(&self) -> u64 {
        self.issetugid_calls.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#285 settid(uid_t uid, gid_t gid)`.
    pub fn handle_sys_settid(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let uid = frame.arg0_rdi as u32;
        let gid = frame.arg1_rsi as u32;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);
        self.settid_raw(caller_euid, proc.pid, tid, uid, gid)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#286 gettid(uid_t *uidp, gid_t *gidp)`.
    ///
    /// When an active per-thread override exists, writes `(uid, gid)` to `(arg0_rdi, arg1_rsi)`
    /// and returns `Ok(0)`. When no override exists and `is_native` is `true`, writes
    /// `(proc.euid, proc.egid)` and returns `Ok(0)` for native boot compatibility; otherwise
    /// returns `Err(Errno::Esrch)`.
    pub fn handle_sys_gettid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> BsdResult<i64> {
        let uidp_va = frame.arg0_rdi;
        let gidp_va = frame.arg1_rsi;
        let tid = Self::resolve_active_tid(proc);

        let (uid, gid) = match self.gettid_raw(proc.pid, tid) {
            Ok(pair) => {
                if !is_native && (uidp_va == 0 || gidp_va == 0) {
                    return Err(Errno::Efault);
                }
                pair
            }
            Err(Errno::Esrch) if is_native => (
                proc.euid.load(Ordering::Acquire),
                proc.egid.load(Ordering::Acquire),
            ),
            Err(e) => return Err(e),
        };

        if uidp_va != 0 || gidp_va != 0 {
            let mut vm = proc.task.vm.lock();
            if uidp_va != 0 {
                vm.write_user_bytes(uidp_va, &uid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            if gidp_va != 0 {
                vm.write_user_bytes(gidp_va, &gid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#311 settid_with_pid(pid_t pid, int assume)`.
    pub fn handle_sys_settid_with_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let raw_pid = frame.arg0_rdi as i32;
        let assume = frame.arg1_rsi as i32;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);

        if assume == 0 {
            self.settid_with_pid_raw(caller_euid, proc.pid, tid, 0, None, 0)?;
            return Ok(0);
        }

        if raw_pid < 0 {
            if caller_euid != 0 {
                return Err(Errno::Eperm);
            }
            return Err(Errno::Einval);
        }

        let target_pid = raw_pid as u32;
        let target_creds = if target_pid == 0 {
            None
        } else if target_pid == proc.pid {
            Some((
                proc.euid.load(Ordering::Acquire),
                proc.egid.load(Ordering::Acquire),
            ))
        } else {
            let reg = proc.vfs.proc_signals.lock();
            if let Some(meta) = reg.get(&target_pid) {
                if meta.sigs.strong_count() > 0 {
                    Some((
                        meta.uid.load(Ordering::Acquire),
                        meta.gid.load(Ordering::Acquire),
                    ))
                } else {
                    None
                }
            } else if target_pid == 1 {
                Some((0, 0))
            } else {
                None
            }
        };

        self.settid_with_pid_raw(caller_euid, proc.pid, tid, target_pid, target_creds, assume)?;
        Ok(0)
    }

    fn handle_set_guid_groups_common(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_workgroup: bool,
    ) -> BsdResult<i64> {
        let setlen_i32 = frame.arg0_rdi as i32;
        let guidset_va = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        let tid = Self::resolve_active_tid(proc);

        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if setlen_i32 < 0 {
            return Err(Errno::Einval);
        }
        let setlen = setlen_i32 as usize;
        if setlen > MAX_GUID_GROUPS_BUF_BYTES || setlen % GUID_WIRE_BYTES != 0 {
            return Err(Errno::Einval);
        }

        let raw = if setlen == 0 {
            Vec::new()
        } else {
            if guidset_va == 0 {
                return Err(Errno::Efault);
            }
            proc.task
                .vm
                .lock()
                .read_user_bytes(guidset_va, setlen)
                .map_err(Errno::from_kern_return)?
        };

        self.set_guid_groups_raw(caller_euid, proc.pid, tid, is_workgroup, &raw)?;
        Ok(0)
    }

    fn handle_get_guid_groups_common(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_workgroup: bool,
    ) -> BsdResult<i64> {
        let setlen_va = frame.arg0_rdi;
        let guidset_va = frame.arg1_rsi;
        if setlen_va == 0 {
            return Err(Errno::Efault);
        }

        let _ = proc
            .task
            .vm
            .lock()
            .read_user_bytes(setlen_va, 4)
            .map_err(Errno::from_kern_return)?;

        let tid = Self::resolve_active_tid(proc);
        let stored = self.get_guid_groups_raw(proc.pid, tid, is_workgroup);
        let out_len_u32 = stored.len() as u32;

        let mut vm = proc.task.vm.lock();
        if !stored.is_empty() && guidset_va != 0 {
            vm.write_user_bytes(guidset_va, &stored)
                .map_err(Errno::from_kern_return)?;
        }
        vm.write_user_bytes(setlen_va, &out_len_u32.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#287 setsgroups(int setlen, user_addr_t guidset)`.
    pub fn handle_sys_setsgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_set_guid_groups_common(proc, frame, false)
    }

    /// Handles Darwin BSD syscall `#288 getsgroups(user_addr_t setlen, user_addr_t guidset)`.
    pub fn handle_sys_getsgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_get_guid_groups_common(proc, frame, false)
    }

    /// Handles Darwin BSD syscall `#289 setwgroups(int setlen, user_addr_t guidset)`.
    pub fn handle_sys_setwgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_set_guid_groups_common(proc, frame, true)
    }

    /// Handles Darwin BSD syscall `#290 getwgroups(user_addr_t setlen, user_addr_t guidset)`.
    pub fn handle_sys_getwgroups(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_get_guid_groups_common(proc, frame, true)
    }

    /// Handles Darwin BSD syscall `#327 issetugid(void)`.
    pub fn handle_sys_issetugid(
        &self,
        proc: &BsdProcess,
        _frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        Ok(self.issetugid_raw(proc.pid) as i64)
    }

    /// Formats `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_overrides={} tainted_pids={} settid_calls={} gettid_calls={} group_ops={} issetugid_calls={}",
            self.active_overrides_count(),
            self.tainted_pids_count(),
            self.settid_calls_count(),
            self.gettid_calls_count(),
            self.group_ops_count(),
            self.issetugid_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
