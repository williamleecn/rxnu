#![forbid(unsafe_code)]

//! Stage M117 (`v22.2.0`) — Darwin Per-Thread Kauth Identity Override (`#285 settid`,
//! `#286 gettid`, `#311 settid_with_pid`, `#287..#290 setsgroups/getsgroups/setwgroups/getwgroups`),
//! `#327 issetugid` `P_SUGID` Taint State Machine, & `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`).

pub use crate::thread_cred_ugid_consts::*;

#[path = "thread_cred_ugid_p62.rs"]
mod thread_cred_ugid_p62;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Kernel-wide Stage M117 (`v22.2.0`) Darwin Per-Thread Kauth Identity Override
/// (`UT_SETUID` `#285 settid`, `#286 gettid`, `#311 settid_with_pid`), Per-Thread
/// Supplementary & Workgroup 128-bit GUID Vector Store (`#287..#290`), and Per-Process
/// `P_SUGID` Credential Taint State Machine (`#327 issetugid`).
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

fn overrides_len(m: &BTreeMap<(u32, u64), ThreadIdentityOverride>) -> usize { m.len() }
fn guid_groups_len(m: &BTreeMap<(u32, u64, bool), Vec<u8>>) -> usize { m.len() }
fn tainted_pids_len(s: &BTreeSet<u32>) -> usize { s.len() }

pub struct ThreadCredUgidSubsystem {
    /// Active per-`(pid, tid)` Kauth thread identity overrides (`UT_SETUID`).
    overrides: CountedRwLock<BTreeMap<(u32, u64), ThreadIdentityOverride>>,
    /// Per-`(pid, tid, is_workgroup)` 16-byte-aligned GUID vectors (`false` = sgroups, `true` = wgroups).
    guid_groups: CountedRwLock<BTreeMap<(u32, u64, bool), Vec<u8>>>,
    /// Set of PIDs carrying the `P_SUGID` credential taint bit (`#327 issetugid == 1`).
    tainted_pids: CountedRwLock<BTreeSet<u32>>,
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
            overrides: CountedRwLock::new(BTreeMap::new(), overrides_len),
            guid_groups: CountedRwLock::new(BTreeMap::new(), guid_groups_len),
            tainted_pids: CountedRwLock::new(BTreeSet::new(), tainted_pids_len),
            settid_calls: AtomicU64::new(0),
            gettid_calls: AtomicU64::new(0),
            group_ops: AtomicU64::new(0),
            issetugid_calls: AtomicU64::new(0),
        }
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
        }

        self.settid_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Evaluates Darwin `#286 gettid` for `(pid, tid)`, incrementing `gettid_calls` and returning
    /// `Ok((uid, gid))` when an override is active or `Err(Errno::Esrch)` when none is installed.
    pub fn gettid_raw(&self, pid: u32, tid: u64) -> BsdResult<(u32, u32)> {
        self.gettid_calls.fetch_add(1, Ordering::Relaxed);
        if self.overrides.active() == 0 {
            return Err(Errno::Esrch);
        }
        let map = self.overrides.read();
        let ov = map.get(&(pid, tid)).ok_or(Errno::Esrch)?;
        Ok((ov.uid, ov.gid))
    }

    /// Read-only inspection of the full `ThreadIdentityOverride` for `(pid, tid)` without
    /// mutating syscall telemetry counters.
    #[inline]
    pub fn get_override(&self, pid: u32, tid: u64) -> Option<ThreadIdentityOverride> {
        if self.overrides.active() == 0 {
            return None;
        }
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
        if self.guid_groups.active() == 0 {
            return Vec::new();
        }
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
    }

    /// Clears `pid`'s `P_SUGID` taint across a non-setugid `execve` boundary.
    pub fn clear_issetugid_on_exec(&self, pid: u32) {
        if self.tainted_pids.active() == 0 {
            return;
        }
        if !self.tainted_pids.read().contains(&pid) {
            return;
        }
        self.tainted_pids.write().remove(&pid);
    }

    /// Propagates `P_SUGID` taint from `parent_pid` to `child_pid` across `fork`.
    pub fn inherit_issetugid_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.tainted_pids.active() == 0 {
            return;
        }
        if self.tainted_pids.read().contains(&parent_pid) {
            self.mark_issetugid_tainted(child_pid);
        }
    }

    /// Non-counting check whether `pid` currently carries `P_SUGID` taint.
    #[inline]
    pub fn is_pid_tainted(&self, pid: u32) -> bool {
        if self.tainted_pids.active() == 0 {
            return false;
        }
        self.tainted_pids.read().contains(&pid)
    }

    /// Evaluates Darwin `#327 issetugid()` for `pid`, incrementing `issetugid_calls`
    /// and returning `1` if tainted or `0` otherwise.
    pub fn issetugid_raw(&self, pid: u32) -> i32 {
        self.issetugid_calls.fetch_add(1, Ordering::Relaxed);
        if self.tainted_pids.active() == 0 {
            return 0;
        }
        if self.tainted_pids.read().contains(&pid) {
            1
        } else {
            0
        }
    }

    /// Reclaims per-thread identity override and GUID groups when `(pid, tid)` terminates.
    pub fn on_thread_exit(&self, pid: u32, tid: u64) {
        if self.overrides.active() > 0 && self.overrides.read().contains_key(&(pid, tid)) {
            self.overrides.write().remove(&(pid, tid));
        }
        if self.guid_groups.active() > 0 {
            let has_any = {
                let g = self.guid_groups.read();
                g.contains_key(&(pid, tid, false)) || g.contains_key(&(pid, tid, true))
            };
            if has_any {
                let mut groups = self.guid_groups.write();
                groups.remove(&(pid, tid, false));
                groups.remove(&(pid, tid, true));
            }
        }
    }

    /// Reclaims all per-thread identity overrides, GUID group vectors, and `P_SUGID` taint state
    /// owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.overrides.active() > 0 {
            let has_any = self
                .overrides
                .read()
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some();
            if has_any {
                self.overrides.write().retain(|&(p, _), _| p != pid);
            }
        }
        if self.guid_groups.active() > 0 {
            let has_any = self
                .guid_groups
                .read()
                .range((pid, 0, false)..=(pid, u64::MAX, true))
                .next()
                .is_some();
            if has_any {
                self.guid_groups.write().retain(|&(p, _, _), _| p != pid);
            }
        }
        if self.tainted_pids.active() > 0 && self.tainted_pids.read().contains(&pid) {
            self.tainted_pids.write().remove(&pid);
        }
    }

    #[inline]
    pub fn active_overrides_count(&self) -> usize {
        self.overrides.active()
    }

    #[inline]
    pub fn tainted_pids_count(&self) -> usize {
        self.tainted_pids.active()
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
}
