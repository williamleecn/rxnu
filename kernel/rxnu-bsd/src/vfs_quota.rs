#![forbid(unsafe_code)]

//! Stage M112 (`v21.2.0`) — Generic `RamFs` VFS UID/GID Quota Governance (`#165 quotactl`:
//! `QCMD` / `DqBlk64Wire`), Directory Iteration (`#196 getdirentries` / `#222 getdirentriesattr`),
//! Bounded FIFO/LRU Whiteout File Deletion & Recovery (`#226 delete` / `#205 undelete`), and
//! `sysctl kern.vfs_quota_summary` (`[1, 193]`) Subsystem.

pub use crate::vfs_quota_consts::*;

#[path = "vfs_quota_p62.rs"]
mod vfs_quota_p62;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::vfs::{normalize_vfs_path, RamFs, VfsEntry};

/// Stashed regular-file snapshot inside the bounded 32-entry whiteout recovery table.
#[derive(Clone)]
struct WhiteoutStashEntry {
    path: String,
    mode: u16,
    bytes: Vec<u8>,
}

struct SyncedQuotaMap {
    inner: IrqRwLock<BTreeMap<(i32, u32), DqBlk64Wire>>,
    active_entries: AtomicUsize,
}

struct SyncedQuotaWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<(i32, u32), DqBlk64Wire>>>,
    active_entries: &'a AtomicUsize,
}

impl Deref for SyncedQuotaWriteGuard<'_> {
    type Target = BTreeMap<(i32, u32), DqBlk64Wire>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl DerefMut for SyncedQuotaWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedQuotaWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.active_entries.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

impl SyncedQuotaMap {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
            active_entries: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn len_fast(&self) -> usize {
        self.active_entries.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<(i32, u32), DqBlk64Wire>> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> SyncedQuotaWriteGuard<'_> {
        SyncedQuotaWriteGuard {
            guard: Some(self.inner.write()),
            active_entries: &self.active_entries,
        }
    }
}

struct SyncedWhiteoutVec {
    inner: IrqRwLock<Vec<WhiteoutStashEntry>>,
    active_whiteouts: AtomicUsize,
}

struct SyncedWhiteoutWriteGuard<'a> {
    guard: Option<IrqRwWriteGuard<'a, Vec<WhiteoutStashEntry>>>,
    active_whiteouts: &'a AtomicUsize,
}

impl Deref for SyncedWhiteoutWriteGuard<'_> {
    type Target = Vec<WhiteoutStashEntry>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl DerefMut for SyncedWhiteoutWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl Drop for SyncedWhiteoutWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.active_whiteouts.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

impl SyncedWhiteoutVec {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            active_whiteouts: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn len_fast(&self) -> usize {
        self.active_whiteouts.load(Ordering::Acquire)
    }

    #[inline]
    fn write(&self) -> SyncedWhiteoutWriteGuard<'_> {
        SyncedWhiteoutWriteGuard {
            guard: Some(self.inner.write()),
            active_whiteouts: &self.active_whiteouts,
        }
    }
}

#[inline]
const fn is_valid_quota_type(qtype: i32) -> bool {
    qtype == USRQUOTA || qtype == GRPQUOTA
}

/// Kernel-wide Stage M112 Generic `RamFs` VFS UID/GID Quota Governance (`#165 quotactl`),
/// `#196 getdirentries` / `#222 getdirentriesattr`, `#226 delete` / `#205 undelete` Whiteout
/// Recovery, & `sysctl kern.vfs_quota_summary` (`[1, 193]`) Subsystem.
pub struct VfsQuotaSubsystem {
    quotas_enabled_mask: AtomicU32,
    quotas: SyncedQuotaMap,
    whiteouts: SyncedWhiteoutVec,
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
            quotas_enabled_mask: AtomicU32::new(0),
            quotas: SyncedQuotaMap::new(),
            whiteouts: SyncedWhiteoutVec::new(),
            quotactl_calls: AtomicU64::new(0),
            quota_denials: AtomicU64::new(0),
            direntries_calls: AtomicU64::new(0),
            whiteout_deletes: AtomicU64::new(0),
            undeletes: AtomicU64::new(0),
        }
    }

    /// Returns the bitmask of enabled quota types (bit 0 = `USRQUOTA`, bit 1 = `GRPQUOTA`).
    #[inline]
    pub fn quotas_enabled_mask(&self) -> u32 {
        self.quotas_enabled_mask.load(Ordering::Acquire)
    }

    /// Enables quota enforcement for `qtype` (`USRQUOTA = 0` or `GRPQUOTA = 1`).
    pub fn quota_on_raw(&self, caller_euid: u32, qtype: i32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_quota_type(qtype) {
            return Err(Errno::Einval);
        }
        self.quotas_enabled_mask.fetch_or(1u32 << qtype, Ordering::Release);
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
        self.quotas_enabled_mask.fetch_and(!(1u32 << qtype), Ordering::Release);
        self.quotactl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns `true` when quota enforcement is currently active for `qtype`.
    #[inline]
    pub fn is_quota_enabled(&self, qtype: i32) -> bool {
        match qtype {
            USRQUOTA | GRPQUOTA => (self.quotas_enabled_mask.load(Ordering::Acquire) & (1u32 << qtype)) != 0,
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
        if self.quotas.len_fast() == 0 {
            return Err(Errno::Esrch);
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
        if !self.is_quota_enabled(qtype) || self.quotas.len_fast() == 0 {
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
            VfsEntry::RegularFile { buf, mode, .. } => (mode, buf.read().clone()),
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
        if self.whiteouts.len_fast() == 0 {
            return Err(Errno::Enoent);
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
        self.quotas.len_fast()
    }

    #[inline]
    pub fn active_whiteouts_count(&self) -> usize {
        self.whiteouts.len_fast()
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
}
