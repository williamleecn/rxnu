#![forbid(unsafe_code)]

//! Stage M66 (`v12.1.0`) — Darwin / POSIX Named Semaphore Engine (`#268 sem_open`, `#269 sem_close`,
//! `#270 sem_unlink`, `#271 sem_wait`, `#272 sem_trywait`, `#273 sem_post`, `#420 sem_wait_nocancel`,
//! `xnu/bsd/kern/posix_sem.c`) & Persistent `shm_open` (`#266/#267`) Telemetry.
//!
//! Capabilities:
//! - Exact XNU `PSEMNAMLEN = 31` (`ENAMETOOLONG = 63`), `SEM_VALUE_MAX = 32767` (`EINVAL` on create,
//!   `EOVERFLOW = 84` on post overflow), `O_CREAT` (`0x0200`) / `O_EXCL` (`0x0800`) semantics.
//! - `DTYPE_PSXSEM` per-process handle descriptors inherited across `fork()` and automatically closed
//!   on `execve()` / process exit (`FD_CLOEXEC` semantics), while named objects persist in the global
//!   namespace until `sem_unlink` and unlinked objects defer reclamation until the last handle closes.
//! - Multi-core blocking `sem_wait` (`#271`/`#420`) with descending effective-priority `sem_post` (`#273`)
//!   wakeup (Turnstile/QoS priority ordering + Clutch interactive wakeup boost).

#[path = "posix_sem_p64.rs"]
mod posix_sem_p64;
pub use self::posix_sem_p64::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::posix_sem_consts::*;
use crate::vfs::consts::{O_CREAT, O_EXCL};

static NEXT_PSEM_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
pub fn posix_sem_name_shard_index(sem_name: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in sem_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (POSIX_SEM_SHARDS - 1)
}

#[inline]
pub fn posix_sem_pid_shard_index(pid: u32) -> usize {
    let mut h = pid as u64;
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (POSIX_SEM_SHARDS - 1)
}

#[repr(align(64))]
struct AlignedNamedSemShard(IrqRwLock<BTreeMap<String, Arc<PosixSemObject>>>);

impl AlignedNamedSemShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct AlignedProcSemShard(IrqRwLock<BTreeMap<u32, ProcSemTable>>);

impl AlignedProcSemShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// Returns the alignment (in bytes) of a single named semaphore shard (guaranteed `>= 64`).
pub const fn posix_sem_named_shard_align() -> usize {
    core::mem::align_of::<AlignedNamedSemShard>()
}

/// Returns the alignment (in bytes) of a single process semaphore table shard (guaranteed `>= 64`).
pub const fn posix_sem_proc_shard_align() -> usize {
    core::mem::align_of::<AlignedProcSemShard>()
}

macro_rules! sem_shard_array_16 {
    ($ty:ident) => {
        [
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
            $ty::new(), $ty::new(), $ty::new(), $ty::new(),
        ]
    };
}

pub struct PosixSemObject {
    kuid: u64,
    name: String,
    mode: u16,
    creator_pid: u32,
    count: AtomicI32,
    open_handles: AtomicU32,
    unlinked: AtomicBool,
}

impl PosixSemObject {
    fn new(name: String, mode: u16, creator_pid: u32, init_val: i32) -> Arc<Self> {
        let seq = NEXT_PSEM_SEQ.fetch_add(1, Ordering::Relaxed);
        Arc::new(Self {
            kuid: PSEM_KUID_TAG | seq,
            name,
            mode: mode & 0o777,
            creator_pid,
            count: AtomicI32::new(init_val),
            open_handles: AtomicU32::new(1),
            unlinked: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn kuid(&self) -> u64 {
        self.kuid
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn mode(&self) -> u16 {
        self.mode
    }

    #[inline]
    pub fn creator_pid(&self) -> u32 {
        self.creator_pid
    }

    #[inline]
    pub fn current_value(&self) -> i32 {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn open_handle_count(&self) -> u32 {
        self.open_handles.load(Ordering::Acquire)
    }

    /// Atomically decrements `count` iff `count > 0`.
    pub fn try_acquire(&self) -> bool {
        let mut cur = self.count.load(Ordering::Acquire);
        while cur > 0 {
            match self.count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    /// Atomically increments `count` up to `SEM_VALUE_MAX`, returning `Err(Errno::Eoverflow)` if at max.
    pub fn try_increment(&self) -> BsdResult<i32> {
        let mut cur = self.count.load(Ordering::Acquire);
        loop {
            if cur >= SEM_VALUE_MAX {
                return Err(Errno::Eoverflow);
            }
            match self.count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(cur + 1),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Default)]
struct ProcSemTable {
    next_handle: i32,
    handles: BTreeMap<i32, Arc<PosixSemObject>>,
}

impl ProcSemTable {
    fn alloc_handle(&mut self, sem: Arc<PosixSemObject>) -> i32 {
        if self.next_handle < PSEM_HANDLE_BASE {
            self.next_handle = PSEM_HANDLE_BASE;
        }
        let h = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.handles.insert(h, sem);
        h
    }
}

pub struct PosixSemSubsystem {
    named: [AlignedNamedSemShard; POSIX_SEM_SHARDS],
    proc_tables: [AlignedProcSemShard; POSIX_SEM_SHARDS],
    active_named: AtomicUsize,
    sem_opens: AtomicU64,
    sem_closes: AtomicU64,
    sem_unlinks: AtomicU64,
    sem_waits: AtomicU64,
    sem_trywaits: AtomicU64,
    sem_trywait_eagains: AtomicU64,
    sem_posts: AtomicU64,
    sem_prio_wakes: AtomicU64,
    sem_reclaimed: AtomicU64,
    shm_opens: AtomicU64,
    shm_unlinks: AtomicU64,
}

impl Default for PosixSemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalize_posix_sem_name(raw: &str) -> BsdResult<String> {
    if raw.is_empty() {
        return Err(Errno::Einval);
    }
    let body = if let Some(rest) = raw.strip_prefix('/') {
        if rest.is_empty() || rest.contains('/') {
            return Err(Errno::Einval);
        }
        rest
    } else {
        if raw.contains('/') {
            return Err(Errno::Einval);
        }
        raw
    };
    if raw.len() > PSEMNAMLEN && body.len() > PSEMNAMLEN {
        return Err(Errno::Enametoolong);
    }
    if body.len() > PSEMNAMLEN {
        return Err(Errno::Enametoolong);
    }
    Ok(String::from(body))
}

impl PosixSemSubsystem {
    pub fn new() -> Self {
        Self {
            named: sem_shard_array_16!(AlignedNamedSemShard),
            proc_tables: sem_shard_array_16!(AlignedProcSemShard),
            active_named: AtomicUsize::new(0),
            sem_opens: AtomicU64::new(0),
            sem_closes: AtomicU64::new(0),
            sem_unlinks: AtomicU64::new(0),
            sem_waits: AtomicU64::new(0),
            sem_trywaits: AtomicU64::new(0),
            sem_trywait_eagains: AtomicU64::new(0),
            sem_posts: AtomicU64::new(0),
            sem_prio_wakes: AtomicU64::new(0),
            sem_reclaimed: AtomicU64::new(0),
            shm_opens: AtomicU64::new(0),
            shm_unlinks: AtomicU64::new(0),
        }
    }

    #[inline]
    fn named_shard(&self, key: &str) -> &IrqRwLock<BTreeMap<String, Arc<PosixSemObject>>> {
        &self.named[posix_sem_name_shard_index(key)].0
    }

    #[inline]
    fn proc_shard(&self, pid: u32) -> &IrqRwLock<BTreeMap<u32, ProcSemTable>> {
        &self.proc_tables[posix_sem_pid_shard_index(pid)].0
    }

    pub fn named_shard_counts(&self) -> [usize; POSIX_SEM_SHARDS] {
        let mut out = [0usize; POSIX_SEM_SHARDS];
        for (i, s) in self.named.iter().enumerate() {
            out[i] = s.0.read().len();
        }
        out
    }

    pub fn proc_shard_counts(&self) -> [usize; POSIX_SEM_SHARDS] {
        let mut out = [0usize; POSIX_SEM_SHARDS];
        for (i, s) in self.proc_tables.iter().enumerate() {
            out[i] = s.0.read().len();
        }
        out
    }

    pub fn active_named_count(&self) -> usize {
        self.active_named.load(Ordering::Acquire)
    }

    fn reserve_named_slot(&self) -> BsdResult<()> {
        let mut cur = self.active_named.load(Ordering::Acquire);
        loop {
            if cur >= MAX_POSIX_SEMAPHORES {
                return Err(Errno::Enospc);
            }
            match self.active_named.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn note_shm_open(&self) {
        self.shm_opens.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_shm_unlink(&self) {
        self.shm_unlinks.fetch_add(1, Ordering::Relaxed);
    }

    /// `#268 sem_open(name, oflag, mode, value)`
    pub fn sem_open(
        &self,
        pid: u32,
        raw_name: &str,
        oflags: i32,
        mode: u16,
        init_val: i32,
    ) -> BsdResult<i32> {
        let key = normalize_posix_sem_name(raw_name)?;
        let want_creat = (oflags & O_CREAT) != 0;
        let want_excl = (oflags & O_EXCL) != 0;
        if want_creat && !(0..=SEM_VALUE_MAX).contains(&init_val) {
            return Err(Errno::Einval);
        }

        let sem = {
            let mut g = self.named_shard(&key).write();
            if let Some(existing) = g.get(&key).cloned() {
                if want_creat && want_excl {
                    return Err(Errno::Eexist);
                }
                existing.open_handles.fetch_add(1, Ordering::AcqRel);
                existing
            } else {
                if !want_creat {
                    return Err(Errno::Enoent);
                }
                self.reserve_named_slot()?;
                let created = PosixSemObject::new(key.clone(), mode, pid, init_val);
                g.insert(key, Arc::clone(&created));
                created
            }
        };

        self.sem_opens.fetch_add(1, Ordering::Relaxed);
        let mut pt = self.proc_shard(pid).write();
        let h = pt.entry(pid).or_default().alloc_handle(sem);
        Ok(h)
    }

    pub fn lookup_handle(&self, pid: u32, handle: i32) -> BsdResult<Arc<PosixSemObject>> {
        if handle < PSEM_HANDLE_BASE {
            return Err(Errno::Ebadf);
        }
        self.proc_shard(pid)
            .read()
            .get(&pid)
            .and_then(|t| t.handles.get(&handle).cloned())
            .ok_or(Errno::Ebadf)
    }

    fn drop_one_handle_ref(&self, sem: &PosixSemObject) {
        let prev = sem.open_handles.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && sem.unlinked.load(Ordering::Acquire) {
            self.sem_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `#269 sem_close(sem_t *sem)`
    pub fn sem_close(&self, pid: u32, handle: i32) -> BsdResult<()> {
        if handle < PSEM_HANDLE_BASE {
            return Err(Errno::Ebadf);
        }
        let removed = {
            let mut pt = self.proc_shard(pid).write();
            pt.get_mut(&pid).and_then(|t| t.handles.remove(&handle))
        };
        let Some(sem) = removed else {
            return Err(Errno::Ebadf);
        };
        self.sem_closes.fetch_add(1, Ordering::Relaxed);
        self.drop_one_handle_ref(&sem);
        Ok(())
    }

    /// `#270 sem_unlink(const char *name)`
    pub fn sem_unlink(&self, raw_name: &str) -> BsdResult<()> {
        let key = normalize_posix_sem_name(raw_name)?;
        let Some(removed) = self.named_shard(&key).write().remove(&key) else {
            return Err(Errno::Enoent);
        };
        self.active_named.fetch_sub(1, Ordering::AcqRel);
        self.sem_unlinks.fetch_add(1, Ordering::Relaxed);
        removed.unlinked.store(true, Ordering::Release);
        if removed.open_handles.load(Ordering::Acquire) == 0 {
            self.sem_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// `#272 sem_trywait(sem_t *sem)` — shared `.read()` lookup + lock-free atomic CAS acquire.
    pub fn sem_trywait(&self, pid: u32, handle: i32) -> BsdResult<()> {
        let sem = self.lookup_handle(pid, handle)?;
        self.sem_trywaits.fetch_add(1, Ordering::Relaxed);
        if sem.try_acquire() {
            Ok(())
        } else {
            self.sem_trywait_eagains.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eagain)
        }
    }

    pub fn note_sem_wait(&self) {
        self.sem_waits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_sem_post(&self, woke_waiter: bool) {
        self.sem_posts.fetch_add(1, Ordering::Relaxed);
        if woke_waiter {
            self.sem_prio_wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Clones open `sem_t *` handles across `fork()` per POSIX.1 (`sem_open` descriptors survive `fork`).
    pub fn clone_handles_for_fork(&self, parent_pid: u32, child_pid: u32) {
        if parent_pid == child_pid {
            return;
        }
        let cloned_opt = self.proc_shard(parent_pid).read().get(&parent_pid).map(|src| {
            for sem in src.handles.values() {
                sem.open_handles.fetch_add(1, Ordering::AcqRel);
            }
            ProcSemTable {
                next_handle: src.next_handle,
                handles: src.handles.clone(),
            }
        });
        if let Some(tbl) = cloned_opt {
            self.proc_shard(child_pid).write().insert(child_pid, tbl);
        }
    }

    /// Closes all open `sem_t *` handles of `pid` on `execve()` or process termination (`FD_CLOEXEC`).
    pub fn close_all_for_pid(&self, pid: u32) {
        if !self.proc_shard(pid).read().contains_key(&pid) {
            return;
        }
        let removed_opt = self.proc_shard(pid).write().remove(&pid);
        if let Some(tbl) = removed_opt {
            for (_, sem) in tbl.handles {
                self.drop_one_handle_ref(&sem);
            }
        }
    }

    /// Formats `sysctl kern.posix_sem_shm_summary` (`[1, 147]`).
    pub fn telemetry_summary(&self, active_shm_count: usize) -> String {
        let active_sems = self.active_named.load(Ordering::Acquire);
        format!(
            "active_sems={} sem_opens={} sem_closes={} sem_unlinks={} sem_waits={} sem_trywaits={} sem_eagains={} sem_posts={} sem_prio_wakes={} sem_reclaimed={} active_shms={} shm_opens={} shm_unlinks={}",
            active_sems,
            self.sem_opens.load(Ordering::Relaxed),
            self.sem_closes.load(Ordering::Relaxed),
            self.sem_unlinks.load(Ordering::Relaxed),
            self.sem_waits.load(Ordering::Relaxed),
            self.sem_trywaits.load(Ordering::Relaxed),
            self.sem_trywait_eagains.load(Ordering::Relaxed),
            self.sem_posts.load(Ordering::Relaxed),
            self.sem_prio_wakes.load(Ordering::Relaxed),
            self.sem_reclaimed.load(Ordering::Relaxed),
            active_shm_count,
            self.shm_opens.load(Ordering::Relaxed),
            self.shm_unlinks.load(Ordering::Relaxed),
        )
    }
}
