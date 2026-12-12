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

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::{current_syscall_user_gs_base, SyscallAction, SyscallFrame};
use rxnu_hal::sync::IrqSpinLock;

use crate::errno::{BsdResult, Errno};
use crate::posix_sem_consts::*;
use crate::sched::qos_clutch::note_thread_interactive_wakeup;
use crate::sched::ulock_turnstile::thread_effective_priority;
use crate::sched::wait_sig::try_block_task_or_restore;
use crate::sched::{SchedProcState, GLOBAL_PREEMPT_SCHED};
use crate::syscall::{SYS_SEM_POST, SYS_SEM_WAIT, SYS_SEM_WAIT_NOCANCEL};
use crate::vfs::consts::{O_CREAT, O_EXCL};

static NEXT_PSEM_SEQ: AtomicU64 = AtomicU64::new(1);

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
    named: IrqSpinLock<BTreeMap<String, Arc<PosixSemObject>>>,
    proc_tables: IrqSpinLock<BTreeMap<u32, ProcSemTable>>,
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
            named: IrqSpinLock::new(BTreeMap::new()),
            proc_tables: IrqSpinLock::new(BTreeMap::new()),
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
            let mut g = self.named.lock();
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
                if g.len() >= MAX_POSIX_SEMAPHORES {
                    return Err(Errno::Enospc);
                }
                let created = PosixSemObject::new(key.clone(), mode, pid, init_val);
                g.insert(key, Arc::clone(&created));
                created
            }
        };

        self.sem_opens.fetch_add(1, Ordering::Relaxed);
        let mut pt = self.proc_tables.lock();
        let h = pt.entry(pid).or_default().alloc_handle(sem);
        Ok(h)
    }

    pub fn lookup_handle(&self, pid: u32, handle: i32) -> BsdResult<Arc<PosixSemObject>> {
        if handle < PSEM_HANDLE_BASE {
            return Err(Errno::Ebadf);
        }
        self.proc_tables
            .lock()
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
            let mut pt = self.proc_tables.lock();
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
        let Some(removed) = self.named.lock().remove(&key) else {
            return Err(Errno::Enoent);
        };
        self.sem_unlinks.fetch_add(1, Ordering::Relaxed);
        removed.unlinked.store(true, Ordering::Release);
        if removed.open_handles.load(Ordering::Acquire) == 0 {
            self.sem_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// `#272 sem_trywait(sem_t *sem)`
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
        let mut pt = self.proc_tables.lock();
        let cloned_opt = pt.get(&parent_pid).map(|src| {
            for sem in src.handles.values() {
                sem.open_handles.fetch_add(1, Ordering::AcqRel);
            }
            ProcSemTable {
                next_handle: src.next_handle,
                handles: src.handles.clone(),
            }
        });
        if let Some(tbl) = cloned_opt {
            pt.insert(child_pid, tbl);
        }
    }

    /// Closes all open `sem_t *` handles of `pid` on `execve()` or process termination (`FD_CLOEXEC`).
    pub fn close_all_for_pid(&self, pid: u32) {
        let removed_opt = self.proc_tables.lock().remove(&pid);
        if let Some(tbl) = removed_opt {
            for (_, sem) in tbl.handles {
                self.drop_one_handle_ref(&sem);
            }
        }
    }

    /// Formats `sysctl kern.posix_sem_shm_summary` (`[1, 147]`).
    pub fn telemetry_summary(&self, active_shm_count: usize) -> String {
        let active_sems = self.named.lock().len();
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

/// Multi-core preemptive scheduler trap handler for `#271 sem_wait`, `#420 sem_wait_nocancel`, and `#273 sem_post`.
pub fn handle_posix_sem_trap(num: u32, frame: &SyscallFrame) -> SyscallAction {
    let proc = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        sched.stats.bsd_syscalls += 1;
        let cur = sched.active_idx();
        sched.tasks[cur].syscalls_made += 1;
        Arc::clone(&sched.tasks[cur].proc)
    };

    let handle = frame.arg0_rdi as i32;
    let sem = match proc.vfs.posix_sem.lookup_handle(proc.pid, handle) {
        Ok(s) => s,
        Err(e) => return SyscallAction::ReturnBsdError(e.code()),
    };

    match num {
        SYS_SEM_WAIT | SYS_SEM_WAIT_NOCANCEL => {
            proc.vfs.posix_sem.note_sem_wait();
            if num == SYS_SEM_WAIT && proc.signals.lock().has_deliverable_signal() {
                return SyscallAction::ReturnBsdError(Errno::Eintr.code());
            }
            let gs_now = current_syscall_user_gs_base();
            let saved = frame.to_saved_ring3_context(0, proc.cr3_phys(), gs_now);
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            if sem.try_acquire() {
                return SyscallAction::ReturnToUser(0);
            }
            let Some(sched) = g.as_mut() else {
                return SyscallAction::ReturnToUser(0);
            };
            let cur = sched.active_idx();
            let st = SchedProcState::BlockedSemaphore {
                sem_kuid: sem.kuid(),
                deadline_ns: None,
            };
            if let Some(act) = try_block_task_or_restore(sched, cur, saved, st, false) {
                return act;
            }
            SyscallAction::ReturnToUser(0)
        }
        SYS_SEM_POST => {
            let want_kuid = sem.kuid();
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                return match sem.try_increment() {
                    Ok(_) => {
                        proc.vfs.posix_sem.note_sem_post(false);
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                };
            };

            // Pick highest effective-priority waiter blocked on `want_kuid` (FIFO tie-break)!
            let mut best_idx: Option<(usize, u8)> = None;
            for (idx, t) in sched.tasks.iter().enumerate() {
                if matches!(t.state, SchedProcState::BlockedSemaphore { sem_kuid, .. } if sem_kuid == want_kuid)
                {
                    let prio = thread_effective_priority(t.tid);
                    if best_idx.map_or(true, |(_, bp)| prio > bp) {
                        best_idx = Some((idx, prio));
                    }
                }
            }

            if let Some((w_idx, _)) = best_idx {
                let w_tid = sched.tasks[w_idx].tid;
                sched.tasks[w_idx].ctx.rax = 0;
                sched.tasks[w_idx].ctx.rflags &= !1u64;
                sched.tasks[w_idx].state = SchedProcState::Ready;
                note_thread_interactive_wakeup(w_tid);
                proc.vfs.posix_sem.note_sem_post(true);
                sched.notify_idle_aps_if_ready();
                SyscallAction::ReturnToUser(0)
            } else {
                match sem.try_increment() {
                    Ok(_) => {
                        proc.vfs.posix_sem.note_sem_post(false);
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
        }
        _ => SyscallAction::ReturnBsdError(Errno::Einval.code()),
    }
}
