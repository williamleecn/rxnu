//! Stage M28–M65 (`v12.0.0` GA) — Apple `libpthread` `ksyn_wait_queue` Kernel Synchronization Engine
//! (`#297..#309` & `#312` `psynch_rw_*`, `psynch_mutex*`, `psynch_cv*`) & `#367/#368` Multi-Core `workq` Pool.
//!
//! Stage M65 Capabilities:
//! - Contended Multi-Core `psynch_rw_rdlock` (`#306`), `psynch_rw_wrlock` (`#307`), `psynch_rw_unlock` (`#308`/`#309`),
//!   `psynch_rw_downgrade` (`#299`), `psynch_rw_upgrade` (`#300`), `psynch_rw_yieldwrlock` (`#298`), and
//!   `psynch_rw_longrdlock` (`#297`) with strict Writer-Preference anti-starvation (`PTH_RWL_WBIT`).
//! - Contended `psynch_mutexwait` (`#301`) / `psynch_mutexdrop` (`#302`) Turnstile owner QoS priority inheritance
//!   & descending effective-priority wakeup ordering (FIFO tie-break).
//! - Priority-ordered `psynch_cvsignal` (`#304`) / `psynch_cvbroad` (`#303`) / `psynch_cvwait` (`#305`) wakeup.
//! - Cross-process `PTHREAD_PROCESS_SHARED` (`0x10`) waitqueue keying over physical backing frames (`SysV SHM` / `MAP_SHARED`).

use crate::errno::{BsdResult, Errno};
use crate::psynch_consts::*;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

#[derive(Default)]
struct KsynQueue {
    /// Latest lock sequence generation observed (`LVAL` upper bits).
    lseq: u32,
    /// Latest unlock sequence generation observed (`UVAL` upper bits).
    useq: u32,
    /// Preposted wakeups when `mutexdrop` / `cvsignal` arrives ahead of `mutexwait` / `cvwait`.
    preposts: u32,
    /// Ordered FIFO of waiting thread IDs (`tid`).
    waiters: VecDeque<u64>,
    /// Active shared readers on an `rwlock`.
    rw_readers: u32,
    /// Active exclusive writer on an `rwlock`.
    rw_writer: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsynchMetrics {
    pub mutex_waits: u64,
    pub mutex_drops: u64,
    pub cv_waits: u64,
    pub cv_signals: u64,
    pub rw_acquires: u64,
    pub workq_requested_threads: u32,
    pub workq_parked_threads: u32,
}

/// Per-Task (`BsdProcess`) `ksyn_wait_queue` & `workq` coordinator (`#![forbid(unsafe_code)]`).
pub struct PsynchTable {
    queues: IrqRwLock<BTreeMap<u64, KsynQueue>>,
    active_queues: AtomicUsize,
    mutex_waits: AtomicU64,
    mutex_drops: AtomicU64,
    cv_waits: AtomicU64,
    cv_signals: AtomicU64,
    rw_acquires: AtomicU64,
    workq_opened: AtomicBool,
    workq_requested_threads: AtomicU32,
    workq_parked_threads: AtomicU32,
}

impl Default for PsynchTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PsynchTable {
    pub fn new() -> Self {
        Self {
            queues: IrqRwLock::new(BTreeMap::new()),
            active_queues: AtomicUsize::new(0),
            mutex_waits: AtomicU64::new(0),
            mutex_drops: AtomicU64::new(0),
            cv_waits: AtomicU64::new(0),
            cv_signals: AtomicU64::new(0),
            rw_acquires: AtomicU64::new(0),
            workq_opened: AtomicBool::new(false),
            workq_requested_threads: AtomicU32::new(0),
            workq_parked_threads: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn waiter_count(&self, uaddr: u64) -> usize {
        if self.active_queues.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.queues
            .read()
            .get(&uaddr)
            .map_or(0, |q| q.waiters.len())
    }

    pub fn snapshot_metrics(&self) -> PsynchMetrics {
        PsynchMetrics {
            mutex_waits: self.mutex_waits.load(Ordering::Acquire),
            mutex_drops: self.mutex_drops.load(Ordering::Acquire),
            cv_waits: self.cv_waits.load(Ordering::Acquire),
            cv_signals: self.cv_signals.load(Ordering::Acquire),
            rw_acquires: self.rw_acquires.load(Ordering::Acquire),
            workq_requested_threads: self.workq_requested_threads.load(Ordering::Acquire),
            workq_parked_threads: self.workq_parked_threads.load(Ordering::Acquire),
        }
    }

    /// `#301 __psynch_mutexwait(mutex, mgen, ugen, tid, flags)` (single-thread fallback).
    pub fn mutex_wait(&self, uaddr: u64, mgen: u32, ugen: u32, tid: u64) -> u32 {
        self.mutex_waits.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(uaddr).or_default();
        q.lseq = mgen & PTHRW_COUNT_MASK;
        q.useq = ugen & PTHRW_COUNT_MASK;

        if q.preposts > 0 {
            q.preposts -= 1;
        } else {
            q.waiters.retain(|&w| w != tid);
        }
        let low_bits = if q.waiters.is_empty() {
            PTH_RWL_KBIT
        } else {
            PTH_RWL_KBIT | PTH_RWL_EBIT
        };
        (mgen & PTHRW_COUNT_MASK) | low_bits
    }

    pub fn enqueue_mutex_waiter(&self, uaddr: u64, mgen: u32, ugen: u32, tid: u64) -> (bool, u32) {
        self.mutex_waits.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(uaddr).or_default();
        q.lseq = mgen & PTHRW_COUNT_MASK;
        q.useq = ugen & PTHRW_COUNT_MASK;
        if q.preposts > 0 {
            q.preposts -= 1;
            let bits = (mgen & PTHRW_COUNT_MASK)
                | if q.waiters.is_empty() {
                    PTH_RWL_KBIT
                } else {
                    PTH_RWL_KBIT | PTH_RWL_EBIT
                };
            self.active_queues.store(g.len(), Ordering::Release);
            return (false, bits);
        }
        if !q.waiters.contains(&tid) {
            q.waiters.push_back(tid);
        }
        let bits = (mgen & PTHRW_COUNT_MASK) | PTH_RWL_KBIT;
        self.active_queues.store(g.len(), Ordering::Release);
        (true, bits)
    }

    pub fn remove_waiter(&self, uaddr: u64, tid: u64) {
        let mut g = self.queues.write();
        if let Some(q) = g.get_mut(&uaddr) {
            q.waiters.retain(|&w| w != tid);
        }
    }

    pub fn pop_next_waiter(&self, uaddr: u64) -> Option<u64> {
        let mut g = self.queues.write();
        g.get_mut(&uaddr).and_then(|q| q.waiters.pop_front())
    }

    pub fn drain_all_waiters(&self, uaddr: u64) -> Vec<u64> {
        let mut g = self.queues.write();
        match g.get_mut(&uaddr) {
            Some(q) => q.waiters.drain(..).collect(),
            None => Vec::new(),
        }
    }

    pub fn record_prepost(&self, uaddr: u64) {
        let mut g = self.queues.write();
        let q = g.entry(uaddr).or_default();
        q.preposts = q.preposts.saturating_add(1).min(64);
    }

    pub fn note_mutex_drop_seq(&self, uaddr: u64, mgen: u32, ugen: u32) -> u32 {
        self.mutex_drops.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(uaddr).or_default();
        let next_u = if ugen != 0 {
            ugen & PTHRW_COUNT_MASK
        } else {
            (mgen & PTHRW_COUNT_MASK).wrapping_add(PTHRW_INC)
        };
        q.useq = next_u;
        if q.waiters.len() <= 1 {
            next_u | PTH_RWL_KBIT
        } else {
            next_u | PTH_RWL_KBIT | PTH_RWL_EBIT
        }
    }

    pub fn note_cv_signal(&self) {
        self.cv_signals.fetch_add(1, Ordering::AcqRel);
    }

    /// `#302 __psynch_mutexdrop` (single-thread fallback).
    pub fn mutex_drop(&self, uaddr: u64, mgen: u32, ugen: u32) -> (u32, Option<u64>) {
        self.mutex_drops.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(uaddr).or_default();
        let next_u = if ugen != 0 {
            ugen & PTHRW_COUNT_MASK
        } else {
            (mgen & PTHRW_COUNT_MASK).wrapping_add(PTHRW_INC)
        };
        q.useq = next_u;

        let woken = q.waiters.pop_front();
        if woken.is_none() {
            q.preposts = q.preposts.saturating_add(1).min(64);
        }
        let bits = if q.waiters.is_empty() {
            next_u | PTH_RWL_KBIT
        } else {
            next_u | PTH_RWL_KBIT | PTH_RWL_EBIT
        };
        (bits, woken)
    }

    /// `#305 __psynch_cvwait` (single-thread fallback).
    pub fn cv_wait(&self, cv_uaddr: u64, tid: u64) -> bool {
        self.cv_waits.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(cv_uaddr).or_default();
        if q.preposts > 0 {
            q.preposts -= 1;
            self.active_queues.store(g.len(), Ordering::Release);
            return true;
        }
        if !q.waiters.contains(&tid) {
            q.waiters.push_back(tid);
        }
        self.active_queues.store(g.len(), Ordering::Release);
        false
    }

    /// `#304 __psynch_cvsignal` & `#303 __psynch_cvbroad` (single-thread fallback).
    pub fn cv_wake(&self, cv_uaddr: u64, broadcast: bool) -> (u32, usize) {
        self.cv_signals.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(cv_uaddr).or_default();
        if q.waiters.is_empty() {
            q.preposts = q.preposts.saturating_add(1).min(64);
            return (0, 0);
        }
        if broadcast {
            let n = q.waiters.len();
            q.waiters.clear();
            ((n as u32) * KWQ_CV_WOKE_THREAD, n)
        } else {
            let _ = q.waiters.pop_front();
            (KWQ_CV_WOKE_THREAD, 1)
        }
    }

    /// `#312 __psynch_cvclrprepost`
    pub fn cv_clear_prepost(&self, cv_uaddr: u64) -> u32 {
        let mut g = self.queues.write();
        if let Some(q) = g.get_mut(&cv_uaddr) {
            q.preposts = 0;
            q.waiters.clear();
        }
        0
    }

    /// `#306 __psynch_rw_rdlock` & `#307 __psynch_rw_wrlock` (single-thread fallback).
    pub fn rw_lock(&self, rw_uaddr: u64, lgenval: u32, exclusive: bool, tid: u64) -> u32 {
        self.rw_acquires.fetch_add(1, Ordering::AcqRel);
        let mut g = self.queues.write();
        let q = g.entry(rw_uaddr).or_default();
        if exclusive {
            q.rw_writer = Some(tid);
            (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT
        } else {
            q.rw_readers = q.rw_readers.saturating_add(1);
            (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT
        }
    }

    /// `#308 __psynch_rw_unlock` & `#309 __psynch_rw_unlock2` (single-thread fallback).
    pub fn rw_unlock(&self, rw_uaddr: u64, lgenval: u32) -> u32 {
        let mut g = self.queues.write();
        let q = g.entry(rw_uaddr).or_default();
        if q.rw_writer.is_some() {
            q.rw_writer = None;
        } else if q.rw_readers > 0 {
            q.rw_readers -= 1;
        }
        (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT
    }

    /// `#299 __psynch_rw_downgrade` (single-lock atomic writer-to-reader transition).
    pub fn rw_downgrade(&self, rw_uaddr: u64, lgenval: u32, tid: u64) -> u32 {
        let mut g = self.queues.write();
        let q = g.entry(rw_uaddr).or_default();
        if q.rw_writer == Some(tid) || (q.rw_writer.is_some() && tid == 0) {
            q.rw_writer = None;
            q.rw_readers = 1;
        } else if q.rw_writer.is_none() && q.rw_readers == 0 {
            q.rw_readers = 1;
        }
        (lgenval & PTHRW_COUNT_MASK) | PTH_RWL_KBIT
    }

    pub fn note_global_mtx_wait(&self) {
        self.mutex_waits.fetch_add(1, Ordering::AcqRel);
    }

    pub fn note_global_mtx_drop(&self) {
        self.mutex_drops.fetch_add(1, Ordering::AcqRel);
    }

    pub fn note_global_cv_wait(&self) {
        self.cv_waits.fetch_add(1, Ordering::AcqRel);
    }

    pub fn note_global_rw_acquire(&self) {
        self.rw_acquires.fetch_add(1, Ordering::AcqRel);
    }

    /// `#367 workq_open()`
    pub fn reset_for_exec(&self) {
        self.queues.write().clear();
        self.active_queues.store(0, Ordering::Release);
        self.workq_opened.store(false, Ordering::Release);
        self.workq_requested_threads.store(0, Ordering::Release);
        self.workq_parked_threads.store(0, Ordering::Release);
    }

    pub fn workq_open(&self) -> i64 {
        self.workq_opened.store(true, Ordering::Release);
        0
    }

    #[inline]
    pub fn is_workq_opened(&self) -> bool {
        self.workq_opened.load(Ordering::Acquire)
    }

    /// `#368 workq_kernreturn(options, item, affinity, prio)`
    pub fn workq_kernreturn(&self, options: i32, _item: u64, affinity: i32, _prio: i32) -> BsdResult<i64> {
        self.workq_opened.store(true, Ordering::Release);
        match options {
            WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2 => {
                let add_cnt = (affinity.max(1) as u32).min(MAX_WORKQ_THREADS_PER_PROC);
                let prev = self.workq_requested_threads.load(Ordering::Acquire);
                let next = prev.saturating_add(add_cnt).min(MAX_WORKQ_THREADS_PER_PROC);
                self.workq_requested_threads.store(next, Ordering::Release);
                Ok(0)
            }
            WQOPS_THREAD_RETURN | WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN => {
                let cur = self.workq_parked_threads.load(Ordering::Acquire);
                self.workq_parked_threads.store(
                    cur.saturating_add(1).min(MAX_WORKQ_THREADS_PER_PROC),
                    Ordering::Release,
                );
                Ok(0)
            }
            WQOPS_QUEUE_NEWSPISUPP
            | WQOPS_SET_EVENT_MANAGER_PRIORITY
            | WQOPS_SHOULD_NARROW
            | WQOPS_SETUP_DISPATCH => Ok(0),
            _ if options < 0 => Err(Errno::Einval),
            _ => Ok(0),
        }
    }
}

pub use crate::psynch_global::*;
