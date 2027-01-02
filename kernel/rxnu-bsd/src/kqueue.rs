#![forbid(unsafe_code)]

//! Exact XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! subsystem supporting `libdispatch` (`Grand Central Dispatch`), PID 1 `/sbin/launchd`, and Stage M52 `EVFILT_VNODE`:
//! - `EVFILT_READ` (`-1`), `EVFILT_WRITE` (`-2`), `EVFILT_VNODE` (`-4`: `NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/`NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`),
//!   `EVFILT_PROC` (`-5`: `NOTE_EXIT`/`NOTE_FORK`/`NOTE_EXEC`/`NOTE_EXITSTATUS`),
//!   `EVFILT_SIGNAL` (`-6`), `EVFILT_TIMER` (`-7`: real `monotonic_ns()` deadline tracking with `NOTE_SECONDS`/`NOTE_USECONDS`/`NOTE_NSECONDS`/`NOTE_MACHTIME`),
//!   `EVFILT_MACHPORT` (`-8`), `EVFILT_USER` (`-10`), and `EVFILT_WORKLOOP` (`-17`).

#[path = "kqueue_ext.rs"]
mod kqueue_ext;
#[path = "kqueue_legacy.rs"]
mod kqueue_legacy;
#[path = "kqueue_notify_poll.rs"]
mod kqueue_notify_poll;
#[path = "kqueue_ready_ext.rs"]
mod kqueue_ready_ext;
pub use kqueue_ready_ext::{KqueuePollTargets, MachPortPollSnapshot};
use kqueue_ready_ext::KnoteTable;
#[path = "kqueue_workloop.rs"]
mod kqueue_workloop;

pub use crate::kqueue_consts::*;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use rxnu_mach::{IpcSpace, PortName};

const KQ_WATCH_TRIGGERED: u32 = 1 << 0;
const KQ_WATCH_MACHPORT: u32 = 1 << 1;
const KQ_WATCH_FD_RW: u32 = 1 << 2;

#[derive(Debug, Clone)]
struct Knote {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32,
    udata: u64,
    watch_fflags: u32,
    pending_fflags: u32,
    data: i64,
    ext: [u64; 4],
    vnode_path: Option<String>,
    timer_period_ns: u64,
    timer_deadline_ns: u64,
    sock_delivered_level: u32,
    sock_eof: bool,
    pty_eof: bool,
    triggered: bool,
    enabled: bool,
    defer_delete: bool,
}

#[inline]
pub(self) fn push_receipt_if_needed(
    ready: &mut Vec<KeventQosWire>,
    ch: &KeventQosWire,
    max_events: usize,
    error_events_only: bool,
) {
    if !error_events_only
        && max_events > 0
        && ready.len() < max_events
        && (ch.flags & EV_RECEIPT) != 0
    {
        ready.push(KeventQosWire {
            ident: ch.ident,
            filter: ch.filter,
            flags: EV_ERROR,
            qos: ch.qos,
            udata: ch.udata,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        });
    }
}

#[inline]
pub(self) fn push_error_if_room(
    ready: &mut Vec<KeventQosWire>,
    ch: &KeventQosWire,
    flags: u16,
    fflags: u32,
    data: i64,
    max_events: usize,
) {
    if max_events > 0 && ready.len() < max_events {
        ready.push(KeventQosWire {
            ident: ch.ident,
            filter: ch.filter,
            flags,
            qos: ch.qos,
            udata: ch.udata,
            fflags,
            xflags: 0,
            data,
            ext: ch.ext,
        });
    }
}

struct SyncedInFlightOneshots {
    inner: IrqRwLock<Vec<(u64, i16, u64, u64, bool)>>,
    count: AtomicUsize,
}

struct SyncedInFlightOneshotsGuard<'a> {
    guard: IrqRwWriteGuard<'a, Vec<(u64, i16, u64, u64, bool)>>,
    count: &'a AtomicUsize,
}

impl Deref for SyncedInFlightOneshotsGuard<'_> {
    type Target = Vec<(u64, i16, u64, u64, bool)>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedInFlightOneshotsGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedInFlightOneshotsGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.count.store(self.guard.len(), Ordering::Release);
    }
}

impl SyncedInFlightOneshots {
    #[inline]
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn lock(&self) -> SyncedInFlightOneshotsGuard<'_> {
        SyncedInFlightOneshotsGuard {
            guard: self.inner.write(),
            count: &self.count,
        }
    }

    #[allow(dead_code)]
    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, Vec<(u64, i16, u64, u64, bool)>> {
        self.inner.read()
    }

    #[inline]
    fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct SyncedKnoteTable {
    inner: IrqRwLock<KnoteTable>,
    active_fd_knotes: AtomicUsize,
    active_proc_knotes: AtomicUsize,
}

struct SyncedKnoteGuard<'a> {
    guard: IrqRwWriteGuard<'a, KnoteTable>,
    active_fd_knotes: &'a AtomicUsize,
    active_proc_knotes: &'a AtomicUsize,
}

impl Deref for SyncedKnoteGuard<'_> {
    type Target = KnoteTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedKnoteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedKnoteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let mut fd_cnt = 0usize;
        let mut proc_cnt = 0usize;
        for &(filter, _, _) in self.guard.keys() {
            match filter {
                EVFILT_READ | EVFILT_WRITE | EVFILT_VNODE | EVFILT_SOCK => fd_cnt += 1,
                EVFILT_PROC => proc_cnt += 1,
                _ => {}
            }
        }
        self.active_fd_knotes.store(fd_cnt, Ordering::Release);
        self.active_proc_knotes.store(proc_cnt, Ordering::Release);
    }
}

impl SyncedKnoteTable {
    #[inline]
    fn new() -> Self {
        Self {
            inner: IrqRwLock::new(KnoteTable::new()),
            active_fd_knotes: AtomicUsize::new(0),
            active_proc_knotes: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn lock(&self) -> SyncedKnoteGuard<'_> {
        SyncedKnoteGuard {
            guard: self.inner.write(),
            active_fd_knotes: &self.active_fd_knotes,
            active_proc_knotes: &self.active_proc_knotes,
        }
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, KnoteTable> {
        self.inner.read()
    }

    #[inline]
    fn active_fd_knotes(&self) -> usize {
        self.active_fd_knotes.load(Ordering::Acquire)
    }

    #[inline]
    fn active_proc_knotes(&self) -> usize {
        self.active_proc_knotes.load(Ordering::Acquire)
    }
}

static NEXT_KQUEUE_UID: AtomicU64 = AtomicU64::new(1);

/// Kernel `kqueue` instance supporting `kevent` (`#363`), `kevent64` (`#369`) & `kevent_qos` (`#374`).
pub struct KqueueInstance {
    uptr_uid: usize,
    has_uptr_shadow: AtomicBool,
    notes: SyncedKnoteTable,
    in_flight_oneshots: SyncedInFlightOneshots,
    bound_servicer_tid: AtomicU64,
    wl_state_va: AtomicU64,
    owner_pid: AtomicU32,
    note_count: AtomicU32,
    vnode_count: AtomicU32,
    watch_flags: AtomicU32,
    machport_count: AtomicU32,
    machport_fast_ident: AtomicU32,
    earliest_timer_ns: AtomicU64,
    earliest_mgr_timer_ns: AtomicU64,
    earliest_non_mgr_timer_ns: AtomicU64,
    lowat_vm: LowatVmState,
}

impl KqueueInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            uptr_uid: NEXT_KQUEUE_UID.fetch_add(1, Ordering::Relaxed) as usize,
            has_uptr_shadow: AtomicBool::new(false),
            notes: SyncedKnoteTable::new(),
            in_flight_oneshots: SyncedInFlightOneshots::new(),
            bound_servicer_tid: AtomicU64::new(0),
            wl_state_va: AtomicU64::new(0),
            owner_pid: AtomicU32::new(0),
            note_count: AtomicU32::new(0),
            vnode_count: AtomicU32::new(0),
            watch_flags: AtomicU32::new(0),
            machport_count: AtomicU32::new(0),
            machport_fast_ident: AtomicU32::new(0),
            earliest_timer_ns: AtomicU64::new(u64::MAX),
            earliest_mgr_timer_ns: AtomicU64::new(u64::MAX),
            earliest_non_mgr_timer_ns: AtomicU64::new(u64::MAX),
            lowat_vm: LowatVmState::new(),
        })
    }

    #[inline]
    pub fn uptr_uid(&self) -> usize { self.uptr_uid }
    #[inline]
    pub(crate) fn mark_uptr_shadow(&self) { self.has_uptr_shadow.store(true, Ordering::Release); }

    #[inline]
    pub fn knote_count(&self) -> usize {
        self.notes.read().len()
    }

    #[inline]
    pub fn lowat_threshold(&self, filter: i16, ident: u64, udata: u64) -> Option<i64> {
        self.lowat_vm.lowat_threshold(filter, ident, udata)
    }

    #[inline]
    pub fn satisfies_lowat(&self, filter: i16, ident: u64, udata: u64, avail: i64) -> bool {
        self.lowat_vm.satisfies_lowat(filter, ident, udata, avail)
    }

    #[inline]
    pub fn vm_knote_watch_fflags(&self, ident: u64, udata: u64) -> Option<u32> {
        self.lowat_vm.vm_knote_watch_fflags(ident, udata)
    }

    #[inline]
    pub fn active_lowat_knotes(&self) -> usize { self.lowat_vm.lowat_count.load(Ordering::Acquire) }

    #[inline]
    pub fn active_vm_knotes(&self) -> usize { self.lowat_vm.vm_count.load(Ordering::Acquire) }

    #[inline]
    pub fn active_fd_knote_count(&self) -> usize {
        self.notes.active_fd_knotes()
    }

    #[inline]
    pub fn active_proc_knote_count(&self) -> usize {
        self.notes.active_proc_knotes()
    }

    #[inline]
    pub fn set_owner_pid(&self, pid: u32) {
        self.owner_pid.store(pid, Ordering::Release);
    }

    #[inline]
    pub fn bound_servicer_tid(&self) -> u64 {
        self.bound_servicer_tid.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_bound_servicer_tid(&self, tid: u64) {
        self.bound_servicer_tid.store(tid, Ordering::Release);
    }

    #[inline]
    pub fn clear_bound_servicer_tid(&self, expected_tid: u64) {
        let _ = self.bound_servicer_tid.compare_exchange(
            expected_tid,
            0,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }

    /// Recomputes O(1) lock-free atomic summaries while holding `self.notes.lock()`.
    fn refresh_summary(&self, g: &mut KnoteTable) {
        g.rebuild_indices();
        let mut vnodes = 0u32;
        let mut flags = 0u32;
        let mut mp_cnt = 0u32;
        let mut mp_ident = 0u32;
        let mut min_all = u64::MAX;
        let mut min_mgr = u64::MAX;
        let mut min_non_mgr = u64::MAX;
        for kn in g.values() {
            if kn.filter == EVFILT_VNODE {
                vnodes = vnodes.saturating_add(1);
            }
            if !kn.enabled {
                continue;
            }
            if kn.triggered || kn.defer_delete {
                flags |= KQ_WATCH_TRIGGERED;
            }
            match kn.filter {
                EVFILT_TIMER => {
                    if kn.timer_deadline_ns < u64::MAX {
                        min_all = min_all.min(kn.timer_deadline_ns);
                        let is_mgr = ((kn.qos as u32)
                            & crate::psynch_consts::PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)
                            != 0;
                        if is_mgr {
                            min_mgr = min_mgr.min(kn.timer_deadline_ns);
                        } else {
                            min_non_mgr = min_non_mgr.min(kn.timer_deadline_ns);
                        }
                    }
                }
                EVFILT_MACHPORT => {
                    flags |= KQ_WATCH_MACHPORT;
                    mp_cnt = mp_cnt.saturating_add(1);
                    mp_ident = kn.ident as u32;
                }
                EVFILT_READ | EVFILT_WRITE | EVFILT_SOCK => flags |= KQ_WATCH_FD_RW,
                _ => {}
            }
        }
        self.note_count.store(g.len().min(u32::MAX as usize) as u32, Ordering::Release);
        self.vnode_count.store(vnodes, Ordering::Release);
        self.machport_fast_ident.store(mp_ident, Ordering::Release);
        self.machport_count.store(mp_cnt, Ordering::Release);
        self.watch_flags.store(flags, Ordering::Release);
        if (flags & KQ_WATCH_TRIGGERED) != 0 {
            rxnu_mach::bump_pid_ipc_gen(self.owner_pid.load(Ordering::Relaxed));
        }
        self.earliest_timer_ns.store(min_all, Ordering::Release);
        self.earliest_mgr_timer_ns.store(min_mgr, Ordering::Release);
        self.earliest_non_mgr_timer_ns.store(min_non_mgr, Ordering::Release);
    }

    #[inline]
    pub fn has_triggered(&self) -> bool {
        (self.watch_flags.load(Ordering::Acquire) & KQ_WATCH_TRIGGERED) != 0
    }

    #[inline]
    pub fn has_fd_rw(&self) -> bool {
        (self.watch_flags.load(Ordering::Acquire) & KQ_WATCH_FD_RW) != 0
    }

    #[inline]
    pub fn has_vnode_watches(&self) -> bool {
        self.vnode_count.load(Ordering::Acquire) != 0
    }

    /// Lock-free readiness pre-check that avoids locking `self.notes` and `IpcSpace`
    /// unless an enabled `EVFILT_MACHPORT` knote is registered.
    #[inline]
    pub fn may_have_ready_events_lockfree(&self, now_ns: u64) -> Option<bool> {
        if self.lowat_vm.lowat_count.load(Ordering::Acquire) != 0
            || self.lowat_vm.vm_count.load(Ordering::Acquire) != 0
        {
            return Some(true);
        }
        if self.note_count.load(Ordering::Acquire) == 0 {
            return Some(false);
        }
        let wf = self.watch_flags.load(Ordering::Acquire);
        if (wf & (KQ_WATCH_TRIGGERED | KQ_WATCH_FD_RW)) != 0 {
            return Some(true);
        }
        let et = self.earliest_timer_ns.load(Ordering::Acquire);
        if et < u64::MAX && now_ns >= et {
            return Some(true);
        }
        if (wf & KQ_WATCH_MACHPORT) == 0 {
            return Some(false);
        }
        None
    }

    #[inline]
    pub fn in_flight_oneshot_count(&self) -> usize {
        self.in_flight_oneshots.len()
    }

    #[inline]
    pub fn has_in_flight_oneshots(&self) -> bool {
        !self.in_flight_oneshots.is_empty()
    }

    pub fn record_in_flight_oneshots_for_tid(&self, tid: u64, events: &[KeventQosWire]) {
        const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
        if events.is_empty() {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        for ev in events {
            if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2 && (ev.flags & EV_ONESHOT) != 0 && (ev.flags & EV_DELETE) == 0 {
                if let Some(slot) = g.iter_mut().find(|e| e.0 == 0 && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata) {
                    slot.0 = tid;
                    continue;
                }
                if !g.iter().any(|e| e.0 == tid && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata) {
                    if g.len() >= 4096 { g.remove(0); }
                    g.push((tid, ev.filter, ev.ident, ev.udata, false));
                }
            }
        }
    }

    pub fn discard_in_flight_oneshot(&self, owner_tid: u64, filter: i16, ident: u64, udata: u64) {
        if !self.has_in_flight_oneshots() {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        if let Some(pos) = g
            .iter()
            .position(|e| e.0 == owner_tid && e.1 == filter && e.2 == ident && e.3 == udata)
        {
            g.swap_remove(pos);
        }
    }

    pub fn discard_in_flight_oneshots_for_tid(&self, owner_tid: u64, events: &[KeventQosWire]) {
        const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
        if !self.has_in_flight_oneshots() || events.is_empty() {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        if g.is_empty() {
            return;
        }
        for ev in events {
            if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2
                && (ev.flags & (EV_ONESHOT | EV_DELETE)) != 0
            {
                if let Some(pos) = g
                    .iter()
                    .position(|e| e.0 == owner_tid && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata)
                {
                    g.swap_remove(pos);
                }
            }
        }
    }

    pub fn claim_or_prune_in_flight_oneshots_for_tid(
        &self,
        tid: u64,
        events: &mut Vec<KeventQosWire>,
    ) {
        const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
        if events.is_empty() {
            return;
        }
        let has_oneshot_dispatch2 = events.iter().any(|ev| {
            (ev.flags & EV_DISPATCH2) == EV_DISPATCH2 && (ev.flags & EV_ONESHOT) != 0 && (ev.flags & EV_DELETE) == 0
        });
        if !has_oneshot_dispatch2 {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        events.retain(|ev| {
            if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2 && (ev.flags & EV_ONESHOT) != 0 && (ev.flags & EV_DELETE) == 0 {
                if let Some(slot) = g.iter_mut().find(|e| e.0 == 0 && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata) {
                    slot.0 = tid;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }

    pub fn rollback_unarmed_workq_events(&self, owner_tid: u64, events: &[KeventQosWire]) {
        if events.is_empty() {
            return;
        }
        for ev in events {
            if (ev.flags & (EV_ONESHOT | EV_DELETE)) != 0 {
                self.restore_or_retire_undelivered_oneshot(owner_tid, ev, true);
            } else if (ev.flags & EV_DISPATCH) != 0 {
                self.set_knote_enabled_for_udata(
                    ev.filter, ev.ident, ev.udata, (ev.flags & EV_UDATA_SPECIFIC) != 0, true,
                );
            }
        }
    }

    pub fn retire_uncontested_in_flight_oneshots_for_tid(&self, tid: u64) {
        if !self.has_in_flight_oneshots() {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        if !g.is_empty() {
            g.retain(|e| e.0 != tid || e.4);
        }
    }

    pub fn clear_in_flight_oneshots_for_tid(&self, tid: u64) {
        if !self.has_in_flight_oneshots() {
            return;
        }
        let mut g = self.in_flight_oneshots.lock();
        if !g.is_empty() {
            g.retain(|e| e.0 != tid);
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.note_count.load(Ordering::Acquire) == 0
            && self.lowat_vm.lowat_count.load(Ordering::Acquire) == 0
            && self.lowat_vm.vm_count.load(Ordering::Acquire) == 0
    }

    /// Fast lock-minimal readiness pre-check that avoids `vm.lock()`, `fds.lock()`, and
    /// (for single-Mach-port workloops — 99% of `libdispatch` queues) even `self.notes.lock()`!
    pub fn may_have_ready_events(&self, ipc: &IpcSpace, now_ns: u64) -> bool {
        if let Some(fast) = self.may_have_ready_events_lockfree(now_ns) {
            return fast;
        }
        if self.machport_count.load(Ordering::Acquire) == 1 {
            let ident = self.machport_fast_ident.load(Ordering::Acquire);
            if ident != 0 {
                return ipc.has_pending_messages_on_port_or_pset(PortName(ident));
            }
        }
        let g = self.notes.read();
        g.values().any(|kn| {
            if !kn.enabled {
                return false;
            }
            if kn.triggered || kn.defer_delete {
                return true;
            }
            match kn.filter {
                EVFILT_TIMER => kn.timer_deadline_ns < u64::MAX && now_ns >= kn.timer_deadline_ns,
                EVFILT_MACHPORT => {
                    let pname = PortName(kn.ident as u32);
                    ipc.has_pending_messages_on_port_or_pset(pname)
                }
                EVFILT_READ | EVFILT_WRITE | EVFILT_SOCK => true,
                _ => false,
            }
        })
    }

    pub fn process_qos_changes_and_poll(
        &self,
        ipc: &IpcSpace,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_with_fd_poll(ipc, None, changes, max_events)
    }

    pub fn set_knote_enabled(&self, filter: i16, ident: u64, enabled: bool) {
        self.set_knote_enabled_for_udata(filter, ident, 0, false, enabled);
    }

    pub fn set_knote_enabled_for_udata(
        &self,
        filter: i16,
        ident: u64,
        udata: u64,
        udata_specific: bool,
        enabled: bool,
    ) {
        let mut g = self.notes.lock();
        if udata_specific {
            if let Some(kn) = g.get_mut(&(filter, ident, udata)) {
                kn.enabled = enabled;
                if enabled && kn.defer_delete {
                    kn.triggered = true;
                }
                self.refresh_summary(&mut g);
            }
            return;
        }
        let mut changed = false;
        for (_, kn) in g.range_mut((filter, ident, 0)..=(filter, ident, u64::MAX)) {
            kn.enabled = enabled;
            if enabled && kn.defer_delete {
                kn.triggered = true;
            }
            changed = true;
        }
        if changed {
            self.refresh_summary(&mut g);
        }
    }

    /// Removes all file-descriptor knotes (`EVFILT_READ`, `EVFILT_WRITE`, `EVFILT_VNODE`) registered
    /// for `fd` when that descriptor is closed (`xnu/bsd/kern/kern_event.c` `knote_fdclose`).
    /// Prevents UAF crashes in daemons like `mDNSResponder` when a closed `fd` number is reused.
    pub fn remove_fd_knotes(&self, fd: i32) {
        if fd < 0 {
            return;
        }
        let target_ident = fd as u64;
        if self.notes.active_fd_knotes() != 0 {
            let mut g = self.notes.lock();
            let before = g.len();
            g.retain(|&(filter, ident, _), _| {
                !(ident == target_ident
                    && matches!(filter, EVFILT_READ | EVFILT_WRITE | EVFILT_VNODE | EVFILT_SOCK))
            });
            if g.len() != before {
                self.refresh_summary(&mut g);
            }
        }
        self.lowat_vm.remove_fd(target_ident);
        if self.has_in_flight_oneshots() {
            self.in_flight_oneshots.lock().retain(|&(_, filter, ident, _, _)| {
                !(ident == target_ident
                    && matches!(filter, EVFILT_READ | EVFILT_WRITE | EVFILT_VNODE | EVFILT_SOCK))
            });
        }
    }

    pub fn notify_vm_pressure(&self, vm_fflags: u32) -> bool {
        self.lowat_vm.notify_vm_pressure(vm_fflags)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_with_lowat_and_vm(
        &self, ipc: &IpcSpace, fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire], max_events: usize, error_events_only: bool,
        in_flight_owner_tid: Option<u64>,
    ) -> Vec<KeventQosWire> {
        let mut ready = Vec::new();
        let fwd = if changes.is_empty() { None } else {
            Some(self.lowat_vm.apply_changes(changes, fd_vnode_path, max_events, error_events_only, &mut ready))
        };
        let eff_ch: &[KeventQosWire] = fwd.as_deref().unwrap_or(changes);
        if ready.len() < max_events || max_events == 0 {
            let rem = max_events.saturating_sub(ready.len());
            ready.extend(self.process_qos_with_vnode_for_tid(
                ipc, fd_poll, fd_sock_poll, fd_vnode_path, vm_read_u64, eff_ch, rem, error_events_only, in_flight_owner_tid,
            ));
        }
        if !error_events_only && ready.len() < max_events {
            self.lowat_vm.poll_ready(fd_poll, fd_sock_poll, max_events, &mut ready);
        }
        ready
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_kevent_with_lowat_and_vm(
        &self, ipc: &IpcSpace, fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[KeventWire], max_events: usize,
    ) -> Vec<KeventWire> {
        let qch: Vec<KeventQosWire> = changes.iter().map(|c| KeventQosWire {
            ident: c.ident, filter: c.filter, flags: c.flags, qos: 0,
            udata: c.udata, fflags: c.fflags, xflags: 0, data: c.data, ext: [0; 4],
        }).collect();
        self.process_qos_with_lowat_and_vm(ipc, fd_poll, fd_sock_poll, fd_vnode_path, None, &qch, max_events, false, None)
            .into_iter().map(|q| KeventWire {
                ident: q.ident, filter: q.filter, flags: q.flags, fflags: q.fflags, data: q.data, udata: q.udata,
            }).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_kevent64_with_lowat_and_vm(
        &self, ipc: &IpcSpace, fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[Kevent64Wire], max_events: usize,
    ) -> Vec<Kevent64Wire> {
        let qch: Vec<KeventQosWire> = changes.iter().map(|c| KeventQosWire {
            ident: c.ident, filter: c.filter, flags: c.flags, qos: 0,
            udata: c.udata, fflags: c.fflags, xflags: 0, data: c.data, ext: [c.ext[0], c.ext[1], 0, 0],
        }).collect();
        self.process_qos_with_lowat_and_vm(ipc, fd_poll, fd_sock_poll, fd_vnode_path, None, &qch, max_events, false, None)
            .into_iter().map(|q| Kevent64Wire {
                ident: q.ident, filter: q.filter, flags: q.flags, fflags: q.fflags, data: q.data, udata: q.udata, ext: [q.ext[0], q.ext[1]],
            }).collect()
    }
}
impl Drop for KqueueInstance {
    fn drop(&mut self) {
        if self.has_uptr_shadow.load(Ordering::Acquire) {
            crate::vfs::proc_info_fd::purge_kqueue_uptr_shadow_uid(self.uptr_uid);
        }
    }
}
