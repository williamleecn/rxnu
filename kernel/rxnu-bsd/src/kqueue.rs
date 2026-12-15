//! Exact XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! subsystem supporting `libdispatch` (`Grand Central Dispatch`), PID 1 `/sbin/launchd`, and Stage M52 `EVFILT_VNODE`:
//! - `EVFILT_READ` (`-1`), `EVFILT_WRITE` (`-2`), `EVFILT_VNODE` (`-4`: `NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/`NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`),
//!   `EVFILT_PROC` (`-5`: `NOTE_EXIT`/`NOTE_FORK`/`NOTE_EXEC`/`NOTE_EXITSTATUS`),
//!   `EVFILT_SIGNAL` (`-6`), `EVFILT_TIMER` (`-7`: real `monotonic_ns()` deadline tracking with `NOTE_SECONDS`/`NOTE_USECONDS`/`NOTE_NSECONDS`/`NOTE_MACHTIME`),
//!   `EVFILT_MACHPORT` (`-8`), `EVFILT_USER` (`-10`), and `EVFILT_WORKLOOP` (`-17`).

#[path = "kqueue_legacy.rs"]
mod kqueue_legacy;

use crate::errno::Errno;
pub use crate::kqueue_consts::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::{monotonic_ns, wall_clock_unix_us};
use rxnu_mach::{IpcSpace, PortName};

/// Converts Darwin `EVFILT_TIMER` `(data, fflags)` into `(period_ns, initial_deadline_ns)`.
/// Matches XNU `filt_timervalidate` (`bsd/kern/kern_event.c`):
/// - `NOTE_MACHTIME` (`0x100`) uses monotonic / continuous Mach time (1 tick = 1 ns on RXNU x86_64).
/// - `NOTE_ABSOLUTE` (`0x08`) without `NOTE_MACHTIME` compares against Unix calendar epoch (`gettimeofday`),
///   such as `libdispatch` `DISPATCH_CLOCK_WALL` (`fflags = 0x9c / 0xbc / 0xdc`).
fn compute_timer_schedule_ns(data: i64, fflags: u32, now_ns: u64) -> (u64, u64) {
    let raw = data.max(0) as u64;
    let unit_ns = if (fflags & NOTE_SECONDS) != 0 {
        raw.saturating_mul(1_000_000_000)
    } else if (fflags & NOTE_USECONDS) != 0 {
        raw.saturating_mul(1_000)
    } else if (fflags & (NOTE_NSECONDS | NOTE_MACHTIME)) != 0 {
        raw
    } else {
        raw.saturating_mul(1_000_000)
    };
    if (fflags & NOTE_ABSOLUTE) != 0 {
        let deadline_ns = if (fflags & NOTE_MACHTIME) != 0 {
            unit_ns
        } else {
            let (sec, usec) = wall_clock_unix_us();
            let wall_ns = (sec.max(0) as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add((usec.max(0) as u64).saturating_mul(1_000));
            now_ns.saturating_add(unit_ns.saturating_sub(wall_ns))
        };
        (0, deadline_ns)
    } else {
        (unit_ns, now_ns.saturating_add(unit_ns))
    }
}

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
    pty_eof: bool,
    triggered: bool,
    enabled: bool,
}

fn resolve_knote_key(
    g: &BTreeMap<(i16, u64, u64), Knote>,
    filter: i16,
    ident: u64,
    flags: u16,
    udata: u64,
) -> (i16, u64, u64) {
    if (flags & EV_UDATA_SPECIFIC) != 0 {
        return (filter, ident, udata);
    }
    if g.contains_key(&(filter, ident, 0)) {
        return (filter, ident, 0);
    }
    if (flags & EV_ADD) == 0 {
        if udata != 0 && g.contains_key(&(filter, ident, udata)) {
            return (filter, ident, udata);
        }
        if let Some((&k, _)) = g.range((filter, ident, 0)..=(filter, ident, u64::MAX)).next() {
            return k;
        }
    }
    (filter, ident, 0)
}

/// Kernel `kqueue` instance supporting `kevent` (`#363`), `kevent64` (`#369`) & `kevent_qos` (`#374`).
pub struct KqueueInstance {
    notes: IrqSpinLock<BTreeMap<(i16, u64, u64), Knote>>,
    wl_state_va: AtomicU64,
}

impl KqueueInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            notes: IrqSpinLock::new(BTreeMap::new()),
            wl_state_va: AtomicU64::new(0),
        })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.notes.lock().is_empty()
    }

    /// Fast lock-minimal readiness pre-check that avoids `vm.lock()` and `fds.lock()` when idle.
    pub fn may_have_ready_events(&self, ipc: &IpcSpace, now_ns: u64) -> bool {
        let g = self.notes.lock();
        g.values().any(|kn| {
            if !kn.enabled {
                return false;
            }
            if kn.triggered {
                return true;
            }
            match kn.filter {
                EVFILT_TIMER => kn.timer_deadline_ns < u64::MAX && now_ns >= kn.timer_deadline_ns,
                EVFILT_MACHPORT => {
                    let pn = PortName(kn.ident as u32);
                    !ipc.is_active_receive_or_pset(pn)
                        || ipc.pending_messages_on_port_or_pset(pn).unwrap_or(0) > 0
                }
                EVFILT_READ | EVFILT_WRITE => true,
                _ => false,
            }
        })
    }

    pub fn has_active_workloop_sync_owner(
        &self,
        wlh_id: u64,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
    ) -> bool {
        let g = self.notes.lock();
        if let Some(read_fn) = vm_read_u64 {
            let mut wl_addr = self.wl_state_va.load(Ordering::Acquire);
            if wl_addr < 0x1000 {
                for (&(filt, _, _), kn) in g.iter() {
                    if filt == EVFILT_WORKLOOP && kn.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
                        wl_addr = kn.ext[EV_EXTIDX_WL_ADDR];
                        break;
                    }
                }
            }
            if wl_addr >= 0x1000 {
                if let Some(dq_state) = read_fn(wl_addr) {
                    if (dq_state >> 32) != 0 {
                        return (dq_state & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK)
                            != 0;
                    }
                }
            }
        }
        for (&(filt, ident, _), kn) in g.iter() {
            if filt == EVFILT_WORKLOOP
                && ident != 0
                && ident != wlh_id
                && (kn.watch_fflags & NOTE_WL_SYNC_WAKE) != 0
            {
                return true;
            }
        }
        false
    }

    pub fn is_workloop_sync_wait_pending(&self, waiter_ident: u64) -> bool {
        let g = self.notes.lock();
        g.range((EVFILT_WORKLOOP, waiter_ident, 0)..=(EVFILT_WORKLOOP, waiter_ident, u64::MAX))
            .any(|(_, kn)| {
                (kn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0
                    && (kn.watch_fflags & NOTE_WL_SYNC_WAKE) == 0
            })
    }

    pub fn try_consume_workloop_sync_wake(&self, waiter_ident: u64) -> bool {
        let mut g = self.notes.lock();
        let mut still_waiting = false;
        for (_, kn) in g.range_mut((EVFILT_WORKLOOP, waiter_ident, 0)..=(EVFILT_WORKLOOP, waiter_ident, u64::MAX)) {
            if (kn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0 {
                if (kn.watch_fflags & NOTE_WL_SYNC_WAKE) != 0 {
                    kn.watch_fflags &= !(NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE);
                    kn.pending_fflags &= !(NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE);
                } else {
                    still_waiting = true;
                }
            }
        }
        if !still_waiting {
            for (_, kn) in g.range_mut((EVFILT_WORKLOOP, waiter_ident, 0)..=(EVFILT_WORKLOOP, waiter_ident, u64::MAX)) {
                kn.watch_fflags &= !NOTE_WL_SYNC_WAKE;
                kn.pending_fflags &= !NOTE_WL_SYNC_WAKE;
            }
        }
        !still_waiting
    }

    /// Delivers an `EVFILT_PROC` lifecycle notification (`NOTE_EXIT`, `NOTE_FORK`, `NOTE_EXEC`, `NOTE_SIGNAL`).
    pub fn notify_proc_event(&self, pid: u32, event_fflag: u32, status_or_child_data: i64) {
        let mut g = self.notes.lock();
        for (_, kn) in g.range_mut((EVFILT_PROC, pid as u64, 0)..=(EVFILT_PROC, pid as u64, u64::MAX)) {
            let mask = if kn.watch_fflags == 0 {
                NOTE_EXIT
            } else {
                kn.watch_fflags
            };
            if (mask & event_fflag) != 0
                || (event_fflag == NOTE_EXIT && (mask & NOTE_EXITSTATUS) != 0)
            {
                let exit_st_bit = if event_fflag == NOTE_EXIT {
                    mask & NOTE_EXITSTATUS
                } else {
                    0
                };
                kn.pending_fflags |= event_fflag | exit_st_bit;
                kn.data = if event_fflag == NOTE_EXIT {
                    if exit_st_bit != 0 {
                        ((status_or_child_data as u64) & 0xFFFF) as i64
                    } else {
                        0
                    }
                } else {
                    status_or_child_data
                };
                kn.triggered = true;
            }
        }
    }

    pub fn notify_proc_exit(&self, pid: u32, exit_status: i32) {
        self.notify_proc_event(pid, NOTE_EXIT, exit_status as i64);
    }

    /// Delivers an `EVFILT_SIGNAL` knote notification when `signo` is posted to the process.
    pub fn notify_signal(&self, signo: u32) {
        let mut g = self.notes.lock();
        for (_, kn) in g.range_mut((EVFILT_SIGNAL, signo as u64, 0)..=(EVFILT_SIGNAL, signo as u64, u64::MAX)) {
            kn.data = kn.data.saturating_add(1).max(1);
            kn.triggered = true;
        }
    }

    /// Delivers an `EVFILT_VNODE` notification (`NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/
    /// `NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`) to all knotes watching `canonical_path`.
    pub fn notify_vnode_event(&self, canonical_path: &str, vnode_fflags: u32) {
        let mut g = self.notes.lock();
        for (&(filt, _, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(canonical_path) {
                let matched = kn.watch_fflags & vnode_fflags;
                if matched != 0 {
                    kn.pending_fflags |= matched;
                    kn.triggered = true;
                }
            }
        }
    }

    /// Fires `NOTE_RENAME` on all `EVFILT_VNODE` knotes attached to `old_canonical` and updates
    /// their bound vnode path to `new_canonical` so subsequent writes/unlinks continue tracking the open vnode!
    pub fn notify_vnode_rename(&self, old_canonical: &str, new_canonical: &str) {
        let mut g = self.notes.lock();
        for (&(filt, _, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(old_canonical) {
                kn.vnode_path = Some(String::from(new_canonical));
                if (kn.watch_fflags & NOTE_RENAME) != 0 {
                    kn.pending_fflags |= NOTE_RENAME;
                    kn.triggered = true;
                }
            }
        }
    }

    /// Returns the earliest `monotonic_ns()` deadline among enabled `EVFILT_TIMER` knotes, if any.
    pub fn earliest_timer_deadline_ns(&self) -> Option<u64> {
        self.earliest_timer_deadline_ns_for_bucket(None)
    }

    /// Returns the earliest armed (`< u64::MAX`) `EVFILT_TIMER` deadline, optionally filtered by `EventManager` QoS bucket.
    pub fn earliest_timer_deadline_ns_for_bucket(&self, event_mgr_bucket: Option<bool>) -> Option<u64> {
        let g = self.notes.lock();
        g.values()
            .filter(|kn| {
                if !kn.enabled || kn.filter != EVFILT_TIMER || kn.timer_deadline_ns == u64::MAX {
                    return false;
                }
                if let Some(want_mgr) = event_mgr_bucket {
                    let is_mgr = ((kn.qos as u32) & crate::psynch_consts::PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0;
                    if is_mgr != want_mgr {
                        return false;
                    }
                }
                true
            })
            .map(|kn| kn.timer_deadline_ns)
            .min()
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
        let mut g = self.notes.lock();
        for (_, kn) in g.range_mut((filter, ident, 0)..=(filter, ident, u64::MAX)) {
            kn.enabled = enabled;
        }
    }

    pub fn process_qos_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_full(ipc, fd_poll, None, changes, max_events, false)
    }

    pub fn process_workq_qos_bucket(&self, ipc: &IpcSpace, fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>, event_mgr_bucket: bool, max_events: usize) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, None, None, &[], max_events, false, Some(event_mgr_bucket))
    }

    pub fn process_qos_full(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, None, vm_read_u64, changes, max_events, error_events_only, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, fd_vnode_path, vm_read_u64, changes, max_events, error_events_only, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn process_qos_inner(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        event_mgr_filter: Option<bool>,
    ) -> Vec<KeventQosWire> {
        let mut g = self.notes.lock();
        let mut ready = Vec::new();
        let now_ns = monotonic_ns();
        let batch_sync_wait_ident: Option<u64> = changes.iter().find_map(|c| {
            (c.filter == EVFILT_WORKLOOP
                && (c.flags & EV_DELETE) == 0
                && (c.fflags & NOTE_WL_SYNC_WAIT) != 0)
                .then_some(c.ident)
        });
        let mut batch_owner_confirmed_other = false;

        for raw_ch in changes {
            let mut ch = *raw_ch;
            let key = resolve_knote_key(&g, ch.filter, ch.ident, ch.flags, ch.udata);
            let is_waiter_discover_owner = ch.filter == EVFILT_WORKLOOP
                && (ch.fflags & NOTE_WL_DISCOVER_OWNER) != 0
                && batch_sync_wait_ident.is_some_and(|w| w != ch.ident);

            let mut wl_state_verified_unchanged = false;
            if ch.filter == EVFILT_WORKLOOP && ch.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
                self.wl_state_va.store(ch.ext[EV_EXTIDX_WL_ADDR], Ordering::Release);
                if let Some(read_u64) = vm_read_u64 {
                    if let Some(actual) = read_u64(ch.ext[EV_EXTIDX_WL_ADDR]) {
                        if is_waiter_discover_owner {
                            if let Some(waiter_id) = batch_sync_wait_ident {
                                let actual_owner = (actual as u32) & !3u32;
                                let waiter_owner = (waiter_id as u32) & !3u32;
                                if actual_owner != 0 && actual_owner != waiter_owner {
                                    batch_owner_confirmed_other = true;
                                }
                            }
                        }
                        let expected = ch.ext[EV_EXTIDX_WL_VALUE];
                        let mask = ch.ext[EV_EXTIDX_WL_MASK];
                        ch.ext[EV_EXTIDX_WL_VALUE] = actual;
                        if mask != 0 && (actual & mask) != (expected & mask) {
                            if (ch.fflags & NOTE_WL_IGNORE_ESTALE) == 0 {
                                if max_events > 0 && ready.len() < max_events {
                                    ready.push(KeventQosWire {
                                        ident: ch.ident,
                                        filter: ch.filter,
                                        flags: ch.flags | EV_ERROR,
                                        qos: ch.qos,
                                        udata: ch.udata,
                                        fflags: ch.fflags,
                                        xflags: 0,
                                        data: ESTALE_ERRNO,
                                        ext: ch.ext,
                                    });
                                }
                            } else if !error_events_only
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
                            if (ch.fflags & (NOTE_WL_END_OWNERSHIP | NOTE_WL_DISCOVER_OWNER)) != 0 {
                                g.remove(&(EVFILT_WORKLOOP, 0, 0));
                            }
                            if (ch.fflags
                                & (NOTE_WL_END_OWNERSHIP | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAIT))
                                != 0
                                && (ch.fflags & NOTE_WL_SYNC_WAKE) == 0
                                && ch.ident != 0
                            {
                                for (&(filt, id, _), okn) in g.iter_mut() {
                                    if filt == EVFILT_WORKLOOP && id == ch.ident {
                                        okn.watch_fflags &= !NOTE_WL_SYNC_WAKE;
                                        okn.pending_fflags &= !NOTE_WL_SYNC_WAKE;
                                    }
                                }
                            }
                            if !is_waiter_discover_owner
                                && (ch.fflags & (NOTE_WL_IGNORE_ESTALE | NOTE_WL_SYNC_WAKE))
                                    == (NOTE_WL_IGNORE_ESTALE | NOTE_WL_SYNC_WAKE)
                                && ch.ident != 0
                            {
                                let entry = g.entry(key).or_insert(Knote {
                                    ident: ch.ident,
                                    filter: ch.filter,
                                    flags: ch.flags,
                                    qos: ch.qos,
                                    udata: ch.udata,
                                    watch_fflags: NOTE_WL_SYNC_WAKE,
                                    pending_fflags: 0,
                                    data: ch.data,
                                    ext: ch.ext,
                                    vnode_path: None,
                                    timer_period_ns: 0,
                                    timer_deadline_ns: 0,
                                    pty_eof: false,
                                    triggered: false,
                                    enabled: false,
                                });
                                entry.watch_fflags |= NOTE_WL_SYNC_WAKE;
                                for (&(filt, id, _), okn) in g.iter_mut() {
                                    if filt == EVFILT_WORKLOOP
                                        && id == ch.ident
                                        && (okn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0
                                    {
                                        okn.watch_fflags |= NOTE_WL_SYNC_WAKE;
                                    }
                                }
                            }
                            continue;
                        }
                        if mask != 0 {
                            wl_state_verified_unchanged = true;
                        }
                    }
                }
            }

            if ch.filter == EVFILT_WORKLOOP && (ch.fflags & NOTE_WL_DISCOVER_OWNER) != 0 {
                g.remove(&(EVFILT_WORKLOOP, 0, 0));
                if ch.ident == 0 || is_waiter_discover_owner {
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
                    continue;
                }
            }
            if ch.filter == EVFILT_WORKLOOP
                && (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0
                && (ch.fflags & NOTE_WL_SYNC_WAKE) == 0
                && ch.ident != 0
            {
                for (&(filt, id, _), okn) in g.iter_mut() {
                    if filt == EVFILT_WORKLOOP && id == ch.ident {
                        okn.watch_fflags &= !NOTE_WL_SYNC_WAKE;
                        okn.pending_fflags &= !NOTE_WL_SYNC_WAKE;
                    }
                }
            }

            if (ch.flags & EV_DELETE) != 0 {
                let removed = g.remove(&key);
                if removed.is_none()
                    && matches!(ch.filter, EVFILT_WORKLOOP | EVFILT_VNODE)
                    && (ch.flags & EV_ADD) == 0
                {
                    if max_events > 0 && ready.len() < max_events {
                        ready.push(KeventQosWire {
                            ident: ch.ident,
                            filter: ch.filter,
                            flags: ch.flags | EV_ERROR,
                            qos: ch.qos,
                            udata: ch.udata,
                            fflags: ch.fflags,
                            xflags: 0,
                            data: Errno::Enoent.code() as i64,
                            ext: ch.ext,
                        });
                    }
                    continue;
                }
                if !error_events_only && max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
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
                continue;
            }
            if (ch.flags & EV_ADD) != 0 {
                let resolved_vnode = if ch.filter == EVFILT_VNODE {
                    if let Some(vpath_fn) = fd_vnode_path {
                        match vpath_fn(ch.ident as i32).filter(|p| !p.starts_with("__pty_")) {
                            Some(p) => Some(p),
                            None => {
                                if max_events > 0 && ready.len() < max_events {
                                    ready.push(KeventQosWire {
                                        ident: ch.ident,
                                        filter: ch.filter,
                                        flags: ch.flags | EV_ERROR,
                                        qos: ch.qos,
                                        udata: ch.udata,
                                        fflags: ch.fflags,
                                        xflags: 0,
                                        data: Errno::Ebadf.code() as i64,
                                        ext: ch.ext,
                                    });
                                }
                                continue;
                            }
                        }
                    } else {
                        None
                    }
                } else if ch.filter == EVFILT_READ {
                    fd_vnode_path.and_then(|vfn| vfn(ch.ident as i32))
                } else {
                    None
                };
                let (period_ns, deadline_ns) = if ch.filter == EVFILT_TIMER {
                    compute_timer_schedule_ns(ch.data, ch.fflags, now_ns)
                } else {
                    (0, 0)
                };
                let eff_flags = if ch.filter == EVFILT_TIMER && (ch.fflags & NOTE_ABSOLUTE) != 0 {
                    (ch.flags | EV_ONESHOT) & !EV_CLEAR
                } else {
                    ch.flags
                };
                let timer_immediate = ch.filter == EVFILT_TIMER && now_ns >= deadline_ns;
                let entry = g.entry(key).or_insert(Knote {
                    ident: ch.ident,
                    filter: ch.filter,
                    flags: eff_flags,
                    qos: ch.qos,
                    udata: ch.udata,
                    watch_fflags: ch.fflags & !NOTE_TRIGGER,
                    pending_fflags: 0,
                    data: if ch.filter == EVFILT_SIGNAL { 0 } else { ch.data },
                    ext: ch.ext,
                    vnode_path: resolved_vnode.clone(),
                    timer_period_ns: period_ns,
                    timer_deadline_ns: deadline_ns,
                    pty_eof: false,
                    triggered: timer_immediate,
                    enabled: (ch.flags & EV_DISABLE) == 0,
                });
                let prev_wl_sync = if ch.filter == EVFILT_WORKLOOP
                    && (ch.fflags & NOTE_WL_END_OWNERSHIP) == 0
                {
                    // When `NOTE_WL_SYNC_WAIT` verified `*WL_ADDR` still holds the old owner (`!ESTALE`),
                    // any prior `NOTE_WL_SYNC_WAKE` on this slot is stale from an earlier cycle and must
                    // NEVER prematurely release the waiter while the current owner still holds the queue.
                    if (wl_state_verified_unchanged || batch_owner_confirmed_other)
                        && (ch.fflags & NOTE_WL_SYNC_WAIT) != 0
                        && (ch.fflags & NOTE_WL_SYNC_WAKE) == 0
                    {
                        0
                    } else {
                        entry.watch_fflags & (NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE)
                    }
                } else {
                    0
                };
                entry.flags = eff_flags;
                entry.qos = ch.qos;
                entry.udata = ch.udata;
                entry.watch_fflags = (ch.fflags & !NOTE_TRIGGER) | prev_wl_sync;
                entry.ext = ch.ext;
                if resolved_vnode.is_some() {
                    entry.vnode_path = resolved_vnode;
                }
                if ch.filter == EVFILT_TIMER {
                    entry.timer_period_ns = period_ns;
                    entry.timer_deadline_ns = deadline_ns;
                    entry.triggered = timer_immediate;
                }
                if ch.filter == EVFILT_VNODE && (ch.flags & EV_CLEAR) != 0 {
                    entry.pending_fflags = 0;
                    entry.triggered = false;
                }
                if ch.filter == EVFILT_USER {
                    entry.pending_fflags = crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
                        entry.pending_fflags,
                        ch.fflags,
                    );
                    if (ch.fflags & NOTE_TRIGGER) != 0 {
                        entry.triggered = true;
                    }
                }
                if (ch.flags & EV_DISABLE) != 0 {
                    entry.enabled = false;
                } else if (ch.flags & EV_ENABLE) != 0 || (ch.flags & EV_ADD) != 0 {
                    entry.enabled = true;
                }
            } else if (ch.flags & EV_DISABLE) != 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.enabled = false;
                    kn.triggered = false;
                }
            } else if (ch.flags & EV_ENABLE) != 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.enabled = true;
                    if ch.qos != 0 {
                        kn.qos = ch.qos;
                    }
                    if ch.udata != 0 {
                        kn.udata = ch.udata;
                    }
                    if ch.fflags != 0 {
                        kn.watch_fflags = ch.fflags & !NOTE_TRIGGER;
                    }
                    if ch.ext != [0; 4] {
                        kn.ext = ch.ext;
                    }
                    if ch.filter == EVFILT_TIMER && ch.data != 0 {
                        let eff_ff = if ch.fflags != 0 { ch.fflags } else { kn.watch_fflags };
                        let (p_ns, d_ns) = compute_timer_schedule_ns(ch.data, eff_ff, now_ns);
                        kn.timer_period_ns = p_ns;
                        kn.timer_deadline_ns = d_ns;
                        kn.triggered = now_ns >= d_ns;
                    }
                }
            }

            if ch.filter == EVFILT_WORKLOOP {
                if let Some(kn) = g.get_mut(&key) {
                    if (ch.fflags & NOTE_WL_SYNC_WAKE) != 0 {
                        kn.watch_fflags |= NOTE_WL_SYNC_WAKE;
                    }
                    if (ch.fflags & NOTE_WL_THREAD_REQUEST) != 0 && (ch.flags & EV_DISABLE) == 0 {
                        kn.triggered = true;
                        kn.pending_fflags = ch.fflags;
                    } else if (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0
                        && (ch.fflags & NOTE_WL_THREAD_REQUEST) != 0
                    {
                        kn.triggered = false;
                    }
                }
                if (ch.fflags & NOTE_WL_SYNC_WAKE) != 0 && ch.ident != 0 {
                    for (&(filt, id, _), okn) in g.iter_mut() {
                        if filt == EVFILT_WORKLOOP
                            && id == ch.ident
                            && (okn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0
                        {
                            okn.watch_fflags |= NOTE_WL_SYNC_WAKE;
                        }
                    }
                }
            }
            if ch.filter == EVFILT_USER && (ch.flags & (EV_ADD | EV_DELETE)) == 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.pending_fflags = crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
                        kn.pending_fflags,
                        ch.fflags,
                    );
                    if (ch.fflags & NOTE_TRIGGER) != 0 {
                        kn.triggered = true;
                    }
                } else {
                    if max_events > 0 && ready.len() < max_events {
                        ready.push(KeventQosWire {
                            ident: ch.ident,
                            filter: ch.filter,
                            flags: EV_ERROR,
                            qos: ch.qos,
                            udata: ch.udata,
                            fflags: 0,
                            xflags: 0,
                            data: Errno::Enoent.code() as i64,
                            ext: ch.ext,
                        });
                    }
                    continue;
                }
            }
            if !error_events_only && max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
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

        if max_events == 0 || error_events_only {
            return ready;
        }
        let poll_now_ns = monotonic_ns();
        let keys: Vec<(i16, u64, u64)> = g.keys().copied().collect();
        for key in keys {
            if ready.len() >= max_events {
                break;
            }
            let remove_oneshot = {
                let Some(kn) = g.get_mut(&key) else {
                    continue;
                };
                if !kn.enabled {
                    continue;
                }
                if let Some(want_mgr) = event_mgr_filter {
                    let is_mgr = ((kn.qos as u32) & crate::psynch_consts::PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0;
                    if is_mgr != want_mgr {
                        continue;
                    }
                }

                if let Some(poll_fn) = fd_poll {
                    if kn.filter == EVFILT_READ {
                        let (readable, writable) = poll_fn(kn.ident as i32);
                        let vtag = match fd_vnode_path {
                            Some(vfn) => {
                                let cur = vfn(kn.ident as i32);
                                kn.vnode_path = cur.clone();
                                cur
                            }
                            None => kn.vnode_path.clone(),
                        };
                        if let Some((pty_rd, peer_eof)) = (readable > 0 || writable)
                            .then(|| vtag.as_deref().and_then(crate::ipc_tty::poll_pty_evfilt_read))
                            .flatten()
                        {
                            kn.data = pty_rd as i64;
                            kn.pty_eof = peer_eof;
                            kn.triggered = pty_rd > 0 || peer_eof;
                        } else {
                            kn.pty_eof = false;
                            kn.data = readable as i64;
                            kn.triggered = readable > 0;
                        }
                    } else if kn.filter == EVFILT_WRITE {
                        let (_, writable) = poll_fn(kn.ident as i32);
                        if writable {
                            kn.data = 4096;
                            kn.triggered = true;
                        } else {
                            kn.triggered = false;
                        }
                    }
                }

                if kn.filter == EVFILT_MACHPORT {
                    let pname = PortName(kn.ident as u32);
                    let pending = ipc.pending_messages_on_port_or_pset(pname).unwrap_or(0);
                    if pending > 0 {
                        if (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0 {
                            let member_pn = ipc
                                .first_ready_member_on_port_or_pset(pname)
                                .unwrap_or(pname);
                            kn.data = member_pn.raw() as i64;
                        } else {
                            kn.data = pending as i64;
                        }
                        kn.triggered = true;
                    } else {
                        kn.triggered = false;
                    }
                }

                if kn.filter == EVFILT_TIMER {
                    if kn.timer_deadline_ns < u64::MAX && poll_now_ns >= kn.timer_deadline_ns {
                        let elapsed = poll_now_ns.saturating_sub(kn.timer_deadline_ns);
                        let expirations = if kn.timer_period_ns > 0 {
                            (elapsed / kn.timer_period_ns).saturating_add(1)
                        } else {
                            1
                        };
                        kn.data = expirations as i64;
                        kn.triggered = true;
                        if kn.timer_period_ns > 0 {
                            kn.timer_deadline_ns = poll_now_ns.saturating_add(kn.timer_period_ns);
                        } else {
                            kn.timer_deadline_ns = u64::MAX;
                        }
                    } else {
                        kn.triggered = false;
                    }
                }

                if !kn.triggered {
                    continue;
                }

                if kn.filter == EVFILT_WORKLOOP && (kn.watch_fflags & NOTE_WL_THREAD_REQUEST) != 0 {
                    let wl_va = if kn.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
                        kn.ext[EV_EXTIDX_WL_ADDR]
                    } else {
                        self.wl_state_va.load(Ordering::Acquire)
                    };
                    if wl_va >= 0x1000 {
                        if let Some(read_fn) = vm_read_u64 {
                            if let Some(dq_state) = read_fn(wl_va) {
                                if (dq_state >> 32) != 0 {
                                    if (dq_state
                                        & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK)
                                        != 0
                                    {
                                        continue;
                                    }
                                    let is_base_wlh = (dq_state
                                        & crate::psynch_consts::DISPATCH_QUEUE_ROLE_MASK)
                                        == crate::psynch_consts::DISPATCH_QUEUE_ROLE_BASE_WLH;
                                    let is_enqueued = (dq_state
                                        & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED)
                                        != 0;
                                    let on_mgr = (dq_state
                                        & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED_ON_MGR)
                                        != 0;
                                    if !is_base_wlh || !is_enqueued || on_mgr {
                                        kn.triggered = false;
                                        kn.pending_fflags = 0;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }

                let out_fflags = if (kn.filter == EVFILT_MACHPORT
                    && (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0)
                    || matches!(kn.filter, EVFILT_TIMER | EVFILT_SIGNAL)
                {
                    0
                } else if kn.filter == EVFILT_USER {
                    kn.pending_fflags & 0x00FF_FFFF
                } else if kn.pending_fflags != 0 {
                    kn.pending_fflags
                } else {
                    kn.watch_fflags
                };

                let extra_flags = if kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0 {
                    EV_ONESHOT
                        | EV_EOF
                        | if (kn.flags & EV_UDATA_SPECIFIC) != 0 { EV_DELETE } else { 0 }
                } else if kn.filter == EVFILT_READ && kn.pty_eof {
                    EV_EOF
                } else {
                    0
                };
                let mut out_ext = kn.ext;
                if kn.filter == EVFILT_TIMER {
                    out_ext[0] = 0;
                }
                ready.push(KeventQosWire {
                    ident: kn.ident,
                    filter: kn.filter,
                    flags: (kn.flags & !(EV_ADD | EV_ENABLE | EV_DISABLE | EV_RECEIPT | EV_VANISHED)) | extra_flags,
                    qos: kn.qos,
                    udata: kn.udata,
                    fflags: out_fflags,
                    xflags: 0,
                    data: kn.data,
                    ext: out_ext,
                });

                if kn.filter == EVFILT_USER {
                    kn.triggered = false;
                    if (kn.flags & EV_CLEAR) != 0 {
                        kn.pending_fflags = 0;
                    }
                } else if (kn.flags & EV_CLEAR) != 0
                    || matches!(
                        kn.filter,
                        EVFILT_MACHPORT
                            | EVFILT_WORKLOOP
                            | EVFILT_TIMER
                            | EVFILT_SIGNAL
                            | EVFILT_PROC
                    )
                {
                    kn.triggered = false;
                    kn.pending_fflags = 0;
                    if kn.filter == EVFILT_SIGNAL {
                        kn.data = 0;
                    }
                }
                if (kn.flags & EV_DISPATCH) != 0 {
                    kn.enabled = false;
                }
                (kn.flags & EV_ONESHOT) != 0
                    || (kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0)
            };
            if remove_oneshot {
                g.remove(&key);
            }
        }
        ready
    }
}
