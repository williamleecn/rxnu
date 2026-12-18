//! Exact XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! subsystem supporting `libdispatch` (`Grand Central Dispatch`), PID 1 `/sbin/launchd`, and Stage M52 `EVFILT_VNODE`:
//! - `EVFILT_READ` (`-1`), `EVFILT_WRITE` (`-2`), `EVFILT_VNODE` (`-4`: `NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/`NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`),
//!   `EVFILT_PROC` (`-5`: `NOTE_EXIT`/`NOTE_FORK`/`NOTE_EXEC`/`NOTE_EXITSTATUS`),
//!   `EVFILT_SIGNAL` (`-6`), `EVFILT_TIMER` (`-7`: real `monotonic_ns()` deadline tracking with `NOTE_SECONDS`/`NOTE_USECONDS`/`NOTE_NSECONDS`/`NOTE_MACHTIME`),
//!   `EVFILT_MACHPORT` (`-8`), `EVFILT_USER` (`-10`), and `EVFILT_WORKLOOP` (`-17`).

#[path = "kqueue_legacy.rs"]
mod kqueue_legacy;
#[path = "kqueue_notify_poll.rs"]
mod kqueue_notify_poll;
#[path = "kqueue_workloop.rs"]
mod kqueue_workloop;

use crate::errno::Errno;
pub use crate::kqueue_consts::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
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
    in_flight_oneshots: IrqSpinLock<Vec<(u64, i16, u64, u64)>>,
    wl_state_va: AtomicU64,
}

impl KqueueInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            notes: IrqSpinLock::new(BTreeMap::new()),
            in_flight_oneshots: IrqSpinLock::new(Vec::new()),
            wl_state_va: AtomicU64::new(0),
        })
    }

    pub fn record_in_flight_oneshots_for_tid(&self, tid: u64, events: &[KeventQosWire]) {
        const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
        let mut g = self.in_flight_oneshots.lock();
        for ev in events {
            if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2
                && (ev.flags & (EV_ONESHOT | EV_DELETE)) != 0
            {
                let item = (tid, ev.filter, ev.ident, ev.udata);
                if !g.contains(&item) {
                    g.push(item);
                }
            }
        }
    }

    pub fn clear_in_flight_oneshots_for_tid(&self, tid: u64) {
        let mut g = self.in_flight_oneshots.lock();
        if !g.is_empty() {
            g.retain(|e| e.0 != tid);
        }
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
            if kn.triggered || kn.defer_delete {
                return true;
            }
            match kn.filter {
                EVFILT_TIMER => kn.timer_deadline_ns < u64::MAX && now_ns >= kn.timer_deadline_ns,
                EVFILT_MACHPORT => {
                    let pname = PortName(kn.ident as u32);
                    !ipc.is_active_receive_or_pset(pname)
                        || ipc.first_ready_member_on_port_or_pset(pname).is_some()
                }
                EVFILT_READ | EVFILT_WRITE => true,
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
            }
            return;
        }
        for (_, kn) in g.range_mut((filter, ident, 0)..=(filter, ident, u64::MAX)) {
            kn.enabled = enabled;
            if enabled && kn.defer_delete {
                kn.triggered = true;
            }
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

    pub fn process_workq_qos_bucket(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        event_mgr_bucket: bool,
        max_events: usize,
    ) -> Vec<KeventQosWire> {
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

        if !changes.is_empty() {
            let batch_sync_wait_ident = kqueue_workloop::find_batch_sync_wait_ident(changes);
            let mut batch_owner_confirmed_other = false;

            for raw_ch in changes {
                let mut ch = *raw_ch;
                let key = resolve_knote_key(&g, ch.filter, ch.ident, ch.flags, ch.udata);
                let Some(wl_state_verified_unchanged) = self.preprocess_workloop_change(
                    &mut g,
                    key,
                    &mut ch,
                    vm_read_u64,
                    batch_sync_wait_ident,
                    &mut batch_owner_confirmed_other,
                    &mut ready,
                    max_events,
                    error_events_only,
                ) else {
                    continue;
                };

                if (ch.flags & EV_DELETE) != 0 {
                    const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
                    if (ch.flags & EV_ENABLE) == 0 {
                        if let Some(kn) = g.get_mut(&key) {
                            if (kn.flags & EV_DISPATCH2) == EV_DISPATCH2 && !kn.enabled {
                                kn.defer_delete = true;
                                push_error_if_room(
                                    &mut ready,
                                    &ch,
                                    ch.flags | EV_ERROR,
                                    ch.fflags,
                                    Errno::Einprogress.code() as i64,
                                    max_events,
                                );
                                continue;
                            }
                        } else if (ch.flags & EV_UDATA_SPECIFIC) != 0
                            && self.in_flight_oneshots.lock().iter().any(|&(_, f, id, ud)| {
                                f == ch.filter && id == ch.ident && ud == ch.udata
                            })
                        {
                            push_error_if_room(
                                &mut ready,
                                &ch,
                                ch.flags | EV_ERROR,
                                ch.fflags,
                                Errno::Einprogress.code() as i64,
                                max_events,
                            );
                            continue;
                        }
                    } else if (ch.flags & EV_UDATA_SPECIFIC) != 0 {
                        let mut infl = self.in_flight_oneshots.lock();
                        if !infl.is_empty() {
                            infl.retain(|&(_, f, id, ud)| {
                                !(f == ch.filter && id == ch.ident && ud == ch.udata)
                            });
                        }
                    }
                    let removed = g.remove(&key);
                    if removed.is_none()
                        && matches!(ch.filter, EVFILT_WORKLOOP | EVFILT_VNODE)
                        && (ch.flags & EV_ADD) == 0
                    {
                        push_error_if_room(&mut ready, &ch, ch.flags | EV_ERROR, ch.fflags, Errno::Enoent.code() as i64, max_events);
                        continue;
                    }
                    push_receipt_if_needed(&mut ready, &ch, max_events, error_events_only);
                    continue;
                }

                if (ch.flags & EV_ADD) != 0 {
                    if (ch.flags & EV_UDATA_SPECIFIC) != 0 {
                        let mut infl = self.in_flight_oneshots.lock();
                        if !infl.is_empty() {
                            infl.retain(|&(_, f, id, ud)| {
                                !(f == ch.filter && id == ch.ident && ud == ch.udata)
                            });
                        }
                    }
                    let resolved_vnode = if ch.filter == EVFILT_VNODE {
                        if let Some(vpath_fn) = fd_vnode_path {
                            match vpath_fn(ch.ident as i32).filter(|p| !p.starts_with("__pty_")) {
                                Some(p) => Some(p),
                                None => {
                                    push_error_if_room(&mut ready, &ch, ch.flags | EV_ERROR, ch.fflags, Errno::Ebadf.code() as i64, max_events);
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
                    let eff_flags =
                        if ch.filter == EVFILT_TIMER && (ch.fflags & NOTE_ABSOLUTE) != 0 {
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
                        vnode_path: None,
                        timer_period_ns: period_ns,
                        timer_deadline_ns: deadline_ns,
                        pty_eof: false,
                        triggered: timer_immediate,
                        enabled: (ch.flags & EV_DISABLE) == 0,
                        defer_delete: false,
                    });
                    let prev_wl_sync = kqueue_workloop::preserved_workloop_sync_bits(
                        &ch,
                        entry.watch_fflags,
                        wl_state_verified_unchanged,
                        batch_owner_confirmed_other,
                    );
                    entry.defer_delete = false;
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
                        entry.pending_fflags =
                            crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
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
                        if kn.defer_delete {
                            kn.triggered = true;
                        } else {
                            if ch.qos != 0 {
                                kn.qos = ch.qos;
                            }
                            if ch.udata != 0 && (kn.flags & EV_UDATA_SPECIFIC) == 0 {
                                kn.udata = ch.udata;
                            }
                            if ch.fflags != 0 {
                                kn.watch_fflags = ch.fflags & !NOTE_TRIGGER;
                            }
                            if ch.ext != [0; 4] {
                                kn.ext = ch.ext;
                            }
                            if ch.filter == EVFILT_TIMER && ch.data != 0 {
                                let eff_ff =
                                    if ch.fflags != 0 { ch.fflags } else { kn.watch_fflags };
                                let (p_ns, d_ns) =
                                    compute_timer_schedule_ns(ch.data, eff_ff, now_ns);
                                kn.timer_period_ns = p_ns;
                                kn.timer_deadline_ns = d_ns;
                                kn.triggered = now_ns >= d_ns;
                            }
                        }
                    }
                }

                if ch.filter == EVFILT_WORKLOOP {
                    kqueue_workloop::postprocess_workloop_change(&mut g, key, &ch);
                }
                if ch.filter == EVFILT_USER && (ch.flags & (EV_ADD | EV_DELETE)) == 0 {
                    if let Some(kn) = g.get_mut(&key) {
                        kn.pending_fflags =
                            crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
                                kn.pending_fflags,
                                ch.fflags,
                            );
                        if (ch.fflags & NOTE_TRIGGER) != 0 {
                            kn.triggered = true;
                        }
                    } else {
                        push_error_if_room(&mut ready, &ch, EV_ERROR, 0, Errno::Enoent.code() as i64, max_events);
                        continue;
                    }
                }
                push_receipt_if_needed(&mut ready, &ch, max_events, error_events_only);
            }
        }

        if max_events == 0 || error_events_only || ready.len() >= max_events {
            return ready;
        }
        let poll_now_ns = if changes.is_empty() { now_ns } else { monotonic_ns() };
        let polled = self.poll_ready_knotes(
            &mut g,
            ipc,
            fd_poll,
            fd_vnode_path,
            vm_read_u64,
            max_events - ready.len(),
            event_mgr_filter,
            poll_now_ns,
        );
        if ready.is_empty() {
            polled
        } else {
            ready.extend(polled);
            ready
        }
    }
}
