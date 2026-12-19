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
#[path = "kqueue_workloop.rs"]
mod kqueue_workloop;

pub use crate::kqueue_consts::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcSpace, PortName};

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
}
