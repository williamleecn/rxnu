//! Darwin `EVFILT_WORKLOOP` (`-17`) ownership discovery, `NOTE_WL_SYNC_WAIT` / `NOTE_WL_SYNC_WAKE`
//! handoff, and `NOTE_WL_THREAD_REQUEST` drain-owner / role gate helpers for `KqueueInstance`.

use super::{
    ESTALE_ERRNO, EV_DELETE, EV_DISABLE, EV_ERROR, EV_EXTIDX_WL_ADDR, EV_EXTIDX_WL_MASK,
    EV_EXTIDX_WL_VALUE, EVFILT_WORKLOOP, KeventQosWire, Knote, KqueueInstance,
    NOTE_WL_DISCOVER_OWNER, NOTE_WL_END_OWNERSHIP, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAIT,
    NOTE_WL_SYNC_WAKE, NOTE_WL_THREAD_REQUEST, push_error_if_room, push_receipt_if_needed,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

pub(super) fn find_batch_sync_wait_ident(changes: &[KeventQosWire]) -> Option<u64> {
    changes.iter().find_map(|c| {
        (c.filter == EVFILT_WORKLOOP
            && (c.flags & EV_DELETE) == 0
            && (c.fflags & NOTE_WL_SYNC_WAIT) != 0)
            .then_some(c.ident)
    })
}

pub(super) fn preserved_workloop_sync_bits(
    ch: &KeventQosWire,
    existing_watch_fflags: u32,
    wl_state_verified_unchanged: bool,
    batch_owner_confirmed_other: bool,
) -> u32 {
    if ch.filter == EVFILT_WORKLOOP && (ch.fflags & NOTE_WL_END_OWNERSHIP) == 0 {
        // When `NOTE_WL_SYNC_WAIT` verified `*WL_ADDR` still holds the old owner (`!ESTALE`),
        // any prior `NOTE_WL_SYNC_WAKE` on this slot is stale from an earlier cycle and must
        // NEVER prematurely release the waiter while the current owner still holds the queue.
        if (wl_state_verified_unchanged || batch_owner_confirmed_other)
            && (ch.fflags & NOTE_WL_SYNC_WAIT) != 0
            && (ch.fflags & NOTE_WL_SYNC_WAKE) == 0
        {
            0
        } else {
            existing_watch_fflags & (NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE)
        }
    } else {
        0
    }
}

fn clear_workloop_sync_wake_for_ident(g: &mut BTreeMap<(i16, u64, u64), Knote>, ident: u64) {
    for (_, okn) in g.range_mut((EVFILT_WORKLOOP, ident, 0)..=(EVFILT_WORKLOOP, ident, u64::MAX)) {
        okn.watch_fflags &= !NOTE_WL_SYNC_WAKE;
        okn.pending_fflags &= !NOTE_WL_SYNC_WAKE;
    }
}

fn propagate_workloop_sync_wake(g: &mut BTreeMap<(i16, u64, u64), Knote>, ident: u64) {
    for (_, okn) in g.range_mut((EVFILT_WORKLOOP, ident, 0)..=(EVFILT_WORKLOOP, ident, u64::MAX)) {
        if (okn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0 {
            okn.watch_fflags |= NOTE_WL_SYNC_WAKE;
        }
    }
}

pub(super) fn postprocess_workloop_change(
    g: &mut BTreeMap<(i16, u64, u64), Knote>,
    key: (i16, u64, u64),
    ch: &KeventQosWire,
) {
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
        propagate_workloop_sync_wake(g, ch.ident);
    }
}

impl KqueueInstance {
    /// Returns the cached or registered `EVFILT_WORKLOOP` user-space `dq_state` address (`>= 0x1000`),
    /// or `0` if none is registered on this kqueue.
    pub fn effective_workloop_state_va(&self) -> u64 {
        let cached = self.wl_state_va.load(Ordering::Acquire);
        if cached >= 0x1000 {
            return cached;
        }
        let g = self.notes.read();
        for (&(filt, _, _), kn) in g.iter() {
            let va = kn.ext[EV_EXTIDX_WL_ADDR];
            if filt == EVFILT_WORKLOOP
                && (kn.watch_fflags & NOTE_WL_THREAD_REQUEST) != 0
                && va >= 0x1000
            {
                self.wl_state_va.store(va, Ordering::Release);
                return va;
            }
        }
        0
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
                    if filt == EVFILT_WORKLOOP
                        && (kn.watch_fflags & NOTE_WL_THREAD_REQUEST) != 0
                        && kn.ext[EV_EXTIDX_WL_ADDR] >= 0x1000
                    {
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
        for (_, kn) in g.range_mut(
            (EVFILT_WORKLOOP, waiter_ident, 0)..=(EVFILT_WORKLOOP, waiter_ident, u64::MAX),
        ) {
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
            clear_workloop_sync_wake_for_ident(&mut g, waiter_ident);
            self.refresh_summary(&mut g);
        }
        !still_waiting
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn preprocess_workloop_change(
        &self,
        g: &mut BTreeMap<(i16, u64, u64), Knote>,
        key: (i16, u64, u64),
        ch: &mut KeventQosWire,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        batch_sync_wait_ident: Option<u64>,
        batch_owner_confirmed_other: &mut bool,
        ready: &mut Vec<KeventQosWire>,
        max_events: usize,
        error_events_only: bool,
    ) -> Option<bool> {
        if ch.filter != EVFILT_WORKLOOP {
            return Some(false);
        }
        let is_waiter_discover_owner = (ch.fflags & NOTE_WL_DISCOVER_OWNER) != 0
            && batch_sync_wait_ident.is_some_and(|w| w != ch.ident);

        let mut wl_state_verified_unchanged = false;
        if ch.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
            // CRITICAL: Only `NOTE_WL_THREAD_REQUEST` carries `&wl->dq_state` in `EV_EXTIDX_WL_ADDR`!
            // `NOTE_WL_DISCOVER_OWNER` / `NOTE_WL_SYNC_WAIT` carry transient `&os_unfair_lock` /
            // `&dispatch_once_t` addresses and MUST NEVER overwrite `self.wl_state_va`!
            if (ch.fflags & NOTE_WL_THREAD_REQUEST) != 0 {
                self.wl_state_va
                    .store(ch.ext[EV_EXTIDX_WL_ADDR], Ordering::Release);
            }
            if let Some(actual) = vm_read_u64.and_then(|read_u64| read_u64(ch.ext[EV_EXTIDX_WL_ADDR])) {
                if is_waiter_discover_owner {
                    if let Some(waiter_id) = batch_sync_wait_ident {
                        let actual_owner = (actual as u32) & !3u32;
                        let waiter_owner = (waiter_id as u32) & !3u32;
                        if actual_owner != 0 && actual_owner != waiter_owner {
                            *batch_owner_confirmed_other = true;
                        }
                    }
                }
                let expected = ch.ext[EV_EXTIDX_WL_VALUE];
                let mask = ch.ext[EV_EXTIDX_WL_MASK];
                ch.ext[EV_EXTIDX_WL_VALUE] = actual;
                if mask != 0 && (actual & mask) != (expected & mask) {
                    if (ch.fflags & NOTE_WL_IGNORE_ESTALE) == 0 {
                        push_error_if_room(
                            ready,
                            ch,
                            ch.flags | EV_ERROR,
                            ch.fflags,
                            ESTALE_ERRNO,
                            max_events,
                        );
                    } else {
                        push_receipt_if_needed(ready, ch, max_events, error_events_only);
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
                        clear_workloop_sync_wake_for_ident(g, ch.ident);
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
                            sock_delivered_level: 0,
                            sock_eof: false,
                            pty_eof: false,
                            triggered: false,
                            enabled: false,
                            defer_delete: false,
                        });
                        entry.watch_fflags |= NOTE_WL_SYNC_WAKE;
                        propagate_workloop_sync_wake(g, ch.ident);
                    }
                    return None;
                }
                if mask != 0 {
                    wl_state_verified_unchanged = true;
                }
            }
        }

        if (ch.fflags & NOTE_WL_DISCOVER_OWNER) != 0 {
            g.remove(&(EVFILT_WORKLOOP, 0, 0));
            if ch.ident == 0 || is_waiter_discover_owner {
                push_receipt_if_needed(ready, ch, max_events, error_events_only);
                return None;
            }
        }
        if (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0
            && (ch.fflags & NOTE_WL_SYNC_WAKE) == 0
            && ch.ident != 0
        {
            clear_workloop_sync_wake_for_ident(g, ch.ident);
        }
        Some(wl_state_verified_unchanged)
    }

    pub(super) fn allow_workloop_thread_request_emit(
        &self,
        kn: &mut Knote,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
    ) -> bool {
        let wl_va = if kn.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
            kn.ext[EV_EXTIDX_WL_ADDR]
        } else {
            self.wl_state_va.load(Ordering::Acquire)
        };
        if wl_va >= 0x1000 {
            if let Some(dq_state) = vm_read_u64.and_then(|read_fn| read_fn(wl_va)) {
                if (dq_state >> 32) != 0 {
                    if (dq_state & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK) != 0 {
                        return false;
                    }
                    let is_base_wlh = (dq_state & crate::psynch_consts::DISPATCH_QUEUE_ROLE_MASK)
                        == crate::psynch_consts::DISPATCH_QUEUE_ROLE_BASE_WLH;
                    let is_enqueued =
                        (dq_state & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED) != 0;
                    let on_mgr =
                        (dq_state & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED_ON_MGR) != 0;
                    if !is_base_wlh || !is_enqueued || on_mgr {
                        kn.triggered = false;
                        kn.pending_fflags = 0;
                        return false;
                    }
                }
            }
        }
        true
    }
}
