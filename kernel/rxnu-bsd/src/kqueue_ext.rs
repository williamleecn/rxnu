#![forbid(unsafe_code)]

//! `KqueueInstance` `kevent_qos` (`#374`) batch registration (`EV_ADD`, `EV_DELETE`, `EV_ENABLE`,
//! `EV_DISABLE`), timer schedule conversion, knote key resolution, and poll dispatch pipeline.

#[path = "kqueue_ext_p65.rs"]
mod kqueue_ext_p65;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::time::wall_clock_unix_us;
use rxnu_mach::IpcSpace;
use crate::errno::Errno;
use super::*;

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

impl KqueueInstance {

    #[allow(clippy::too_many_arguments)]
    fn process_qos_inner(
        &self,
        ipc: Option<&IpcSpace>,
        mp_snap: Option<&MachPortPollSnapshot>,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        event_mgr_filter: Option<bool>,
        in_flight_owner_tid: Option<u64>,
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
                            && self.has_in_flight_oneshots()
                            && {
                                let mut infl = self.in_flight_oneshots.lock();
                                let mut hit = false;
                                for entry in infl.iter_mut() {
                                    if entry.1 == ch.filter && entry.2 == ch.ident && entry.3 == ch.udata {
                                        entry.4 = true;
                                        hit = true;
                                    }
                                }
                                hit
                            }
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
                    } else if (ch.flags & EV_UDATA_SPECIFIC) != 0 && self.has_in_flight_oneshots() {
                        let mut infl = self.in_flight_oneshots.lock();
                        if !infl.is_empty() {
                            infl.retain(|&(_, f, id, ud, _)| {
                                !(f == ch.filter && id == ch.ident && ud == ch.udata)
                            });
                        }
                    }
                    let removed = g.remove(&key);
                    if removed.is_none()
                        && matches!(ch.filter, EVFILT_WORKLOOP | EVFILT_VNODE)
                        && (ch.flags & EV_ADD) == 0
                    {
                        push_error_if_room(
                            &mut ready,
                            &ch,
                            ch.flags | EV_ERROR,
                            ch.fflags,
                            Errno::Enoent.code() as i64,
                            max_events,
                        );
                        continue;
                    }
                    push_receipt_if_needed(&mut ready, &ch, max_events, error_events_only);
                    continue;
                }

                if (ch.flags & EV_ADD) != 0 {
                    if (ch.flags & EV_UDATA_SPECIFIC) != 0 && self.has_in_flight_oneshots() {
                        let mut infl = self.in_flight_oneshots.lock();
                        if !infl.is_empty() {
                            infl.retain(|&(_, f, id, ud, _)| {
                                !(f == ch.filter && id == ch.ident && ud == ch.udata)
                            });
                        }
                    }
                    let resolved_vnode = if ch.filter == EVFILT_VNODE {
                        if let Some(vpath_fn) = fd_vnode_path {
                            match vpath_fn(ch.ident as i32).filter(|p| !p.starts_with("__pty_")) {
                                Some(p) => Some(p),
                                None => {
                                    push_error_if_room(
                                        &mut ready,
                                        &ch,
                                        ch.flags | EV_ERROR,
                                        ch.fflags,
                                        Errno::Ebadf.code() as i64,
                                        max_events,
                                    );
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
                        sock_delivered_level: 0,
                        sock_eof: false,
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
                    if ch.filter == EVFILT_SOCK {
                        entry.sock_delivered_level &=
                            (entry.watch_fflags & EVFILT_SOCK_LEVEL_TRIGGER_MASK) | (1 << 31);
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
                    if !g.contains_key(&key)
                        && (ch.flags & EV_UDATA_SPECIFIC) != 0
                        && self.has_in_flight_oneshots()
                    {
                        let ack_hit = {
                            let mut infl = self.in_flight_oneshots.lock();
                            if let Some(pos) = infl.iter().position(|e| {
                                e.1 == ch.filter && e.2 == ch.ident && e.3 == ch.udata && e.4
                            }) {
                                infl.swap_remove(pos);
                                true
                            } else {
                                false
                            }
                        };
                        if ack_hit {
                            g.insert(
                                (ch.filter, ch.ident, ch.udata),
                                Knote {
                                    ident: ch.ident,
                                    filter: ch.filter,
                                    flags: EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
                                    qos: ch.qos,
                                    udata: ch.udata,
                                    watch_fflags: 0,
                                    pending_fflags: 0,
                                    data: 0,
                                    ext: [0; 4],
                                    vnode_path: None,
                                    timer_period_ns: 0,
                                    timer_deadline_ns: 0,
                                    sock_delivered_level: 0,
                                    sock_eof: false,
                                    pty_eof: false,
                                    triggered: true,
                                    enabled: true,
                                    defer_delete: true,
                                },
                            );
                            continue;
                        }
                    }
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
                                if ch.filter == EVFILT_SOCK {
                                    kn.sock_delivered_level &=
                                        (kn.watch_fflags & EVFILT_SOCK_LEVEL_TRIGGER_MASK)
                                            | (1 << 31);
                                }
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
                        push_error_if_room(
                            &mut ready,
                            &ch,
                            EV_ERROR,
                            0,
                            Errno::Enoent.code() as i64,
                            max_events,
                        );
                        continue;
                    }
                }
                push_receipt_if_needed(&mut ready, &ch, max_events, error_events_only);
            }
        }

        if max_events == 0 || error_events_only || ready.len() >= max_events {
            if !changes.is_empty() {
                self.refresh_summary(&mut g);
            }
            return ready;
        }
        let mut promoted_prev = false;
        if let Some(tid) = in_flight_owner_tid.filter(|&t| t != 0) {
            promoted_prev = self.retire_or_promote_in_flight_for_tid_locked(&mut g, tid);
        }
        if !changes.is_empty() || promoted_prev {
            self.refresh_summary(&mut g);
        }
        let poll_now_ns = if changes.is_empty() { now_ns } else { monotonic_ns() };
        let polled = self.poll_ready_knotes(
            &mut g,
            ipc,
            mp_snap,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            vm_read_u64,
            max_events - ready.len(),
            event_mgr_filter,
            poll_now_ns,
            in_flight_owner_tid,
        );
        if !changes.is_empty() || !polled.is_empty() {
            self.refresh_summary(&mut g);
        }
        if ready.is_empty() {
            polled
        } else {
            ready.extend(polled);
            ready
        }
    }
}
