//! Process, signal, vnode notification delivery, timer deadline query, and zero-`Vec`
//! single-pass `poll_ready_knotes` engine for `KqueueInstance`.

use super::{
    EV_ADD, EV_CLEAR, EV_DELETE, EV_DISABLE, EV_DISPATCH, EV_ENABLE, EV_EOF, EV_ONESHOT,
    EV_RECEIPT, EV_UDATA_SPECIFIC, EV_VANISHED, EVFILT_MACHPORT, EVFILT_PROC, EVFILT_READ,
    EVFILT_SIGNAL, EVFILT_SOCK, EVFILT_SOCK_ALL_MASK, EVFILT_SOCK_LEVEL_TRIGGER_MASK, EVFILT_TIMER,
    EVFILT_USER, EVFILT_VNODE, EVFILT_WORKLOOP, EVFILT_WRITE, KeventQosWire, Knote, KqueueInstance,
    MACH_RCV_MSG_FFLAG, NOTE_CHILD, NOTE_CONNECTED, NOTE_CONNRESET, NOTE_DISCONNECTED, NOTE_EXIT,
    NOTE_EXITSTATUS, NOTE_FORK, NOTE_READCLOSED, NOTE_RENAME, NOTE_RESUME, NOTE_TRACK,
    NOTE_WL_THREAD_REQUEST, NOTE_WRITECLOSED, SOCKEV_CONNECTED, SOCKEV_DISCONNECTED,
};
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_mach::{IpcSpace, PortName};

impl KqueueInstance {
    /// Delivers an `EVFILT_PROC` lifecycle notification (`NOTE_EXIT`, `NOTE_FORK`, `NOTE_EXEC`, `NOTE_SIGNAL`)
    /// and propagates `NOTE_TRACK` (`0x1`) onto newly forked children with `NOTE_CHILD` (`0x4`).
    pub fn notify_proc_event(&self, pid: u32, event_fflag: u32, status_or_child_data: i64) {
        if self.active_proc_knote_count() == 0 {
            return;
        }
        let mut g = self.notes.lock();
        let mut tracked_children: Vec<((i16, u64, u64), Knote)> = Vec::new();
        for (&(_, _, key_udata), kn) in
            g.range_mut((EVFILT_PROC, pid as u64, 0)..=(EVFILT_PROC, pid as u64, u64::MAX))
        {
            let mask = if kn.watch_fflags == 0 {
                NOTE_EXIT
            } else {
                kn.watch_fflags
            };
            if event_fflag == NOTE_FORK && (mask & NOTE_TRACK) != 0 && status_or_child_data > 0 {
                let child_ident = status_or_child_data as u64;
                let mut child_kn = kn.clone();
                child_kn.ident = child_ident;
                child_kn.pending_fflags = NOTE_CHILD;
                child_kn.data = pid as i64;
                child_kn.triggered = true;
                child_kn.defer_delete = false;
                tracked_children.push(((EVFILT_PROC, child_ident, key_udata), child_kn));
                if (mask & NOTE_FORK) != 0 {
                    kn.pending_fflags |= NOTE_FORK;
                    kn.data = status_or_child_data;
                    kn.triggered = true;
                }
                continue;
            }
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
        let changed = !tracked_children.is_empty();
        for (ckey, ckn) in tracked_children {
            g.entry(ckey).or_insert(ckn);
        }
        if changed || g.range((EVFILT_PROC, pid as u64, 0)..=(EVFILT_PROC, pid as u64, u64::MAX)).next().is_some() {
            self.refresh_summary(&mut g);
        }
    }

    pub fn notify_proc_exit(&self, pid: u32, exit_status: i32) {
        self.notify_proc_event(pid, NOTE_EXIT, exit_status as i64);
    }

    /// Delivers an `EVFILT_SIGNAL` knote notification when `signo` is posted to the process.
    pub fn notify_signal(&self, signo: u32) {
        if self.is_empty() {
            return;
        }
        let mut g = self.notes.lock();
        let mut changed = false;
        for (_, kn) in
            g.range_mut((EVFILT_SIGNAL, signo as u64, 0)..=(EVFILT_SIGNAL, signo as u64, u64::MAX))
        {
            kn.data = kn.data.saturating_add(1).max(1);
            kn.triggered = true;
            changed = true;
        }
        if changed {
            self.refresh_summary(&mut g);
        }
    }

    /// Delivers an `EVFILT_VNODE` notification (`NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/
    /// `NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`) to all knotes watching `canonical_path`.
    /// Returns `true` if at least one knote was triggered.
    pub fn notify_vnode_event(&self, canonical_path: &str, vnode_fflags: u32) -> bool {
        if !self.has_vnode_watches() {
            return false;
        }
        let mut g = self.notes.lock();
        let mut matched_any = false;
        for (&(filt, _, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(canonical_path) {
                let matched = kn.watch_fflags & vnode_fflags;
                if matched != 0 {
                    kn.pending_fflags |= matched;
                    kn.triggered = true;
                    matched_any = true;
                }
            }
        }
        if matched_any {
            self.refresh_summary(&mut g);
        }
        matched_any
    }

    /// Fires `NOTE_RENAME` on all `EVFILT_VNODE` knotes attached to `old_canonical` and updates
    /// their bound vnode path to `new_canonical` so subsequent writes/unlinks continue tracking the open vnode!
    /// Returns `true` if at least one knote was triggered.
    pub fn notify_vnode_rename(&self, old_canonical: &str, new_canonical: &str) -> bool {
        if !self.has_vnode_watches() {
            return false;
        }
        let mut g = self.notes.lock();
        let mut matched_any = false;
        for (&(filt, _, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(old_canonical) {
                kn.vnode_path = Some(String::from(new_canonical));
                if (kn.watch_fflags & NOTE_RENAME) != 0 {
                    kn.pending_fflags |= NOTE_RENAME;
                    kn.triggered = true;
                    matched_any = true;
                }
            }
        }
        if matched_any {
            self.refresh_summary(&mut g);
        }
        matched_any
    }

    /// Returns the earliest `monotonic_ns()` deadline among enabled `EVFILT_TIMER` knotes, if any.
    #[inline]
    pub fn earliest_timer_deadline_ns(&self) -> Option<u64> {
        let v = self.earliest_timer_ns.load(core::sync::atomic::Ordering::Acquire);
        (v < u64::MAX).then_some(v)
    }

    /// Returns the earliest armed (`< u64::MAX`) `EVFILT_TIMER` deadline, optionally filtered by `EventManager` QoS bucket.
    #[inline]
    pub fn earliest_timer_deadline_ns_for_bucket(
        &self,
        event_mgr_bucket: Option<bool>,
    ) -> Option<u64> {
        let v = match event_mgr_bucket {
            None => self.earliest_timer_ns.load(core::sync::atomic::Ordering::Acquire),
            Some(true) => self.earliest_mgr_timer_ns.load(core::sync::atomic::Ordering::Acquire),
            Some(false) => self.earliest_non_mgr_timer_ns.load(core::sync::atomic::Ordering::Acquire),
        };
        (v < u64::MAX).then_some(v)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn poll_ready_knotes(
        &self,
        g: &mut super::KnoteTable,
        ipc: Option<&IpcSpace>,
        mp_snap: Option<&super::MachPortPollSnapshot>,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        max_events: usize,
        event_mgr_filter: Option<bool>,
        poll_now_ns: u64,
        in_flight_owner_tid: Option<u64>,
    ) -> Vec<KeventQosWire> {
        let mut ready = Vec::with_capacity(max_events.min(16));
        let mut oneshot_inline = [(0i16, 0u64, 0u64); 8];
        let mut oneshot_inline_len = 0usize;
        let mut oneshot_spill: Vec<(i16, u64, u64)> = Vec::new();
        let et_ns = self.earliest_timer_ns.load(core::sync::atomic::Ordering::Acquire);
        let candidates = g.collect_poll_candidates(poll_now_ns, et_ns);
        for key in candidates {
            let Some(kn) = g.get_mut(&key) else { continue; };
            if ready.len() >= max_events {
                break;
            }
            if !kn.enabled {
                continue;
            }
            if let Some(want_mgr) = event_mgr_filter {
                let is_mgr = ((kn.qos as u32)
                    & crate::psynch_consts::PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)
                    != 0;
                if is_mgr != want_mgr {
                    continue;
                }
            }

            if kn.defer_delete {
                ready.push(KeventQosWire {
                    ident: kn.ident,
                    filter: kn.filter,
                    flags: EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT | EV_DELETE,
                    qos: kn.qos,
                    udata: kn.udata,
                    fflags: 0,
                    xflags: 0,
                    data: 0,
                    ext: [0; 4],
                });
                if oneshot_inline_len < oneshot_inline.len() {
                    oneshot_inline[oneshot_inline_len] = key;
                    oneshot_inline_len += 1;
                } else {
                    oneshot_spill.push(key);
                }
                continue;
            }

            if let Some(poll_fn) = fd_poll {
                if kn.filter == EVFILT_READ {
                    let (readable, writable) = poll_fn(kn.ident as i32);
                    let pty_status = if readable > 0 || writable {
                        if let Some(vfn) = fd_vnode_path {
                            if kn
                                .vnode_path
                                .as_deref()
                                .is_none_or(|p| p.starts_with("__pty_"))
                            {
                                kn.vnode_path = vfn(kn.ident as i32);
                            }
                        }
                        kn.vnode_path
                            .as_deref()
                            .and_then(crate::ipc_tty::poll_pty_evfilt_read)
                    } else {
                        None
                    };
                    if let Some((pty_rd, peer_eof)) = pty_status {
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

            if kn.filter == EVFILT_SOCK {
                if let Some(st) = fd_sock_poll.and_then(|sock_fn| sock_fn(kn.ident as i32)) {
                    let mut fflags = kn.pending_fflags;
                    let mut level_trigger = 0u32;
                    if st.conn_reset {
                        fflags |= NOTE_CONNRESET;
                    }
                    if st.connected {
                        fflags |= NOTE_CONNECTED;
                        level_trigger |= NOTE_CONNECTED;
                    }
                    if st.disconnected {
                        fflags |= NOTE_DISCONNECTED;
                        level_trigger |= NOTE_DISCONNECTED;
                    }
                    if st.read_closed {
                        fflags |= NOTE_READCLOSED;
                        level_trigger |= NOTE_READCLOSED;
                    }
                    if st.write_closed {
                        fflags |= NOTE_WRITECLOSED;
                        level_trigger |= NOTE_WRITECLOSED;
                    }
                    fflags |= NOTE_RESUME;
                    level_trigger |= NOTE_RESUME;

                    let mask = kn.watch_fflags & EVFILT_SOCK_ALL_MASK;
                    fflags &= mask;
                    level_trigger &= mask;

                    let already_delivered =
                        level_trigger & kn.sock_delivered_level & EVFILT_SOCK_LEVEL_TRIGGER_MASK;
                    let undelivered = fflags & !already_delivered;

                    if st.last_error != 0 && (kn.sock_delivered_level & (1 << 31)) == 0 {
                        kn.pending_fflags = undelivered;
                        kn.data = st.last_error as i64;
                        kn.sock_eof = true;
                        kn.triggered = true;
                        kn.sock_delivered_level |=
                            (undelivered & EVFILT_SOCK_LEVEL_TRIGGER_MASK) | (1 << 31);
                    } else if undelivered != 0 {
                        let mut sockev_state = 0u32;
                        if st.connected {
                            sockev_state |= SOCKEV_CONNECTED;
                        }
                        if st.disconnected {
                            sockev_state |= SOCKEV_DISCONNECTED;
                        }
                        kn.pending_fflags = undelivered;
                        kn.data = sockev_state as i64;
                        kn.sock_eof = false;
                        kn.triggered = true;
                        kn.sock_delivered_level |= undelivered & EVFILT_SOCK_LEVEL_TRIGGER_MASK;
                    } else {
                        kn.sock_eof = false;
                        kn.triggered = false;
                    }
                } else {
                    kn.sock_eof = false;
                    kn.triggered = false;
                }
            }

            if kn.filter == EVFILT_MACHPORT {
                let pid_raw = kn.ident as u32;
                let pname = PortName(pid_raw);
                if let Some(sp) = ipc {
                    if !sp.is_live_receive_or_pset(pname) {
                        kn.triggered = false;
                        kn.data = 0;
                        continue;
                    }
                }
                if (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0 {
                    let mbr = mp_snap.and_then(|s| s.first_ready_member(pid_raw)).or_else(|| {
                        ipc.and_then(|sp| sp.first_ready_member_on_port_or_pset(pname))
                    });
                    kn.triggered = mbr.map(|m| { kn.data = m.raw() as i64; true }).unwrap_or(false);
                } else {
                    let cnt = mp_snap.map(|s| s.pending_count(pid_raw)).unwrap_or_else(|| {
                        ipc.and_then(|sp| sp.pending_messages_on_port_or_pset(pname).ok()).unwrap_or(0)
                    });
                    kn.triggered = if cnt > 0 { kn.data = cnt as i64; true } else { false };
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

            if kn.filter == EVFILT_WORKLOOP
                && ((kn.watch_fflags & NOTE_WL_THREAD_REQUEST) == 0
                    || !self.allow_workloop_thread_request_emit(kn, vm_read_u64))
            {
                continue;
            }

            let out_fflags = if (kn.filter == EVFILT_MACHPORT
                && (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0)
                || matches!(kn.filter, EVFILT_TIMER | EVFILT_SIGNAL)
            {
                0
            } else if kn.filter == EVFILT_USER {
                kn.pending_fflags & 0x00FF_FFFF
            } else if kn.filter == EVFILT_SOCK {
                kn.pending_fflags
            } else if kn.pending_fflags != 0 {
                kn.pending_fflags
            } else {
                kn.watch_fflags
            };

            let extra_flags = if kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0 {
                EV_ONESHOT
                    | EV_EOF
                    | if (kn.flags & EV_UDATA_SPECIFIC) != 0 {
                        EV_DELETE
                    } else {
                        0
                    }
            } else if (kn.filter == EVFILT_READ && kn.pty_eof)
                || (kn.filter == EVFILT_SOCK && kn.sock_eof)
            {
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
                flags: (kn.flags & !(EV_ADD | EV_ENABLE | EV_DISABLE | EV_RECEIPT | EV_VANISHED))
                    | extra_flags,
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
                        | EVFILT_SOCK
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
            let remove_oneshot = (kn.flags & EV_ONESHOT) != 0
                || (kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0);
            if remove_oneshot {
                if oneshot_inline_len < oneshot_inline.len() {
                    oneshot_inline[oneshot_inline_len] = key;
                    oneshot_inline_len += 1;
                } else {
                    oneshot_spill.push(key);
                }
            } else {
                g.sync_key_indices(key);
            }
        }

        if let Some(owner_tid) = in_flight_owner_tid {
            const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
            let mut infl = None;
            for ev in &ready {
                if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2
                    && (ev.flags & EV_ONESHOT) != 0
                    && (ev.flags & EV_DELETE) == 0
                {
                    let list = infl.get_or_insert_with(|| self.in_flight_oneshots.lock());
                    if !list.iter().any(|e| {
                        e.0 == owner_tid && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata
                    }) {
                        if list.len() >= 4096 {
                            list.remove(0);
                        }
                        list.push((owner_tid, ev.filter, ev.ident, ev.udata, false));
                    }
                }
            }
        }
        for &key in &oneshot_inline[..oneshot_inline_len] {
            g.remove(&key);
            g.sync_key_indices(key);
        }
        for &key in &oneshot_spill {
            g.remove(&key);
            g.sync_key_indices(key);
        }
        ready
    }

    /// Atomically verifies under lock order (`ipc` held by caller, then `self.notes.lock()`)
    /// that an `EVFILT_MACHPORT` knote is still registered, not `defer_delete`d, carries the
    /// exact registered `udata`, and still targets a live receive right (or port set with a
    /// live receive-right member) BEFORE dequeuing a `QueuedKmsg` for `MACH_RCV_MSG` delivery.
    ///
    /// Returns:
    /// - `Ok(Some(..))`: knote and receive right are live; message was dequeued atomically.
    /// - `Ok(None)`: knote and receive right are live, but no message remained in the queue.
    /// - `Err(())`: knote was `EV_DELETE`d/`defer_delete`d/disabled (non-`EV_DISPATCH`), its
    ///   `udata` changed (ABA), or the target receive right was destroyed; caller MUST suppress
    ///   the stale event and MUST NOT re-enable the knote.
    pub fn try_recv_machport_kmsg_if_knote_live(
        &self,
        ipc: &mut IpcSpace,
        ident: u64,
        udata: u64,
        flags: u16,
    ) -> Result<Option<(rxnu_mach::kmsg::QueuedKmsg, PortName, u64)>, ()> {
        self.try_recv_machport_kmsg_checked(ipc, ident, udata, flags, false)
    }

    pub fn try_recv_machport_kmsg_if_knote_or_in_flight_live(
        &self,
        ipc: &mut IpcSpace,
        ident: u64,
        udata: u64,
        flags: u16,
    ) -> Result<Option<(rxnu_mach::kmsg::QueuedKmsg, PortName, u64)>, ()> {
        self.try_recv_machport_kmsg_checked(ipc, ident, udata, flags, true)
    }

    fn try_recv_machport_kmsg_checked(
        &self,
        ipc: &mut IpcSpace,
        ident: u64,
        udata: u64,
        flags: u16,
        require_in_flight_oneshot: bool,
    ) -> Result<Option<(rxnu_mach::kmsg::QueuedKmsg, PortName, u64)>, ()> {
        let g = self.notes.read();
        let is_udata_specific = (flags & EV_UDATA_SPECIFIC) != 0;
        let is_dispatch = (flags & EV_DISPATCH) != 0;
        let is_oneshot = (flags & EV_ONESHOT) != 0;

        if !is_oneshot {
            let kn = if is_udata_specific {
                g.get(&(EVFILT_MACHPORT, ident, udata))
            } else {
                g.get(&(EVFILT_MACHPORT, ident, 0)).or_else(|| {
                    g.range((EVFILT_MACHPORT, ident, 0)..=(EVFILT_MACHPORT, ident, u64::MAX))
                        .next()
                        .map(|(_, kn)| kn)
                })
            };
            let Some(kn) = kn else {
                return Err(());
            };
            if kn.udata != udata || kn.defer_delete {
                return Err(());
            }
            if !is_dispatch && !kn.enabled {
                return Err(());
            }
        } else if require_in_flight_oneshot && is_dispatch && is_udata_specific {
            if !self.has_in_flight_oneshots()
                || !self
                    .in_flight_oneshots
                    .lock()
                    .iter()
                    .any(|&(_, f, id, ud, _)| f == EVFILT_MACHPORT && id == ident && ud == udata)
            {
                return Err(());
            }
        }

        let target = PortName(ident as u32);
        if !ipc.is_live_receive_or_pset(target) {
            return Err(());
        }
        match ipc.try_recv_kmsg_from_port_or_pset(target) {
            Ok(popped) => Ok(popped),
            Err(_) => Err(()),
        }
    }

    /// Rolls back an undelivered `EV_ONESHOT` (or `EV_DELETE` ack) kevent that was removed from
    /// `self.notes` during `poll_ready_knotes` before Ring-3 delivery completed:
    /// - If `EV_DELETE` was already set on `ev` (`0x192` ack), re-inserts the `defer_delete` knote.
    /// - If a concurrent thread already cancelled via `EV_DELETE | EV_ENABLE`, leaves it retired.
    /// - If a concurrent thread hit `EINPROGRESS` (`entry.4 == true`), converts it into an armed
    ///   `defer_delete: true` knote so `0x192` (`EV_ONESHOT | EV_DELETE`) is delivered cleanly.
    /// - Otherwise, if `source_still_live`, re-inserts the armed `EV_ONESHOT` knote.
    pub fn restore_or_retire_undelivered_oneshot(
        &self,
        owner_tid: u64,
        ev: &KeventQosWire,
        source_still_live: bool,
    ) {
        const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
        let mut g = self.notes.lock();
        let key_udata = if (ev.flags & EV_UDATA_SPECIFIC) != 0 {
            ev.udata
        } else {
            0
        };
        let key = (ev.filter, ev.ident, key_udata);

        if (ev.flags & EV_DELETE) != 0 {
            if !g.contains_key(&key) && (ev.flags & EV_DISPATCH2) == EV_DISPATCH2 {
                g.insert(
                    key,
                    Knote {
                        ident: ev.ident,
                        filter: ev.filter,
                        flags: EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
                        qos: ev.qos,
                        udata: ev.udata,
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
                self.refresh_summary(&mut g);
            }
            return;
        }

        let mut contested_delete = false;
        if (ev.flags & EV_DISPATCH2) == EV_DISPATCH2 {
            if !self.has_in_flight_oneshots() {
                return;
            }
            let mut infl = self.in_flight_oneshots.lock();
            let pos = infl
                .iter()
                .position(|e| {
                    e.0 == owner_tid && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata
                })
                .or_else(|| {
                    (owner_tid != 0).then(|| {
                        infl.iter().position(|e| {
                            e.0 == 0 && e.1 == ev.filter && e.2 == ev.ident && e.3 == ev.udata
                        })
                    })?
                });
            let Some(idx) = pos else {
                // Concurrent `EV_DELETE | EV_ENABLE` already cancelled and freed `du`.
                return;
            };
            contested_delete = infl.swap_remove(idx).4;
        }

        if g.contains_key(&key) {
            return;
        }
        if contested_delete {
            g.insert(
                key,
                Knote {
                    ident: ev.ident,
                    filter: ev.filter,
                    flags: EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
                    qos: ev.qos,
                    udata: ev.udata,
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
            self.refresh_summary(&mut g);
        } else if source_still_live {
            g.insert(
                key,
                Knote {
                    ident: ev.ident,
                    filter: ev.filter,
                    flags: (ev.flags | EV_ADD | EV_ENABLE) & !(EV_DISABLE | EV_DELETE),
                    qos: ev.qos,
                    udata: ev.udata,
                    watch_fflags: ev.fflags,
                    pending_fflags: if ev.filter == EVFILT_MACHPORT { 0 } else { ev.fflags },
                    data: ev.data,
                    ext: ev.ext,
                    vnode_path: None,
                    timer_period_ns: 0,
                    timer_deadline_ns: 0,
                    sock_delivered_level: 0,
                    sock_eof: false,
                    pty_eof: false,
                    triggered: ev.filter != EVFILT_MACHPORT,
                    enabled: true,
                    defer_delete: false,
                },
            );
            self.refresh_summary(&mut g);
        }
    }
}
