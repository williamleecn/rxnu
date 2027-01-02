#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `kqueue_ext.rs`.

use super::*;

impl KqueueInstance {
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
        self.process_workq_qos_bucket_with_sock(ipc, fd_poll, None, event_mgr_bucket, max_events)
    }

    pub fn process_workq_qos_bucket_with_sock(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        event_mgr_bucket: bool,
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            fd_sock_poll,
            None,
            None,
            &[],
            max_events,
            false,
            Some(event_mgr_bucket),
            Some(0),
        )
    }

    pub fn process_workloop_qos_for_workq(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_workloop_qos_for_workq_with_sock(ipc, fd_poll, None, vm_read_u64, max_events)
    }

    pub fn process_workloop_qos_for_workq_with_sock(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            fd_sock_poll,
            None,
            vm_read_u64,
            &[],
            max_events,
            false,
            None,
            Some(0),
        )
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
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            None,
            None,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
            None,
        )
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
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            None,
            fd_vnode_path,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_with_vnode_sock(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_with_vnode_for_tid(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        in_flight_owner_tid: Option<u64>,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(
            Some(ipc),
            None,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
            in_flight_owner_tid,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_snapshot_for_tid(
        &self,
        mp_snap: Option<&MachPortPollSnapshot>,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        in_flight_owner_tid: Option<u64>,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(
            None,
            mp_snap,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
            in_flight_owner_tid,
        )
    }

    pub(super) fn retire_or_promote_in_flight_for_tid_locked(
        &self,
        g: &mut super::super::KnoteTable,
        tid: u64,
    ) -> bool {
        if tid == 0 || !self.has_in_flight_oneshots() {
            return false;
        }
        let mut promoted: alloc::vec::Vec<(i16, u64, u64)> = alloc::vec::Vec::new();
        {
            let mut infl = self.in_flight_oneshots.lock();
            if infl.is_empty() {
                return false;
            }
            let mut idx = 0;
            while idx < infl.len() {
                if infl[idx].0 == tid {
                    let (_, filter, ident, udata, contested) = infl.swap_remove(idx);
                    if contested {
                        promoted.push((filter, ident, udata));
                    }
                } else {
                    idx += 1;
                }
            }
        }
        let mut inserted_any = false;
        for (filter, ident, udata) in promoted {
            let key = (filter, ident, udata);
            if !g.contains_key(&key) {
                g.insert(
                    key,
                    Knote {
                        ident,
                        filter,
                        flags: EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
                        qos: 0,
                        udata,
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
                inserted_any = true;
            }
        }
        inserted_any
    }

    /// Completes all in-flight `EV_DISPATCH2 | EV_ONESHOT` knotes owned by `tid` when `tid`
    /// finishes its Ring-3 workqueue/workloop upcall:
    /// - Uncontested oneshots (`contested == false`) are retired so subsequent `EV_DELETE` or
    ///   recycled `(ident, udata)` registrations never observe a stale `EINPROGRESS`.
    /// - Contested oneshots (`contested == true`, where a concurrent deleter received
    ///   `EINPROGRESS` while `tid` was running) are promoted to ready `defer_delete` knotes so
    ///   the `0x192` (`EV_DISPATCH2 | EV_ONESHOT | EV_DELETE`) delete-ack is delivered cleanly.
    pub fn finish_upcall_in_flight_oneshots_for_tid(&self, tid: u64) {
        if tid == 0 || !self.has_in_flight_oneshots() {
            return;
        }
        let mut g = self.notes.lock();
        if self.retire_or_promote_in_flight_for_tid_locked(&mut g, tid) {
            self.refresh_summary(&mut g);
        }
    }
}
