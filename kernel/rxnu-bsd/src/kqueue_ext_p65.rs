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
}
