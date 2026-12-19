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
        self.process_qos_inner(
            ipc,
            fd_poll,
            None,
            None,
            &[],
            max_events,
            false,
            Some(event_mgr_bucket),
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
            ipc,
            fd_poll,
            None,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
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
            ipc,
            fd_poll,
            fd_vnode_path,
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            None,
        )
    }
}
