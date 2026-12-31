//! Legacy BSD `kevent` (`#363`) & `kevent64` (`#369`) wire-format adapters over `KqueueInstance`.

use super::{Kevent64Wire, KeventQosWire, KeventWire, KqueueInstance};
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_mach::IpcSpace;

impl KqueueInstance {
    pub fn process_kevent64_changes_and_poll(
        &self,
        ipc: &IpcSpace,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        self.process_kevent64_with_fd_poll(ipc, None, changes, max_events)
    }

    pub fn process_kevent64_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        self.process_kevent64_with_vnode(ipc, fd_poll, None, changes, max_events)
    }

    pub fn process_kevent64_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        self.process_kevent64_with_vnode_sock(ipc, fd_poll, None, fd_vnode_path, changes, max_events)
    }

    pub fn process_kevent64_with_vnode_sock(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        let qos_changes: Vec<KeventQosWire> = changes
            .iter()
            .map(|c| KeventQosWire {
                ident: c.ident,
                filter: c.filter,
                flags: c.flags,
                qos: 0,
                udata: c.udata,
                fflags: c.fflags,
                xflags: 0,
                data: c.data,
                ext: [c.ext[0], c.ext[1], 0, 0],
            })
            .collect();
        self.process_qos_with_vnode_sock(
            ipc,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            None,
            &qos_changes,
            max_events,
            false,
        )
        .into_iter()
        .map(|q| Kevent64Wire {
            ident: q.ident,
            filter: q.filter,
            flags: q.flags,
            fflags: q.fflags,
            data: q.data,
            udata: q.udata,
            ext: [q.ext[0], q.ext[1]],
        })
        .collect()
    }

    pub fn process_kevent_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[KeventWire],
        max_events: usize,
    ) -> Vec<KeventWire> {
        self.process_kevent_with_vnode(ipc, fd_poll, None, changes, max_events)
    }

    pub fn process_kevent_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[KeventWire],
        max_events: usize,
    ) -> Vec<KeventWire> {
        self.process_kevent_with_vnode_sock(ipc, fd_poll, None, fd_vnode_path, changes, max_events)
    }

    pub fn process_kevent_with_vnode_sock(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[KeventWire],
        max_events: usize,
    ) -> Vec<KeventWire> {
        let qos_changes: Vec<KeventQosWire> = changes
            .iter()
            .map(|c| KeventQosWire {
                ident: c.ident,
                filter: c.filter,
                flags: c.flags,
                qos: 0,
                udata: c.udata,
                fflags: c.fflags,
                xflags: 0,
                data: c.data,
                ext: [0; 4],
            })
            .collect();
        self.process_qos_with_vnode_sock(
            ipc,
            fd_poll,
            fd_sock_poll,
            fd_vnode_path,
            None,
            &qos_changes,
            max_events,
            false,
        )
        .into_iter()
        .map(|q| KeventWire {
            ident: q.ident,
            filter: q.filter,
            flags: q.flags,
            fflags: q.fflags,
            data: q.data,
            udata: q.udata,
        })
        .collect()
    }
}
