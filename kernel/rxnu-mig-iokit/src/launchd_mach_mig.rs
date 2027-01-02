#![forbid(unsafe_code)]

//! Stage M34 (`v5.4.0`) .. Phase LVIII (`M289a`, `v57.0.0`) — Target-Task & Target-Thread-Bound
//! Mach & `launchd` MIG Subsystems (`host_priv 400`, `task 3400`, `thread_act 3600`,
//! `mach_vm 4800`, `memory_entry 4900`, `dirhelper 47212..=47220`).

use super::*;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use rxnu_mach::kmsg::copyin_port_right;
use rxnu_mach::wire::MACH_MSG_OOL_PORTS_DESCRIPTOR;

#[path = "launchd_mach_mig_ext.rs"]
mod launchd_mach_mig_ext;
mod task_suspend_mig;
#[path = "launchd_mach_dispatch_p63.rs"]
mod launchd_mach_dispatch_p63;

impl IokitMigServer {
    #[inline]
    fn mig_server_tag(&self) -> usize {
        let raw = (core::ptr::from_ref(self) as usize)
            ^ (Arc::as_ptr(&self.bootstrap) as usize).rotate_left(13);
        (raw & (usize::MAX >> 1)) | 1
    }

    pub fn register_task(&self, task: &Arc<MachTaskContext>) {
        let tag = self.mig_server_tag();
        if task.is_mig_registered_for_server(tag) {
            return;
        }
        if self.tasks_by_pid.read().get(&task.pid).is_some_and(|w| {
            w.strong_count() > 0 && core::ptr::eq(w.as_ptr(), Arc::as_ptr(task))
        }) {
            task.mark_mig_registered_for_server(tag);
            return;
        }
        let mut g = self.tasks_by_pid.lock();
        let is_live_same = g.get(&task.pid).is_some_and(|w| {
            w.strong_count() > 0 && core::ptr::eq(w.as_ptr(), Arc::as_ptr(task))
        });
        if !is_live_same {
            if g.get(&task.pid).map_or(true, |w| w.strong_count() == 0) {
                g.retain(|_, w| w.strong_count() > 0);
            }
            g.insert(task.pid, Arc::downgrade(task));
        }
        drop(g);
        task.mark_mig_registered_for_server(tag);
    }

    pub fn lookup_task_by_pid(&self, pid: u32) -> Option<Arc<MachTaskContext>> {
        self.tasks_by_pid.read().get(&pid).and_then(Weak::upgrade)
    }

    pub(crate) fn resolve_target_task(
        &self,
        caller: &Arc<MachTaskContext>,
        remote_port: PortName,
    ) -> Arc<MachTaskContext> {
        let port_opt = caller.ipc.read().lookup_receive_or_send(remote_port).ok();
        if let Some(p) = port_opt {
            match *p.kobject() {
                KernelObject::Task { pid, .. } | KernelObject::Thread { pid, .. } => {
                    if pid == caller.pid {
                        return Arc::clone(caller);
                    }
                    if let Some(found) = self.lookup_task_by_pid(pid) {
                        return found;
                    }
                }
                KernelObject::IoMemoryEntry(_) => {
                    if let Some(found) = self.resolve_suspension_token_target(&p) {
                        return found;
                    }
                }
                _ => {}
            }
        }
        Arc::clone(caller)
    }

    pub(crate) fn resolve_target_thread_context(
        &self,
        caller: &Arc<MachTaskContext>,
        remote_port: PortName,
    ) -> (Arc<MachTaskContext>, u64) {
        let found = caller
            .ipc
            .read()
            .lookup_receive_or_send(remote_port)
            .ok()
            .and_then(|p| match *p.kobject() {
                KernelObject::Thread { tid, pid } => Some((pid, tid)),
                KernelObject::Task { pid, .. } => Some((pid, ((pid as u64) << 16) | 1)),
                _ => None,
            });
        if let Some((pid, tid)) = found {
            if pid == caller.pid {
                return (Arc::clone(caller), tid);
            }
            if let Some(t) = self.lookup_task_by_pid(pid) {
                return (t, tid);
            }
        }
        (Arc::clone(caller), ((caller.pid as u64) << 16) | 1)
    }

    pub(crate) fn encode_exception_ports_reply(
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        entries: &[(u32, Arc<IpcPort>, i32, i32)],
    ) -> Vec<u8> {
        let cnt = entries.len().min(32);
        let mut port_names = Vec::with_capacity(cnt);
        if cnt > 0 {
            let mut ipc = caller.ipc.write();
            for (_, p, _, _) in entries.iter().take(cnt) {
                port_names.push(ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL));
            }
        }
        let mut out = Vec::with_capacity(424 + cnt * 12);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&32u32.to_le_bytes());
        for i in 0..32 {
            let pn = port_names.get(i).copied().unwrap_or(PortName::NULL);
            MachPortDescriptorWire {
                name: pn,
                disposition: MACH_MSG_TYPE_MOVE_SEND,
            }
            .encode(&mut out);
        }
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&(cnt as u32).to_le_bytes());
        for &(m, _, _, _) in entries.iter().take(cnt) {
            out.extend_from_slice(&m.to_le_bytes());
        }
        for &(_, _, b, _) in entries.iter().take(cnt) {
            out.extend_from_slice(&b.to_le_bytes());
        }
        for &(_, _, _, fl) in entries.iter().take(cnt) {
            out.extend_from_slice(&fl.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(crate) fn encode_exception_ports_info_reply(
        req_hdr: &MachMsgHeaderWire,
        entries: &[(u32, Arc<IpcPort>, i32, i32)],
    ) -> Vec<u8> {
        let cnt = entries.len().min(32);
        let mut out = Vec::with_capacity(40 + cnt * 20);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(cnt as u32).to_le_bytes());
        for &(mask, _, _, _) in entries.iter().take(cnt) {
            out.extend_from_slice(&mask.to_le_bytes());
        }
        for (_, port, _, _) in entries.iter().take(cnt) {
            let iip_port_obj = ((port.kuid() as u32).wrapping_mul(0x9E37_79B1)) | 1;
            let iip_receiver_obj = match *port.kobject() {
                KernelObject::Task { pid, .. } | KernelObject::Thread { pid, .. } => pid,
                _ => 0,
            };
            out.extend_from_slice(&iip_port_obj.to_le_bytes());
            out.extend_from_slice(&iip_receiver_obj.to_le_bytes());
        }
        for &(_, _, beh, _) in entries.iter().take(cnt) {
            out.extend_from_slice(&beh.to_le_bytes());
        }
        for &(_, _, _, flv) in entries.iter().take(cnt) {
            out.extend_from_slice(&flv.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(crate) fn encode_ool_ports_reply(
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        ports: &[Option<Arc<IpcPort>>],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut raw = Vec::with_capacity(ports.len() * 4);
        {
            let mut ipc = caller.ipc.lock();
            for p_opt in ports {
                let pn = match p_opt {
                    Some(p) if p.is_active() => {
                        ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL)
                    }
                    _ => PortName::NULL,
                };
                raw.extend_from_slice(&pn.raw().to_le_bytes());
            }
        }
        let va = if raw.is_empty() {
            0
        } else {
            caller.vm.lock().map_ool_copy_rw(Arc::new(raw))?
        };
        let cnt = ports.len() as u32;
        let mut out = Vec::with_capacity(56);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&va.to_le_bytes());
        out.extend_from_slice(&[
            0,
            MACH_MSG_VIRTUAL_COPY,
            MACH_MSG_TYPE_MOVE_SEND,
            MACH_MSG_OOL_PORTS_DESCRIPTOR,
        ]);
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
