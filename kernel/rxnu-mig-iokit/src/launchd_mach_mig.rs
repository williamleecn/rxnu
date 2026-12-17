//! Stage M34 (`v5.4.0`) — Target-Task-Bound Mach & `launchd` MIG Subsystems
//! (`host_priv 400`, `task 3400`, `thread_act 3600`, `mach_vm 4800`, `memory_entry 4900`, `dirhelper 47213`).
//! (`mach_port 3200..=3242` handlers live in `crate::mach_port_space_mig`.)

use super::*;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use rxnu_mach::kmsg::copyin_port_right;
use rxnu_mach::wire::MACH_MSG_OOL_PORTS_DESCRIPTOR;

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
        let mut g = self.tasks_by_pid.lock();
        let is_live_same = g
            .get(&task.pid)
            .is_some_and(|w| w.strong_count() > 0 && core::ptr::eq(w.as_ptr(), Arc::as_ptr(task)));
        if !is_live_same {
            let needs_gc = g.get(&task.pid).map_or(true, |w| w.strong_count() == 0);
            if needs_gc {
                g.retain(|_, w| w.strong_count() > 0);
            }
            g.insert(task.pid, Arc::downgrade(task));
        }
        drop(g);
        task.mark_mig_registered_for_server(tag);
    }

    pub fn lookup_task_by_pid(&self, pid: u32) -> Option<Arc<MachTaskContext>> {
        self.tasks_by_pid.lock().get(&pid).and_then(Weak::upgrade)
    }

    /// Resolves the target `MachTaskContext` addressed by `req_hdr.msgh_remote_port`
    /// (`KernelObject::Task { pid, .. }`), falling back to `caller` when addressing self.
    pub(super) fn resolve_target_task(
        &self,
        caller: &Arc<MachTaskContext>,
        remote_port: PortName,
    ) -> Arc<MachTaskContext> {
        let target_pid_opt = caller
            .ipc
            .lock()
            .lookup_receive_or_send(remote_port)
            .ok()
            .and_then(|p| match *p.kobject() {
                KernelObject::Task { pid, .. } => Some(pid),
                _ => None,
            });
        if let Some(tpid) = target_pid_opt {
            if tpid == caller.pid {
                return Arc::clone(caller);
            }
            if let Some(found) = self.lookup_task_by_pid(tpid) {
                return found;
            }
        }
        Arc::clone(caller)
    }

    pub(super) fn encode_exception_ports_reply(
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        entries: &[(u32, Arc<IpcPort>, i32, i32)],
    ) -> Vec<u8> {
        let cnt = entries.len().min(32);
        let mut port_names = Vec::with_capacity(cnt);
        {
            let mut ipc = caller.ipc.lock();
            for (_, p, _, _) in entries.iter().take(cnt) {
                let pn = ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL);
                port_names.push(pn);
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
        // MIG fixed 32-descriptor block (`mach_msg_port_descriptor_t old_handlers[32]`) precedes `NDR` & `masksCnt`!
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
        out.extend_from_slice(&(cnt as u32).to_le_bytes()); // masksCnt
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

    /// Encodes the non-complex `SameCount` reply for `task_get_exception_ports_info` (`MIG 3460`)
    /// and `thread_get_exception_ports_info` (`MIG 3630`), matching Darwin 25 `libsystem_kernel.dylib`
    /// (`msgh_size == 40 + 20 * masksCnt`: `40` bytes when `masksCnt == 0`, with `masks[N]`,
    /// `ipc_info_port_t[N]` (`8` B each), `behaviors[N]`, and `flavors[N]` packed consecutively).
    pub(super) fn encode_exception_ports_info_reply(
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

    pub(super) fn encode_ool_ports_reply(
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
        out.push(0); // deallocate = false
        out.push(MACH_MSG_VIRTUAL_COPY);
        out.push(MACH_MSG_TYPE_MOVE_SEND);
        out.push(MACH_MSG_OOL_PORTS_DESCRIPTOR);
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn dispatch_core_and_launchd_mig(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
        packet: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if let Some(xpc_res) = self.try_handle_xpc_pipe_dirhelper_lookup(caller, req_hdr, body) {
            return xpc_res;
        }
        let target = self.resolve_target_task(caller, req_hdr.msgh_remote_port);
        if let Some(mp_res) =
            self.try_dispatch_mach_port_space_mig(caller, &target, req_hdr, body, packet)
        {
            return mp_res;
        }

        match req_hdr.msgh_id {
            MIG_HOST_INFO | MIG_HOST_STATISTICS | MIG_HOST_STATISTICS64 => {
                self.srv_m43_host_info_and_stats(req_hdr, body)
            }
            MIG_HOST_PROCESSOR_INFO => self.srv_204_host_processor_info(caller, req_hdr, body),
            MIG_HOST_PROCESSORS => self.srv_407_host_processors(caller, req_hdr),
            MIG_HOST_PROCESSOR_SETS => self.srv_419_host_processor_sets(caller, req_hdr),
            MIG_PROCESSOR_SET_STATISTICS => self.srv_4000_processor_set_statistics(req_hdr, body),
            4004
            | MIG_PROCESSOR_SET_TASKS
            | 4008
            | MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR => {
                self.srv_4005_processor_set_tasks(caller, req_hdr, body)
            }
            MIG_PROCESSOR_SET_THREADS => self.srv_4006_processor_set_threads(caller, req_hdr),
            MIG_PROCESSOR_SET_INFO => self.srv_4009_processor_set_info(caller, req_hdr, body),
            MIG_HOST_KERNEL_VERSION => self.srv_201_host_kernel_version(req_hdr),
            MIG_HOST_PAGE_SIZE => self.srv_202_host_page_size(req_hdr),
            MIG_HOST_GET_CLOCK_SERVICE
            | MIG_HOST_GET_IO_MAIN
            | MIG_HOST_GET_CLOCK_CONTROL
            | MIG_HOST_PROCESSOR_SET_PRIV
            | MIG_PROCESSOR_SET_DEFAULT => caller
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .map(|pname| Self::encode_single_port_complex_reply(req_hdr, pname, None)),

            MIG_SEMAPHORE_CREATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let _ = r.skip_ndr();
                let _policy = r.read_u32().unwrap_or(0) as i32;
                let init_val = (r.read_u32().unwrap_or(0) as i32).max(0);
                let sem = rxnu_mach::MachSemaphore::new(init_val);
                caller
                    .ipc
                    .lock()
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Semaphore(sem)))
                    .map(|pname| Self::encode_single_port_complex_reply(req_hdr, pname, None))
            }

            // `host_get_special_port(host_priv, node, which, &port)` (`MIG 412`)
            MIG_HOST_GET_SPECIAL_PORT => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let _node = r.read_u32().unwrap_or(0);
                let which = r.read_u32().unwrap_or(0) as i32;
                if let Some(port) = self
                    .host_special_ports
                    .lock()
                    .get(&which)
                    .filter(|p| p.is_active())
                    .cloned()
                {
                    let pn = caller.ipc.lock().insert_send_right(port)?;
                    return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
                }
                if which == 1 || which == 2 {
                    let pn = caller
                        .ipc
                        .lock()
                        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))?;
                    return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
                }
                Ok(Self::encode_single_port_complex_reply(
                    req_hdr,
                    PortName::NULL,
                    None,
                ))
            }

            // `host_set_special_port(host_priv, which, port)` (`MIG 413`, root-only!)
            413 => {
                if caller.uid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 + 12 + 12 {
                    let pd = MachPortDescriptorWire::decode(
                        &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                    )?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let which = r.read_u32()? as i32;
                    let port_opt = if pd.name.raw() == 0 {
                        None
                    } else {
                        caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                    };
                    let mut g = self.host_special_ports.lock();
                    if let Some(p) = port_opt {
                        g.insert(which, p);
                    } else {
                        g.remove(&which);
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }

            414..=416 => self.srv_host_exception_ports(caller, req_hdr, body),
            zone_memory_mig::MIG_HOST_KEXT_REQUEST => {
                self.srv_425_kext_request(caller, req_hdr, body)
            }

            MIG_TASK_GET_MACH_VOUCHER
            | MIG_TASK_SWAP_MACH_VOUCHER
            | MIG_THREAD_GET_SPECIAL_PORT
            | MIG_THREAD_GET_MACH_VOUCHER
            | MIG_THREAD_SWAP_MACH_VOUCHER => Ok(Self::encode_single_port_complex_reply(
                req_hdr,
                PortName::NULL,
                None,
            )),

            MIG_CLOCK_GET_TIME => self.srv_1000_clock_get_time(req_hdr),
            MIG_CLOCK_GET_ATTRIBUTES => self.srv_1001_clock_get_attributes(req_hdr),

            // `task_threads` (`MIG 3402`)
            MIG_TASK_THREADS => {
                let th_port = IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((target.pid as u64) << 16) | 1,
                    pid: target.pid,
                });
                Self::encode_ool_ports_reply(caller, req_hdr, &[Some(th_port)])
            }
            // `_kernelrpc_mach_ports_register3` / `mach_ports_register` (`MIG 3403`, `xnu/osfmk/mach/task.defs`)
            3403 => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 {
                    let desc_cnt = u32::from_le_bytes(
                        body[MachMsgHeaderWire::SIZE..MachMsgHeaderWire::SIZE + 4]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    if desc_cnt == 1
                        && body.len() >= MachMsgHeaderWire::SIZE + 20
                        && body[MachMsgHeaderWire::SIZE + 15] == MACH_MSG_OOL_PORTS_DESCRIPTOR
                    {
                        let addr = u64::from_le_bytes(
                            body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 12]
                                .try_into()
                                .unwrap(),
                        );
                        let cnt = u32::from_le_bytes(
                            body[MachMsgHeaderWire::SIZE + 16..MachMsgHeaderWire::SIZE + 20]
                                .try_into()
                                .unwrap(),
                        ) as usize;
                        let take = cnt.min(16);
                        let mut vec_ports = Vec::with_capacity(take);
                        if addr != 0 && take > 0 {
                            if let Ok(raw) = caller.vm.lock().read_user_bytes(addr, take * 4) {
                                let ipc = caller.ipc.lock();
                                for ch in raw.chunks_exact(4) {
                                    let pn =
                                        PortName(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                                    vec_ports.push(ipc.lookup_receive_or_send(pn).ok());
                                }
                            }
                        }
                        target.set_registered_ports(vec_ports);
                    } else {
                        let take = desc_cnt.min(16);
                        let mut vec_ports = Vec::with_capacity(take);
                        let mut ipc = caller.ipc.lock();
                        for idx in 0..take {
                            let off = MachMsgHeaderWire::SIZE + 4 + idx * 12;
                            if off + 12 > body.len() {
                                break;
                            }
                            if let Ok(pd) = MachPortDescriptorWire::decode(&body[off..off + 12]) {
                                if pd.name.raw() == 0 {
                                    vec_ports.push(None);
                                } else if let Ok(Some(ir)) =
                                    copyin_port_right(&mut ipc, pd.name, pd.disposition)
                                {
                                    vec_ports.push(Some(ir.consume().0));
                                } else {
                                    vec_ports.push(ipc.lookup_receive_or_send(pd.name).ok());
                                }
                            } else {
                                vec_ports.push(None);
                            }
                        }
                        target.set_registered_ports(vec_ports);
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `_kernelrpc_mach_ports_lookup3` (`MIG 3404`, `xnu/osfmk/mach/task.defs`):
            // 64-byte complex reply carrying 3 inline `MachPortDescriptorWire` descriptors!
            3404 => {
                let reg = target.get_registered_ports();
                let mut pnames = [PortName::NULL; 3];
                {
                    let mut ipc = caller.ipc.lock();
                    for (i, slot) in pnames.iter_mut().enumerate() {
                        if let Some(Some(p)) = reg.get(i) {
                            if p.is_active() {
                                *slot = ipc
                                    .insert_send_right(Arc::clone(p))
                                    .unwrap_or(PortName::NULL);
                            }
                        }
                    }
                }
                let mut out = Vec::with_capacity(64);
                MachMsgHeaderWire {
                    msgh_bits: MACH_MSGH_BITS_COMPLEX
                        | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                    msgh_size: 0,
                    msgh_remote_port: req_hdr.msgh_local_port,
                    msgh_local_port: PortName::NULL,
                    msgh_voucher_port: 0,
                    msgh_id: req_hdr.msgh_id.wrapping_add(100),
                }
                .encode(&mut out);
                out.extend_from_slice(&3u32.to_le_bytes());
                for pn in pnames {
                    MachPortDescriptorWire {
                        name: pn,
                        disposition: MACH_MSG_TYPE_MOVE_SEND,
                    }
                    .encode(&mut out);
                }
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }
            // `task_suspend` (`MIG 3407`), `task_resume` (`MIG 3408`), `task_suspend2` (`MIG 3436`), `task_resume2` (`MIG 3437`):
            // Never freeze `PID 1` (`launchd`) when userland tools (`vmmap 1`, `sample 1`, `lsmp -p 1`) inspect init.
            3407 => {
                if target.pid > 1 {
                    target.set_suspended(true);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3408 | 3437 => {
                target.set_suspended(false);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3436 | 3457 | 3458 => {
                if req_hdr.msgh_id == 3436 && target.pid > 1 {
                    target.set_suspended(true);
                }
                let tok = caller
                    .ipc
                    .lock()
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                        pid: target.pid,
                        uid: target.uid,
                    }))
                    .unwrap_or(PortName::NULL);
                let disp = if req_hdr.msgh_id == 3436 {
                    MACH_MSG_TYPE_MOVE_SEND_ONCE
                } else {
                    MACH_MSG_TYPE_MOVE_SEND
                };
                Ok(Self::encode_single_port_complex_reply_with_disp(req_hdr, tok, disp, None))
            }
            MIG_TASK_INFO | MIG_TASK_POLICY_GET => self.srv_3405_task_info(&target, caller, req_hdr, body),
            MIG_TASK_GET_SPECIAL_PORT => {
                self.srv_3409_task_get_special_port_for(&target, caller, req_hdr, body)
            }
            // `task_set_special_port(target_task, which, new_port)` (`MIG 3410`)
            MIG_TASK_SET_SPECIAL_PORT => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 + 12 {
                    let pd = MachPortDescriptorWire::decode(
                        &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                    )?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let which = r.read_u32()? as i32;
                    let port_opt = if pd.name.raw() == 0 {
                        None
                    } else {
                        caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                    };
                    target.set_special_port(which, port_opt.clone());
                    if target.pid == 1 && which == TASK_BOOTSTRAP_PORT {
                        if let Some(p) = port_opt {
                            self.host_special_ports
                                .lock()
                                .insert(TASK_BOOTSTRAP_PORT, p);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3413..=3415 | 3613..=3615 => {
                self.srv_task_or_thread_exception_ports(&target, caller, req_hdr, body)
            }
            // `task_get_exception_ports_info` (`MIG 3460`) & `thread_get_exception_ports_info` (`MIG 3630`)
            3460 | 3630 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let mask = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(0xFFFF_FFFF)
                } else {
                    0xFFFF_FFFF
                };
                let entries = if req_hdr.msgh_id == 3460 && mask != 0 {
                    target.get_exception_ports(mask)
                } else {
                    Vec::new()
                };
                Ok(Self::encode_exception_ports_info_reply(req_hdr, &entries))
            }

            MIG_SEMAPHORE_DESTROY => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
                    let pname = PortName(u32::from_le_bytes([
                        body[28], body[29], body[30], body[31],
                    ]));
                    if let Ok(port) = target.ipc.lock().lookup_receive_or_send(pname) {
                        if let KernelObject::Semaphore(ref sem) = *port.kobject() {
                            sem.destroy();
                        }
                    }
                    let _ = target.ipc.lock().deallocate_port(pname);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3435 => Ok(Self::encode_single_u32_reply(req_hdr, 0)),
            MIG_TASK_IS_SELF => {
                let is_self = u32::from(target.pid == caller.pid);
                Ok(Self::encode_single_u32_reply(req_hdr, is_self))
            }
            // `mach_memory_info` (`MIG 227`) for `/usr/bin/zprint` (96-byte 3-OOL complex reply on Host port).
            zone_memory_mig::MIG_MACH_MEMORY_INFO => self.srv_227_mach_memory_info(caller, req_hdr),
            // `task_generate_corpse` (`MIG 3442`), `task_map_corpse_info_64` (`MIG 3450`)
            3442 | 3450 => Err(KernReturn::NotSupported),
            voucher_mig::MIG_MACH_VOUCHER_DEBUG_INFO => {
                voucher_mig::srv_5404_mach_voucher_debug_info(&target, req_hdr, body)
            }
            225
            | MIG_HOST_REQUEST_NOTIFICATION
            | MIG_TASK_SET_INFO
            | MIG_TASK_POLICY_SET
            | 3423
            | 3432
            | MIG_TASK_SET_MACH_VOUCHER
            | 3445
            | 3447..=3449
            | 3453
            | MIG_TASK_DYLD_INFO_NOTIFY_REGISTER
            | 3459
            | 8000
            | 8001
            | 47212..=47215 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_TASK_REGISTER_DYLD_IMAGE_INFOS => {
                self.srv_3439_register_dyld_image_infos(&target, req_hdr, body)
            }
            MIG_THREAD_GET_STATE | MIG_THREAD_INFO => {
                self.srv_3612_thread_info_or_state(caller, req_hdr, body)
            }
            MIG_THREAD_POLICY_GET => self.srv_3618_thread_policy_get(caller, req_hdr, body),
            MIG_THREAD_POLICY => self.srv_3616_thread_policy(caller, req_hdr, body),
            MIG_THREAD_POLICY_SET => self.srv_3617_thread_policy_set(caller, req_hdr, body),
            MIG_THREAD_SET_POLICY => self.srv_3624_thread_set_policy(caller, req_hdr, body),
            MIG_THREAD_TERMINATE
            | MIG_THREAD_SUSPEND
            | MIG_THREAD_RESUME
            | MIG_THREAD_ABORT
            | MIG_THREAD_ABORT_SAFELY => self.srv_thread_act_lifecycle(caller, req_hdr),
            3604 | 3609 | MIG_THREAD_SET_SPECIAL_PORT | MIG_THREAD_SET_MACH_VOUCHER => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_VM_ALLOCATE => self.srv_4800_mach_vm_allocate(&target, req_hdr, body),
            MIG_MACH_VM_DEALLOCATE => self.srv_4801_mach_vm_deallocate(&target, req_hdr, body),
            MIG_MACH_VM_PROTECT => self.srv_4802_mach_vm_protect(&target, req_hdr, body),
            4804 => self.srv_4804_mach_vm_read(&target, caller, req_hdr, body),
            4807 => self.srv_4807_mach_vm_copy(&target, req_hdr, body),
            4808 => self.srv_4808_mach_vm_read_overwrite(&target, caller, req_hdr, body),
            4803 | 4809 | 4810 | 4812 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_MACH_VM_MAP => self.srv_4811_mach_vm_map(&target, caller, req_hdr, body),
            4813 | 4821 => self.srv_4813_mach_vm_remap(&target, caller, req_hdr, body),
            4814 => self.srv_4814_mach_vm_page_query(&target, req_hdr, body),
            MIG_MACH_VM_REGION_RECURSE => {
                self.srv_4815_mach_vm_region_recurse(&target, req_hdr, body)
            }
            MIG_MACH_VM_REGION => self.srv_4816_mach_vm_region(&target, req_hdr, body),
            203 | 215 | 4817 => self.srv_4817_mach_make_memory_entry(&target, caller, req_hdr, body),
            MIG_MACH_VM_PURGABLE_CONTROL => Ok(Self::encode_single_u32_reply(req_hdr, 0)),
            4820 => self.srv_4820_mach_vm_page_range_query(&target, caller, req_hdr, body),
            4822..=4825 => Err(KernReturn::NotSupported),
            4900 => self.srv_4900_memory_entry_purgable_control(caller, req_hdr, body),
            4901 => self.srv_4901_memory_entry_access_tracking(caller, req_hdr, body),
            4902 => self.srv_4902_memory_entry_ownership(caller, req_hdr, body),
            MIG_BOOTSTRAP_REGISTER => self.srv_404_bootstrap_register(caller, req_hdr, body),
            MIG_BOOTSTRAP_LOOK_UP | MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP => {
                self.srv_bootstrap_look_up_with_fallback(caller, req_hdr, body)
            }
            _ => Err(KernReturn::MigBadId),
        }
    }
}
