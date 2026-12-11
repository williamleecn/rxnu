//! Stage M34 (`v5.4.0`) — Target-Task-Bound Mach & `launchd` MIG Subsystems
//! (`host_priv 400`, `mach_port 3200`, `task 3400`, `thread_act 3600`, `mach_vm 4800`).

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_mach::kmsg::{copyin_port_right, copyout_port_right, InFlightRightKind};
use rxnu_mach::wire::MACH_MSG_OOL_PORTS_DESCRIPTOR;

impl IokitMigServer {
    pub fn register_task(&self, task: &Arc<MachTaskContext>) {
        let mut g = self.tasks_by_pid.lock();
        g.retain(|_, w| w.strong_count() > 0);
        g.insert(task.pid, Arc::downgrade(task));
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
            caller.vm.lock().map_ool_readonly(Arc::new(raw))?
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
        let target = self.resolve_target_task(caller, req_hdr.msgh_remote_port);

        match req_hdr.msgh_id {
            MIG_HOST_INFO | MIG_HOST_STATISTICS | MIG_HOST_STATISTICS64 => {
                self.srv_m43_host_info_and_stats(req_hdr, body)
            }
            MIG_HOST_PROCESSOR_INFO => self.srv_204_host_processor_info(caller, req_hdr, body),
            MIG_HOST_PROCESSORS => self.srv_407_host_processors(caller, req_hdr),
            MIG_HOST_PROCESSOR_SETS => self.srv_419_host_processor_sets(caller, req_hdr),
            MIG_PROCESSOR_SET_STATISTICS => self.srv_4000_processor_set_statistics(req_hdr, body),
            MIG_PROCESSOR_SET_TASKS | MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR => {
                self.srv_4005_processor_set_tasks(caller, req_hdr)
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

            // `host_set_exception_ports` (`414`), `host_get_exception_ports` (`415`), `host_swap_exception_ports` (`416`)
            414 => {
                if caller.uid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 + 20 {
                    let pd = MachPortDescriptorWire::decode(
                        &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                    )?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let mask = r.read_u32().unwrap_or(0);
                    let behavior = r.read_u32().unwrap_or(0) as i32;
                    let flavor = r.read_u32().unwrap_or(0) as i32;
                    let mut g = self.host_exception_ports.lock();
                    g.retain(|(m, _, _, _)| (*m & mask) == 0);
                    if pd.name.raw() != 0 {
                        if let Ok(p) = caller.ipc.lock().lookup_receive_or_send(pd.name) {
                            g.push((mask, p, behavior, flavor));
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            415 | 416 => {
                let entries = self.host_exception_ports.lock().clone();
                Ok(Self::encode_exception_ports_reply(caller, req_hdr, &entries))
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

            // `mach_port_names` (`MIG 3200`)
            3200 => {
                let (names, types) = target.ipc.lock().port_names_and_types();
                let cnt = names.len() as u32;
                let mut n_bytes = Vec::with_capacity(names.len() * 4);
                let mut t_bytes = Vec::with_capacity(types.len() * 4);
                for &n in &names {
                    n_bytes.extend_from_slice(&n.to_le_bytes());
                }
                for &t in &types {
                    t_bytes.extend_from_slice(&t.to_le_bytes());
                }
                let n_va = if n_bytes.is_empty() {
                    0
                } else {
                    caller.vm.lock().map_ool_readonly(Arc::new(n_bytes))?
                };
                let t_va = if t_bytes.is_empty() {
                    0
                } else {
                    caller.vm.lock().map_ool_readonly(Arc::new(t_bytes))?
                };
                let mut out = Vec::with_capacity(76);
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
                out.extend_from_slice(&2u32.to_le_bytes());
                MachOolDescriptor64Wire {
                    address: n_va,
                    deallocate: false,
                    copy_options: MACH_MSG_VIRTUAL_COPY,
                    size: cnt * 4,
                }
                .encode(&mut out);
                MachOolDescriptor64Wire {
                    address: t_va,
                    deallocate: false,
                    copy_options: MACH_MSG_VIRTUAL_COPY,
                    size: cnt * 4,
                }
                .encode(&mut out);
                out.extend_from_slice(&NDR_RECORD_X86_64);
                out.extend_from_slice(&cnt.to_le_bytes());
                out.extend_from_slice(&cnt.to_le_bytes());
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }

            MIG_MACH_PORT_TYPE => self.srv_3206_mach_port_type(&target, req_hdr, body),
            MIG_MACH_PORT_ALLOCATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let right = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(1)
                } else {
                    1
                };
                let p = if right == rxnu_mach::MACH_PORT_RIGHT_PORT_SET {
                    target.ipc.lock().allocate_port_set()
                } else {
                    target.ipc.lock().allocate_receive_port()
                };
                Ok(Self::encode_single_u32_reply(req_hdr, p.raw()))
            }
            MIG_MACH_PORT_DESTROY | MIG_MACH_PORT_DEALLOCATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let Ok(raw_p) = r.read_u32() {
                        let _ = target.ipc.lock().deallocate_port(PortName(raw_p));
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_PORT_GET_REFS => Ok(Self::encode_single_u32_reply(req_hdr, 1)),
            MIG_MACH_PORT_MOD_REFS => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw_p), Ok(right), Ok(delta)) =
                        (r.read_u32(), r.read_u32(), r.read_u32())
                    {
                        let _ = target
                            .ipc
                            .lock()
                            .mod_refs(PortName(raw_p), right, delta as i32);
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `mach_port_get_set_status` (`MIG 3211`)
            3211 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let pset_name = PortName(r.read_u32()?);
                let members = target.ipc.lock().get_pset_members(pset_name)?;
                let cnt = members.len() as u32;
                let mut raw = Vec::with_capacity(members.len() * 4);
                for m in members {
                    raw.extend_from_slice(&m.to_le_bytes());
                }
                let va = if raw.is_empty() {
                    0
                } else {
                    caller.vm.lock().map_ool_readonly(Arc::new(raw))?
                };
                Ok(Self::encode_single_ool_complex_reply(
                    req_hdr,
                    va,
                    cnt * 4,
                    Some(&[cnt as u64]),
                ))
            }
            3212 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(member), Ok(after)) = (r.read_u32(), r.read_u32()) {
                        let _ = target
                            .ipc
                            .lock()
                            .move_pset_member(PortName(member), PortName(after));
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_PORT_REQUEST_NOTIFICATION => {
                let body_slice = &packet[MachMsgHeaderWire::SIZE..];
                if body_slice.len() >= 36 {
                    let pd = MachPortDescriptorWire::decode(&body_slice[4..16])?;
                    let target_raw = u32::from_le_bytes([
                        body_slice[24],
                        body_slice[25],
                        body_slice[26],
                        body_slice[27],
                    ]);
                    let msgid = i32::from_le_bytes([
                        body_slice[28],
                        body_slice[29],
                        body_slice[30],
                        body_slice[31],
                    ]);
                    let sync = u32::from_le_bytes([
                        body_slice[32],
                        body_slice[33],
                        body_slice[34],
                        body_slice[35],
                    ]);
                    let notify_port_opt = if pd.name.raw() == 0 || pd.name == PortName::DEAD {
                        None
                    } else {
                        let disp = if pd.disposition == 0 {
                            MACH_MSG_TYPE_MAKE_SEND_ONCE
                        } else {
                            pd.disposition
                        };
                        copyin_port_right(&mut caller.ipc.lock(), pd.name, disp)
                            .ok()
                            .flatten()
                            .map(|ir| ir.consume().0)
                    };
                    let tp = target.ipc.lock().lookup_any_port(PortName(target_raw))?;
                    let prev_port =
                        tp.request_notification(msgid, sync, PortName(target_raw), notify_port_opt)?;
                    let mut prev_name = PortName::NULL;
                    if let Some(pp) = prev_port {
                        if pp.is_active() {
                            prev_name = caller.ipc.lock().adopt_inflight_send_once(pp);
                        }
                    }
                    Ok(Self::encode_single_port_complex_reply_with_disp(
                        req_hdr,
                        prev_name,
                        MACH_MSG_TYPE_MOVE_SEND_ONCE,
                        None,
                    ))
                } else {
                    Ok(Self::encode_single_port_complex_reply_with_disp(
                        req_hdr,
                        PortName::NULL,
                        MACH_MSG_TYPE_MOVE_SEND_ONCE,
                        None,
                    ))
                }
            }
            // `mach_port_insert_right(target_task, name, poly, polyPoly)` (`MIG 3214`)
            3214 => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 + 12 {
                    let pd = MachPortDescriptorWire::decode(
                        &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                    )?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let desired_name = PortName(r.read_u32()?);
                    let inflight = copyin_port_right(&mut caller.ipc.lock(), pd.name, pd.disposition)
                        .map_err(|_| KernReturn::InvalidRight)?;
                    if let Some(ir) = inflight {
                        let (port, kind) = ir.consume();
                        target
                            .ipc
                            .lock()
                            .insert_right_with_name(desired_name, port, kind)?;
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `mach_port_extract_right(target_task, name, msgt_name, &poly)` (`MIG 3215`)
            3215 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let name = PortName(r.read_u32()?);
                let msgt_name = r.read_u32()? as u8;
                let inflight = copyin_port_right(&mut target.ipc.lock(), name, msgt_name)
                    .map_err(|_| KernReturn::InvalidRight)?;
                let caller_pn = copyout_port_right(&mut caller.ipc.lock(), inflight);
                Ok(Self::encode_single_port_complex_reply(
                    req_hdr, caller_pn, None,
                ))
            }
            MIG_MACH_PORT_GET_ATTRIBUTES => self.srv_3218_mach_port_get_attributes(req_hdr, body),
            3226 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(member), Ok(pset)) = (r.read_u32(), r.read_u32()) {
                        let _ = target
                            .ipc
                            .lock()
                            .insert_pset_member(PortName(member), PortName(pset));
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3227 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(member), Ok(pset)) = (r.read_u32(), r.read_u32()) {
                        let _ = target
                            .ipc
                            .lock()
                            .extract_pset_member(PortName(member), PortName(pset));
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_PORT_GET_CONTEXT => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let ctx = if r.skip_ndr().is_ok() {
                    r.read_u32()
                        .ok()
                        .and_then(|raw| target.ipc.lock().lookup_receive_or_send(PortName(raw)).ok())
                        .map(|p| p.context())
                        .unwrap_or(0)
                } else {
                    0
                };
                Ok(Self::encode_single_u64_reply(req_hdr, ctx))
            }
            3229 | 3233 | 3237 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw), Ok(ctx)) = (r.read_u32(), r.read_u64()) {
                        if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            p.set_context(ctx);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3234 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let Ok(raw) = r.read_u32() {
                        if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            p.set_context(0);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3238 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw), Ok(_old_g), Ok(new_g)) = (r.read_u32(), r.read_u64(), r.read_u64()) {
                        if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            p.set_context(new_g);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `mach_port_kobject_from_user` (`3230`) / `mach_port_kobject_description_from_user` (`3239`)
            3230 | 3239 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let mut ktype = 0u32;
                let mut kaddr = 0u64;
                if r.skip_ndr().is_ok() {
                    if let Ok(raw) = r.read_u32() {
                        if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            ktype = match p.kobject() {
                                KernelObject::None => 0,
                                KernelObject::Task { .. } => 2,
                                KernelObject::Thread { .. } => 1,
                                KernelObject::Host => 3,
                                KernelObject::Semaphore(_) => 19,
                                _ => 30,
                            };
                            if ktype != 0 {
                                kaddr = 0x5258_4E55_0000_0000 | p.kuid();
                            }
                        }
                    }
                }
                let words = [ktype, 0, kaddr as u32, (kaddr >> 32) as u32];
                let mut out = Vec::with_capacity(if req_hdr.msgh_id == 3239 { 116 } else { 52 });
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
                for w in words {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                if req_hdr.msgh_id == 3239 {
                    out.extend_from_slice(&[0u8; 64]);
                }
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }
            // `mach_port_construct` (`MIG 3231`)
            3231 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let (flags, ctx_opt) = if r.skip_ndr().is_ok() {
                    let fl = r.read_u32().unwrap_or(0);
                    let _ = r.read_u32();
                    let _ = r.read_u64();
                    let _ = r.read_u64();
                    let ctx = r.read_u64().unwrap_or(0);
                    (fl, ctx)
                } else {
                    (0, 0)
                };
                let p = {
                    let mut ipc = target.ipc.lock();
                    let pname = ipc.allocate_receive_port();
                    if (flags & 0x10) != 0 {
                        let _ = ipc.make_send_from_receive(pname);
                    }
                    if ctx_opt != 0 {
                        if let Ok(pobj) = ipc.lookup_receive_or_send(pname) {
                            pobj.set_context(ctx_opt);
                        }
                    }
                    pname
                };
                Ok(Self::encode_single_u32_reply(req_hdr, p.raw()))
            }
            // `mach_port_destruct` (`MIG 3232`)
            3232 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw_p), Ok(srd)) = (r.read_u32(), r.read_u32()) {
                        let _ = target.ipc.lock().destruct_port(PortName(raw_p), srd as i32);
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `mach_port_space_basic_info` (`MIG 3235`)
            3235 => {
                let inuse = target.ipc.lock().port_names_and_types().0.len() as u32;
                let info_words = [0xFF00_0000u32, 1024, 2048, inuse, 0, 0];
                let mut out = Vec::with_capacity(60);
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
                for w in info_words {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }
            // `mach_port_special_reply_port_reset_link` (`MIG 3236`): `srp_lost_link = TRUE (1)`
            3236 => Ok(Self::encode_single_u32_reply(req_hdr, 1)),
            // `mach_port_is_connection_for_service` (`MIG 3240`): `filter_policy_id = 0`
            3240 => Ok(Self::encode_single_u64_reply(req_hdr, 0)),
            3241 => Err(KernReturn::NotSupported),
            3202 | 3203 | 3210 | 3216 | MIG_MACH_PORT_SET_ATTRIBUTES | 3221 | 3242 => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }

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
            // `task_suspend` (`MIG 3407`), `task_resume` (`MIG 3408`), `task_suspend2` (`MIG 3436`), `task_resume2` (`MIG 3437`)
            3407 => {
                target.set_suspended(true);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3408 | 3437 => {
                target.set_suspended(false);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3436 | 3457 | 3458 => {
                if req_hdr.msgh_id == 3436 {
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
                Ok(Self::encode_single_port_complex_reply(req_hdr, tok, None))
            }
            MIG_TASK_INFO | MIG_TASK_POLICY_GET => self.srv_3405_task_info(&target, req_hdr, body),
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
                    // When PID 1 (`launchd`) sets its own `TASK_BOOTSTRAP_PORT` (`4`), also mirror it
                    // as the system-wide default bootstrap port for root daemons!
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
            // `task_set_exception_ports` (`3413`), `task_get_exception_ports` (`3414`), `task_swap_exception_ports` (`3415`)
            3413 => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 + 20 {
                    let pd = MachPortDescriptorWire::decode(
                        &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                    )?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let mask = r.read_u32().unwrap_or(0);
                    let behavior = r.read_u32().unwrap_or(0) as i32;
                    let flavor = r.read_u32().unwrap_or(0) as i32;
                    let p_opt = if pd.name.raw() == 0 {
                        None
                    } else {
                        caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                    };
                    target.set_exception_port(mask, p_opt, behavior, flavor);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3414 | 3415 => {
                let mut r = WireReader::new(
                    body,
                    if req_hdr.is_complex() {
                        MachMsgHeaderWire::SIZE + 16
                    } else {
                        MachMsgHeaderWire::SIZE
                    },
                );
                let mask = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(0xFFFF_FFFF)
                } else {
                    0xFFFF_FFFF
                };
                let old = target.get_exception_ports(mask);
                if req_hdr.msgh_id == 3415 && req_hdr.is_complex() && body.len() >= 40 {
                    if let Ok(pd) = MachPortDescriptorWire::decode(&body[28..40]) {
                        let beh = r.read_u32().unwrap_or(0) as i32;
                        let flv = r.read_u32().unwrap_or(0) as i32;
                        let p_opt = if pd.name.raw() == 0 {
                            None
                        } else {
                            caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                        };
                        target.set_exception_port(mask, p_opt, beh, flv);
                    }
                }
                Ok(Self::encode_exception_ports_reply(caller, req_hdr, &old))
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
            225 | 227 | MIG_HOST_REQUEST_NOTIFICATION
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
            | 8001 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_TASK_REGISTER_DYLD_IMAGE_INFOS => {
                self.srv_3439_register_dyld_image_infos(&target, req_hdr, body)
            }
            MIG_THREAD_GET_STATE | MIG_THREAD_INFO | MIG_THREAD_POLICY_GET => {
                self.srv_3612_thread_info_or_state(caller, req_hdr, body)
            }
            3614 | 3615 => Ok(Self::encode_exception_ports_reply(caller, req_hdr, &[])),
            3604 | 3609 | MIG_THREAD_SET_SPECIAL_PORT | 3613 | MIG_THREAD_POLICY
            | MIG_THREAD_POLICY_SET | MIG_THREAD_SET_POLICY | MIG_THREAD_SET_MACH_VOUCHER => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_VM_ALLOCATE => self.srv_4800_mach_vm_allocate(&target, req_hdr, body),
            MIG_MACH_VM_DEALLOCATE => self.srv_4801_mach_vm_deallocate(&target, req_hdr, body),
            MIG_MACH_VM_PROTECT => self.srv_4802_mach_vm_protect(&target, req_hdr, body),
            4803 | 4809 | 4810 | 4812 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_MACH_VM_MAP => self.srv_4811_mach_vm_map(&target, caller, req_hdr, body),
            4813 | 4821 => self.srv_4813_mach_vm_remap(&target, caller, req_hdr, body),
            MIG_MACH_VM_REGION_RECURSE => {
                self.srv_4815_mach_vm_region_recurse(&target, req_hdr, body)
            }
            MIG_MACH_VM_REGION => self.srv_4816_mach_vm_region(&target, req_hdr, body),
            203 | 215 | 4817 => self.srv_4817_mach_make_memory_entry(&target, caller, req_hdr, body),
            MIG_MACH_VM_PURGABLE_CONTROL => Ok(Self::encode_single_u32_reply(req_hdr, 0)),
            4822..=4825 => Err(KernReturn::NotSupported),
            MIG_BOOTSTRAP_REGISTER => self.srv_404_bootstrap_register(caller, req_hdr, body),
            MIG_BOOTSTRAP_LOOK_UP => self.srv_405_bootstrap_look_up(caller, req_hdr, body),
            _ => {
                let _ = (
                    BTreeMap::<u32, u32>::new,
                    vec![0u8; 0],
                    InFlightRightKind::Send,
                );
                {
                    Err(KernReturn::MigBadId)
                }
            }
        }
    }
}
