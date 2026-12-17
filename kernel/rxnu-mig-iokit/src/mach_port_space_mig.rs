//! Darwin `mach_port` (`3200..=3242`) IPC Port-Space MIG KernelServer Handlers
//! (`xnu/osfmk/mach/mach_port.defs`).

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::kmsg::{copyin_port_right, copyout_port_right};

impl IokitMigServer {
    pub(super) fn try_dispatch_mach_port_space_mig(
        &self,
        caller: &Arc<MachTaskContext>,
        target: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
        packet: &[u8],
    ) -> Option<Result<Vec<u8>, KernReturn>> {
        let res = match req_hdr.msgh_id {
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
                    match caller.vm.lock().map_ool_copy_rw(Arc::new(n_bytes)) {
                        Ok(va) => va,
                        Err(e) => return Some(Err(e)),
                    }
                };
                let t_va = if t_bytes.is_empty() {
                    0
                } else {
                    match caller.vm.lock().map_ool_copy_rw(Arc::new(t_bytes)) {
                        Ok(va) => va,
                        Err(e) => return Some(Err(e)),
                    }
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
            MIG_MACH_PORT_TYPE => self.srv_3206_mach_port_type(target, req_hdr, body),
            MIG_MACH_PORT_ALLOCATE | 3219 => {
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
            3211 => Some((|| -> Result<Vec<u8>, KernReturn> {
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
                    caller.vm.lock().map_ool_copy_rw(Arc::new(raw))?
                };
                Ok(Self::encode_single_ool_complex_reply(
                    req_hdr,
                    va,
                    cnt * 4,
                    Some(&[cnt as u64]),
                ))
            })())?,
            // `_kernelrpc_mach_port_move_member_mig` (`MIG 3212`)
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
                Some(Self::srv_3213_mach_port_request_notification(
                    caller, target, req_hdr, packet,
                ))?
            }
            // `MIG 3214`: complex -> `mach_port_insert_right`; non-complex -> `mach_port_insert_member`.
            3214 => Some((|| -> Result<Vec<u8>, KernReturn> {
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
                } else {
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                    r.skip_ndr()?;
                    let member = PortName(r.read_u32()?);
                    let pset = PortName(r.read_u32()?);
                    let mut ipc = target.ipc.lock();
                    if pset.raw() == 0 {
                        ipc.move_pset_member(member, PortName::NULL)?;
                    } else {
                        ipc.insert_pset_member(member, pset)?;
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            })())?,
            // `MIG 3215`: `mach_port_move_member` or `mach_port_extract_right`.
            3215 => Some((|| -> Result<Vec<u8>, KernReturn> {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let name = PortName(r.read_u32()?);
                let arg1 = r.read_u32()?;
                if arg1 == 0 || PortName(arg1).slot_index().is_some() {
                    target.ipc.lock().move_pset_member(name, PortName(arg1))?;
                    return Ok(encode_mig_error_reply(req_hdr, KernReturn::Success));
                }
                let msgt_name = arg1 as u8;
                let inflight = copyin_port_right(&mut target.ipc.lock(), name, msgt_name)
                    .map_err(|_| KernReturn::InvalidRight)?;
                let caller_pn = copyout_port_right(&mut caller.ipc.lock(), inflight);
                Ok(Self::encode_single_port_complex_reply(req_hdr, caller_pn, None))
            })())?,
            MIG_MACH_PORT_GET_ATTRIBUTES => self.srv_3218_mach_port_get_attributes(req_hdr, body),
            // `mach_port_space_info_from_user` / `mach_port_space_info` (`MIG 3223`)
            3223 => Some(Self::srv_3223_mach_port_space_info(caller, target, req_hdr))?,
            // `mach_port_dnrequest_info` (`MIG 3224`)
            3224 => Some(Self::srv_3224_mach_port_dnrequest_info(target, req_hdr, body))?,
            3226 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(member), Ok(pset)) = (r.read_u32(), r.read_u32()) {
                        let mut ipc = target.ipc.lock();
                        if pset == 0 {
                            let _ = ipc.move_pset_member(PortName(member), PortName::NULL);
                        } else {
                            let _ = ipc.insert_pset_member(PortName(member), PortName(pset));
                        }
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
                if r.skip_ndr().is_err() {
                    return Some(Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments)));
                }
                let Ok(raw) = r.read_u32() else {
                    return Some(Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments)));
                };
                match target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                    Ok(p) => Ok(Self::encode_single_u64_reply(req_hdr, p.context())),
                    Err(kr) => Ok(encode_mig_error_reply(req_hdr, kr)),
                }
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
                    if let (Ok(raw), Ok(_old_g), Ok(new_g)) =
                        (r.read_u32(), r.read_u64(), r.read_u64())
                    {
                        if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            p.set_context(new_g);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            // `mach_port_kobject_from_user` (`3230`) / `mach_port_kobject_description_from_user` (`3239`)
            3230 | 3239 => Ok(Self::srv_3230_kobject_from_user(target, req_hdr, body)),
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
            3236 => Ok(Self::encode_single_u32_reply(req_hdr, 1)),
            3240 => Ok(Self::encode_single_u64_reply(req_hdr, 0)),
            3241 => Err(KernReturn::NotSupported),
            3202 | 3203 | 3210 | 3216 | MIG_MACH_PORT_SET_ATTRIBUTES | 3221 | 3222 | 3242 => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            _ => return None,
        };
        Some(res)
    }

    fn srv_3223_mach_port_space_info(
        caller: &MachTaskContext,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        const IPC_INFO_NAME_BYTES: usize = 28; // 7 * sizeof(natural_t)
        let entries: Vec<(u32, u32, u32)> = {
            let ipc = target.ipc.lock();
            let (names, types) = ipc.port_names_and_types();
            let mut list = Vec::with_capacity(names.len());
            for (&raw_name, &ptype) in names.iter().zip(types.iter()) {
                let obj_id = ipc
                    .lookup_any_port(PortName(raw_name))
                    .map(|p| ((p.kuid() as u32).wrapping_mul(0x9E37_79B1)) | 1)
                    .unwrap_or(1);
                list.push((raw_name, ptype, obj_id));
            }
            list
        };

        let max_idx = entries
            .iter()
            .map(|&(n, _, _)| (n >> 8) as usize)
            .max()
            .unwrap_or(0);
        let use_indexed = max_idx <= 4096;
        let table_cnt = if use_indexed {
            (max_idx + 1).max(1)
        } else {
            entries.len() + 1
        };

        let mut table_bytes = alloc::vec![0u8; table_cnt * IPC_INFO_NAME_BYTES];
        // Slot 0 sentinel matching XNU `mach_port_space_info` (`iin_name = 0xff, iin_type = 0`).
        table_bytes[0..4].copy_from_slice(&0x0000_00FFu32.to_le_bytes());

        for (seq_i, &(raw_name, ptype, obj_id)) in entries.iter().enumerate() {
            let slot = if use_indexed {
                ((raw_name >> 8) as usize).min(table_cnt - 1)
            } else {
                seq_i + 1
            };
            let base = slot * IPC_INFO_NAME_BYTES;
            let words = [raw_name, 0u32, ptype, 1u32, obj_id, 0u32, 0u32];
            for (wi, &w) in words.iter().enumerate() {
                table_bytes[base + wi * 4..base + (wi + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
        }

        let table_byte_len = table_bytes.len() as u32;
        let table_va = caller.vm.lock().map_ool_copy_rw(Arc::new(table_bytes))?;
        let table_cnt_u32 = table_cnt as u32;
        let table_next_u32 = table_cnt_u32.next_power_of_two().max(64);
        let space_info_words = [0x0000_00FFu32, table_cnt_u32, table_next_u32, 0, 0, 0];

        let mut out = Vec::with_capacity(100);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&2u32.to_le_bytes());
        MachOolDescriptor64Wire {
            address: table_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: table_byte_len,
        }
        .encode(&mut out);
        MachOolDescriptor64Wire {
            address: 0,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: 0,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        for w in space_info_words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&table_cnt_u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_3224_mach_port_dnrequest_info(
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.skip_ndr().is_err() {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments));
        }
        let Ok(raw_name) = r.read_u32() else {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments));
        };
        let used = match target.ipc.lock().lookup_any_port(PortName(raw_name)) {
            Ok(port) => port.dead_name_watcher_count() as u32,
            Err(kr) => return Ok(encode_mig_error_reply(req_hdr, kr)),
        };
        let total = if used == 0 {
            0
        } else {
            used.next_power_of_two().max(16)
        };
        let mut out = Vec::with_capacity(44);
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
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&used.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_3213_mach_port_request_notification(
        caller: &MachTaskContext,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        packet: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let body_slice = &packet[MachMsgHeaderWire::SIZE..];
        if body_slice.len() < 36 {
            return Ok(Self::encode_single_port_complex_reply_with_disp(
                req_hdr,
                PortName::NULL,
                MACH_MSG_TYPE_MOVE_SEND_ONCE,
                None,
            ));
        }
        let pd = MachPortDescriptorWire::decode(&body_slice[4..16])?;
        let target_raw =
            u32::from_le_bytes([body_slice[24], body_slice[25], body_slice[26], body_slice[27]]);
        let msgid =
            i32::from_le_bytes([body_slice[28], body_slice[29], body_slice[30], body_slice[31]]);
        let sync =
            u32::from_le_bytes([body_slice[32], body_slice[33], body_slice[34], body_slice[35]]);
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
        let (tp, t_pid) = {
            let mut ipc = target.ipc.lock();
            let p = ipc.lookup_any_port(PortName(target_raw))?;
            if matches!(msgid, 66 | 72) {
                ipc.set_dead_name_uref_granted(PortName(target_raw), notify_port_opt.is_some());
            }
            (p, ipc.task_pid())
        };
        let prev_port = tp.request_notification_for_task(
            t_pid,
            msgid,
            sync,
            PortName(target_raw),
            notify_port_opt,
        )?;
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
    }

    fn srv_3230_kobject_from_user(
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Vec<u8> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let mut ktype = 0u32;
        let mut kaddr = 0u64;
        if r.skip_ndr().is_ok() {
            if let Ok(raw) = r.read_u32() {
                if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                    match p.kobject() {
                        KernelObject::None => {}
                        KernelObject::Task { pid, .. } => {
                            ktype = 0x2d;
                            kaddr = 0x5258_4E55_0001_0000 | (*pid as u64);
                        }
                        KernelObject::Thread { tid, .. } => {
                            ktype = 1;
                            kaddr = 0x5258_4E55_0002_0000 | *tid;
                        }
                        KernelObject::Host => {
                            ktype = 3;
                            kaddr = 0x5258_4E55_0003_0001;
                        }
                        KernelObject::Semaphore(_) => {
                            ktype = 19;
                            kaddr = 0x5258_4E55_0000_0000 | p.kuid();
                        }
                        _ => {
                            ktype = 30;
                            kaddr = 0x5258_4E55_0000_0000 | p.kuid();
                        }
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(if req_hdr.msgh_id == 3239 { 60 } else { 48 });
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
        out.extend_from_slice(&ktype.to_le_bytes());
        out.extend_from_slice(&kaddr.to_le_bytes());
        if req_hdr.msgh_id == 3239 {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]);
        }
        finalize_mach_msg_size(&mut out);
        out
    }
}
