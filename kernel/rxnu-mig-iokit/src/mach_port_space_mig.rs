#![forbid(unsafe_code)]

//! Darwin `mach_port` (`3200..=3242`) IPC Port-Space MIG KernelServer Handlers
//! (`xnu/osfmk/mach/mach_port.defs`).

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::kmsg::{copyin_port_right, copyout_port_right};

#[path = "mach_port_space_mig_ext.rs"]
mod mach_port_space_mig_ext;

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
            MIG_MACH_PORT_GET_REFS => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw_p), Ok(right)) = (r.read_u32(), r.read_u32()) {
                        return Some(
                            target
                                .ipc
                                .lock()
                                .get_port_urefs(PortName(raw_p), right)
                                .map(|cnt| Self::encode_single_u32_reply(req_hdr, cnt)),
                        );
                    }
                }
                Err(KernReturn::MigBadArguments)
            }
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
            // `mach_port_peek` (`MIG 3209`, `osfmk/ipc/mach_port.c:966`)
            MIG_MACH_PORT_PEEK => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_err() {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                }
                let (Ok(raw_p), Ok(trailer_type), Ok(req_seqno), Ok(in_trailer_cnt)) =
                    (r.read_u32(), r.read_u32(), r.read_u32(), r.read_u32())
                else {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                };
                let name = PortName(raw_p);
                if name.raw() == 0 || name == PortName::DEAD {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::InvalidRight,
                    )));
                }
                let elems = (trailer_type >> 24) & 0xF;
                let req_trailer_size =
                    rxnu_mach::kmsg::rcv_trailer_len_for_options(trailer_type as u64) as u32;
                let max_cnt = in_trailer_cnt.min(68);
                if elems > 3 || req_trailer_size > max_cnt {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::InvalidValue,
                    )));
                }
                let port = match target.ipc.lock().lookup_receive_only(name) {
                    Ok(p) => p,
                    Err(kr) => return Some(Ok(encode_mig_error_reply(req_hdr, kr))),
                };
                let Some((out_seqno, msg_size, msg_id, sender_audit)) =
                    port.peek_message(req_seqno)
                else {
                    return Some(Ok(encode_mig_error_reply(req_hdr, KernReturn::Failure)));
                };
                let tlen = req_trailer_size as usize;
                let mut trailer = [0u8; 52];
                trailer[4..8].copy_from_slice(&req_trailer_size.to_le_bytes());
                if tlen >= 12 {
                    trailer[8..12].copy_from_slice(&out_seqno.to_le_bytes());
                }
                if tlen >= 20 {
                    trailer[12..16].copy_from_slice(&sender_audit.vals[1].to_le_bytes());
                    trailer[16..20].copy_from_slice(&sender_audit.vals[2].to_le_bytes());
                }
                if tlen >= 52 {
                    trailer[20..52].copy_from_slice(&sender_audit.to_le_bytes());
                }
                let mut out = Vec::with_capacity(52 + tlen);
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
                out.extend_from_slice(&0i32.to_le_bytes());
                out.extend_from_slice(&out_seqno.to_le_bytes());
                out.extend_from_slice(&msg_size.to_le_bytes());
                out.extend_from_slice(&msg_id.to_le_bytes());
                out.extend_from_slice(&req_trailer_size.to_le_bytes());
                out.extend_from_slice(&trailer[..tlen]);
                while (out.len() & 3) != 0 {
                    out.push(0);
                }
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }
            // `mach_port_set_mscount` (`MIG 3210`)
            MIG_MACH_PORT_SET_MSCOUNT => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_err() {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                }
                let (Ok(raw_p), Ok(mscount)) = (r.read_u32(), r.read_u32()) else {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                };
                match target.ipc.lock().lookup_receive_only(PortName(raw_p)) {
                    Ok(p) => {
                        p.set_make_send_count(mscount);
                        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
                    }
                    Err(kr) => Ok(encode_mig_error_reply(req_hdr, kr)),
                }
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
                    target.ipc.lock().check_insert_right_target(desired_name, pd.name)?;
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
                let reply_disp = match msgt_name {
                    16 => 16u8, // MACH_MSG_TYPE_PORT_RECEIVE
                    18 | 21 => MACH_MSG_TYPE_MOVE_SEND_ONCE,
                    _ => MACH_MSG_TYPE_MOVE_SEND,
                };
                let caller_pn = copyout_port_right(&mut caller.ipc.lock(), inflight);
                Ok(Self::encode_single_port_complex_reply_with_disp(
                    req_hdr,
                    caller_pn,
                    reply_disp,
                    None,
                ))
            })())?,
            // `mach_port_set_seqno` (`MIG 3216`)
            MIG_MACH_PORT_SET_SEQNO => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_err() {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                }
                let (Ok(raw_p), Ok(seqno)) = (r.read_u32(), r.read_u32()) else {
                    return Some(Ok(encode_mig_error_reply(
                        req_hdr,
                        KernReturn::MigBadArguments,
                    )));
                };
                match target.ipc.lock().lookup_receive_only(PortName(raw_p)) {
                    Ok(p) => {
                        p.set_seqno(seqno);
                        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
                    }
                    Err(kr) => Ok(encode_mig_error_reply(req_hdr, kr)),
                }
            }
            MIG_MACH_PORT_GET_ATTRIBUTES => {
                self.srv_3218_mach_port_get_attributes(target, req_hdr, body)
            }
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
                let (flags, qlimit, ctx_opt) = if r.skip_ndr().is_ok() {
                    let fl = r.read_u32().unwrap_or(0);
                    let ql = r.read_u32().unwrap_or(5);
                    let _ = r.read_u64();
                    let _ = r.read_u64();
                    let ctx = r.read_u64().unwrap_or(0);
                    (fl, ql, ctx)
                } else {
                    (0, 5, 0)
                };
                let p = {
                    let mut ipc = target.ipc.lock();
                    let pname = ipc.allocate_receive_port();
                    if (flags & 0x10) != 0 {
                        let _ = ipc.make_send_from_receive(pname);
                    }
                    if let Ok(pobj) = ipc.lookup_receive_or_send(pname) {
                        if (flags & 0x02) != 0 {
                            pobj.set_qlimit(qlimit);
                        }
                        let mut sf = 0u32;
                        if (flags & 0x04) != 0 {
                            sf |= 0x01; // TEMPOWNER
                        }
                        if (flags & 0x08) != 0 {
                            sf |= 0x08; // IMP_DONATION
                        }
                        if (flags & 0x01) != 0 && ctx_opt != 0 {
                            sf |= 0x02; // GUARDED
                            if (flags & 0x20) != 0 {
                                sf |= 0x04; // STRICT_GUARD
                            }
                            if (flags & 0x80) != 0 {
                                sf |= 0x40; // GUARD_IMMOVABLE_RECEIVE
                            }
                        }
                        if sf != 0 {
                            pobj.or_status_flags(sf);
                        }
                        if ctx_opt != 0 {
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
            3202 => Err(KernReturn::MigBadId),
            3241 => Err(KernReturn::NotSupported),
            MIG_MACH_PORT_SET_ATTRIBUTES => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let kr = if r.skip_ndr().is_ok() {
                    if let (Ok(raw_p), Ok(flavor), Ok(cnt)) =
                        (r.read_u32(), r.read_u32(), r.read_u32())
                    {
                        let n = (cnt as usize).min(17);
                        let mut words = Vec::with_capacity(n);
                        for _ in 0..n {
                            if let Ok(w) = r.read_u32() {
                                words.push(w);
                            }
                        }
                        target
                            .ipc
                            .lock()
                            .set_port_attributes(PortName(raw_p), flavor as i32, &words)
                            .err()
                            .unwrap_or(KernReturn::Success)
                    } else {
                        KernReturn::Success
                    }
                } else {
                    KernReturn::Success
                };
                Ok(encode_mig_error_reply(req_hdr, kr))
            }
            3203 | 3221 | 3222 | 3242 => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            _ => return None,
        };
        Some(res)
    }
}
