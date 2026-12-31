#![forbid(unsafe_code)]

//! Cross-Task `ipc_kmsg_copyin` Header, Port, Guarded-Port, OOL Memory & OOL Ports Translation.

use super::*;

/// Performs full XNU `ipc_kmsg_copyin` from `sender` task on `raw_packet`.
/// Consumes 1 send-once right on `msgh_remote_port` when `remote_disp == MACH_MSG_TYPE_MOVE_SEND_ONCE`.
pub fn copyin_mach_message_from_task(
    sender: &MachTaskContext,
    raw_packet: &[u8],
) -> Result<(Arc<IpcPort>, QueuedKmsg), u32> {
    let hdr = MachMsgHeaderWire::decode(raw_packet).map_err(|_| MACH_SEND_INVALID_HEADER)?;
    let msg_len = if hdr.msgh_size == 0 {
        raw_packet.len()
    } else {
        (hdr.msgh_size as usize).min(raw_packet.len())
    };
    if msg_len < MachMsgHeaderWire::SIZE {
        return Err(MACH_SEND_INVALID_HEADER);
    }
    let packet = &raw_packet[..msg_len];

    let remote_disp = (hdr.msgh_bits & 0x1F) as u8;
    let local_disp = ((hdr.msgh_bits >> 8) & 0x1F) as u8;

    let (dest_port, dest_hold, reply_right) = {
        let mut ipc = sender.ipc.lock();
        let (dest, d_hold) = ipc
            .consume_dest_right_for_send(hdr.msgh_remote_port, remote_disp)
            .map_err(|_| MACH_SEND_INVALID_DEST)?;
        let rep = if hdr.msgh_local_port.raw() != 0 && local_disp != 0 {
            copyin_port_right(&mut ipc, hdr.msgh_local_port, local_disp)
                .map_err(|_| MACH_SEND_INVALID_REPLY)?
        } else {
            None
        };
        (dest, d_hold, rep)
    };

    let mut descs: Vec<KmsgDescriptor> = Vec::new();
    let complex_res: Result<Option<Vec<u8>>, u32> = (|| {
        if !hdr.is_complex() {
            return Ok(None);
        }
        if packet.len() < MachMsgHeaderWire::SIZE + 4 {
            return Err(MACH_SEND_INVALID_HEADER);
        }
        let desc_count =
            u32::from_le_bytes([packet[24], packet[25], packet[26], packet[27]]) as usize;
        if desc_count > 1024 {
            return Err(MACH_SEND_INVALID_HEADER);
        }
        let mut cursor = MachMsgHeaderWire::SIZE + 4;
        descs.reserve(desc_count);

        for _ in 0..desc_count {
            if cursor + 12 > packet.len() {
                return Err(MACH_SEND_INVALID_HEADER);
            }
            let dtype = packet[cursor + 11];
            match dtype {
                MACH_MSG_PORT_DESCRIPTOR => {
                    let pd = MachPortDescriptorWire::decode(&packet[cursor..cursor + 12])
                        .map_err(|_| MACH_SEND_INVALID_TYPE)?;
                    let is_null = pd.name.raw() == 0 || pd.name == PortName::DEAD;
                    let norm_disp = copyin_wire_disposition(pd.disposition, is_null)?;
                    let right =
                        copyin_port_right(&mut sender.ipc.lock(), pd.name, pd.disposition)?;
                    let out_disp = right
                        .as_ref()
                        .map(|r| r.kind.wire_disposition())
                        .unwrap_or(norm_disp);
                    descs.push(KmsgDescriptor::Port(right, out_disp));
                    cursor += 12;
                }
                MACH_MSG_GUARDED_PORT_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let context =
                        u64::from_le_bytes(packet[cursor..cursor + 8].try_into().unwrap());
                    let flags = u16::from_le_bytes([packet[cursor + 8], packet[cursor + 9]]);
                    let disp = packet[cursor + 10];
                    let pname = PortName(u32::from_le_bytes([
                        packet[cursor + 12],
                        packet[cursor + 13],
                        packet[cursor + 14],
                        packet[cursor + 15],
                    ]));
                    let is_null = pname.raw() == 0 || pname == PortName::DEAD;
                    let norm_disp = copyin_wire_disposition(disp, is_null)?;
                    let right = copyin_port_right(&mut sender.ipc.lock(), pname, disp)?;
                    let out_disp = right
                        .as_ref()
                        .map(|r| r.kind.wire_disposition())
                        .unwrap_or(norm_disp);
                    descs.push(KmsgDescriptor::GuardedPort {
                        right,
                        out_disp,
                        flags,
                        context,
                    });
                    cursor += 16;
                }
                MACH_MSG_OOL_DESCRIPTOR | MACH_MSG_OOL_VOLATILE_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let od = MachOolDescriptor64Wire::decode(&packet[cursor..cursor + 16])
                        .map_err(|_| MACH_SEND_INVALID_TYPE)?;
                    let sz = od.size as usize;
                    if sz > MAX_OOL_INPUT_BYTES {
                        return Err(MACH_SEND_INVALID_MEMORY);
                    }
                    let data = if sz == 0 || od.address == 0 {
                        Arc::new(Vec::new())
                    } else {
                        let mut vm = sender.vm.lock();
                        let bytes = vm
                            .read_user_bytes(od.address, sz)
                            .map_err(|_| MACH_SEND_INVALID_MEMORY)?;
                        if od.deallocate {
                            let start = od.address & !0xFFFu64;
                            let end =
                                (od.address.saturating_add(sz as u64).saturating_add(0xFFF))
                                    & !0xFFFu64;
                            let _ = vm.unmap_range(start, (end - start) as usize);
                        }
                        Arc::new(bytes)
                    };
                    descs.push(KmsgDescriptor::OolBytes {
                        data,
                        deallocate: od.deallocate,
                        copy_options: od.copy_options,
                        dtype,
                    });
                    cursor += 16;
                }
                MACH_MSG_OOL_PORTS_DESCRIPTOR => {
                    if cursor + 16 > packet.len() {
                        return Err(MACH_SEND_INVALID_HEADER);
                    }
                    let addr =
                        u64::from_le_bytes(packet[cursor..cursor + 8].try_into().unwrap());
                    let deallocate = packet[cursor + 8] != 0;
                    let copy_options = packet[cursor + 9];
                    let disp = packet[cursor + 10];
                    let count = u32::from_le_bytes(
                        packet[cursor + 12..cursor + 16].try_into().unwrap(),
                    ) as usize;
                    if count > 4096 {
                        return Err(MACH_SEND_INVALID_MEMORY);
                    }
                    let raw_names = if count == 0 || addr == 0 {
                        Vec::new()
                    } else {
                        let byte_sz = count * 4;
                        let mut vm = sender.vm.lock();
                        let b = vm
                            .read_user_bytes(addr, byte_sz)
                            .map_err(|_| MACH_SEND_INVALID_MEMORY)?;
                        if deallocate {
                            let start = addr & !0xFFFu64;
                            let end = (addr
                                .saturating_add(byte_sz as u64)
                                .saturating_add(0xFFF))
                                & !0xFFFu64;
                            let _ = vm.unmap_range(start, (end - start) as usize);
                        }
                        b
                    };
                    let mut rights = Vec::with_capacity(count);
                    let mut out_disp = copyin_wire_disposition(disp, true)?;
                    {
                        let mut ipc = sender.ipc.lock();
                        for ch in raw_names.chunks_exact(4) {
                            let pn = PortName(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                            match copyin_port_right(&mut ipc, pn, disp) {
                                Ok(r) => {
                                    if let Some(ref rf) = r {
                                        out_disp = rf.kind.wire_disposition();
                                    }
                                    rights.push(r);
                                }
                                Err(e) => {
                                    drop(ipc);
                                    for prev in rights.into_iter().flatten() {
                                        prev.abort_without_notify();
                                    }
                                    return Err(e);
                                }
                            }
                        }
                    }
                    descs.push(KmsgDescriptor::OolPorts {
                        rights,
                        wire_disp: out_disp,
                        deallocate,
                        copy_options,
                    });
                    cursor += 16;
                }
                _ => return Err(MACH_SEND_INVALID_TYPE),
            }
        }
        let trailing = packet[cursor..].to_vec();
        Ok(Some(trailing))
    })();
    let complex_descriptors = match complex_res {
        Ok(Some(trailing)) => Some((descs, trailing)),
        Ok(None) => None,
        Err(send_err) => {
            for d in descs {
                match d {
                    KmsgDescriptor::Port(Some(r), _)
                    | KmsgDescriptor::GuardedPort { right: Some(r), .. } => {
                        r.abort_without_notify();
                    }
                    KmsgDescriptor::OolPorts { rights, .. } => {
                        for r in rights.into_iter().flatten() {
                            r.abort_without_notify();
                        }
                    }
                    _ => {}
                }
            }
            if let Some(rr) = reply_right {
                rr.abort_without_notify();
            }
            if let Some(dh) = dest_hold {
                dh.abort_without_notify();
            }
            return Err(send_err);
        }
    };

    let out_local_disp: u32 = match remote_disp {
        MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
            MACH_MSG_TYPE_MOVE_SEND_ONCE as u32
        }
        _ => MACH_MSG_TYPE_MOVE_SEND as u32,
    };
    let out_remote_disp = reply_right
        .as_ref()
        .map(|r| r.kind.wire_disposition() as u32)
        .unwrap_or(0);
    let copyout_bits =
        (hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX) | (out_local_disp << 8) | out_remote_disp;

    let payload = if hdr.is_complex() {
        Vec::new()
    } else {
        packet[MachMsgHeaderWire::SIZE..].to_vec()
    };
    let msg = MachMessage {
        msgh_bits: copyout_bits,
        msgh_id: hdr.msgh_id,
        remote_port: hdr.msgh_remote_port,
        local_port: hdr.msgh_local_port,
        payload,
    };
    let ext = TranslatedKmsgExt {
        dest_hold,
        reply_right,
        sender_audit: sender.current_audit_token(),
        complex_descriptors,
    };
    Ok((dest_port, QueuedKmsg { msg, ext: Some(ext) }))
}
