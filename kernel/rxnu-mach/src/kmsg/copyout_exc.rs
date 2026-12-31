#![forbid(unsafe_code)]

//! Cross-Task `ipc_kmsg_copyout`, Trailer Synthesis (`MACH_RCV_LARGE`), and Mach Exception Upcalls.

use super::*;
use crate::vm::VmProt;
use crate::wire::finalize_mach_msg_size;
use alloc::vec;

/// Performs full XNU `ipc_kmsg_copyout` into `receiver` task (`IpcSpace` + `TaskVmSpace`),
/// returning the complete wire bytes (header + translated descriptors + body + audit/context trailer).
pub fn copyout_mach_message_to_task(
    receiver: &MachTaskContext,
    queued: QueuedKmsg,
    local_member_port: PortName,
    port_context: u64,
    rcv_limit: usize,
    append_audit_trailer: bool,
) -> Result<Vec<u8>, (u32, usize)> {
    let max_tr = if append_audit_trailer { 68 } else { 0 };
    copyout_mach_message_with_trailer(
        receiver,
        queued,
        local_member_port,
        port_context,
        rcv_limit,
        0,
        max_tr,
    )
    .map_err(|(_unconsumed, needed)| {
        let code = if needed == 0 && rcv_limit >= MachMsgHeaderWire::SIZE {
            0x1000_400Cu32 // MACH_RCV_BODY_ERROR
        } else {
            MACH_RCV_TOO_LARGE
        };
        (code, needed)
    })
}

/// Non-destructive `ipc_kmsg_copyout` supporting `MACH_RCV_LARGE` (`0x4`) + exact `REQUESTED_TRAILER_SIZE(options)`:
/// when `rounded_msg_len + requested_trailer_len > rcv_limit`, returns `Err((queued, rounded_msg_len))`
/// **without** consuming any `InFlightPortRight`s so the caller can requeue `queued` at the head of the port!
pub fn copyout_mach_message_with_trailer(
    receiver: &MachTaskContext,
    queued: QueuedKmsg,
    local_member_port: PortName,
    port_context: u64,
    rcv_limit: usize,
    requested_trailer_len: usize,
    max_trailer_len: usize,
) -> Result<Vec<u8>, (QueuedKmsg, usize)> {
    let total_msg_len = queued.wire_msg_len();
    let rounded_msg_len = (total_msg_len + 3) & !3;
    let min_needed = if requested_trailer_len > 0 {
        rounded_msg_len + requested_trailer_len
    } else {
        total_msg_len
    };
    if min_needed > rcv_limit {
        let reported_msgh_size = if requested_trailer_len > 0 {
            rounded_msg_len
        } else {
            total_msg_len
        };
        return Err((queued, reported_msgh_size));
    }

    let QueuedKmsg { msg, ext } = queued;
    let mut wire = Vec::with_capacity(rounded_msg_len + max_trailer_len.min(68));

    let sender_audit = if let Some(ext_inner) = ext {
        let rep_name = copyout_port_right(&mut receiver.ipc.lock(), ext_inner.reply_right);
        MachMsgHeaderWire {
            msgh_bits: msg.msgh_bits,
            msgh_size: 0,
            msgh_remote_port: rep_name,
            msgh_local_port: local_member_port,
            msgh_voucher_port: 0,
            msgh_id: msg.msgh_id,
        }
        .encode(&mut wire);

        if let Some((descs, trailing)) = ext_inner.complex_descriptors {
            wire.extend_from_slice(&(descs.len() as u32).to_le_bytes());
            let mut desc_iter = descs.into_iter();
            while let Some(desc) = desc_iter.next() {
                match desc {
                    KmsgDescriptor::Port(r_opt, out_disp) => {
                        let new_name = copyout_port_right(&mut receiver.ipc.lock(), r_opt);
                        MachPortDescriptorWire {
                            name: new_name,
                            disposition: out_disp,
                        }
                        .encode(&mut wire);
                    }
                    KmsgDescriptor::GuardedPort {
                        right,
                        out_disp,
                        flags,
                        context,
                    } => {
                        let new_name = {
                            let mut ipc = receiver.ipc.lock();
                            let nm = copyout_port_right(&mut ipc, right);
                            if nm.raw() != 0 && nm != PortName::DEAD && context != 0 {
                                if let Ok(pobj) = ipc.lookup_receive_or_send(nm) {
                                    pobj.set_context(context);
                                }
                            }
                            nm
                        };
                        wire.extend_from_slice(&context.to_le_bytes());
                        wire.extend_from_slice(&flags.to_le_bytes());
                        wire.push(out_disp);
                        wire.push(MACH_MSG_GUARDED_PORT_DESCRIPTOR);
                        wire.extend_from_slice(&new_name.raw().to_le_bytes());
                    }
                    KmsgDescriptor::OolBytes {
                        data,
                        deallocate,
                        copy_options,
                        dtype,
                    } => {
                        let sz = data.len() as u32;
                        let mapped_va = if data.is_empty() {
                            0
                        } else {
                            let mut vm = receiver.vm.lock();
                            let Ok(va) = vm.map_mach_vm_anonymous_lazy(
                                0,
                                true,
                                false,
                                data.len().max(4096),
                                0xFFF,
                                VmProt::RW,
                            ) else {
                                drop(vm);
                                abort_remaining_descriptors(desc_iter);
                                return Err((QueuedKmsg { msg, ext: None }, 0));
                            };
                            let _ = vm.write_user_bytes(va, &data);
                            va
                        };
                        wire.extend_from_slice(&mapped_va.to_le_bytes());
                        wire.push(u8::from(deallocate));
                        wire.push(copy_options);
                        wire.push(0);
                        wire.push(dtype);
                        wire.extend_from_slice(&sz.to_le_bytes());
                    }
                    KmsgDescriptor::OolPorts {
                        rights,
                        wire_disp,
                        deallocate,
                        copy_options,
                    } => {
                        let cnt = rights.len() as u32;
                        let mut raw_ports = Vec::with_capacity(rights.len() * 4);
                        {
                            let mut ipc = receiver.ipc.lock();
                            for r_opt in rights {
                                let pn = copyout_port_right(&mut ipc, r_opt);
                                raw_ports.extend_from_slice(&pn.raw().to_le_bytes());
                            }
                        }
                        let mapped_va = if raw_ports.is_empty() {
                            0
                        } else {
                            let mut vm = receiver.vm.lock();
                            let Ok(va) = vm.map_mach_vm_anonymous_lazy(
                                0,
                                true,
                                false,
                                raw_ports.len().max(4096),
                                0xFFF,
                                VmProt::RW,
                            ) else {
                                drop(vm);
                                abort_remaining_descriptors(desc_iter);
                                return Err((QueuedKmsg { msg, ext: None }, 0));
                            };
                            let _ = vm.write_user_bytes(va, &raw_ports);
                            va
                        };
                        wire.extend_from_slice(&mapped_va.to_le_bytes());
                        wire.push(u8::from(deallocate));
                        wire.push(copy_options);
                        wire.push(wire_disp);
                        wire.push(MACH_MSG_OOL_PORTS_DESCRIPTOR);
                        wire.extend_from_slice(&cnt.to_le_bytes());
                    }
                }
            }
            wire.extend_from_slice(&trailing);
        } else {
            wire.extend_from_slice(&msg.payload);
        }
        ext_inner.sender_audit
    } else {
        // Kernel-originated async notifications (`ext: None`, e.g. `0x0013` `COPY_SEND`):
        // normalize reversed send-side send rights to `MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)` (`0x1100`),
        // while keeping `0x0012` (`MOVE_SEND_ONCE`) MIG replies and `0x1200` notifications intact.
        let remote_disp = msg.msgh_bits & 0x1F;
        let local_disp = (msg.msgh_bits >> 8) & 0x1F;
        let norm_bits = if local_disp == 0
            && (remote_disp == (MACH_MSG_TYPE_COPY_SEND as u32)
                || remote_disp == (MACH_MSG_TYPE_MOVE_SEND as u32)
                || remote_disp == (MACH_MSG_TYPE_MAKE_SEND as u32))
        {
            (msg.msgh_bits & MACH_MSGH_BITS_COMPLEX) | ((MACH_MSG_TYPE_MOVE_SEND as u32) << 8)
        } else {
            msg.msgh_bits
        };
        MachMsgHeaderWire {
            msgh_bits: norm_bits,
            msgh_size: 0,
            msgh_remote_port: msg.local_port,
            msgh_local_port: local_member_port,
            msgh_voucher_port: 0,
            msgh_id: msg.msgh_id,
        }
        .encode(&mut wire);
        wire.extend_from_slice(&msg.payload);
        AuditToken::KERNEL
    };

    finalize_mach_msg_size(&mut wire);
    while (wire.len() & 3) != 0 && wire.len() < rcv_limit {
        wire.push(0);
    }

    let msg_seqno = if max_trailer_len >= 12 && local_member_port != PortName::NULL {
        receiver
            .ipc
            .lock()
            .lookup_receive_only(local_member_port)
            .map(|p| p.seqno().saturating_sub(1))
            .unwrap_or(0)
    } else {
        0
    };

    if max_trailer_len > 0 && rcv_limit > wire.len() {
        let trailer_cap = (rcv_limit - wire.len()).min(max_trailer_len);
        if trailer_cap <= 68 {
            let mut trailer = [0u8; 68];
            if trailer_cap >= 8 {
                trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
            }
            if trailer_cap >= 12 {
                trailer[8..12].copy_from_slice(&msg_seqno.to_le_bytes());
            }
            if trailer_cap >= 52 {
                trailer[20..52].copy_from_slice(&sender_audit.to_le_bytes());
            }
            if trailer_cap >= 60 {
                trailer[52..60].copy_from_slice(&port_context.to_le_bytes());
            }
            wire.extend_from_slice(&trailer[..trailer_cap]);
        } else {
            let mut trailer = vec![0u8; trailer_cap];
            trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
            trailer[8..12].copy_from_slice(&msg_seqno.to_le_bytes());
            trailer[20..52].copy_from_slice(&sender_audit.to_le_bytes());
            trailer[52..60].copy_from_slice(&port_context.to_le_bytes());
            wire.extend_from_slice(&trailer);
        }
    }

    Ok(wire)
}

fn abort_remaining_descriptors(iter: alloc::vec::IntoIter<KmsgDescriptor>) {
    for d in iter {
        match d {
            KmsgDescriptor::Port(Some(r), _)
            | KmsgDescriptor::GuardedPort { right: Some(r), .. } => r.abort_without_notify(),
            KmsgDescriptor::OolPorts { rights, .. } => {
                for r in rights.into_iter().flatten() {
                    r.abort_without_notify();
                }
            }
            _ => {}
        }
    }
}

/// Enqueues a genuine Mach `exception_raise` (`2401`) or `mach_exception_raise` (`2405`) complex
/// kernel upcall message onto `exc_port`, carrying `reply` (`SEND_ONCE`) + `thread` and `task` (`MOVE_SEND`) rights!
#[allow(clippy::too_many_arguments)]
pub fn enqueue_mach_exception_upcall(
    exc_port: &Arc<IpcPort>,
    sender_audit: AuditToken,
    target_pid: u32,
    target_tid: u64,
    target_uid: u32,
    msgh_id: i32,
    exc_type: i32,
    use_64bit_codes: bool,
    code0: i64,
    code1: i64,
) -> Result<(), crate::KernReturn> {
    if !exc_port.is_active() {
        return Err(crate::KernReturn::InvalidRight);
    }
    let reply_port = IpcPort::new_message_queue();
    reply_port.inc_send_once();
    let reply_right = InFlightPortRight::new(reply_port, InFlightRightKind::SendOnce);

    let thread_port = IpcPort::new_kobject(crate::KernelObject::Thread {
        tid: target_tid,
        pid: target_pid,
    });
    thread_port.inc_senders();
    let thread_right = InFlightPortRight::new(thread_port, InFlightRightKind::Send);

    let task_port = IpcPort::new_kobject(crate::KernelObject::Task {
        pid: target_pid,
        uid: target_uid,
    });
    task_port.inc_senders();
    let task_right = InFlightPortRight::new(task_port, InFlightRightKind::Send);

    let descs = vec![
        KmsgDescriptor::Port(Some(thread_right), MACH_MSG_TYPE_MOVE_SEND),
        KmsgDescriptor::Port(Some(task_right), MACH_MSG_TYPE_MOVE_SEND),
    ];

    let mut trailing = Vec::with_capacity(32);
    trailing.extend_from_slice(&crate::wire::NDR_RECORD_X86_64);
    trailing.extend_from_slice(&exc_type.to_le_bytes());
    trailing.extend_from_slice(&2u32.to_le_bytes());
    if use_64bit_codes {
        trailing.extend_from_slice(&code0.to_le_bytes());
        trailing.extend_from_slice(&code1.to_le_bytes());
    } else {
        trailing.extend_from_slice(&(code0 as i32).to_le_bytes());
        trailing.extend_from_slice(&(code1 as i32).to_le_bytes());
    }

    let msgh_bits = MACH_MSGH_BITS_COMPLEX
        | crate::wire::mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND);
    let qmsg = QueuedKmsg {
        msg: MachMessage {
            msgh_bits,
            msgh_id,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: Vec::new(),
        },
        ext: Some(TranslatedKmsgExt {
            dest_hold: None,
            reply_right: Some(reply_right),
            sender_audit,
            complex_descriptors: Some((descs, trailing)),
        }),
    };
    exc_port.enqueue_kmsg(qmsg)
}
