//! Darwin `mach_msg_trap` (`#31`), `mach_msg_overwrite_trap` (`#32`), `mach_msg2_trap` (`#47`),
//! and Mach Voucher Traps (`#70`, `#72`) with stack copyin/trailer fast-paths.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn handle_mach_msg_or_voucher_trap(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
    ) -> i64 {
        match num {
            MACH_TRAP_HOST_CREATE_MACH_VOUCHER => {
                let (recipes_va, recipes_sz, out_voucher_va) =
                    (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10);
                if recipes_sz == 0
                    || recipes_sz > rxnu_mach::voucher_consts::MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE
                    || out_voucher_va == 0
                {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let mut stack_buf = [0u8; 512];
                let heap_buf: Vec<u8>;
                let recipe_bytes: &[u8] = if recipes_sz <= stack_buf.len() {
                    let s = &mut stack_buf[..recipes_sz];
                    if let Err(kr) = proc.task.vm.lock().read_user_into(recipes_va, s) {
                        return kr.code() as i64;
                    }
                    s
                } else {
                    heap_buf = match proc.task.vm.lock().read_user_bytes(recipes_va, recipes_sz) {
                        Ok(b) => b,
                        Err(kr) => return kr.code() as i64,
                    };
                    &heap_buf
                };
                let vname = match rxnu_mach::voucher::create_voucher_send_right_from_raw_recipes(&proc.task, recipe_bytes) {
                    Ok(n) => n,
                    Err(kr) => return kr.code() as i64,
                };
                match proc.task.vm.lock().write_user_bytes(out_voucher_va, &vname.raw().to_le_bytes()) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }

            MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE => {
                let (vname, key) = (PortName(frame.arg0_rdi as u32), frame.arg1_rsi as u32);
                let (out_recipe_va, inout_sz_va) = (frame.arg2_rdx, frame.arg3_r10);
                if inout_sz_va == 0 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let mut sz_raw = [0u8; 4];
                if let Err(kr) = proc.task.vm.lock().read_user_into(inout_sz_va, &mut sz_raw) {
                    return kr.code() as i64;
                }
                let max_sz = u32::from_le_bytes(sz_raw) as usize;
                let recipe = match rxnu_mach::voucher::extract_voucher_attr_recipe_trap(&proc.task, vname, key) {
                    Ok(r) => r,
                    Err(kr) => return kr.code() as i64,
                };
                if recipe.len() > max_sz {
                    return KernReturn::NoSpace.code() as i64;
                }
                let mut vm = proc.task.vm.lock();
                if out_recipe_va != 0 && !recipe.is_empty() {
                    if let Err(kr) = vm.write_user_bytes(out_recipe_va, &recipe) {
                        return kr.code() as i64;
                    }
                }
                match vm.write_user_bytes(inout_sz_va, &(recipe.len() as u32).to_le_bytes()) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }

            MACH_TRAP_MACH_MSG | MACH_TRAP_MACH_MSG_OVERWRITE | MACH_TRAP_MACH_MSG2 => {
                let is_native_ipc = proc.task.is_native_ipc();
                let (msg_va, options, send_size, rcv_limit, rcv_port) = if num == MACH_TRAP_MACH_MSG2 {
                    if proc.vfs.syscall_reject.validate_mach_msg2_options(frame.arg1_rsi).is_err() {
                        return KernReturn::InvalidArgument.code() as i64;
                    }
                    // XNU `mach_msg2_trap` (osfmk/ipc/mach_msg.c):
                    // rdi=data, rsi=option64, rdx=msgh_bits|send_size<<32, r10=remote|local<<32,
                    // r8=voucher|id<<32, r9=desc_cnt|rcv_name<<32, [rsp+8]=rcv_size|prio<<32.
                    const MACH64_MSG_VECTOR: u64 = 0x1_0000_0000;
                    if is_native_ipc {
                        if (frame.arg1_rsi & MACH64_MSG_VECTOR) != 0 {
                            return 0x0100_002Fi64; // vector mode falls back to #31/#32
                        }
                        let ssz = (frame.arg2_rdx >> 32) as usize;
                        let rname = PortName((frame.arg5_r9 >> 32) as u32);
                        let rsz = (proc.task.vm.lock().read_user_u64(frame.user_rsp.wrapping_add(8)).unwrap_or(0) & 0xFFFF_FFFF) as usize;
                        (frame.arg0_rdi, frame.arg1_rsi, ssz, rsz, rname)
                    } else {
                        let packed_hi = (frame.arg3_r10 >> 32) as usize;
                        let (ssz, rsz) = if packed_hi != 0 {
                            ((frame.arg3_r10 & 0xFFFF_FFFF) as usize, packed_hi)
                        } else {
                            (frame.arg2_rdx as usize, frame.arg3_r10 as usize)
                        };
                        (frame.arg0_rdi, frame.arg1_rsi, ssz, rsz, PortName(frame.arg4_r8 as u32))
                    }
                } else {
                    (
                        frame.arg0_rdi,
                        frame.arg1_rsi,
                        frame.arg2_rdx as usize,
                        frame.arg3_r10 as usize,
                        PortName(frame.arg4_r8 as u32),
                    )
                };
                let dst_msg_va = if num == MACH_TRAP_MACH_MSG_OVERWRITE {
                    let ov = proc.task.vm.lock().read_user_u64(frame.user_rsp.wrapping_add(16)).unwrap_or(0);
                    if ov != 0 { ov } else { msg_va }
                } else {
                    msg_va
                };

                if (options & 0x1) != 0 {
                    if send_size < MachMsgHeaderWire::SIZE
                        || send_size > 4 * 1024 * 1024
                        || (send_size & 3) != 0
                    {
                        return if is_native_ipc { 0x1000_0010i64 } else { KernReturn::InvalidArgument.code() as i64 };
                    }
                    let mut stack_req = [0u8; 512];
                    let mut heap_req: Vec<u8>;
                    let req: &mut [u8] = if send_size <= stack_req.len() {
                        let slice = &mut stack_req[..send_size];
                        if let Err(kr) = proc.task.vm.lock().read_user_into(msg_va, slice) {
                            return if is_native_ipc { 0x1000_0002i64 } else { kr.code() as i64 };
                        }
                        slice
                    } else {
                        heap_req = match proc.task.vm.lock().read_user_bytes(msg_va, send_size) {
                            Ok(b) => b,
                            Err(kr) => {
                                return if is_native_ipc { 0x1000_0002i64 } else { kr.code() as i64 };
                            }
                        };
                        &mut heap_req[..]
                    };
                    req[4..8].copy_from_slice(&(send_size as u32).to_le_bytes());
                    let Ok(hdr) = MachMsgHeaderWire::decode(req) else {
                        return if is_native_ipc { 0x1000_0010i64 } else { KernReturn::MigBadArguments.code() as i64 };
                    };
                    let active_tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let explicit_voucher = if hdr.msgh_voucher_port != 0 {
                        proc.task
                            .ipc
                            .lock()
                            .lookup_receive_or_send(rxnu_mach::PortName(hdr.msgh_voucher_port))
                            .ok()
                    } else {
                        None
                    };
                    let _ = rxnu_mach::voucher::propagate_kmsg_voucher(active_tid, explicit_voucher.as_ref());

                    let dest_port_res = proc.task.ipc.lock().lookup_receive_or_send(hdr.msgh_remote_port);
                    if is_native_ipc && dest_port_res.is_err() {
                        return 0x1000_0003i64; // MACH_SEND_INVALID_DEST
                    }
                    let is_user_queue = dest_port_res.is_ok_and(|p| matches!(p.kobject(), KernelObject::None));

                    if is_user_queue {
                        match rxnu_mach::kmsg::copyin_mach_message_from_task(&proc.task, req) {
                            Ok((dest_port, qmsg)) => {
                                if let Err(kr) = dest_port.enqueue_kmsg(qmsg) {
                                    if !is_native_ipc {
                                        return kr.code() as i64;
                                    }
                                    return match kr {
                                        KernReturn::NoSpace if (options & 0x10) != 0 => 0x1000_0004i64,
                                        KernReturn::NoSpace => 0x1000_0008i64,
                                        _ => 0x1000_0003i64,
                                    };
                                }
                            }
                            Err(send_err) => {
                                return if is_native_ipc { send_err as i64 } else { KernReturn::InvalidRight.code() as i64 };
                            }
                        }
                        if (options & 0x2) == 0 {
                            return KernReturn::Success.code() as i64;
                        }
                    } else {
                        let mut reply = self.mig_server.handle_request_packet(&proc.task, req);
                        if is_native_ipc && reply.len() >= MachMsgHeaderWire::SIZE {
                            let orig_bits = u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
                            let copyout_bits = (orig_bits & 0x8000_0000) | (18u32 << 8);
                            reply[0..4].copy_from_slice(&copyout_bits.to_le_bytes());
                            reply[8..12].copy_from_slice(&0u32.to_le_bytes());
                            reply[12..16].copy_from_slice(&hdr.msgh_local_port.raw().to_le_bytes());
                        }
                        let req_tr = if is_native_ipc || (options & 0x0F00_0000) != 0 { rxnu_mach::kmsg::rcv_trailer_len_for_options(options) } else { 0 };
                        let reply_rounded = (reply.len() + 3) & !3;
                        if (options & 0x2) != 0 {
                            let min_needed = if is_native_ipc { reply_rounded + req_tr } else { reply.len() };
                            if min_needed > rcv_limit {
                                if is_native_ipc {
                                    if (options & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                                        {
                                            let mut vm = proc.task.vm.lock();
                                            if rcv_limit >= 8 {
                                                let _ = vm.write_user_bytes(dst_msg_va + 4, &(reply_rounded as u32).to_le_bytes());
                                            }
                                            if (options & rxnu_mach::kmsg::MACH_RCV_LARGE_IDENTITY) != 0 && rcv_limit >= 16 {
                                                let _ = vm.write_user_bytes(dst_msg_va + 12, &hdr.msgh_local_port.raw().to_le_bytes());
                                            }
                                        }
                                        Self::enqueue_split_mig_reply(proc, hdr.msgh_local_port, &reply);
                                    }
                                    return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                                }
                                return KernReturn::NoSpace.code() as i64;
                            }
                            while is_native_ipc && (reply.len() & 3) != 0 && reply.len() < rcv_limit {
                                reply.push(0);
                            }
                            let msg_sz = reply.len();
                            if is_native_ipc && rcv_limit > msg_sz {
                                let trailer_cap = (rcv_limit - msg_sz).min(req_tr).min(68);
                                let mut trailer = [0u8; 68];
                                if trailer_cap >= 8 {
                                    trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                                }
                                if trailer_cap >= 52 {
                                    trailer[20..52].copy_from_slice(&rxnu_mach::AuditToken::KERNEL.to_le_bytes());
                                }
                                if trailer_cap >= 60 {
                                    let pctx = proc
                                        .task
                                        .ipc
                                        .lock()
                                        .lookup_receive_or_send(rcv_port)
                                        .map_or(0, |p| p.context());
                                    trailer[52..60].copy_from_slice(&pctx.to_le_bytes());
                                }
                                reply.extend_from_slice(&trailer[..trailer_cap]);
                            }
                            if let Err(kr) = proc.task.vm.lock().write_user_bytes(dst_msg_va, &reply) {
                                return kr.code() as i64;
                            }
                        } else if is_native_ipc {
                            Self::enqueue_split_mig_reply(proc, hdr.msgh_local_port, &reply);
                        }
                        return KernReturn::Success.code() as i64;
                    }
                }

                if (options & 0x2) != 0 {
                    let qmsg_opt = match proc.task.ipc.lock().try_recv_kmsg_from_port_or_pset(rcv_port) {
                        Ok(m) => m,
                        Err(kr) => return if is_native_ipc { 0x1000_4002i64 } else { kr.code() as i64 },
                    };
                    let Some((qmsg, actual_member_port, member_ctx)) = qmsg_opt else {
                        return 0x1000_4003i64; // MACH_RCV_TIMED_OUT
                    };
                    let req_tr = if is_native_ipc || (options & 0x0F00_0000) != 0 { rxnu_mach::kmsg::rcv_trailer_len_for_options(options) } else { 0 };
                    let wire = match rxnu_mach::kmsg::copyout_mach_message_with_trailer(
                        &proc.task,
                        qmsg,
                        actual_member_port,
                        member_ctx,
                        rcv_limit,
                        req_tr,
                        req_tr,
                    ) {
                        Ok(w) => w,
                        Err((unconsumed_qmsg, needed_len)) => {
                            if is_native_ipc {
                                if (options & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                                    if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(actual_member_port) {
                                        port.requeue_kmsg_front(unconsumed_qmsg);
                                    }
                                    let mut vm = proc.task.vm.lock();
                                    if rcv_limit >= 8 {
                                        let _ = vm.write_user_bytes(dst_msg_va + 4, &(needed_len as u32).to_le_bytes());
                                    }
                                    if (options & rxnu_mach::kmsg::MACH_RCV_LARGE_IDENTITY) != 0 && rcv_limit >= 16 {
                                        let _ = vm.write_user_bytes(dst_msg_va + 12, &actual_member_port.raw().to_le_bytes());
                                    }
                                }
                                return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                            }
                            return KernReturn::NoSpace.code() as i64;
                        }
                    };
                    if let Err(kr) = proc.task.vm.lock().write_user_bytes(dst_msg_va, &wire) {
                        return kr.code() as i64;
                    }
                    return KernReturn::Success.code() as i64;
                }

                KernReturn::InvalidArgument.code() as i64
            }
            _ => KernReturn::NotSupported.code() as i64,
        }
    }

    #[inline]
    fn enqueue_split_mig_reply(proc: &BsdProcess, local_port: PortName, reply: &[u8]) {
        if local_port.raw() != 0 && reply.len() >= MachMsgHeaderWire::SIZE {
            if let Ok(rep_hdr) = MachMsgHeaderWire::decode(reply) {
                let _ = proc.task.ipc.lock().post_message(
                    local_port,
                    MachMessage {
                        msgh_bits: rep_hdr.msgh_bits,
                        msgh_id: rep_hdr.msgh_id,
                        remote_port: local_port,
                        local_port: PortName::NULL,
                        payload: reply[MachMsgHeaderWire::SIZE..].to_vec(),
                    },
                );
            }
        }
    }
}
