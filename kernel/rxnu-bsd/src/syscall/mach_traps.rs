//! Darwin `_kernelrpc` Mach VM & Port Traps (`#10..#94`) and `mach_msg` / `mach_msg2` Bridge.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        match num {
            MACH_TRAP_KERNELRPC_VM_ALLOCATE => {
                let addr_va = frame.arg1_rsi;
                let size = frame.arg2_rdx as usize;
                let flags = frame.arg3_r10 as i32;
                let anywhere = (flags & 0x0001) != 0;
                let overwrite = (flags & 0x4000) != 0;
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_bytes(addr_va, 8) {
                    Ok(b) => u64::from_le_bytes(b.try_into().unwrap()),
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    if anywhere {
                        let _ = vm.write_user_bytes(addr_va, &0u64.to_le_bytes());
                    }
                    return KernReturn::Success.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(
                    hint,
                    anywhere,
                    overwrite,
                    size,
                    0,
                    VmProt::RW,
                ) {
                    Ok(va) => {
                        if let Err(kr) = vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                            return kr.code() as i64;
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL => {
                let state_va = frame.arg3_r10;
                if state_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(state_va, &0i32.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_DEALLOCATE => {
                let addr = frame.arg1_rsi;
                let size = frame.arg2_rdx;
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                if end > start {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .unmap_range(start, (end - start) as usize);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET => {
                let cnt_va = frame.arg1_rsi;
                if cnt_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(cnt_va, &0u32.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_PROTECT => {
                let addr = frame.arg1_rsi;
                let size = frame.arg2_rdx;
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let prot_raw = (frame.arg4_r8 as i32) & 0x07;
                let Ok(prot) = VmProt::from_mach_prot(prot_raw) else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                let mut vm = proc.task.vm.lock();
                let _ = vm.mprotect_region(start, (end - start) as usize, prot);
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_MAP => {
                let addr_va = frame.arg1_rsi;
                let size = frame.arg2_rdx as usize;
                let mask = frame.arg3_r10;
                let flags = frame.arg4_r8 as i32;
                let cur_prot_raw = (frame.arg5_r9 as i32) & 0x07;
                let Ok(prot) = VmProt::from_mach_prot(cur_prot_raw) else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                let anywhere = (flags & 0x0001) != 0;
                let overwrite = (flags & 0x4000) != 0;
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_bytes(addr_va, 8) {
                    Ok(b) => u64::from_le_bytes(b.try_into().unwrap()),
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(hint, anywhere, overwrite, size, mask, prot) {
                    Ok(va) => {
                        if let Err(kr) = vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                            return kr.code() as i64;
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_ALLOCATE => {
                let right = frame.arg1_rsi as u32;
                let out_va = frame.arg2_rdx;
                let pname = if right == rxnu_mach::MACH_PORT_RIGHT_PORT_SET {
                    proc.task.ipc.lock().allocate_port_set()
                } else {
                    proc.task.ipc.lock().allocate_receive_port()
                };
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &pname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_CONSTRUCT => {
                let opts_va = frame.arg1_rsi;
                let ctx_val = frame.arg2_rdx;
                let out_va = frame.arg3_r10;
                let opts_flags = if opts_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(opts_va, 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0)
                } else {
                    0
                };
                let pname = {
                    let mut ipc = proc.task.ipc.lock();
                    let p = ipc.allocate_receive_port();
                    // `MPO_INSERT_SEND_RIGHT` (0x10) in `osfmk/mach/mach_port.h`
                    if (opts_flags & 0x10) != 0 {
                        let _ = ipc.make_send_from_receive(p);
                    }
                    if ctx_val != 0 {
                        if let Ok(port_obj) = ipc.lookup_receive_or_send(p) {
                            port_obj.set_context(ctx_val);
                        }
                    }
                    p
                };
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &pname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_DEALLOCATE | MACH_TRAP_KERNELRPC_PORT_DESTRUCT => {
                let name = PortName(frame.arg1_rsi as u32);
                if name.raw() != 0
                    && name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().deallocate_port(name);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_MOD_REFS => {
                let name = PortName(frame.arg1_rsi as u32);
                let right = frame.arg2_rdx as u32;
                let delta = frame.arg3_r10 as i32;
                if name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().mod_refs(name, right, delta);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_GUARD => {
                let name = PortName(frame.arg1_rsi as u32);
                let guard_ctx = frame.arg2_rdx;
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(name) {
                    port_obj.set_context(guard_ctx);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_UNGUARD => {
                let name = PortName(frame.arg1_rsi as u32);
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(name) {
                    port_obj.set_context(0);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER => {
                let member = PortName(frame.arg1_rsi as u32);
                let after = PortName(frame.arg2_rdx as u32);
                match proc.task.ipc.lock().move_pset_member(member, after) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER => {
                let member = PortName(frame.arg1_rsi as u32);
                let pset = PortName(frame.arg2_rdx as u32);
                match proc.task.ipc.lock().insert_pset_member(member, pset) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER => {
                let member = PortName(frame.arg1_rsi as u32);
                let pset = PortName(frame.arg2_rdx as u32);
                match proc.task.ipc.lock().extract_pset_member(member, pset) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT => KernReturn::Success.code() as i64,

            MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES | MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES_40 => {
                let flavor = frame.arg2_rdx as i32;
                let info_va = frame.arg3_r10;
                let cnt_va = frame.arg4_r8;
                let mut vm = proc.task.vm.lock();
                let max_words = vm
                    .read_user_bytes(cnt_va, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    .unwrap_or(0)
                    .min(16);
                let mut words = vec![0u8; max_words * 4];
                if flavor == 1 && words.len() >= 4 {
                    words[0..4].copy_from_slice(&5u32.to_le_bytes()); // mpl_qlimit = 5
                }
                if info_va != 0 && !words.is_empty() {
                    let _ = vm.write_user_bytes(info_va, &words);
                }
                if cnt_va != 0 {
                    let _ = vm.write_user_bytes(cnt_va, &(max_words as u32).to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_TYPE => {
                let name = PortName(frame.arg1_rsi as u32);
                let out_va = frame.arg2_rdx;
                let ptype = proc
                    .task
                    .ipc
                    .lock()
                    .port_type_mask(name)
                    .unwrap_or(0x0003_0000);
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &ptype.to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_REPLY_PORT | MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT => {
                let mut ipc = proc.task.ipc.lock();
                let p = ipc.allocate_receive_port();
                if num == MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT {
                    let _ = ipc.make_send_once(p);
                }
                p.raw() as i64
            }
            MACH_TRAP_THREAD_SELF => proc.thread_self_port.raw() as i64,
            MACH_TRAP_TASK_SELF => proc.task_self_port.raw() as i64,
            MACH_TRAP_HOST_SELF => proc.host_self_port.raw() as i64,

            MACH_TRAP_SEMAPHORE_SIGNAL
            | MACH_TRAP_SEMAPHORE_SIGNAL_ALL
            | MACH_TRAP_SEMAPHORE_SIGNAL_THREAD
            | MACH_TRAP_SEMAPHORE_WAIT
            | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT
            | MACH_TRAP_SWTCH_PRI
            | MACH_TRAP_SWTCH
            | MACH_TRAP_THREAD_SWITCH
            | MACH_TRAP_CLOCK_SLEEP => KernReturn::Success.code() as i64,

            MACH_TRAP_MACH_WAIT_UNTIL => {
                let target_ns = frame.arg0_rdi;
                let now = monotonic_ns();
                if target_ns > now {
                    let cap = now.saturating_add((target_ns - now).min(5_000_000));
                    while monotonic_ns() < cap {
                        pump_hw_network_io();
                        core::hint::spin_loop();
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_GENERATE_ACTIVITY_ID => {
                let count = (frame.arg1_rsi).max(1);
                let out_va = frame.arg2_rdx;
                let id = self.next_activity_id.fetch_add(count, Ordering::Relaxed);
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &id.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_TASK_NAME_FOR_PID | MACH_TRAP_TASK_FOR_PID => {
                let out_va = frame.arg2_rdx;
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &proc.task_self_port.raw().to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_PID_FOR_TASK => {
                let out_va = frame.arg1_rsi;
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &(proc.pid as i32).to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_MACH_TIMEBASE_INFO => {
                let out_va = frame.arg0_rdi;
                let mut tb = [0u8; 8];
                tb[0..4].copy_from_slice(&1u32.to_le_bytes());
                tb[4..8].copy_from_slice(&1u32.to_le_bytes());
                if let Err(kr) = proc.task.vm.lock().write_user_bytes(out_va, &tb) {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_MK_TIMER_CREATE => proc.task.ipc.lock().allocate_receive_port().raw() as i64,
            MACH_TRAP_MK_TIMER_DESTROY
            | MACH_TRAP_MK_TIMER_ARM
            | MACH_TRAP_MK_TIMER_CANCEL => KernReturn::Success.code() as i64,

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER => {
                let recipes_va = frame.arg1_rsi;
                let recipes_sz = frame.arg2_rdx as usize;
                let out_voucher_va = frame.arg3_r10;
                if recipes_sz == 0 || recipes_sz > 4096 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let recipe_bytes =
                    match proc.task.vm.lock().read_user_bytes(recipes_va, recipes_sz) {
                        Ok(b) => b,
                        Err(kr) => return kr.code() as i64,
                    };
                let vport = IpcPort::new_kobject(KernelObject::Voucher(Arc::new(recipe_bytes)));
                let vname = match proc.task.ipc.lock().insert_send_right(vport) {
                    Ok(n) => n,
                    Err(kr) => return kr.code() as i64,
                };
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_voucher_va, &vname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE => {
                let vname = PortName(frame.arg0_rdi as u32);
                let out_recipe_va = frame.arg2_rdx;
                let inout_sz_va = frame.arg3_r10;

                let port = match proc.task.ipc.lock().lookup_send(vname) {
                    Ok(p) => p,
                    Err(kr) => return kr.code() as i64,
                };
                let KernelObject::Voucher(ref recipe) = *port.kobject() else {
                    return KernReturn::InvalidRight.code() as i64;
                };
                let sz_raw = match proc.task.vm.lock().read_user_bytes(inout_sz_va, 4) {
                    Ok(b) => b,
                    Err(kr) => return kr.code() as i64,
                };
                let max_sz =
                    u32::from_le_bytes([sz_raw[0], sz_raw[1], sz_raw[2], sz_raw[3]]) as usize;
                if recipe.len() > max_sz {
                    return KernReturn::NoSpace.code() as i64;
                }
                let mut vm = proc.task.vm.lock();
                if let Err(kr) = vm.write_user_bytes(out_recipe_va, recipe) {
                    return kr.code() as i64;
                }
                if let Err(kr) =
                    vm.write_user_bytes(inout_sz_va, &(recipe.len() as u32).to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_MACH_MSG | MACH_TRAP_MACH_MSG_OVERWRITE | MACH_TRAP_MACH_MSG2 => {
                // Verified against macOS 15.2 `libsystem_kernel.dylib` `_mach_msg2_internal @ 0xf5f5..0xf611`:
                // returning `0x0100_002F` triggers `libsystem_kernel`'s built-in one-time fallback to unpacked
                // `_mach_msg_trap` (`#31`) / `_mach_msg_overwrite_trap` (`#32`), while keeping `#47` active for M1–M22!
                if num == MACH_TRAP_MACH_MSG2
                    && proc.task.is_single_user_null_bootstrap()
                {
                    return 0x0100_002Fi64;
                }

                let msg_va = frame.arg0_rdi;
                let options = frame.arg1_rsi;
                let send_size = frame.arg2_rdx as usize;
                let rcv_limit = frame.arg3_r10 as usize;
                let rcv_port = PortName(frame.arg4_r8 as u32);

                let dst_msg_va = if num == MACH_TRAP_MACH_MSG_OVERWRITE {
                    let ov = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.user_rsp.wrapping_add(16), 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .unwrap_or(0);
                    if ov != 0 {
                        ov
                    } else {
                        msg_va
                    }
                } else {
                    msg_va
                };

                let is_native_ipc = proc.task.is_single_user_null_bootstrap();
                if (options & 0x1) != 0 {
                    if send_size < MachMsgHeaderWire::SIZE || send_size > 65536 {
                        return if is_native_ipc {
                            0x1000_0010i64 // MACH_SEND_INVALID_HEADER (`osfmk/mach/message.h`)
                        } else {
                            KernReturn::InvalidArgument.code() as i64
                        };
                    }
                    let req = match proc.task.vm.lock().read_user_bytes(msg_va, send_size) {
                        Ok(b) => b,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_0002i64 // MACH_SEND_INVALID_DATA
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    let Ok(hdr) = MachMsgHeaderWire::decode(&req) else {
                        return if is_native_ipc {
                            0x1000_0010i64 // MACH_SEND_INVALID_HEADER
                        } else {
                            KernReturn::MigBadArguments.code() as i64
                        };
                    };

                    let dest_port_res = proc.task.ipc.lock().lookup_receive_or_send(hdr.msgh_remote_port);
                    if is_native_ipc && dest_port_res.is_err() {
                        // `osfmk/ipc/ipc_kmsg.c`: `ipc_kmsg_copyin_header` returns `MACH_SEND_INVALID_DEST`
                        // when `msgh_remote_port` is `MACH_PORT_NULL` (0), `MACH_PORT_DEAD`, or unknown!
                        return 0x1000_0003i64;
                    }
                    let is_user_queue = dest_port_res
                        .map(|p| matches!(p.kobject(), KernelObject::None))
                        .unwrap_or(false);

                    if is_user_queue {
                        let res = proc.task.ipc.lock().post_message(
                            hdr.msgh_remote_port,
                            MachMessage {
                                msgh_bits: hdr.msgh_bits,
                                msgh_id: hdr.msgh_id,
                                remote_port: hdr.msgh_remote_port,
                                local_port: hdr.msgh_local_port,
                                payload: req[MachMsgHeaderWire::SIZE..].to_vec(),
                            },
                        );
                        if let Err(kr) = res {
                            return if is_native_ipc {
                                0x1000_0003i64 // MACH_SEND_INVALID_DEST
                            } else {
                                kr.code() as i64
                            };
                        }
                        if (options & 0x2) == 0 {
                            return KernReturn::Success.code() as i64;
                        }
                    } else {
                        let mut reply = self.mig_server.handle_request_packet(&proc.task, &req);
                        if is_native_ipc && reply.len() >= MachMsgHeaderWire::SIZE {
                            let orig_bits =
                                u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
                            let copyout_bits = (orig_bits & 0x8000_0000) | (18u32 << 8);
                            let local_p = hdr.msgh_local_port.raw();
                            reply[0..4].copy_from_slice(&copyout_bits.to_le_bytes());
                            reply[8..12].copy_from_slice(&0u32.to_le_bytes());
                            reply[12..16].copy_from_slice(&local_p.to_le_bytes());
                        }
                        if (options & 0x2) != 0 {
                            if reply.len() > rcv_limit {
                                if is_native_ipc {
                                    if (options & 0x4) != 0 && rcv_limit >= 8 {
                                        let _ = proc.task.vm.lock().write_user_bytes(
                                            dst_msg_va + 4,
                                            &(reply.len() as u32).to_le_bytes(),
                                        );
                                    }
                                    return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                                }
                                return KernReturn::NoSpace.code() as i64;
                            }
                            let msg_sz = reply.len();
                            if is_native_ipc && rcv_limit > msg_sz {
                                let trailer_cap = (rcv_limit - msg_sz).min(68);
                                let mut trailer = vec![0u8; trailer_cap];
                                if trailer_cap >= 8 {
                                    trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                                }
                                if trailer_cap >= 52 {
                                    // `mach_msg_audit_trailer_t`: `audit_token_t` at trailer[20..52]
                                    let uid = proc.euid.load(Ordering::Acquire);
                                    trailer[20..24].copy_from_slice(&uid.to_le_bytes());
                                    trailer[24..28].copy_from_slice(&uid.to_le_bytes());
                                    trailer[32..36].copy_from_slice(&uid.to_le_bytes());
                                    trailer[40..44].copy_from_slice(&proc.pid.to_le_bytes());
                                    trailer[44..48].copy_from_slice(&100_000u32.to_le_bytes());
                                    trailer[48..52].copy_from_slice(&1u32.to_le_bytes());
                                }
                                if trailer_cap >= 60 {
                                    let pctx = proc
                                        .task
                                        .ipc
                                        .lock()
                                        .lookup_receive_or_send(rcv_port)
                                        .map(|p| p.context())
                                        .unwrap_or(0);
                                    trailer[52..60].copy_from_slice(&pctx.to_le_bytes());
                                }
                                reply.extend_from_slice(&trailer);
                            }
                            if let Err(kr) =
                                proc.task.vm.lock().write_user_bytes(dst_msg_va, &reply)
                            {
                                return kr.code() as i64;
                            }
                        } else if is_native_ipc && hdr.msgh_local_port.raw() != 0 {
                            // `osfmk/ipc/ipc_kmsg.c`: caller split `MACH_SEND_MSG` and `MACH_RCV_MSG`
                            // into two `mach_msg` calls (e.g. `libdispatch` / `libxpc` synchronous RPC
                            // using `thread_get_special_reply_port()`): enqueue the kernel MIG reply on
                            // `hdr.msgh_local_port` so the subsequent `MACH_RCV_MSG` dequeues it!
                            if reply.len() >= MachMsgHeaderWire::SIZE {
                                if let Ok(rep_hdr) = MachMsgHeaderWire::decode(&reply) {
                                    let _ = proc.task.ipc.lock().post_message(
                                        hdr.msgh_local_port,
                                        MachMessage {
                                            msgh_bits: rep_hdr.msgh_bits,
                                            msgh_id: rep_hdr.msgh_id,
                                            remote_port: hdr.msgh_local_port,
                                            local_port: PortName::NULL,
                                            payload: reply[MachMsgHeaderWire::SIZE..].to_vec(),
                                        },
                                    );
                                }
                            }
                        }
                        return KernReturn::Success.code() as i64;
                    }
                }

                if (options & 0x2) != 0 {
                    let msg_opt = match proc.task.ipc.lock().try_recv_from_port_or_pset(rcv_port) {
                        Ok(m) => m,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_4002i64 // MACH_RCV_INVALID_NAME (`osfmk/mach/message.h`)
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    let Some((msg, actual_member_port, member_ctx)) = msg_opt else {
                        if is_native_ipc && (options & 0x0100) == 0 {
                            let _ = proc.task.ipc.lock().deallocate_port(rcv_port);
                            return 0x1000_4009i64; // MACH_RCV_PORT_DIED (`osfmk/ipc/ipc_mqueue.c`)
                        }
                        return 0x1000_4003i64; // MACH_RCV_TIMED_OUT
                    };
                    let mut wire =
                        Vec::with_capacity(MachMsgHeaderWire::SIZE + msg.payload.len());
                    MachMsgHeaderWire {
                        msgh_bits: msg.msgh_bits,
                        msgh_size: 0,
                        msgh_remote_port: msg.local_port,
                        msgh_local_port: actual_member_port,
                        msgh_voucher_port: 0,
                        msgh_id: msg.msgh_id,
                    }
                    .encode(&mut wire);
                    wire.extend_from_slice(&msg.payload);
                    finalize_mach_msg_size(&mut wire);
                    if wire.len() > rcv_limit {
                        if is_native_ipc {
                            if (options & 0x4) != 0 && rcv_limit >= 8 {
                                let _ = proc.task.vm.lock().write_user_bytes(
                                    dst_msg_va + 4,
                                    &(wire.len() as u32).to_le_bytes(),
                                );
                            }
                            return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                        }
                        return KernReturn::NoSpace.code() as i64;
                    }
                    let msg_sz = wire.len();
                    if is_native_ipc && rcv_limit > msg_sz {
                        let trailer_cap = (rcv_limit - msg_sz).min(68);
                        let mut trailer = vec![0u8; trailer_cap];
                        if trailer_cap >= 8 {
                            trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                        }
                        if trailer_cap >= 52 {
                            let uid = proc.euid.load(Ordering::Acquire);
                            trailer[20..24].copy_from_slice(&uid.to_le_bytes());
                            trailer[24..28].copy_from_slice(&uid.to_le_bytes());
                            trailer[32..36].copy_from_slice(&uid.to_le_bytes());
                            trailer[40..44].copy_from_slice(&proc.pid.to_le_bytes());
                            trailer[44..48].copy_from_slice(&100_000u32.to_le_bytes());
                            trailer[48..52].copy_from_slice(&1u32.to_le_bytes());
                        }
                        if trailer_cap >= 60 {
                            let pctx = proc
                                .task
                                .ipc
                                .lock()
                                .lookup_receive_or_send(rcv_port)
                                .map(|p| p.context())
                                .unwrap_or(0);
                            trailer[52..60].copy_from_slice(&pctx.to_le_bytes());
                        }
                        wire.extend_from_slice(&trailer);
                    }
                    if is_native_ipc && rcv_limit > wire.len() {
                        let trailer_cap = (rcv_limit - wire.len()).min(68);
                        let mut trailer = vec![0u8; trailer_cap];
                        if trailer_cap >= 8 {
                            trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                        }
                        if trailer_cap >= 52 {
                            trailer[20..52].copy_from_slice(&proc.task.audit_token.to_le_bytes());
                        }
                        if trailer_cap >= 60 {
                            trailer[52..60].copy_from_slice(&member_ctx.to_le_bytes());
                        }
                        wire.extend_from_slice(&trailer);
                    }
                    if let Err(kr) = proc.task.vm.lock().write_user_bytes(dst_msg_va, &wire) {
                        return kr.code() as i64;
                    }
                    return KernReturn::Success.code() as i64;
                }

                KernReturn::InvalidArgument.code() as i64
            }
            _ => {
                if proc.task.is_single_user_null_bootstrap() {
                    let c = ENOSYS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
                    if c < 32 {
                        kprintln!(
                            "  [rxnu-mach-enosys] pid={} trap=#{} rip=0x{:x} rdi=0x{:x} rsi=0x{:x}",
                            proc.pid,
                            num,
                            frame.user_rip,
                            frame.arg0_rdi,
                            frame.arg1_rsi
                        );
                    }
                }
                KernReturn::NotSupported.code() as i64
            }
        }
    }
}
