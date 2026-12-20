#![forbid(unsafe_code)]

//! Darwin `_kernelrpc` Mach VM, Port, Semaphore, Timer & Task-Identity Traps (`#10..#94`).
//! (`mach_msg` / `mach_msg2` and Mach Voucher traps live in sibling `mach_msg_trap.rs`.)

use super::*;

#[path = "mach_msg_trap.rs"]
mod mach_msg_trap;
#[path = "mach_traps_p64.rs"]
mod mach_traps_p64;

impl XnuSyscallRouter {
    pub(super) fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        self.mig_server.register_task(&proc.task);
        match num {
            MACH_TRAP_KERNELRPC_VM_ALLOCATE => {
                let (addr_va, size, flags) = (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10 as i32);
                let (anywhere, overwrite) = ((flags & 0x0001) != 0, (flags & 0x4000) != 0);
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_u64(addr_va) {
                    Ok(v) => v,
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    if anywhere {
                        let _ = vm.write_user_bytes(addr_va, &0u64.to_le_bytes());
                    }
                    return KernReturn::Success.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(hint, anywhere, overwrite, size, 0, VmProt::RW) {
                    Ok(va) => match vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                        Ok(()) => KernReturn::Success.code() as i64,
                        Err(kr) => kr.code() as i64,
                    },
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL => {
                proc.vfs.phase25.mach_vm_purgable.handle_trap_vm_purgable_control(proc, frame)
            }
            MACH_TRAP_KERNELRPC_VM_DEALLOCATE => {
                let (addr, size) = (frame.arg1_rsi, frame.arg2_rdx);
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                if end > start {
                    let unmap_len = (end - start) as usize;
                    crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(proc, start, unmap_len);
                    let _ = proc.task.vm.lock().unmap_range(start, unmap_len);
                }
                KernReturn::Success.code() as i64
            }
            88 => KernReturn::NotSupported.code() as i64,
            MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET => {
                if frame.arg1_rsi != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &0u32.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_PROTECT => {
                let (addr, size) = (frame.arg1_rsi, frame.arg2_rdx);
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let prot_raw = (frame.arg4_r8 as i32) & 0x07;
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                match proc.task.vm.lock().mprotect_region_raw(start, (end - start) as usize, prot_raw) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(e) => e.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_VM_MAP => {
                let (addr_va, size, mask, flags) =
                    (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10, frame.arg4_r8 as i32);
                let Ok(prot) = VmProt::from_mach_prot((frame.arg5_r9 as i32) & 0x07) else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                let (anywhere, overwrite) = ((flags & 0x0001) != 0, (flags & 0x4000) != 0);
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_u64(addr_va) {
                    Ok(v) => v,
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(hint, anywhere, overwrite, size, mask, prot) {
                    Ok(va) => match vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                        Ok(()) => KernReturn::Success.code() as i64,
                        Err(kr) => kr.code() as i64,
                    },
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_ALLOCATE => {
                let right = frame.arg1_rsi as u32;
                let pname = if right == rxnu_mach::MACH_PORT_RIGHT_PORT_SET {
                    proc.task.ipc.lock().allocate_port_set()
                } else {
                    proc.task.ipc.lock().allocate_receive_port()
                };
                proc.vfs.phase25.darwin24_parity.clear_port_guard_raw(proc.pid, pname.raw());
                match proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &pname.raw().to_le_bytes()) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_CONSTRUCT => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_construct(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_GET_SET_STATUS => {
                if proc.task.is_single_user_null_bootstrap() {
                    KernReturn::InvalidArgument.code() as i64
                } else {
                    proc.vfs.phase25.mach_policy_pset.handle_trap_port_get_set_status(proc, frame)
                }
            }
            MACH_TRAP_KERNELRPC_PORT_DEALLOCATE => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_deallocate(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_DESTRUCT => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_destruct(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_MOD_REFS => {
                let (name, right, delta) =
                    (PortName(frame.arg1_rsi as u32), frame.arg2_rdx as u32, frame.arg3_r10 as i32);
                if name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().mod_refs(name, right, delta);
                    if right == 1 && delta < 0 {
                        proc.vfs.phase25.darwin24_parity.clear_port_guard_raw(proc.pid, name.raw());
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_GUARD => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_guard(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_UNGUARD => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_unguard(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER => {
                let (member, after) = (PortName(frame.arg1_rsi as u32), PortName(frame.arg2_rdx as u32));
                match proc.task.ipc.lock().move_pset_member(member, after) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER => {
                let (member, pset) = (PortName(frame.arg1_rsi as u32), PortName(frame.arg2_rdx as u32));
                match proc.task.ipc.lock().insert_pset_member(member, pset) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER => {
                let (member, pset) = (PortName(frame.arg1_rsi as u32), PortName(frame.arg2_rdx as u32));
                match proc.task.ipc.lock().extract_pset_member(member, pset) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT => {
                let desired_name = PortName(frame.arg1_rsi as u32);
                let poly_name = PortName(frame.arg2_rdx as u32);
                let poly_disp = frame.arg3_r10 as u8;
                if desired_name.raw() == 0 || poly_name.raw() == 0 {
                    return KernReturn::InvalidName.code() as i64;
                }
                let Ok(inflight) = rxnu_mach::kmsg::copyin_port_right(
                    &mut proc.task.ipc.lock(),
                    poly_name,
                    poly_disp,
                ) else {
                    return KernReturn::InvalidRight.code() as i64;
                };
                if let Some(ir) = inflight {
                    let (port, kind) = ir.consume();
                    if let Err(kr) = proc.task.ipc.lock().insert_right_with_name(desired_name, port, kind) {
                        return kr.code() as i64;
                    }
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES => {
                let pname = PortName(frame.arg1_rsi as u32);
                if pname.raw() == 0 || proc.task.ipc.lock().port_type_mask(pname).is_err() {
                    return KernReturn::InvalidName.code() as i64;
                }
                let (flavor, info_va, cnt_va) = (frame.arg2_rdx as i32, frame.arg3_r10, frame.arg4_r8);
                let want_words: usize = match flavor {
                    1 | 3 | 7 => 1,
                    2 => 10,
                    _ => return KernReturn::InvalidArgument.code() as i64,
                };
                let mut vm = proc.task.vm.lock();
                let mut cnt_buf = [0u8; 4];
                if cnt_va == 0 || vm.read_user_into(cnt_va, &mut cnt_buf).is_err() {
                    return KernReturn::InvalidAddress.code() as i64;
                }
                let out_words = (u32::from_le_bytes(cnt_buf) as usize).min(want_words);
                let mut words = [0u8; 40];
                if flavor == 1 || flavor == 2 {
                    words[0..4].copy_from_slice(&5u32.to_le_bytes());
                }
                if info_va != 0 && out_words > 0 {
                    if let Err(kr) = vm.write_user_bytes(info_va, &words[..out_words * 4]) {
                        return kr.code() as i64;
                    }
                }
                let _ = vm.write_user_bytes(cnt_va, &(out_words as u32).to_le_bytes());
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_TYPE => {
                let ptype = match proc.task.ipc.lock().port_type_mask(PortName(frame.arg1_rsi as u32)) {
                    Ok(t) => t,
                    Err(kr) => return kr.code() as i64,
                };
                match proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &ptype.to_le_bytes()) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION => {
                self.handle_trap_port_request_notification(proc, frame)
            }

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER
            | MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE
            | MACH_TRAP_MACH_MSG
            | MACH_TRAP_MACH_MSG_OVERWRITE
            | MACH_TRAP_MACH_MSG2 => self.handle_mach_msg_or_voucher_trap(proc, num, frame),

            _ => self.handle_mach_trap_identity_sync_and_timer(proc, num, frame),
        }
    }
}
