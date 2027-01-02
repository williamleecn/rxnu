#![forbid(unsafe_code)]

//! Darwin `_kernelrpc` Mach VM, Port, Semaphore, Timer & Task-Identity Traps (`#10..#94`).
//! (`mach_msg` / `mach_msg2` and Mach Voucher traps live in sibling `mach_msg_trap.rs`.)

use super::*;

#[path = "mach_msg_trap.rs"]
mod mach_msg_trap;
#[path = "mach_traps_p64.rs"]
mod mach_traps_p64;

const MACH_SEND_INVALID_DEST_RET: i64 = 0x1000_0003;

#[inline]
fn is_remote_task_target(proc: &BsdProcess, target_port_raw: u32) -> bool {
    if target_port_raw == 0 || target_port_raw == proc.task_self_port.raw() {
        return false;
    }
    match proc.task.ipc.read().lookup_receive_or_send(PortName(target_port_raw)) {
        Ok(port) => matches!(*port.kobject(), KernelObject::Task { pid, .. } if pid != proc.pid),
        Err(_) => false,
    }
}

impl XnuSyscallRouter {
    pub(super) fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        self.mig_server.register_task(&proc.task);
        let is_kernelrpc_target_trap = matches!(
            num,
            MACH_TRAP_KERNELRPC_VM_ALLOCATE
                | MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL
                | MACH_TRAP_KERNELRPC_VM_DEALLOCATE
                | MACH_TRAP_KERNELRPC_VM_PROTECT
                | MACH_TRAP_KERNELRPC_VM_MAP
                | MACH_TRAP_KERNELRPC_PORT_ALLOCATE
                | MACH_TRAP_KERNELRPC_PORT_CONSTRUCT
                | MACH_TRAP_KERNELRPC_PORT_DEALLOCATE
                | MACH_TRAP_KERNELRPC_PORT_DESTRUCT
                | MACH_TRAP_KERNELRPC_PORT_MOD_REFS
                | MACH_TRAP_KERNELRPC_PORT_GUARD
                | MACH_TRAP_KERNELRPC_PORT_UNGUARD
                | MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER
                | MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER
                | MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER
                | MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT
                | MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES
                | MACH_TRAP_KERNELRPC_PORT_TYPE
                | MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION
        );
        if is_kernelrpc_target_trap && is_remote_task_target(proc, frame.arg0_rdi as u32) {
            return MACH_SEND_INVALID_DEST_RET;
        }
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
                    proc.vfs.phase25.mach_vm_purgable.on_range_unmapped(proc.pid, start, end);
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
                match proc.task.vm.lock().mprotect_region_raw_allow_rwx(
                    start,
                    (end - start) as usize,
                    prot_raw,
                    proc.task.is_single_user_null_bootstrap(),
                ) {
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
                    if let Err(kr) = proc.task.ipc.lock().mod_refs(name, right, delta) {
                        return kr.code() as i64;
                    }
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
                if let Err(kr) = proc.task.ipc.read().check_insert_right_target(desired_name, poly_name) {
                    return kr.code() as i64;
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

            // XNU `osfmk/mach/port.h` flavors: LIMITS_INFO(1)=1w, RECEIVE_STATUS(2)=10w,
            // DNREQUESTS_SIZE(3)=1w, INFO_EXT(7)=17w.
            MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES => {
                let pname = PortName(frame.arg1_rsi as u32);
                let (flavor, info_va, cnt_va) = (frame.arg2_rdx as i32, frame.arg3_r10, frame.arg4_r8);
                if pname.raw() == 0 {
                    return KernReturn::InvalidName.code() as i64;
                }
                let in_cnt = {
                    let mut vm = proc.task.vm.lock();
                    let mut cnt_buf = [0u8; 4];
                    if cnt_va == 0 || vm.read_user_into(cnt_va, &mut cnt_buf).is_err() {
                        return KernReturn::InvalidAddress.code() as i64;
                    }
                    u32::from_le_bytes(cnt_buf) as usize
                };
                let words = match proc.task.ipc.read().get_port_attributes(pname, flavor, in_cnt) {
                    Ok(w) => w,
                    Err(kr) => return kr.code() as i64,
                };
                let mut raw = [0u8; 68];
                let byte_len = (words.len() * 4).min(raw.len());
                if byte_len > 0 && info_va == 0 {
                    return KernReturn::InvalidAddress.code() as i64;
                }
                for (i, &w) in words.iter().enumerate() {
                    let off = i * 4;
                    if off + 4 <= raw.len() {
                        raw[off..off + 4].copy_from_slice(&w.to_le_bytes());
                    }
                }
                let mut vm = proc.task.vm.lock();
                if byte_len > 0 {
                    if let Err(kr) = vm.write_user_bytes(info_va, &raw[..byte_len]) {
                        return kr.code() as i64;
                    }
                }
                let _ = vm.write_user_bytes(cnt_va, &(words.len() as u32).to_le_bytes());
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_TYPE => {
                let ptype = match proc.task.ipc.read().port_type_mask(PortName(frame.arg1_rsi as u32)) {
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
