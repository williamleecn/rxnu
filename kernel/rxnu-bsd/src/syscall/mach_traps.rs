//! Darwin `_kernelrpc` Mach VM, Port, Semaphore, Timer & Task-Identity Traps (`#10..#94`).
//! (`mach_msg` / `mach_msg2` and Mach Voucher traps live in sibling `mach_msg_trap.rs`.)

use super::*;

#[path = "mach_msg_trap.rs"]
mod mach_msg_trap;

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
                proc.vfs.phase25.mach_policy_pset.handle_trap_port_get_set_status(proc, frame)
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
                let (flavor, info_va, cnt_va) = (frame.arg2_rdx as i32, frame.arg3_r10, frame.arg4_r8);
                let mut vm = proc.task.vm.lock();
                let mut cnt_buf = [0u8; 4];
                let max_words = if vm.read_user_into(cnt_va, &mut cnt_buf).is_ok() {
                    (u32::from_le_bytes(cnt_buf) as usize).min(16)
                } else {
                    0
                };
                let mut words = [0u8; 64];
                let byte_len = max_words * 4;
                if flavor == 1 && byte_len >= 4 {
                    words[0..4].copy_from_slice(&5u32.to_le_bytes()); // mpl_qlimit = 5
                }
                if info_va != 0 && byte_len > 0 {
                    let _ = vm.write_user_bytes(info_va, &words[..byte_len]);
                }
                if cnt_va != 0 {
                    let _ = vm.write_user_bytes(cnt_va, &(max_words as u32).to_le_bytes());
                }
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
                let target_port_name = PortName(frame.arg0_rdi as u32);
                let name = PortName(frame.arg1_rsi as u32);
                let (msgid, sync) = (frame.arg2_rdx as i32, frame.arg3_r10 as u32);
                let (notify, notify_poly) = (PortName(frame.arg4_r8 as u32), frame.arg5_r9 as u8);
                let prev_ptr_va = match proc.task.vm.lock().read_user_u64(frame.user_rsp.wrapping_add(8)) {
                    Ok(v) => v,
                    Err(kr) => return kr.code() as i64,
                };
                if target_port_name.raw() == 0 || (notify_poly != 18 && notify_poly != 21) {
                    return 0x1000_0003i64; // MACH_SEND_INVALID_DEST
                }
                let notify_opt = if notify.raw() == 0 || notify == PortName::DEAD {
                    None
                } else {
                    match rxnu_mach::kmsg::copyin_port_right(&mut proc.task.ipc.lock(), notify, notify_poly) {
                        Ok(Some(ir)) => Some(ir.consume().0),
                        Ok(None) => None,
                        Err(err_code) => return err_code as i64,
                    }
                };
                let target_port = {
                    let mut ipc = proc.task.ipc.lock();
                    let p = match ipc.lookup_any_port(name) {
                        Ok(p) => p,
                        Err(kr) => return kr.code() as i64,
                    };
                    if matches!(msgid, 66 | 72) {
                        ipc.set_dead_name_uref_granted(name, notify_opt.is_some());
                    }
                    p
                };
                let prev_port = match target_port.request_notification_for_task(
                    proc.pid, msgid, sync, name, notify_opt,
                ) {
                    Ok(p) => p,
                    Err(kr) => return kr.code() as i64,
                };
                let prev_name = match prev_port {
                    Some(pp) if pp.is_active() => proc.task.ipc.lock().adopt_inflight_send_once(pp),
                    _ => PortName::NULL,
                };
                if prev_ptr_va != 0 {
                    if let Err(kr) = proc.task.vm.lock().write_user_bytes(prev_ptr_va, &prev_name.raw().to_le_bytes()) {
                        return kr.code() as i64;
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_REPLY_PORT | MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT => {
                let p = proc.task.ipc.lock().allocate_receive_port();
                proc.vfs.phase25.darwin24_parity.clear_port_guard_raw(proc.pid, p.raw());
                p.raw() as i64
            }
            MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT => {
                let rc = proc.vfs.phase25.mach_policy_pset.handle_trap_destruct_special_reply_port(proc, frame);
                if rc == 0 {
                    proc.vfs.phase25.darwin24_parity.clear_port_guard_raw(proc.pid, frame.arg0_rdi as u32);
                }
                rc
            }
            MACH_TRAP_THREAD_SELF => {
                let gs = current_syscall_user_gs_base();
                let mut p = if gs >= 0x1000 {
                    let mut kp_buf = [0u8; 4];
                    if proc.task.vm.lock().read_user_into(gs + 0x18, &mut kp_buf).is_ok() {
                        let kp = u32::from_le_bytes(kp_buf);
                        if kp != 0 { PortName(kp) } else { proc.thread_self_port }
                    } else {
                        proc.thread_self_port
                    }
                } else {
                    proc.thread_self_port
                };
                if let Some(active_tid) = self.current_active_tid().filter(|&t| t != proc.main_tid()) {
                    let mut ipc = proc.task.ipc.lock();
                    let matches_tid = ipc.lookup_receive_or_send(p).ok().is_some_and(|port| {
                        matches!(*port.kobject(), KernelObject::Thread { tid, .. } if tid == active_tid)
                    });
                    if !matches_tid {
                        if let Ok(tp) = ipc.insert_send_right(IpcPort::new_kobject(
                            KernelObject::Thread { tid: active_tid, pid: proc.pid },
                        )) {
                            p = tp;
                        }
                    }
                }
                let _ = proc.task.ipc.lock().mod_refs(p, 0, 1);
                p.raw() as i64
            }
            MACH_TRAP_TASK_SELF => {
                let _ = proc.task.ipc.lock().mod_refs(proc.task_self_port, 0, 1);
                proc.task_self_port.raw() as i64
            }
            MACH_TRAP_HOST_SELF => {
                let _ = proc.task.ipc.lock().mod_refs(proc.host_self_port, 0, 1);
                proc.host_self_port.raw() as i64
            }

            MACH_TRAP_SEMAPHORE_SIGNAL
            | MACH_TRAP_SEMAPHORE_SIGNAL_ALL
            | MACH_TRAP_SEMAPHORE_SIGNAL_THREAD => {
                let pname = PortName(frame.arg0_rdi as u32);
                if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
                    if let KernelObject::Semaphore(ref sem) = *port.kobject() {
                        if num != MACH_TRAP_SEMAPHORE_SIGNAL_ALL {
                            if let Err(kr) = sem.increment() {
                                return kr.code() as i64;
                            }
                        }
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_SEMAPHORE_WAIT
            | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL => {
                if num == MACH_TRAP_SEMAPHORE_WAIT_SIGNAL || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL {
                    if let Ok(sport) = proc.task.ipc.lock().lookup_receive_or_send(PortName(frame.arg1_rsi as u32)) {
                        if let KernelObject::Semaphore(ref ssem) = *sport.kobject() {
                            let _ = ssem.increment();
                        }
                    }
                }
                if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(PortName(frame.arg0_rdi as u32)) {
                    if let KernelObject::Semaphore(ref sem) = *port.kobject() {
                        return match sem.try_acquire() {
                            Ok(true) => KernReturn::Success.code() as i64,
                            Ok(false)
                                if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT
                                    || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL =>
                            {
                                KernReturn::OperationTimedOut.code() as i64
                            }
                            Ok(false) => KernReturn::Success.code() as i64,
                            Err(kr) => kr.code() as i64,
                        };
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_SWTCH_PRI | MACH_TRAP_SWTCH | MACH_TRAP_THREAD_SWITCH => {
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_CLOCK_SLEEP => proc.vfs.phase25.mach_policy_pset.handle_trap_clock_sleep(proc, frame),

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
                let id = self.next_activity_id.fetch_add(frame.arg1_rsi.max(1), Ordering::Relaxed);
                if frame.arg2_rdx != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &id.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_TASK_NAME_FOR_PID | MACH_TRAP_TASK_FOR_PID => {
                let (target_pid, out_va) = (frame.arg1_rsi as u32, frame.arg2_rdx);
                if num == MACH_TRAP_TASK_FOR_PID
                    && proc.euid.load(Ordering::Acquire) != 0
                    && target_pid != proc.pid
                {
                    return KernReturn::Failure.code() as i64;
                }
                let port_raw = if target_pid == 0 || target_pid == proc.pid {
                    let _ = proc.task.ipc.lock().mod_refs(proc.task_self_port, 0, 1);
                    proc.task_self_port.raw()
                } else {
                    let uid = self.mig_server.lookup_task_by_pid(target_pid).map_or(0, |t| t.uid);
                    proc.task
                        .ipc
                        .lock()
                        .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: target_pid, uid }))
                        .map_or(proc.task_self_port.raw(), |p| p.raw())
                };
                if out_va != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(out_va, &port_raw.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_PID_FOR_TASK => {
                let resolved_pid = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(PortName(frame.arg0_rdi as u32))
                    .ok()
                    .and_then(|p| match *p.kobject() {
                        KernelObject::Task { pid, .. } => Some(pid),
                        _ => None,
                    })
                    .unwrap_or(proc.pid);
                if frame.arg1_rsi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &(resolved_pid as i32).to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_MACH_TIMEBASE_INFO => {
                let mut tb = [0u8; 8];
                tb[0..4].copy_from_slice(&1u32.to_le_bytes());
                tb[4..8].copy_from_slice(&1u32.to_le_bytes());
                match proc.task.vm.lock().write_user_bytes(frame.arg0_rdi, &tb) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_CREATE => proc.task.ipc.lock().allocate_mk_timer_port().raw() as i64,
            MACH_TRAP_MK_TIMER_DESTROY => {
                match proc.task.ipc.lock().destroy_mk_timer_port(PortName(frame.arg0_rdi as u32)) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_ARM | MACH_TRAP_MK_TIMER_ARM_LEEWAY => {
                let expire_time = if num == MACH_TRAP_MK_TIMER_ARM_LEEWAY { frame.arg2_rdx } else { frame.arg1_rsi };
                let res = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_only(PortName(frame.arg0_rdi as u32))
                    .and_then(|port| port.arm_mk_timer(expire_time));
                match res {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_CANCEL => {
                let armed_res = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_only(PortName(frame.arg0_rdi as u32))
                    .and_then(|port| port.cancel_mk_timer());
                match armed_res {
                    Ok(armed_time) => {
                        if frame.arg1_rsi != 0 {
                            if let Err(kr) = proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &armed_time.to_le_bytes()) {
                                return kr.code() as i64;
                            }
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            63 => KernReturn::Success.code() as i64,

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER
            | MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE
            | MACH_TRAP_MACH_MSG
            | MACH_TRAP_MACH_MSG_OVERWRITE
            | MACH_TRAP_MACH_MSG2 => self.handle_mach_msg_or_voucher_trap(proc, num, frame),

            _ => {
                if proc.task.is_single_user_null_bootstrap() {
                    let c = ENOSYS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
                    if c < 32 {
                        kprintln!(
                            "  [rxnu-mach-enosys] pid={} trap=#{} rip=0x{:x} rdi=0x{:x} rsi=0x{:x}",
                            proc.pid, num, frame.user_rip, frame.arg0_rdi, frame.arg1_rsi
                        );
                    }
                }
                KernReturn::NotSupported.code() as i64
            }
        }
    }
}
