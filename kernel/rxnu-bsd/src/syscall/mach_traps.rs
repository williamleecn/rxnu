//! Darwin `_kernelrpc` Mach VM & Port Traps (`#10..#94`) and `mach_msg` / `mach_msg2` Bridge.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        self.mig_server.register_task(&proc.task);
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
                proc.vfs.phase25.mach_vm_purgable.handle_trap_vm_purgable_control(proc, frame)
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
                    let unmap_len = (end - start) as usize;
                    crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                        proc, start, unmap_len,
                    );
                    let _ = proc.task.vm.lock().unmap_range(start, unmap_len);
                }
                KernReturn::Success.code() as i64
            }
            88 => KernReturn::NotSupported.code() as i64,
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
            MACH_TRAP_KERNELRPC_PORT_GET_SET_STATUS => {
                proc.vfs.phase25.mach_policy_pset.handle_trap_port_get_set_status(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_DEALLOCATE => {
                let name = PortName(frame.arg1_rsi as u32);
                if let Err(kr) = proc.vfs.phase25.darwin24_parity.check_port_destroy_or_move_raw(proc.pid, name.raw(), false) {
                    return kr.code() as i64;
                }
                if name.raw() != 0
                    && name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().deallocate_port(name);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_DESTRUCT => {
                let name = PortName(frame.arg1_rsi as u32);
                let srdelta = frame.arg2_rdx as i32;
                if let Err(kr) = proc.vfs.phase25.darwin24_parity.check_port_destroy_or_move_raw(proc.pid, name.raw(), false) {
                    return kr.code() as i64;
                }
                if name.raw() != 0
                    && name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().destruct_port(name, srdelta);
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
                proc.vfs.phase25.darwin24_parity.handle_trap_port_guard(proc, frame)
            }
            MACH_TRAP_KERNELRPC_PORT_UNGUARD => {
                proc.vfs.phase25.darwin24_parity.handle_trap_port_unguard(proc, frame)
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
            MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT => {
                let desired_name = PortName(frame.arg1_rsi as u32);
                let poly_name = PortName(frame.arg2_rdx as u32);
                let poly_disp = frame.arg3_r10 as u8;
                if desired_name.raw() == 0 || poly_name.raw() == 0 {
                    return KernReturn::InvalidName.code() as i64;
                }
                let inflight = match rxnu_mach::kmsg::copyin_port_right(
                    &mut proc.task.ipc.lock(),
                    poly_name,
                    poly_disp,
                ) {
                    Ok(r) => r,
                    Err(_) => return KernReturn::InvalidRight.code() as i64,
                };
                if let Some(ir) = inflight {
                    let (port, kind) = ir.consume();
                    if let Err(kr) = proc
                        .task
                        .ipc
                        .lock()
                        .insert_right_with_name(desired_name, port, kind)
                    {
                        return kr.code() as i64;
                    }
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES => {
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
                let ptype = match proc.task.ipc.lock().port_type_mask(name) {
                    Ok(t) => t,
                    Err(kr) => return kr.code() as i64,
                };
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
            MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION => {
                // `xnu/osfmk/ipc/mach_kernelrpc.c`:
                // `_kernelrpc_mach_port_request_notification_trap(target, name, msgid, sync, notify, notifyPoly, previous)`
                let target_port_name = PortName(frame.arg0_rdi as u32);
                let name = PortName(frame.arg1_rsi as u32);
                let msgid = frame.arg2_rdx as i32;
                let sync = frame.arg3_r10 as u32;
                let notify = PortName(frame.arg4_r8 as u32);
                let notify_poly = frame.arg5_r9 as u8;
                let prev_ptr_va = match proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                {
                    Ok(b) => u64::from_le_bytes(b.try_into().unwrap()),
                    Err(kr) => return kr.code() as i64,
                };
                if target_port_name.raw() == 0 {
                    return 0x1000_0003i64; // MACH_SEND_INVALID_DEST
                }
                // `ipc_object_copyin_type(notifyPoly)` must produce `MACH_MSG_TYPE_PORT_SEND_ONCE` (`18` or `21`).
                if notify_poly != 18 && notify_poly != 21 {
                    return 0x1000_0003i64;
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
                let prev_port = match target_port.request_notification_for_task(proc.pid, msgid, sync, name, notify_opt) {
                    Ok(p) => p,
                    Err(kr) => return kr.code() as i64,
                };
                let prev_name = match prev_port {
                    Some(pp) if pp.is_active() => proc.task.ipc.lock().adopt_inflight_send_once(pp),
                    _ => PortName::NULL,
                };
                if prev_ptr_va != 0 {
                    if let Err(kr) = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(prev_ptr_va, &prev_name.raw().to_le_bytes())
                    {
                        return kr.code() as i64;
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_REPLY_PORT | MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT => {
                proc.task.ipc.lock().allocate_receive_port().raw() as i64
            }
            MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT => {
                proc.vfs.phase25.mach_policy_pset.handle_trap_destruct_special_reply_port(proc, frame)
            }
            MACH_TRAP_THREAD_SELF => {
                let gs = current_syscall_user_gs_base();
                let p = if gs >= 0x1000 {
                    proc.task.vm.lock().read_user_bytes(gs + 0x18, 4).ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .filter(|&kp| kp != 0)
                        .map(PortName)
                        .unwrap_or(proc.thread_self_port)
                } else {
                    proc.thread_self_port
                };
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
                    let sname = PortName(frame.arg1_rsi as u32);
                    if let Ok(sport) = proc.task.ipc.lock().lookup_receive_or_send(sname) {
                        if let KernelObject::Semaphore(ref ssem) = *sport.kobject() {
                            let _ = ssem.increment();
                        }
                    }
                }
                let pname = PortName(frame.arg0_rdi as u32);
                if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
                    if let KernelObject::Semaphore(ref sem) = *port.kobject() {
                        return match sem.try_acquire() {
                            Ok(true) => KernReturn::Success.code() as i64,
                            Ok(false) if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL => {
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
            MACH_TRAP_CLOCK_SLEEP => {
                proc.vfs.phase25.mach_policy_pset.handle_trap_clock_sleep(proc, frame)
            }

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
                let target_pid = frame.arg1_rsi as u32;
                let out_va = frame.arg2_rdx;
                let caller_uid = proc.euid.load(Ordering::Acquire);
                if num == MACH_TRAP_TASK_FOR_PID && caller_uid != 0 && target_pid != proc.pid {
                    return KernReturn::Failure.code() as i64;
                }
                let port_raw = if target_pid == 0 || target_pid == proc.pid {
                    let _ = proc.task.ipc.lock().mod_refs(proc.task_self_port, 0, 1);
                    proc.task_self_port.raw()
                } else {
                    let uid = self
                        .mig_server
                        .lookup_task_by_pid(target_pid)
                        .map(|t| t.uid)
                        .unwrap_or(0);
                    proc.task
                        .ipc
                        .lock()
                        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                            pid: target_pid,
                            uid,
                        }))
                        .map(|p| p.raw())
                        .unwrap_or(proc.task_self_port.raw())
                };
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &port_raw.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_PID_FOR_TASK => {
                let tport = PortName(frame.arg0_rdi as u32);
                let out_va = frame.arg1_rsi;
                let resolved_pid = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(tport)
                    .ok()
                    .and_then(|p| match *p.kobject() {
                        KernelObject::Task { pid, .. } => Some(pid),
                        _ => None,
                    })
                    .unwrap_or(proc.pid);
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &(resolved_pid as i32).to_le_bytes());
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
            MACH_TRAP_MK_TIMER_CREATE => {
                proc.task.ipc.lock().allocate_mk_timer_port().raw() as i64
            }
            MACH_TRAP_MK_TIMER_DESTROY => {
                let name = PortName(frame.arg0_rdi as u32);
                match proc.task.ipc.lock().destroy_mk_timer_port(name) {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_ARM | MACH_TRAP_MK_TIMER_ARM_LEEWAY => {
                let name = PortName(frame.arg0_rdi as u32);
                let expire_time = if num == MACH_TRAP_MK_TIMER_ARM_LEEWAY {
                    frame.arg2_rdx
                } else {
                    frame.arg1_rsi
                };
                let res = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_only(name)
                    .and_then(|port| port.arm_mk_timer(expire_time));
                match res {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_CANCEL => {
                let name = PortName(frame.arg0_rdi as u32);
                let result_time_va = frame.arg1_rsi;
                let armed_res = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_only(name)
                    .and_then(|port| port.cancel_mk_timer());
                match armed_res {
                    Ok(armed_time) => {
                        if result_time_va != 0 {
                            if let Err(kr) = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(result_time_va, &armed_time.to_le_bytes())
                            {
                                return kr.code() as i64;
                            }
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            63 => KernReturn::Success.code() as i64,

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER => {
                let recipes_va = frame.arg1_rsi;
                let recipes_sz = frame.arg2_rdx as usize;
                let out_voucher_va = frame.arg3_r10;
                if recipes_sz == 0
                    || recipes_sz > rxnu_mach::voucher_consts::MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE
                    || out_voucher_va == 0
                {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let recipe_bytes = match proc.task.vm.lock().read_user_bytes(recipes_va, recipes_sz) {
                    Ok(b) => b,
                    Err(kr) => return kr.code() as i64,
                };
                let vname = match rxnu_mach::voucher::create_voucher_send_right_from_raw_recipes(
                    &proc.task,
                    &recipe_bytes,
                ) {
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
                let key = frame.arg1_rsi as u32;
                let out_recipe_va = frame.arg2_rdx;
                let inout_sz_va = frame.arg3_r10;
                if inout_sz_va == 0 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let sz_raw = match proc.task.vm.lock().read_user_bytes(inout_sz_va, 4) {
                    Ok(b) => b,
                    Err(kr) => return kr.code() as i64,
                };
                let max_sz = u32::from_le_bytes([sz_raw[0], sz_raw[1], sz_raw[2], sz_raw[3]]) as usize;
                let recipe = match rxnu_mach::voucher::extract_voucher_attr_recipe_trap(
                    &proc.task,
                    vname,
                    key,
                ) {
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
                if let Err(kr) = vm.write_user_bytes(inout_sz_va, &(recipe.len() as u32).to_le_bytes()) {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_MACH_MSG | MACH_TRAP_MACH_MSG_OVERWRITE | MACH_TRAP_MACH_MSG2 => {
                // Verified against macOS 15.2 `libsystem_kernel.dylib` `_mach_msg2_internal @ 0xf5f5..0xf611`:
                // returning `0x0100_002F` triggers `libsystem_kernel`'s built-in one-time fallback to unpacked
                // `_mach_msg_trap` (`#31`) / `_mach_msg_overwrite_trap` (`#32`), while keeping `#47` active for M1–M22!
                let is_native_ipc = proc.task.is_single_user_null_bootstrap()
                    || proc.task.vm.lock().is_isolated_cr3();
                if num == MACH_TRAP_MACH_MSG2 {
                    if let Err(e) = proc.vfs.syscall_reject.validate_mach_msg2_options(frame.arg1_rsi) {
                        return -(e.code() as i64);
                    }
                    if is_native_ipc {
                        return 0x0100_002Fi64;
                    }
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
                if (options & 0x1) != 0 {
                    if send_size < MachMsgHeaderWire::SIZE || send_size > 65536 {
                        return if is_native_ipc {
                            0x1000_0010i64 // MACH_SEND_INVALID_HEADER (`osfmk/mach/message.h`)
                        } else {
                            KernReturn::InvalidArgument.code() as i64
                        };
                    }
                    let mut req = match proc.task.vm.lock().read_user_bytes(msg_va, send_size) {
                        Ok(b) => b,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_0002i64 // MACH_SEND_INVALID_DATA
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    // `xnu/osfmk/ipc/ipc_kmsg.c` (`ipc_kmsg_get_from_user`): unconditionally stamp
                    // `ikm_header(kmsg)->msgh_size = send_size` so reused MIG Request/Reply stack unions
                    // carrying a smaller `OutP->Head.msgh_size` never truncate outgoing messages!
                    req[4..8].copy_from_slice(&(send_size as u32).to_le_bytes());
                    let active_tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                    let _ = rxnu_mach::voucher::propagate_kmsg_voucher(active_tid, None);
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
                        match rxnu_mach::kmsg::copyin_mach_message_from_task(&proc.task, &req) {
                            Ok((dest_port, qmsg)) => {
                                if let Err(kr) = dest_port.enqueue_kmsg(qmsg) {
                                    return if is_native_ipc {
                                        0x1000_0003i64
                                    } else {
                                        kr.code() as i64
                                    };
                                }
                            }
                            Err(send_err) => {
                                return if is_native_ipc {
                                    send_err as i64
                                } else {
                                    KernReturn::InvalidRight.code() as i64
                                };
                            }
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
                        let req_tr = if is_native_ipc {
                            rxnu_mach::kmsg::rcv_trailer_len_for_options(options)
                        } else {
                            0
                        };
                        let reply_rounded = (reply.len() + 3) & !3;
                        if (options & 0x2) != 0 {
                            let min_needed = if is_native_ipc {
                                reply_rounded + req_tr
                            } else {
                                reply.len()
                            };
                            if min_needed > rcv_limit {
                                if is_native_ipc {
                                    if (options & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                                        {
                                            let mut vm = proc.task.vm.lock();
                                            if rcv_limit >= 8 {
                                                let _ = vm.write_user_bytes(
                                                    dst_msg_va + 4,
                                                    &(reply_rounded as u32).to_le_bytes(),
                                                );
                                            }
                                            if (options & rxnu_mach::kmsg::MACH_RCV_LARGE_IDENTITY) != 0
                                                && rcv_limit >= 16
                                            {
                                                let _ = vm.write_user_bytes(
                                                    dst_msg_va + 12,
                                                    &hdr.msgh_local_port.raw().to_le_bytes(),
                                                );
                                            }
                                        }
                                        if hdr.msgh_local_port.raw() != 0
                                            && reply.len() >= MachMsgHeaderWire::SIZE
                                        {
                                            if let Ok(rep_hdr) = MachMsgHeaderWire::decode(&reply) {
                                                let _ = proc.task.ipc.lock().post_message(
                                                    hdr.msgh_local_port,
                                                    MachMessage {
                                                        msgh_bits: rep_hdr.msgh_bits,
                                                        msgh_id: rep_hdr.msgh_id,
                                                        remote_port: hdr.msgh_local_port,
                                                        local_port: PortName::NULL,
                                                        payload: reply[MachMsgHeaderWire::SIZE..]
                                                            .to_vec(),
                                                    },
                                                );
                                            }
                                        }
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
                                let trailer_cap = (rcv_limit - msg_sz).min(req_tr);
                                let mut trailer = vec![0u8; trailer_cap];
                                if trailer_cap >= 8 {
                                    trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                                }
                                if trailer_cap >= 52 {
                                    // `mach_msg_audit_trailer_t`: `audit_token_t` at trailer[20..52]
                                    trailer[20..52].copy_from_slice(&rxnu_mach::AuditToken::KERNEL.to_le_bytes());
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
                    let qmsg_opt = match proc.task.ipc.lock().try_recv_kmsg_from_port_or_pset(rcv_port) {
                        Ok(m) => m,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_4002i64 // MACH_RCV_INVALID_NAME
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    let Some((qmsg, actual_member_port, member_ctx)) = qmsg_opt else {
                        return 0x1000_4003i64; // MACH_RCV_TIMED_OUT (retried while port remains active)
                    };
                    let req_tr = if is_native_ipc {
                        rxnu_mach::kmsg::rcv_trailer_len_for_options(options)
                    } else {
                        0
                    };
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
                                    if let Ok(port) =
                                        proc.task.ipc.lock().lookup_receive_or_send(actual_member_port)
                                    {
                                        port.requeue_kmsg_front(unconsumed_qmsg);
                                    }
                                    let mut vm = proc.task.vm.lock();
                                    if rcv_limit >= 8 {
                                        let _ = vm.write_user_bytes(
                                            dst_msg_va + 4,
                                            &(needed_len as u32).to_le_bytes(),
                                        );
                                    }
                                    if (options & rxnu_mach::kmsg::MACH_RCV_LARGE_IDENTITY) != 0
                                        && rcv_limit >= 16
                                    {
                                        let _ = vm.write_user_bytes(
                                            dst_msg_va + 12,
                                            &actual_member_port.raw().to_le_bytes(),
                                        );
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
