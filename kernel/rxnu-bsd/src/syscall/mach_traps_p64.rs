#![forbid(unsafe_code)]

//! Darwin Mach Port Notification, Task/Thread Identity, Semaphore, Clock/Wait, & `mk_timer` Traps.

use super::*;

use core::sync::atomic::{AtomicBool, AtomicUsize};
use rxnu_hal::sync::IrqRwLock;

#[derive(Clone)]
struct SwapBackingEntry {
    path: String,
    _flags: i32,
    _size: u64,
    _priority: i32,
}

static BACKING_STORE_SUSPENDED: AtomicBool = AtomicBool::new(false);
static BACKING_STORE_RECOVERY_PID: AtomicUsize = AtomicUsize::new(0);
static BACKING_STORE_ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static BACKING_STORE_SWAPFILES: IrqRwLock<Vec<SwapBackingEntry>> = IrqRwLock::new(Vec::new());

impl XnuSyscallRouter {
    pub(super) fn handle_trap_port_request_notification(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> i64 {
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
            proc.pid,
            msgid,
            sync,
            name,
            notify_opt,
        ) {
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

    pub(super) fn handle_mach_trap_identity_sync_and_timer(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
    ) -> i64 {
        match num {
            MACH_TRAP_REPLY_PORT | MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT => {
                let p = proc.task.ipc.lock().allocate_receive_port();
                proc.vfs.phase25.darwin24_parity.clear_port_guard_raw(proc.pid, p.raw());
                p.raw() as i64
            }
            MACH_TRAP_THREAD_SELF => {
                let gs = current_syscall_user_gs_base();
                let mut p = if gs >= 0x1000 {
                    let mut kp_buf = [0u8; 4];
                    if proc.task.vm.lock().read_user_into(gs + 0x18, &mut kp_buf).is_ok() {
                        let kp = u32::from_le_bytes(kp_buf);
                        if kp != 0 {
                            PortName(kp)
                        } else {
                            proc.thread_self_port
                        }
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
                            KernelObject::Thread {
                                tid: active_tid,
                                pid: proc.pid,
                            },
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
                let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(pname) else {
                    return KernReturn::InvalidName.code() as i64;
                };
                let KernelObject::Semaphore(ref sem) = *port.kobject() else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                match sem.increment() {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_SEMAPHORE_WAIT
            | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL => {
                let Ok(port) = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(PortName(frame.arg0_rdi as u32))
                else {
                    return KernReturn::InvalidName.code() as i64;
                };
                let KernelObject::Semaphore(ref sem) = *port.kobject() else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                if num == MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
                    || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL
                {
                    let Ok(sport) = proc
                        .task
                        .ipc
                        .lock()
                        .lookup_receive_or_send(PortName(frame.arg1_rsi as u32))
                    else {
                        return KernReturn::InvalidName.code() as i64;
                    };
                    let KernelObject::Semaphore(ref ssem) = *sport.kobject() else {
                        return KernReturn::InvalidArgument.code() as i64;
                    };
                    if let Err(kr) = ssem.increment() {
                        return kr.code() as i64;
                    }
                }
                match sem.try_acquire() {
                    Ok(true) => KernReturn::Success.code() as i64,
                    Ok(false)
                        if num == MACH_TRAP_SEMAPHORE_TIMEDWAIT
                            || num == MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL =>
                    {
                        KernReturn::OperationTimedOut.code() as i64
                    }
                    Ok(false) => {
                        for _ in 0..64 {
                            pump_hw_network_io();
                            if matches!(sem.try_acquire(), Ok(true)) {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_SWTCH_PRI | MACH_TRAP_SWTCH | MACH_TRAP_THREAD_SWITCH => {
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_CLOCK_SLEEP => proc
                .vfs
                .phase25
                .mach_policy_pset
                .handle_trap_clock_sleep(proc, frame),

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
                let id = self
                    .next_activity_id
                    .fetch_add(frame.arg1_rsi.max(1), Ordering::Relaxed);
                if frame.arg2_rdx != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg2_rdx, &id.to_le_bytes());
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
                    match proc
                        .task
                        .ipc
                        .lock()
                        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                            pid: target_pid,
                            uid,
                        })) {
                        Ok(p) => p.raw(),
                        Err(_) => return KernReturn::Failure.code() as i64,
                    }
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
                let resolved_pid = proc
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(PortName(frame.arg0_rdi as u32))
                    .ok()
                    .and_then(|p| match *p.kobject() {
                        KernelObject::Task { pid, .. } => Some(pid),
                        _ => None,
                    });
                let Some(pid_val) = resolved_pid else {
                    if frame.arg1_rsi != 0 {
                        let _ = proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &(-1i32).to_le_bytes());
                    }
                    return KernReturn::Failure.code() as i64;
                };
                if frame.arg1_rsi != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &(pid_val as i32).to_le_bytes());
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
                match proc
                    .task
                    .ipc
                    .lock()
                    .destroy_mk_timer_port(PortName(frame.arg0_rdi as u32))
                {
                    Ok(()) => KernReturn::Success.code() as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_MK_TIMER_ARM | MACH_TRAP_MK_TIMER_ARM_LEEWAY => {
                let expire_time = if num == MACH_TRAP_MK_TIMER_ARM_LEEWAY {
                    frame.arg2_rdx
                } else {
                    frame.arg1_rsi
                };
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
                            if let Err(kr) = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(frame.arg1_rsi, &armed_time.to_le_bytes())
                            {
                                return kr.code() as i64;
                            }
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            100 => {
                let (p5, p6) = {
                    let mut vm = proc.task.vm.lock();
                    (
                        vm.read_user_u64(frame.user_rsp.wrapping_add(8)).unwrap_or(0),
                        vm.read_user_u64(frame.user_rsp.wrapping_add(16)).unwrap_or(0),
                    )
                };
                match self.mig_server.handle_fast_trap_100(
                    &proc.task,
                    PortName(frame.arg0_rdi as u32),
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                    frame.arg5_r9,
                    p5,
                    p6,
                ) {
                    Ok(v) => v as i64,
                    Err(kr) => kr.code() as i64,
                }
            }
            51 => {
                const SWAP_COMPACT_MASK: u32 = 0x10 | 0x20;
                let flags = frame.arg2_rdx as u32;
                if (flags & SWAP_COMPACT_MASK) != 0 && proc.euid.load(Ordering::Acquire) == 0 {
                    KernReturn::Success.code() as i64
                } else {
                    KernReturn::Failure.code() as i64
                }
            }
            58 => KernReturn::Success.code() as i64,
            63 => {
                let tp = PortName(frame.arg0_rdi as u32);
                if tp.raw() != 0 && proc.task.ipc.lock().lookup_send(tp).is_err() {
                    return KernReturn::InvalidName.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            48 => self.handle_trap_macx_swapon(proc, frame),
            49 => self.handle_trap_macx_swapoff(proc, frame),
            52 => self.handle_trap_macx_backing_store_suspend(proc, frame),
            53 => self.handle_trap_macx_backing_store_recovery(proc, frame),
            96 => self.handle_trap_debug_control_port_for_pid(proc, frame),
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
                KernReturn::InvalidArgument.code() as i64
            }
        }
    }

    fn handle_trap_macx_swapon(&self, proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> i64 {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return KernReturn::NoAccess.code() as i64;
        }
        let filename_va = frame.arg0_rdi;
        let flags = frame.arg1_rsi as i32;
        let size = frame.arg2_rdx as i32;
        let priority = frame.arg3_r10 as i32;
        if filename_va == 0 || size < 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let path = match proc.task.vm.lock().read_user_cstring(filename_va, 1024) {
            Ok(p) => p,
            Err(kr) => return kr.code() as i64,
        };
        if path.is_empty() || !path.starts_with('/') {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let st = match proc.vfs.stat_path_ex(&path, true) {
            Ok(info) => info,
            Err(_) => return KernReturn::Failure.code() as i64,
        };
        if (st.mode & 0o170000) != 0o100000 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let effective_size = if size > 0 { size as u64 } else { st.size };
        let mut table = BACKING_STORE_SWAPFILES.write();
        if table.iter().any(|entry| entry.path == path) {
            return KernReturn::NameExists.code() as i64;
        }
        table.push(SwapBackingEntry {
            path,
            _flags: flags,
            _size: effective_size,
            _priority: priority,
        });
        BACKING_STORE_ACTIVE_COUNT.store(table.len(), Ordering::Release);
        KernReturn::Success.code() as i64
    }

    fn handle_trap_macx_swapoff(&self, proc: &Arc<BsdProcess>, frame: &SyscallFrame) -> i64 {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return KernReturn::NoAccess.code() as i64;
        }
        let filename_va = frame.arg0_rdi;
        if filename_va == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let path = match proc.task.vm.lock().read_user_cstring(filename_va, 1024) {
            Ok(p) => p,
            Err(kr) => return kr.code() as i64,
        };
        if path.is_empty() || !path.starts_with('/') {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let mut table = BACKING_STORE_SWAPFILES.write();
        let Some(idx) = table.iter().position(|entry| entry.path == path) else {
            return KernReturn::Failure.code() as i64;
        };
        table.remove(idx);
        BACKING_STORE_ACTIVE_COUNT.store(table.len(), Ordering::Release);
        KernReturn::Success.code() as i64
    }

    fn handle_trap_macx_backing_store_suspend(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> i64 {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return KernReturn::NoAccess.code() as i64;
        }
        let suspend = (frame.arg0_rdi as i32) != 0;
        BACKING_STORE_SUSPENDED.store(suspend, Ordering::Release);
        KernReturn::Success.code() as i64
    }

    fn handle_trap_macx_backing_store_recovery(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> i64 {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return KernReturn::NoAccess.code() as i64;
        }
        let pid = frame.arg0_rdi as i32;
        if pid < 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        BACKING_STORE_RECOVERY_PID.store(pid as usize, Ordering::Release);
        KernReturn::Success.code() as i64
    }

    fn handle_trap_debug_control_port_for_pid(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> i64 {
        let target_tport = PortName(frame.arg0_rdi as u32);
        let pid = frame.arg1_rsi as i32;
        let port_out_va = frame.arg2_rdx;
        let write_null = |vm_out: u64| {
            if vm_out != 0 {
                let _ = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(vm_out, &PortName::NULL.raw().to_le_bytes());
            }
        };
        if pid <= 0 || port_out_va == 0 {
            write_null(port_out_va);
            return KernReturn::InvalidArgument.code() as i64;
        }
        if target_tport.raw() == 0 {
            write_null(port_out_va);
            return KernReturn::Failure.code() as i64;
        }
        if proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(target_tport)
            .is_err()
        {
            write_null(port_out_va);
            return KernReturn::Failure.code() as i64;
        }
        let target_pid = pid as u32;
        if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
            write_null(port_out_va);
            return KernReturn::Failure.code() as i64;
        }
        let uid = if target_pid == proc.pid {
            proc.task.uid
        } else if let Some(t) = self.mig_server.lookup_task_by_pid(target_pid) {
            t.uid
        } else {
            write_null(port_out_va);
            return KernReturn::Failure.code() as i64;
        };
        let port_name = match proc
            .task
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: target_pid,
                uid,
            })) {
            Ok(p) => p,
            Err(_) => {
                write_null(port_out_va);
                return KernReturn::Failure.code() as i64;
            }
        };
        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(port_out_va, &port_name.raw().to_le_bytes())
        {
            let _ = proc.task.ipc.lock().deallocate_port(port_name);
            return kr.code() as i64;
        }
        KernReturn::Success.code() as i64
    }
}
