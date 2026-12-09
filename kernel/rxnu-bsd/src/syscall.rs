//! Unified `#![forbid(unsafe_code)]` Multi-Class XNU Syscall Router (`Mach 0x01` + `BSD 0x02` + `Mdep 0x03`)
//! supporting `kqueue`/`kevent64`/`kevent_qos`, Mach Vouchers (`#70`/`#72`), cross-task Mach IPC,
//! lazy VMA file-backed `mmap`/`munmap`/`mprotect`, `readlink`/`lstat64`, and nested multi-process `posix_spawn`/`wait4`.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{
    DarwinTermios, TIOCGETA, TIOCGPGRP, TIOCGWINSZ, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSPGRP,
    TIOCSWINSZ,
};
use crate::kqueue::{Kevent64Wire, KeventQosWire};
use crate::proc::BsdProcess;
use crate::signal::{SigActionEntry, UContextWire};
use crate::vfs::{execute_hw_ping, query_hw_ifconfig, resolve_cwd_path, VfsEntry, VfsStatInfo};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::arch::{
    current_syscall_user_gs_base, decode_xnu_syscall, run_forked_ring3_context,
    run_mapped_ring3_process, run_mapped_ring3_process_with_cr3, set_active_syscall_user_gs_base,
    SyscallAction, SyscallFrame, XnuSyscall, MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
    MACH_TRAP_HOST_SELF, MACH_TRAP_MACH_MSG, MACH_TRAP_MACH_MSG2, MACH_TRAP_MACH_MSG_OVERWRITE,
    MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, MACH_TRAP_REPLY_PORT, MACH_TRAP_TASK_SELF,
    MACH_TRAP_THREAD_SELF, MDEP_THREAD_FAST_SET_CTHREAD_SELF64,
};
use rxnu_hal::mm::{allocated_frame_count, kernel_heap_stats};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{finalize_mach_msg_size, MachMsgHeaderWire};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;

pub const SYS_EXIT: u32 = 1;
pub const SYS_FORK: u32 = 2;
pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_OPEN: u32 = 5;
pub const SYS_CLOSE: u32 = 6;
pub const SYS_WAIT4: u32 = 7;
pub const SYS_UNLINK: u32 = 10;
pub const SYS_CHDIR: u32 = 12;
pub const SYS_CHMOD: u32 = 15;
pub const SYS_GETPID: u32 = 20;
pub const SYS_RECVFROM: u32 = 29;
pub const SYS_ACCEPT: u32 = 30;
pub const SYS_ACCESS: u32 = 33;
pub const SYS_KILL: u32 = 37;
pub const SYS_PIPE: u32 = 42;
pub const SYS_SIGACTION: u32 = 46;
pub const SYS_SIGPROCMASK: u32 = 48;
pub const SYS_IOCTL: u32 = 54;
pub const SYS_READLINK: u32 = 58;
pub const SYS_EXECVE: u32 = 59;
pub const SYS_MUNMAP: u32 = 73;
pub const SYS_MPROTECT: u32 = 74;
pub const SYS_GETPGRP: u32 = 81;
pub const SYS_SETPGID: u32 = 82;
pub const SYS_DUP2: u32 = 90;
pub const SYS_FCNTL: u32 = 92;
pub const SYS_SOCKET: u32 = 97;
pub const SYS_CONNECT: u32 = 98;
pub const SYS_BIND: u32 = 104;
pub const SYS_SETSOCKOPT: u32 = 105;
pub const SYS_LISTEN: u32 = 106;
pub const SYS_GETTIMEOFDAY: u32 = 116;
pub const SYS_RENAME: u32 = 128;
pub const SYS_SENDTO: u32 = 133;
pub const SYS_SHUTDOWN: u32 = 134;
pub const SYS_MKDIR: u32 = 136;
pub const SYS_RMDIR: u32 = 137;
pub const SYS_SETSID: u32 = 147;
pub const SYS_PREAD: u32 = 153;
pub const SYS_PWRITE: u32 = 154;
pub const SYS_SIGRETURN: u32 = 184;
pub const SYS_MMAP: u32 = 197;
pub const SYS_LSEEK: u32 = 199;
pub const SYS_FTRUNCATE: u32 = 201;
pub const SYS_SYSCTL: u32 = 202;
pub const SYS_POLL: u32 = 230;
pub const SYS_NANOSLEEP: u32 = 240;
pub const SYS_POSIX_SPAWN: u32 = 244;
pub const SYS_SHARED_REGION_CHECK_NP: u32 = 294;
pub const SYS_GETCWD: u32 = 304;
pub const SYS_ISSETUGID: u32 = 327;
pub const SYS_STAT64: u32 = 338;
pub const SYS_FSTAT64: u32 = 339;
pub const SYS_LSTAT64: u32 = 340;
pub const SYS_GETDIRENTRIES64: u32 = 344;
pub const SYS_KQUEUE: u32 = 362;
pub const SYS_WORKQ_OPEN: u32 = 366;
pub const SYS_WORKQ_KERNRETURN: u32 = 368;
pub const SYS_KEVENT64: u32 = 369;
pub const SYS_KEVENT_QOS: u32 = 374;
pub const SYS_GETENTROPY: u32 = 500;
pub const SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP: u32 = 536;

pub const MAP_SHARED: i32 = 0x0001;
pub const MAP_PRIVATE: i32 = 0x0002;
pub const MAP_FIXED: i32 = 0x0010;
pub const MAP_ANON: i32 = 0x1000;

pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_GETPATH: i32 = 50;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLNVAL: i16 = 0x0020;

fn encode_darwin_stat64_info(info: VfsStatInfo, uid: u32) -> [u8; 144] {
    let mut b = [0u8; 144];
    b[0..4].copy_from_slice(&1i32.to_le_bytes()); // st_dev
    b[4..6].copy_from_slice(&info.mode.to_le_bytes()); // st_mode
    b[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_nlink
    b[8..16].copy_from_slice(&info.ino.to_le_bytes()); // st_ino
    b[16..20].copy_from_slice(&uid.to_le_bytes()); // st_uid
    b[20..24].copy_from_slice(&20u32.to_le_bytes()); // st_gid
    b[96..104].copy_from_slice(&(info.size as i64).to_le_bytes()); // st_size
    let blocks = ((info.size + 511) / 512) as i64;
    b[104..112].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
    b[112..116].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
    b
}

#[derive(Default, Debug, Clone, Copy)]
pub struct SyscallStats {
    pub mach_traps: u64,
    pub bsd_syscalls: u64,
    pub mdep_traps: u64,
    pub spawned_children: u64,
}

pub struct XnuSyscallRouter {
    mig_server: Arc<IokitMigServer>,
    entropy_state: AtomicU64,
    active_proc_stack: IrqSpinLock<Vec<Arc<BsdProcess>>>,
    last_spawned_child: IrqSpinLock<Option<Arc<BsdProcess>>>,
}

impl XnuSyscallRouter {
    pub fn new(mig_server: Arc<IokitMigServer>) -> Arc<Self> {
        Arc::new(Self {
            mig_server,
            entropy_state: AtomicU64::new(0x9E37_79B9_7F4A_7C15),
            active_proc_stack: IrqSpinLock::new(Vec::new()),
            last_spawned_child: IrqSpinLock::new(None),
        })
    }

    pub fn push_active_process(&self, proc: Arc<BsdProcess>) {
        self.active_proc_stack.lock().push(proc);
    }

    pub fn pop_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.active_proc_stack.lock().pop()
    }

    pub fn current_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.active_proc_stack.lock().last().cloned()
    }

    pub fn resolve_page_fault(&self, cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
        let matched = {
            let stack = self.active_proc_stack.lock();
            stack
                .iter()
                .rev()
                .find(|p| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                .cloned()
        };
        if let Some(p) = matched {
            p.task.vm.lock().handle_page_fault(cr2, err_code)
        } else {
            false
        }
    }

    pub fn take_last_spawned_child(&self) -> Option<Arc<BsdProcess>> {
        self.last_spawned_child.lock().take()
    }

    pub fn dispatch_active(&self, frame: &SyscallFrame, stats: &mut SyscallStats) -> SyscallAction {
        let Some(proc) = self.current_active_process() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        self.dispatch(&proc, frame, stats)
    }

    pub fn dispatch(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {
        match decode_xnu_syscall(frame.raw_rax) {
            XnuSyscall::IokitUserClientTrap => {
                stats.mach_traps += 1;
                let conn = PortName(frame.arg0_rdi as u32);
                let index = frame.arg1_rsi as u32;
                match self.mig_server.handle_fast_trap_100(
                    &proc.task,
                    conn,
                    index,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                    frame.arg5_r9,
                    0,
                    0,
                ) {
                    Ok(v) => SyscallAction::ReturnToUser(v as i64),
                    Err(kr) => SyscallAction::ReturnToUser(kr.code() as i64),
                }
            }
            XnuSyscall::MachTrap(num) => {
                stats.mach_traps += 1;
                let rc = self.handle_mach_trap(proc, num, frame);
                SyscallAction::ReturnToUser(rc)
            }
            XnuSyscall::UnixBsd(SYS_EXIT) => {
                stats.bsd_syscalls += 1;
                SyscallAction::ExitRing3Session((frame.arg0_rdi as i32) as i64)
            }
            XnuSyscall::UnixBsd(SYS_FORK) => {
                stats.bsd_syscalls += 1;
                let child_pid = proc.vfs.alloc_child_pid();
                let child = match proc.fork_cow_child(child_pid) {
                    Ok(c) => c,
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                };
                let gs_now = current_syscall_user_gs_base();
                let mut child_ctx =
                    frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
                child_ctx.rdx = 1; // Darwin x86_64 fork child: %rax = ppid, %rdx = 1, CF = 0!

                stats.spawned_children += 1;
                self.push_active_process(Arc::clone(&child));
                let child_exit = match run_forked_ring3_context(&child_ctx) {
                    Ok(rc) => rc,
                    Err(_) => {
                        let _ = self.pop_active_process();
                        return SyscallAction::ReturnBsdError(Errno::Eio.code());
                    }
                };
                let _ = self.pop_active_process();
                child.fds.lock().close_all();

                let encoded_wait_status = ((child_exit as i32) & 0xFF) << 8;
                proc.vfs.record_child_exit(child_pid, encoded_wait_status);
                proc.fds
                    .lock()
                    .notify_kqueues_proc_exit(child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                SyscallAction::ReturnDualToUser(child_pid as i64, 0)
            }
            XnuSyscall::UnixBsd(SYS_EXECVE) => {
                stats.bsd_syscalls += 1;
                let (exec_path, args_vec, envs_vec) = {
                    let mut vm = proc.task.vm.lock();
                    let raw_ep = match vm.read_user_cstring(frame.arg0_rdi, 512) {
                        Ok(s) => s,
                        Err(kr) => {
                            return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                        }
                    };
                    let cwd = proc.cwd.lock().clone();
                    let ep = match resolve_cwd_path(&cwd, &raw_ep) {
                        Ok(p) => p,
                        Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                    };
                    let mut av = Vec::new();
                    if frame.arg1_rsi != 0 {
                        for idx in 0..16u64 {
                            let Ok(pb) = vm.read_user_bytes(frame.arg1_rsi + idx * 8, 8) else {
                                break;
                            };
                            let sp = u64::from_le_bytes(pb.try_into().unwrap());
                            if sp == 0 {
                                break;
                            }
                            if let Ok(s) = vm.read_user_cstring(sp, 512) {
                                av.push(s);
                            }
                        }
                    }
                    if av.is_empty() {
                        av.push(ep.clone());
                    }
                    let mut ev = Vec::new();
                    if frame.arg2_rdx != 0 {
                        for idx in 0..16u64 {
                            let Ok(pb) = vm.read_user_bytes(frame.arg2_rdx + idx * 8, 8) else {
                                break;
                            };
                            let sp = u64::from_le_bytes(pb.try_into().unwrap());
                            if sp == 0 {
                                break;
                            }
                            if let Ok(s) = vm.read_user_cstring(sp, 512) {
                                ev.push(s);
                            }
                        }
                    }
                    (ep, av, ev)
                };
                let argv_refs: Vec<&str> = args_vec.iter().map(|s| s.as_str()).collect();
                let envp_refs: Vec<&str> = if envs_vec.is_empty() {
                    vec!["PATH=/bin:/sbin:/usr/bin"]
                } else {
                    envs_vec.iter().map(|s| s.as_str()).collect()
                };
                match proc.execve_replace_image(&exec_path, &argv_refs, &envp_refs) {
                    Ok(launch) => {
                        let _ = set_active_syscall_user_gs_base(0);
                        let new_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(
                            launch.entry_rip,
                            launch.initial_user_rsp,
                            launch.mh_execute_header_vaddr,
                            proc.cr3_phys(),
                        );
                        SyscallAction::SwitchToRing3Context(new_ctx)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_PIPE) => {
                stats.bsd_syscalls += 1;
                match proc.fds.lock().alloc_pipe_pair() {
                    Ok((rfd, wfd)) => SyscallAction::ReturnDualToUser(rfd as i64, wfd as u64),
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_SIGRETURN) => {
                stats.bsd_syscalls += 1;
                let uctx_ptr = frame.arg0_rdi;
                let raw = match proc.task.vm.lock().read_user_bytes(uctx_ptr, UContextWire::SIZE) {
                    Ok(b) => b,
                    Err(kr) => {
                        return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                    }
                };
                let gs_now = current_syscall_user_gs_base();
                match UContextWire::decode(&raw, proc.cr3_phys(), gs_now) {
                    Ok(uctx) => {
                        proc.signals.lock().blocked_mask = uctx.prev_blocked_mask;
                        SyscallAction::SwitchToRing3Context(uctx.ctx)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(num) => {
                stats.bsd_syscalls += 1;
                match self.handle_bsd_syscall(proc, num, frame, stats) {
                    Ok(ret) => {
                        let deliverable = proc.signals.lock().take_next_deliverable();
                        if let Some((signo, act)) = deliverable {
                            let gs_now = current_syscall_user_gs_base();
                            let cr3 = proc.cr3_phys();
                            let prev_mask = {
                                let mut sigs = proc.signals.lock();
                                let pm = sigs.blocked_mask;
                                sigs.blocked_mask |= act.sa_mask | (1 << signo);
                                pm
                            };
                            let saved_ctx = frame.to_saved_ring3_context(ret as u64, cr3, gs_now);
                            let uctx_bytes = UContextWire {
                                ctx: saved_ctx,
                                prev_blocked_mask: prev_mask,
                            }
                            .encode();
                            let uctx_va = (frame
                                .user_rsp
                                .saturating_sub((UContextWire::SIZE as u64) + 128))
                                & !0xFu64;
                            let sig_rsp = (uctx_va - 16) & !0xFu64;
                            if proc.task.vm.lock().write_user_bytes(uctx_va, &uctx_bytes).is_ok() {
                                let mut sig_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(
                                    act.handler_rip,
                                    sig_rsp - 8,
                                    signo as u64,
                                    cr3,
                                );
                                sig_ctx.rsi = uctx_va;
                                sig_ctx.user_gs_base = gs_now;
                                return SyscallAction::SwitchToRing3Context(sig_ctx);
                            }
                        }
                        SyscallAction::ReturnToUser(ret)
                    }
                    Err(errno) => SyscallAction::ReturnBsdError(errno.code()),
                }
            }
            XnuSyscall::MachineDep(MDEP_THREAD_FAST_SET_CTHREAD_SELF64) => {
                stats.mdep_traps += 1;
                match set_active_syscall_user_gs_base(frame.arg0_rdi) {
                    Ok(()) => {
                        *proc.cthread_tls_base.lock() = frame.arg0_rdi;
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(_) => SyscallAction::ReturnToUser(KernReturn::InvalidAddress.code() as i64),
                }
            }
            XnuSyscall::MachineDep(_)
            | XnuSyscall::Diagnostics(_)
            | XnuSyscall::MachIpc(_)
            | XnuSyscall::Invalid { .. } => SyscallAction::ReturnBsdError(Errno::Enosys.code()),
        }
    }

    fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        match num {
            MACH_TRAP_REPLY_PORT => proc.task.ipc.lock().allocate_receive_port().raw() as i64,
            MACH_TRAP_THREAD_SELF => proc.thread_self_port.raw() as i64,
            MACH_TRAP_TASK_SELF => proc.task_self_port.raw() as i64,
            MACH_TRAP_HOST_SELF => proc.host_self_port.raw() as i64,

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER => {
                let recipes_va = frame.arg1_rsi;
                let recipes_sz = frame.arg2_rdx as usize;
                let out_voucher_va = frame.arg3_r10;
                if recipes_sz == 0 || recipes_sz > 4096 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let recipe_bytes = match proc.task.vm.lock().read_user_bytes(recipes_va, recipes_sz) {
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
                let msg_va = frame.arg0_rdi;
                let options = frame.arg1_rsi;
                let send_size = frame.arg2_rdx as usize;
                let rcv_limit = frame.arg3_r10 as usize;
                let rcv_port = PortName(frame.arg4_r8 as u32);

                if (options & 0x1) != 0 {
                    if send_size < MachMsgHeaderWire::SIZE || send_size > 65536 {
                        return KernReturn::InvalidArgument.code() as i64;
                    }
                    let req = match proc.task.vm.lock().read_user_bytes(msg_va, send_size) {
                        Ok(b) => b,
                        Err(kr) => return kr.code() as i64,
                    };
                    let Ok(hdr) = MachMsgHeaderWire::decode(&req) else {
                        return KernReturn::MigBadArguments.code() as i64;
                    };

                    let is_user_queue = {
                        let ipc = proc.task.ipc.lock();
                        ipc.lookup_receive_or_send(hdr.msgh_remote_port)
                            .map(|p| matches!(p.kobject(), KernelObject::None))
                            .unwrap_or(false)
                    };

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
                            return kr.code() as i64;
                        }
                        if (options & 0x2) == 0 {
                            return KernReturn::Success.code() as i64;
                        }
                    } else {
                        let reply = self.mig_server.handle_request_packet(&proc.task, &req);
                        if (options & 0x2) != 0 {
                            if reply.len() > rcv_limit {
                                return KernReturn::NoSpace.code() as i64;
                            }
                            if let Err(kr) = proc.task.vm.lock().write_user_bytes(msg_va, &reply) {
                                return kr.code() as i64;
                            }
                        }
                        return KernReturn::Success.code() as i64;
                    }
                }

                if (options & 0x2) != 0 {
                    let msg_opt = match proc.task.ipc.lock().try_recv_message(rcv_port) {
                        Ok(m) => m,
                        Err(kr) => return kr.code() as i64,
                    };
                    let Some(msg) = msg_opt else {
                        return KernReturn::Failure.code() as i64;
                    };
                    let mut wire = Vec::with_capacity(MachMsgHeaderWire::SIZE + msg.payload.len());
                    MachMsgHeaderWire {
                        msgh_bits: msg.msgh_bits,
                        msgh_size: 0,
                        msgh_remote_port: msg.local_port,
                        msgh_local_port: msg.remote_port,
                        msgh_voucher_port: 0,
                        msgh_id: msg.msgh_id,
                    }
                    .encode(&mut wire);
                    wire.extend_from_slice(&msg.payload);
                    finalize_mach_msg_size(&mut wire);
                    if wire.len() > rcv_limit {
                        return KernReturn::NoSpace.code() as i64;
                    }
                    if let Err(kr) = proc.task.vm.lock().write_user_bytes(msg_va, &wire) {
                        return kr.code() as i64;
                    }
                    return KernReturn::Success.code() as i64;
                }

                KernReturn::InvalidArgument.code() as i64
            }
            _ => KernReturn::NotSupported.code() as i64,
        }
    }

    fn handle_bsd_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> BsdResult<i64> {
        match num {
            SYS_GETPID => Ok(proc.pid as i64),
            SYS_GETPGRP => Ok(proc.pgid.load(Ordering::Acquire) as i64),
            SYS_SETPGID => {
                let raw_pid = frame.arg0_rdi as i32;
                let raw_pgid = frame.arg1_rsi as i32;
                if raw_pid < 0 || raw_pgid < 0 {
                    return Err(Errno::Einval);
                }
                let target_pid = if raw_pid == 0 { proc.pid } else { raw_pid as u32 };
                let new_pgid = if raw_pgid == 0 { target_pid } else { raw_pgid as u32 };
                if target_pid == proc.pid {
                    proc.pgid.store(new_pgid, Ordering::Release);
                    Ok(0)
                } else {
                    proc.vfs.set_pid_pgid(target_pid, new_pgid)?;
                    Ok(0)
                }
            }
            SYS_SETSID => {
                proc.sid.store(proc.pid, Ordering::Release);
                proc.pgid.store(proc.pid, Ordering::Release);
                Ok(proc.pid as i64)
            }
            SYS_ISSETUGID => Ok(0),

            SYS_OPEN => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let flags = frame.arg1_rsi as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }

            SYS_READLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let buf_va = frame.arg1_rsi;
                let bufsiz = (frame.arg2_rdx as usize).min(4096);
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min(bufsiz);
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }

            SYS_MKDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.mkdir(&path)?;
                Ok(0)
            }

            SYS_RMDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.rmdir(&path)?;
                Ok(0)
            }

            SYS_UNLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.unlink(&path)?;
                Ok(0)
            }

            SYS_RENAME => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let n = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let cwd = proc.cwd.lock().clone();
                let old_p = resolve_cwd_path(&cwd, &old_raw)?;
                let new_p = resolve_cwd_path(&cwd, &new_raw)?;
                proc.vfs.rename(&old_p, &new_p)?;
                Ok(0)
            }

            SYS_CHDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cur_cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cur_cwd, &raw_path)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&norm, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }

            SYS_GETCWD => {
                let buf_va = frame.arg0_rdi;
                let max_sz = frame.arg1_rsi as usize;
                let cwd = proc.cwd.lock().clone();
                if cwd.len() + 1 > max_sz {
                    return Err(Errno::Einval);
                }
                let mut bytes = cwd.into_bytes();
                bytes.push(0);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(buf_va as i64)
            }

            SYS_ACCESS | SYS_CHMOD => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let _ = proc.vfs.lookup_ex(&norm, true)?;
                Ok(0)
            }

            SYS_STAT64 | SYS_LSTAT64 => {
                let follow_leaf = num == SYS_STAT64;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let stat_va = frame.arg1_rsi;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let wire = encode_darwin_stat64_info(info, proc.uid);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_FSTAT64 => {
                let fd = frame.arg0_rdi as i32;
                let stat_va = frame.arg1_rsi;
                let info = proc.fds.lock().stat_fd_ex(fd)?;
                let wire = encode_darwin_stat64_info(info, proc.uid);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_GETDIRENTRIES64 => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let bufsize = (frame.arg2_rdx as usize).min(65536);
                let basep_va = frame.arg3_r10;
                let (bytes, base_off) = proc.fds.lock().read_direntries64(fd, bufsize)?;
                let mut vm = proc.task.vm.lock();
                if !bytes.is_empty() {
                    vm.write_user_bytes(buf_va, &bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                if basep_va != 0 {
                    vm.write_user_bytes(basep_va, &base_off.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(bytes.len() as i64)
            }

            SYS_FCNTL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi as i32;
                let arg = frame.arg2_rdx;
                match cmd {
                    F_DUPFD => {
                        let min_fd = arg as i32;
                        let nfd = proc.fds.lock().dup2(fd, min_fd.max(3))?;
                        Ok(nfd as i64)
                    }
                    F_GETFD | F_SETFD => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.lock().get_fd_flags(fd)? as i64),
                    F_SETFL => {
                        proc.fds.lock().set_fd_flags(fd, arg as i32)?;
                        Ok(0)
                    }
                    F_GETPATH => {
                        let p = proc.fds.lock().get_fd_path(fd)?;
                        let mut bytes = p.into_bytes();
                        bytes.push(0);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg, &bytes)
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    _ => Err(Errno::Einval),
                }
            }

            SYS_POLL => {
                let fds_va = frame.arg0_rdi;
                let nfds = (frame.arg1_rsi as usize).min(64);
                if nfds == 0 {
                    return Ok(0);
                }
                let mut raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(fds_va, nfds * 8)
                    .map_err(Errno::from_kern_return)?;
                let mut ready_cnt = 0i64;
                {
                    let fds_guard = proc.fds.lock();
                    for chunk in raw.chunks_exact_mut(8) {
                        let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        let events = i16::from_le_bytes([chunk[4], chunk[5]]);
                        let mut revents = 0i16;
                        if fd >= 0 {
                            if fds_guard.get_fd_flags(fd).is_err() {
                                revents = POLLNVAL;
                            } else {
                                let (rd_avail, wr_ok) = fds_guard.poll_fd_readiness(fd);
                                if (events & POLLIN) != 0 && rd_avail > 0 {
                                    revents |= POLLIN;
                                }
                                if (events & POLLOUT) != 0 && wr_ok {
                                    revents |= POLLOUT;
                                }
                            }
                        }
                        chunk[6..8].copy_from_slice(&revents.to_le_bytes());
                        if revents != 0 {
                            ready_cnt += 1;
                        }
                    }
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(fds_va, &raw)
                    .map_err(Errno::from_kern_return)?;
                Ok(ready_cnt)
            }

            SYS_CLOSE => {
                proc.fds.lock().close(frame.arg0_rdi as i32)?;
                Ok(0)
            }

            SYS_READ => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().read(fd, &mut kbuf)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_WRITE => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().write(fd, &kbuf)?;
                Ok(n as i64)
            }

            SYS_LSEEK => {
                let pos = proc.fds.lock().lseek(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as i64,
                    frame.arg2_rdx as i32,
                )?;
                Ok(pos as i64)
            }

            SYS_MUNMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len == 0 {
                    return Err(Errno::Einval);
                }
                proc.task
                    .vm
                    .lock()
                    .unmap_range(addr, len)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MPROTECT => {
                let addr = frame.arg0_rdi & !0xFFFu64;
                let len = frame.arg1_rsi as usize;
                let prot = VmProt::from_mach_prot((frame.arg2_rdx as i32) & 0x07)
                    .map_err(Errno::from_kern_return)?;
                proc.task
                    .vm
                    .lock()
                    .mprotect_region(addr, len, prot)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_FTRUNCATE => {
                proc.fds
                    .lock()
                    .ftruncate(frame.arg0_rdi as i32, frame.arg1_rsi as usize)?;
                Ok(0)
            }

            SYS_PREAD => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let off = frame.arg3_r10 as usize;
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().pread(fd, &mut kbuf, off)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_PWRITE => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let off = frame.arg3_r10 as usize;
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().pwrite(fd, &kbuf, off)?;
                Ok(n as i64)
            }

            SYS_GETTIMEOFDAY => {
                let tv_va = frame.arg0_rdi;
                if tv_va != 0 {
                    let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&sec.to_le_bytes());
                    out[8..12].copy_from_slice(&usec.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(tv_va, &out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_NANOSLEEP => {
                let req_va = frame.arg0_rdi;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(req_va, 16)
                    .map_err(Errno::from_kern_return)?;
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
                let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64;
                let wait_ns = (sec * 1_000_000_000 + nsec).min(50_000_000);
                let deadline = monotonic_ns().saturating_add(wait_ns);
                while monotonic_ns() < deadline {
                    core::hint::spin_loop();
                }
                Ok(0)
            }

            SYS_MMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                let prot_raw = (frame.arg2_rdx as i32) & 0x07;
                let flags = frame.arg3_r10 as i32;
                let fd = frame.arg4_r8 as i32;
                let file_off = frame.arg5_r9;

                if len == 0 {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot(prot_raw).map_err(Errno::from_kern_return)?;
                let is_fixed = (flags & MAP_FIXED) != 0;

                let mapped_va = if (flags & MAP_ANON) != 0 {
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_anonymous_lazy(addr, is_fixed, len, prot)
                        .map_err(Errno::from_kern_return)?
                } else {
                    let source = proc.fds.lock().get_file_page_source(fd)?;
                    let valid_bytes = source
                        .file_len()
                        .saturating_sub(file_off)
                        .min(len as u64);
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_file_lazy(addr, is_fixed, len, prot, source, file_off, valid_bytes)
                        .map_err(Errno::from_kern_return)?
                };
                Ok(mapped_va as i64)
            }

            SYS_SYSCTL => {
                let name_ptr = frame.arg0_rdi;
                let namelen = frame.arg1_rsi as usize;
                let oldp = frame.arg2_rdx;
                let oldlenp = frame.arg3_r10;
                if !(2..=8).contains(&namelen) {
                    return Err(Errno::Einval);
                }
                let raw_mib = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(name_ptr, namelen * 4)
                    .map_err(Errno::from_kern_return)?;
                let c0 = i32::from_le_bytes(raw_mib[0..4].try_into().unwrap());
                let c1 = i32::from_le_bytes(raw_mib[4..8].try_into().unwrap());

                let val_bytes: Vec<u8> = match (c0, c1) {
                    (1, 1) => b"Darwin\0".to_vec(),
                    (1, 2) => b"24.0.0\0".to_vec(),
                    (1, 4) => b"RXNU Kernel Version 3.2.0: Pure-Rust x86_64 Framekernel\0".to_vec(),
                    (1, 10) => b"rxnu-q35.local\0".to_vec(),
                    (1, 14) => proc.vfs.format_proc_table(),
                    (3, 1) => proc.vfs.format_df_table(),
                    (4, 17) => query_hw_ifconfig(),
                    (4, 18) => {
                        let ip = if namelen >= 3 {
                            let raw_ip =
                                i32::from_le_bytes(raw_mib[8..12].try_into().unwrap()) as u32;
                            raw_ip.to_be_bytes()
                        } else {
                            [10, 0, 3, 2]
                        };
                        let seq = if namelen >= 4 {
                            i32::from_le_bytes(raw_mib[12..16].try_into().unwrap()) as u16
                        } else {
                            1
                        };
                        let (ok, rtt_us) = execute_hw_ping(ip, seq);
                        let mut b = Vec::with_capacity(16);
                        b.extend_from_slice(&ok.to_le_bytes());
                        b.extend_from_slice(&rtt_us.to_le_bytes());
                        b
                    }
                    (6, 1) => b"x86_64\0".to_vec(),
                    (6, 3) => 2u32.to_le_bytes().to_vec(),
                    (6, 7) => 4096u32.to_le_bytes().to_vec(),
                    (6, 24) => {
                        let (arenas, heap_b) = kernel_heap_stats();
                        let mut hw = Vec::with_capacity(32);
                        hw.extend_from_slice(&(allocated_frame_count() as u64).to_le_bytes());
                        hw.extend_from_slice(&(arenas as u64).to_le_bytes());
                        hw.extend_from_slice(&(heap_b as u64).to_le_bytes());
                        hw.extend_from_slice(&(online_cpu_count() as u64).to_le_bytes());
                        hw
                    }
                    _ => return Err(Errno::Enoent),
                };

                let mut vm = proc.task.vm.lock();
                if oldp != 0 {
                    vm.write_user_bytes(oldp, &val_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                if oldlenp != 0 {
                    vm.write_user_bytes(oldlenp, &(val_bytes.len() as u64).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SOCKET => {
                let domain = frame.arg0_rdi as u8;
                let sock_type = frame.arg1_rsi as i32;
                let sid = proc
                    .vfs
                    .net_stack
                    .socket(domain, sock_type)
                    .map_err(Errno::from_net_error)?;
                let fd = proc.fds.lock().alloc_socket_fd(sid)?;
                Ok(fd as i64)
            }

            SYS_BIND => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
                proc.vfs
                    .net_stack
                    .bind(sid, sa)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_SETSOCKOPT => {
                let _sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                Ok(0)
            }

            SYS_LISTEN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .listen(sid)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_CONNECT => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
                proc.vfs
                    .net_stack
                    .connect(sid, sa)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_ACCEPT => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addrlen_va = frame.arg2_rdx;
                let listen_sid = proc.fds.lock().get_socket_id(fd)?;
                let (peer_sid, peer_sa) = proc
                    .vfs
                    .net_stack
                    .accept(listen_sid)
                    .map_err(Errno::from_net_error)?;
                let new_fd = proc.fds.lock().alloc_socket_fd(peer_sid)?;
                if addr_va != 0 {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(addr_va, &peer_sa.encode_darwin())
                        .map_err(Errno::from_kern_return)?;
                    if addrlen_va != 0 {
                        vm.write_user_bytes(addrlen_va, &(SockAddrIn::SIZE as u32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(new_fd as i64)
            }

            SYS_SENDTO => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let to_va = frame.arg4_r8;
                let to_len = frame.arg5_r9 as usize;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (kbuf, dst_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let b = vm
                        .read_user_bytes(buf_va, len)
                        .map_err(Errno::from_kern_return)?;
                    let d = if to_va != 0 && to_len >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(to_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?)
                    } else {
                        None
                    };
                    (b, d)
                };
                let sent = proc
                    .vfs
                    .net_stack
                    .sendto(sid, &kbuf, dst_opt)
                    .map_err(Errno::from_net_error)?;
                Ok(sent as i64)
            }

            SYS_RECVFROM => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let from_va = frame.arg4_r8;
                let fromlen_va = frame.arg5_r9;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let mut kbuf = vec![0u8; len];
                let (n, peer_opt) = proc
                    .vfs
                    .net_stack
                    .recvfrom(sid, &mut kbuf)
                    .map_err(Errno::from_net_error)?;
                let mut vm = proc.task.vm.lock();
                if n > 0 {
                    vm.write_user_bytes(buf_va, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                if from_va != 0 {
                    if let Some(peer) = peer_opt {
                        vm.write_user_bytes(from_va, &peer.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        if fromlen_va != 0 {
                            vm.write_user_bytes(
                                fromlen_va,
                                &(SockAddrIn::SIZE as u32).to_le_bytes(),
                            )
                            .map_err(Errno::from_kern_return)?;
                        }
                    }
                }
                Ok(n as i64)
            }

            SYS_SHUTDOWN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .shutdown_or_close(sid, false)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_DUP2 => {
                let nfd = proc
                    .fds
                    .lock()
                    .dup2(frame.arg0_rdi as i32, frame.arg1_rsi as i32)?;
                Ok(nfd as i64)
            }

            SYS_IOCTL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi;
                let arg_uptr = frame.arg2_rdx;
                let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
                match cmd {
                    TIOCGWINSZ => {
                        let out = if let Some(pty) = pty_opt {
                            pty.winsize_bytes()
                        } else {
                            [25, 0, 80, 0, 0, 0, 0, 0]
                        };
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &out)
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    TIOCSWINSZ => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 8)
                            .map_err(Errno::from_kern_return)?;
                        if let Some(pty) = pty_opt {
                            pty.set_winsize_bytes(&raw)?;
                        }
                        Ok(0)
                    }
                    TIOCGETA => {
                        let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &t.encode())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSETA | TIOCSETAW | TIOCSETAF => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, DarwinTermios::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        let decoded = DarwinTermios::decode(&raw)?;
                        if let Some(pty) = pty_opt {
                            pty.set_termios(decoded, cmd == TIOCSETAF);
                        }
                        Ok(0)
                    }
                    TIOCGPGRP => {
                        let fg = pty_opt
                            .map(|p| p.foreground_pgid())
                            .unwrap_or_else(|| proc.pgid.load(Ordering::Acquire));
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &(fg as i32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSPGRP => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                        if pgid <= 0 {
                            return Err(Errno::Einval);
                        }
                        if let Some(pty) = pty_opt {
                            pty.set_foreground_pgid(pgid as u32);
                        }
                        Ok(0)
                    }
                    _ => Err(Errno::Einval),
                }
            }

            SYS_SIGACTION => {
                let sig = frame.arg0_rdi as u32;
                let act_uptr = frame.arg1_rsi;
                let oact_uptr = frame.arg2_rdx;
                let new_entry = if act_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(act_uptr, 24)
                        .map_err(Errno::from_kern_return)?;
                    SigActionEntry {
                        handler_rip: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        tramp_rip: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                        sa_mask: u32::from_le_bytes(b[16..20].try_into().unwrap()),
                        sa_flags: i32::from_le_bytes(b[20..24].try_into().unwrap()),
                    }
                } else {
                    proc.signals.lock().set_action(sig, SigActionEntry::default())?
                };
                let prev = if act_uptr != 0 {
                    proc.signals.lock().set_action(sig, new_entry)?
                } else {
                    new_entry
                };
                if oact_uptr != 0 {
                    let mut ob = [0u8; 24];
                    ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                    ob[8..16].copy_from_slice(&prev.tramp_rip.to_le_bytes());
                    ob[16..20].copy_from_slice(&prev.sa_mask.to_le_bytes());
                    ob[20..24].copy_from_slice(&prev.sa_flags.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oact_uptr, &ob)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SIGPROCMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let prev = proc.signals.lock().blocked_mask;
                if set_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let mut sigs = proc.signals.lock();
                    match how {
                        1 => sigs.blocked_mask |= mask,
                        2 => sigs.blocked_mask &= !mask,
                        3 => sigs.blocked_mask = mask,
                        _ => return Err(Errno::Einval),
                    }
                }
                if oset_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_KILL => {
                let raw_pid = frame.arg0_rdi as i32;
                let sig = frame.arg1_rsi as u32;
                if raw_pid == (proc.pid as i32) {
                    proc.signals.lock().post_signal(sig)?;
                    Ok(0)
                } else if raw_pid == 0 {
                    let pg = proc.pgid.load(Ordering::Acquire);
                    proc.vfs.signal_process_group(pg, sig)?;
                    Ok(0)
                } else if raw_pid < -1 {
                    proc.vfs.signal_process_group((-raw_pid) as u32, sig)?;
                    Ok(0)
                } else if raw_pid > 0 {
                    proc.vfs.signal_pid(raw_pid as u32, sig)?;
                    Ok(0)
                } else {
                    Err(Errno::Einval)
                }
            }

            SYS_WORKQ_OPEN | SYS_WORKQ_KERNRETURN => Ok(0),

            SYS_KQUEUE => {
                let fd = proc.fds.lock().alloc_kqueue()?;
                Ok(fd as i64)
            }

            SYS_KEVENT64 => {
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let nevents = (frame.arg4_r8 as usize).min(64);

                let kq = proc.fds.lock().get_kqueue(kq_fd)?;
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * Kevent64Wire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(Kevent64Wire::SIZE) {
                        changes.push(Kevent64Wire::decode(chunk)?);
                    }
                }

                let ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_kevent64_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * Kevent64Wire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_KEVENT_QOS => {
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let nevents = (frame.arg4_r8 as usize).min(64);

                let kq = proc.fds.lock().get_kqueue(kq_fd)?;
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * KeventQosWire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(KeventQosWire::SIZE) {
                        changes.push(KeventQosWire::decode(chunk)?);
                    }
                }

                let ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_qos_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * KeventQosWire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_POSIX_SPAWN => {
                let pid_out_uptr = frame.arg0_rdi;
                let path_uptr = frame.arg1_rsi;
                let stdout_fd_override = frame.arg2_rdx as i32;
                let argv_uptr = frame.arg3_r10;

                let (exec_path, owned_argv, is_iso_cr3, use_hw_pmap) = {
                    let mut vm = proc.task.vm.lock();
                    let ep = vm
                        .read_user_cstring(path_uptr, 512)
                        .map_err(Errno::from_kern_return)?;
                    let mut args_vec: Vec<String> = Vec::new();
                    if argv_uptr != 0 {
                        for idx in 0..16u64 {
                            let ptr_bytes = vm
                                .read_user_bytes(argv_uptr + idx * 8, 8)
                                .map_err(Errno::from_kern_return)?;
                            let s_ptr = u64::from_le_bytes(ptr_bytes.try_into().unwrap());
                            if s_ptr == 0 {
                                break;
                            }
                            let arg_s = vm
                                .read_user_cstring(s_ptr, 512)
                                .map_err(Errno::from_kern_return)?;
                            args_vec.push(arg_s);
                        }
                    }
                    if args_vec.is_empty() {
                        args_vec.push(ep.clone());
                    }
                    (ep, args_vec, vm.is_isolated_cr3(), vm.uses_hardware_pmap())
                };

                let child_pid = proc.vfs.alloc_child_pid();
                let child = if is_iso_cr3 {
                    BsdProcess::spawn_isolated_cr3(child_pid, proc.uid, Arc::clone(&proc.vfs))?
                } else {
                    BsdProcess::spawn_new(
                        child_pid,
                        proc.uid,
                        Arc::clone(&proc.vfs),
                        use_hw_pmap,
                    )
                };

                if stdout_fd_override > 0 {
                    let inherited = proc.fds.lock().clone_fd_entry(stdout_fd_override)?;
                    child.fds.lock().install_inherited_fd(1, inherited)?;
                }

                let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
                let launch = child.execve_from_vfs(
                    &exec_path,
                    &argv_refs,
                    &["LAUNCHED_BY=launchd", "PATH=/bin:/sbin:/usr/bin"],
                )?;

                stats.spawned_children += 1;
                self.push_active_process(Arc::clone(&child));
                let child_cr3 = child.cr3_phys();
                let child_exit = if child_cr3 != 0 {
                    run_mapped_ring3_process_with_cr3(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                        child_cr3,
                        false,
                    )
                    .map_err(|_| Errno::Eio)?
                } else {
                    run_mapped_ring3_process(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                    )
                    .map_err(|_| Errno::Eio)?
                };
                let _ = self.pop_active_process();
                child.fds.lock().close_all();

                let encoded_wait_status = ((child_exit as i32) & 0xFF) << 8;
                proc.vfs.record_child_exit(child_pid, encoded_wait_status);
                proc.fds
                    .lock()
                    .notify_kqueues_proc_exit(child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                if pid_out_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(pid_out_uptr, &(child_pid as i32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_WAIT4 => {
                let req_pid = frame.arg0_rdi as i32;
                let status_uptr = frame.arg1_rsi;
                let (reaped_pid, wait_status) =
                    proc.vfs.reap_child_exit(req_pid).ok_or(Errno::Esrch)?;
                if status_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(status_uptr, &wait_status.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(reaped_pid as i64)
            }

            SYS_GETENTROPY => {
                let ubuf = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len > 256 {
                    return Err(Errno::Einval);
                }
                let mut out = Vec::with_capacity(len);
                while out.len() < len {
                    let prev = self
                        .entropy_state
                        .fetch_add(monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
                    let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    for &b in &z.to_le_bytes() {
                        if out.len() < len {
                            out.push(b);
                        }
                    }
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(ubuf, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_SHARED_REGION_CHECK_NP => {
                let mut vm = proc.task.vm.lock();
                proc.vfs
                    .shared_region_state
                    .lock()
                    .check_np(&mut vm, frame.arg0_rdi)?;
                if vm.is_isolated_cr3() {
                    let sr_pages = proc.vfs.shared_region_vm.lock().export_physical_mappings();
                    vm.mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                let fds = proc.fds.lock();
                let mut caller_vm = proc.task.vm.lock();
                let mut sr_vm = proc.vfs.shared_region_vm.lock();
                proc.vfs.shared_region_state.lock().map_and_slide_2_np_into(
                    &mut caller_vm,
                    &mut sr_vm,
                    &fds,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as u32,
                    frame.arg3_r10,
                )?;
                if caller_vm.is_isolated_cr3() {
                    let sr_pages = sr_vm.export_physical_mappings();
                    caller_vm
                        .mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            _ => Err(Errno::Enosys),
        }
    }
}
