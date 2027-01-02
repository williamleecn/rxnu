#![forbid(unsafe_code)]

//! Unified `#![forbid(unsafe_code)]` Multi-Class XNU Syscall Router (`Mach 0x01` + `BSD 0x02` + `Mdep 0x03`)
//! supporting native macOS 26.7.3 Tahoe `dyld-1241.17`, `libSystem.B.dylib`, `libobjc.A.dylib`, `CoreFoundation`,
//! `/bin/ps`, `/bin/bash`, `/usr/bin/curl`, Seatbelt `Sandbox` MAC, and `/dev/fsevents` (`v9.2.0`).

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{
    DarwinTermios, TIOCCBRK, TIOCDRAIN, TIOCFLUSH, TIOCGETA, TIOCGETD, TIOCGPGRP, TIOCGWINSZ,
    TIOCNOTTY, TIOCPKT, TIOCSBRK, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSPGRP, TIOCSWINSZ,
};
use crate::kqueue::{Kevent64Wire, KeventQosWire, KeventWire};
use crate::proc::{BsdProcess, PthreadRegistration};
use crate::signal::{SigActionEntry, UContextWire};
use crate::vfs::{pump_hw_network_io, resolve_cwd_path, VfsEntry, VfsStatInfo};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::arch::{
    current_syscall_user_gs_base, decode_xnu_syscall, run_forked_ring3_context,
    run_mapped_ring3_process, run_mapped_ring3_process_with_cr3, set_active_syscall_user_gs_base,
    SyscallAction, SyscallFrame, XnuSyscall, MACH_TRAP_CLOCK_SLEEP,
    MACH_TRAP_GENERATE_ACTIVITY_ID, MACH_TRAP_HOST_CREATE_MACH_VOUCHER, MACH_TRAP_HOST_SELF,
    MACH_TRAP_KERNELRPC_PORT_ALLOCATE, MACH_TRAP_KERNELRPC_PORT_CONSTRUCT,
    MACH_TRAP_KERNELRPC_PORT_DEALLOCATE, MACH_TRAP_KERNELRPC_PORT_DESTRUCT,
    MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER, MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES,
    MACH_TRAP_KERNELRPC_PORT_GUARD, MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER,
    MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, MACH_TRAP_KERNELRPC_PORT_MOD_REFS,
    MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER, MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION,
    MACH_TRAP_KERNELRPC_PORT_TYPE, MACH_TRAP_KERNELRPC_PORT_UNGUARD,
    MACH_TRAP_KERNELRPC_VM_ALLOCATE, MACH_TRAP_KERNELRPC_VM_DEALLOCATE,
    MACH_TRAP_KERNELRPC_VM_MAP, MACH_TRAP_KERNELRPC_VM_PROTECT,
    MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL, MACH_TRAP_MACH_MSG, MACH_TRAP_MACH_MSG2,
    MACH_TRAP_MACH_MSG_OVERWRITE, MACH_TRAP_MACH_TIMEBASE_INFO,
    MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, MACH_TRAP_MACH_WAIT_UNTIL,
    MACH_TRAP_MK_TIMER_ARM, MACH_TRAP_MK_TIMER_ARM_LEEWAY, MACH_TRAP_MK_TIMER_CANCEL,
    MACH_TRAP_MK_TIMER_CREATE, MACH_TRAP_MK_TIMER_DESTROY, MACH_TRAP_PID_FOR_TASK,
    MACH_TRAP_REPLY_PORT, MACH_TRAP_SEMAPHORE_SIGNAL, MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
    MACH_TRAP_SEMAPHORE_SIGNAL_THREAD, MACH_TRAP_SEMAPHORE_TIMEDWAIT,
    MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL, MACH_TRAP_SEMAPHORE_WAIT,
    MACH_TRAP_SEMAPHORE_WAIT_SIGNAL, MACH_TRAP_SWTCH, MACH_TRAP_SWTCH_PRI,
    MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET, MACH_TRAP_TASK_FOR_PID,
    MACH_TRAP_TASK_NAME_FOR_PID, MACH_TRAP_TASK_SELF,
    MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT,
    MACH_TRAP_THREAD_SELF, MACH_TRAP_THREAD_SWITCH,
    MDEP_THREAD_FAST_SET_CTHREAD_SELF64, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::kprintln;
use rxnu_hal::smp_tlb::{current_cpu_slot, MAX_SMP_CPUS};
use rxnu_hal::sync::*;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::MachMsgHeaderWire;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;

pub mod consts;
pub(crate) mod fs_stat_legacy;
pub mod fsctl_consts;
pub mod net_tcp_conn_info;
pub mod proc_info_consts;
mod dispatch_router;
pub mod fs_link_flock_pipe_p69;
pub(crate) mod fs_ops;
mod fs_pathconf_p65;
mod fs_rw_vm;
mod fsctl;
mod info_sync;
mod kq_sig;
mod launchd_bsd;
mod mach_traps;
pub mod mem_fs_sock_p68;
mod net_ioctl;
pub(crate) mod net_kq;
pub mod rlimit_rusage_p66;
mod select_poll_p65;
pub mod sig_poll_iov_p70;
pub mod sockopt_pipe_p73;
pub mod sync_sig_p72;
mod spawn;
mod sysctl;
mod sysctl_phase25;
mod sysctl_tree;
pub mod time_access_p71;
pub mod timer_cred_pgrp_p67;
mod tty_dev_ioctl;

pub use consts::*;
pub(crate) use launchd_bsd::FileportKObject;
pub(crate) use spawn::{encode_waitid_siginfo, translate_waitid_target, DARWIN_SIGINFO_SIZE};
pub(crate) use sysctl::darwin_var_folder_owner_uid;
pub use sysctl::set_launchd_single_user_mode;
use sysctl::*;

static ENOSYS_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Debug, Clone, Copy)]
pub struct SyscallStats {
    pub mach_traps: u64,
    pub bsd_syscalls: u64,
    pub mdep_traps: u64,
    pub spawned_children: u64,
}

/// 64-byte cache-line-aligned per-CPU active process/thread stack slot.
///
/// Isolates each CPU's lock and metadata onto its own L1D cache line to eliminate
/// MESI invalidation ping-pong across cores on syscall entry/exit and nested process switches,
/// while maintaining lock-synchronized atomic mirrors for zero-lock fast reads.
#[repr(align(64))]
pub struct AlignedProcStackSlot {
    stack: IrqRwLock<Vec<(Arc<BsdProcess>, u64)>>,
    top_pid: AtomicU32,
    top_tid: AtomicU64,
    depth: AtomicUsize,
}

impl AlignedProcStackSlot {
    #[inline]
    pub const fn new() -> Self {
        Self {
            stack: IrqRwLock::new(Vec::new()),
            top_pid: AtomicU32::new(0),
            top_tid: AtomicU64::new(0),
            depth: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn push(&self, proc: Arc<BsdProcess>, tid: u64) {
        let pid = proc.pid;
        let mut stack = self.stack.write();
        stack.push((proc, tid));
        self.top_pid.store(pid, Ordering::Release);
        self.top_tid.store(tid, Ordering::Release);
        self.depth.store(stack.len(), Ordering::Release);
    }

    #[inline]
    pub fn pop(&self) -> Option<(Arc<BsdProcess>, u64)> {
        let mut stack = self.stack.write();
        let popped = stack.pop();
        if let Some((ref top_proc, top_tid)) = stack.last() {
            self.top_pid.store(top_proc.pid, Ordering::Release);
            self.top_tid.store(*top_tid, Ordering::Release);
        } else {
            self.top_pid.store(0, Ordering::Release);
            self.top_tid.store(0, Ordering::Release);
        }
        self.depth.store(stack.len(), Ordering::Release);
        popped
    }

    #[inline]
    pub fn clear(&self) {
        let mut stack = self.stack.write();
        stack.clear();
        self.top_pid.store(0, Ordering::Release);
        self.top_tid.store(0, Ordering::Release);
        self.depth.store(0, Ordering::Release);
    }

    /// Zero-lock peek of the active PID on this CPU slot (`0` when empty).
    #[inline]
    pub fn peek_top_pid(&self) -> u32 {
        if self.depth.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.top_pid.load(Ordering::Acquire)
    }

    /// Zero-lock peek of the active TID on this CPU slot (`None` when empty).
    #[inline]
    pub fn peek_top_tid(&self) -> Option<u64> {
        if self.depth.load(Ordering::Acquire) == 0 {
            return None;
        }
        Some(self.top_tid.load(Ordering::Acquire))
    }

    /// Zero-lock snapshot of this CPU slot's nesting depth.
    #[inline]
    pub fn depth(&self) -> usize {
        self.depth.load(Ordering::Acquire)
    }
}

/// Returns the alignment (in bytes) of a per-CPU `AlignedProcStackSlot`.
#[inline]
pub const fn proc_stack_slot_alignment() -> usize {
    core::mem::align_of::<AlignedProcStackSlot>()
}

/// Returns the stride/size (in bytes) of a per-CPU `AlignedProcStackSlot`.
#[inline]
pub const fn proc_stack_slot_size() -> usize {
    core::mem::size_of::<AlignedProcStackSlot>()
}

pub struct XnuSyscallRouter {
    mig_server: Arc<IokitMigServer>,
    next_activity_id: AtomicU64,
    per_cpu_proc_stacks: [AlignedProcStackSlot; MAX_SMP_CPUS],
    last_spawned_child: IrqRwLock<Option<Arc<BsdProcess>>>,
    has_spawned_child: AtomicBool,
}

impl XnuSyscallRouter {
    #[inline]
    pub fn mig_server_ref(&self) -> &Arc<IokitMigServer> {
        &self.mig_server
    }

    pub fn new(mig_server: Arc<IokitMigServer>) -> Arc<Self> {
        crate::sched::qos_clutch::ensure_mig_thread_policy_hooks_installed();
        Arc::new(Self {
            mig_server,
            next_activity_id: AtomicU64::new(0x0001_0000),
            per_cpu_proc_stacks: core::array::from_fn(|_| AlignedProcStackSlot::new()),
            last_spawned_child: IrqRwLock::new(None),
            has_spawned_child: AtomicBool::new(false),
        })
    }

    pub fn push_active_thread_on_cpu(&self, cpu_slot: usize, proc: Arc<BsdProcess>, tid: u64) {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].push(proc, tid);
    }

    pub fn pop_active_thread_on_cpu(&self, cpu_slot: usize) -> Option<(Arc<BsdProcess>, u64)> {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].pop()
    }

    pub fn clear_active_threads_on_cpu(&self, cpu_slot: usize) {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].clear();
    }

    pub fn push_active_process(&self, proc: Arc<BsdProcess>) {
        let tid = proc.main_tid();
        self.push_active_thread_on_cpu(current_cpu_slot(), proc, tid);
    }

    pub fn pop_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.pop_active_thread_on_cpu(current_cpu_slot())
            .map(|(p, _)| p)
    }

    /// Zero-lock active PID lookup on the current CPU (`0` when empty).
    #[inline]
    pub fn current_active_pid(&self) -> u32 {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].peek_top_pid()
    }

    /// Zero-lock active PID lookup on `cpu_slot` (`0` when empty).
    #[inline]
    pub fn active_pid_on_cpu(&self, cpu_slot: usize) -> u32 {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].peek_top_pid()
    }

    /// Zero-lock active TID lookup on `cpu_slot` (`None` when empty).
    #[inline]
    pub fn active_tid_on_cpu(&self, cpu_slot: usize) -> Option<u64> {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].peek_top_tid()
    }

    /// Zero-lock nesting depth lookup on `cpu_slot`.
    #[inline]
    pub fn active_depth_on_cpu(&self, cpu_slot: usize) -> usize {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].depth()
    }

    #[inline]
    pub fn proc_stack_slot_addr(&self, cpu_slot: usize) -> usize {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        &self.per_cpu_proc_stacks[slot] as *const AlignedProcStackSlot as usize
    }

    pub fn current_active_process(&self) -> Option<Arc<BsdProcess>> {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        if self.per_cpu_proc_stacks[slot].depth() == 0 {
            return None;
        }
        self.per_cpu_proc_stacks[slot]
            .stack
            .read()
            .last()
            .map(|(p, _)| Arc::clone(p))
    }

    #[inline]
    pub fn current_active_tid(&self) -> Option<u64> {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].peek_top_tid()
    }

    pub fn resolve_page_fault(&self, cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
        let cur_slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        if self.per_cpu_proc_stacks[cur_slot].depth() != 0 {
            let local_match = {
                let stack = self.per_cpu_proc_stacks[cur_slot].stack.read();
                stack
                    .iter()
                    .rev()
                    .find(|(p, _)| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                    .map(|(p, _)| Arc::clone(p))
            };
            if let Some(p) = local_match {
                return rxnu_mach::vm::TaskVmSpace::handle_page_fault_unlocked(
                    &p.task.vm, cr2, err_code,
                );
            }
        }
        for slot in 0..MAX_SMP_CPUS {
            if slot == cur_slot || self.per_cpu_proc_stacks[slot].depth() == 0 {
                continue;
            }
            let found = {
                let stack = self.per_cpu_proc_stacks[slot].stack.read();
                stack
                    .iter()
                    .rev()
                    .find(|(p, _)| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                    .map(|(p, _)| Arc::clone(p))
            };
            if let Some(p) = found {
                return rxnu_mach::vm::TaskVmSpace::handle_page_fault_unlocked(
                    &p.task.vm, cr2, err_code,
                );
            }
        }
        false
    }

    #[inline]
    pub fn record_last_spawned_child(&self, child: Arc<BsdProcess>) {
        *self.last_spawned_child.write() = Some(child);
        self.has_spawned_child.store(true, Ordering::Release);
    }

    #[inline]
    pub fn take_last_spawned_child(&self) -> Option<Arc<BsdProcess>> {
        if !self.has_spawned_child.load(Ordering::Acquire) {
            return None;
        }
        let child = self.last_spawned_child.write().take();
        self.has_spawned_child.store(false, Ordering::Release);
        child
    }

    pub fn dispatch_active(&self, frame: &SyscallFrame, stats: &mut SyscallStats) -> SyscallAction {
        let Some(proc) = self.current_active_process() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        self.dispatch(&proc, frame, stats)
    }

    fn log_abort_with_payload(&self, proc: &BsdProcess, is_520: bool, frame: &SyscallFrame) {
        let (ns, code, payload_va, payload_sz, str_va) = if is_520 {
            (
                frame.arg1_rsi,
                frame.arg2_rdx,
                frame.arg3_r10,
                (frame.arg4_r8 as usize).min(256),
                frame.arg5_r9,
            )
        } else {
            (
                frame.arg0_rdi,
                frame.arg1_rsi,
                frame.arg2_rdx,
                (frame.arg3_r10 as usize).min(256),
                frame.arg4_r8,
            )
        };
        let mut vm = proc.task.vm.lock();
        let msg = if str_va != 0 {
            vm.read_user_cstring(str_va, 1024)
                .unwrap_or_else(|_| String::from("<unreadable>"))
        } else {
            String::new()
        };
        let mut payload_ascii = String::new();
        if payload_va != 0 && payload_sz > 0 {
            if let Ok(raw) = vm.read_user_bytes(payload_va, payload_sz) {
                for &b in &raw {
                    if (0x20..=0x7E).contains(&b) {
                        payload_ascii.push(b as char);
                    } else if !payload_ascii.ends_with(' ') && !payload_ascii.is_empty() {
                        payload_ascii.push(' ');
                    }
                }
            }
        }
        let mut bt = Vec::new();
        let mut cur_rbp = frame.rbp;
        for _ in 0..8 {
            if cur_rbp == 0 || (cur_rbp & 0x7) != 0 || cur_rbp >= 0x0000_8000_0000_0000 {
                break;
            }
            let Ok(pair) = vm.read_user_bytes(cur_rbp, 16) else { break; };
            let next_rbp = u64::from_le_bytes(pair[0..8].try_into().unwrap());
            let ret_ip = u64::from_le_bytes(pair[8..16].try_into().unwrap());
            bt.push(ret_ip);
            if next_rbp <= cur_rbp {
                break;
            }
            cur_rbp = next_rbp;
        }
        drop(vm);
        let comm = proc.comm.read().clone();
        if is_520 && proc.pid == 1 && ns == 7 && code == 7 {
            kprintln!(
                "[pid 1: {}] terminate_with_payload(ns=7, code=0x7, str=\"{}\") -> clean shutdown quiesce",
                comm,
                msg
            );
            return;
        }
        kprintln!(
            "[RXNU-CRASH] abort_with_payload pid={} comm='{}' ns={} code=0x{:x} str=\"{}\" payload=\"{}\" rip=0x{:x} frames={:x?}",
            proc.pid,
            comm,
            ns,
            code,
            msg,
            payload_ascii.trim(),
            frame.user_rip,
            bt
        );
    }
}
