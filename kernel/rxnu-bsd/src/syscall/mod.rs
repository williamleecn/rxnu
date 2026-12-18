#![forbid(unsafe_code)]

//! Unified `#![forbid(unsafe_code)]` Multi-Class XNU Syscall Router (`Mach 0x01` + `BSD 0x02` + `Mdep 0x03`)
//! supporting native macOS 15.2 `dyld-1241.17`, `libSystem.B.dylib`, `libobjc.A.dylib`, `CoreFoundation`,
//! `/bin/ps`, `/bin/bash`, `/usr/bin/curl`, Seatbelt `Sandbox` MAC, and `/dev/fsevents` (`v9.2.0`).

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{
    DarwinTermios, TIOCCBRK, TIOCDRAIN, TIOCFLUSH, TIOCGETA, TIOCGETD, TIOCGPGRP, TIOCGWINSZ,
    TIOCNOTTY, TIOCPKT, TIOCSBRK, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSPGRP, TIOCSWINSZ,
};
use crate::kqueue::{Kevent64Wire, KeventQosWire, KeventWire, KqueueInstance};
use crate::proc::{BsdProcess, PthreadRegistration};
use crate::signal::{SigActionEntry, UContextWire};
use crate::vfs::{pump_hw_network_io, resolve_cwd_path, VfsEntry, VfsStatInfo};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::{
    current_syscall_user_gs_base, decode_xnu_syscall, run_forked_ring3_context,
    run_mapped_ring3_process, run_mapped_ring3_process_with_cr3, set_active_syscall_user_gs_base,
    SyscallAction, SyscallFrame, XnuSyscall, MACH_TRAP_CLOCK_SLEEP,
    MACH_TRAP_GENERATE_ACTIVITY_ID, MACH_TRAP_HOST_CREATE_MACH_VOUCHER, MACH_TRAP_HOST_SELF,
    MACH_TRAP_KERNELRPC_PORT_ALLOCATE, MACH_TRAP_KERNELRPC_PORT_CONSTRUCT,
    MACH_TRAP_KERNELRPC_PORT_DEALLOCATE, MACH_TRAP_KERNELRPC_PORT_GET_SET_STATUS, MACH_TRAP_KERNELRPC_PORT_DESTRUCT,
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
    MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT, MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT,
    MACH_TRAP_THREAD_SELF, MACH_TRAP_THREAD_SWITCH,
    MDEP_THREAD_FAST_SET_CTHREAD_SELF64, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::kprintln;
use rxnu_hal::smp_tlb::{current_cpu_slot, MAX_SMP_CPUS};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::MachMsgHeaderWire;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;

pub mod consts;
pub mod fsctl_consts;
pub mod net_tcp_conn_info;
pub mod proc_info_consts;
mod dispatch_router;
mod fs_ops;
mod fs_rw_vm;
mod fsctl;
mod info_sync;
mod kq_sig;
mod launchd_bsd;
mod mach_traps;
mod net_ioctl;
mod net_kq;
mod spawn;
mod sysctl;
mod sysctl_phase25;
mod sysctl_tree;
mod tty_dev_ioctl;

pub use consts::*;
pub(crate) use launchd_bsd::FileportKObject;
pub(crate) use spawn::{encode_waitid_siginfo, translate_waitid_target, DARWIN_SIGINFO_SIZE};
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

pub struct XnuSyscallRouter {
    mig_server: Arc<IokitMigServer>,
    next_activity_id: AtomicU64,
    per_cpu_proc_stacks: [IrqSpinLock<Vec<(Arc<BsdProcess>, u64)>>; MAX_SMP_CPUS],
    last_spawned_child: IrqSpinLock<Option<Arc<BsdProcess>>>,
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
            per_cpu_proc_stacks: core::array::from_fn(|_| IrqSpinLock::new(Vec::new())),
            last_spawned_child: IrqSpinLock::new(None),
        })
    }

    pub fn push_active_thread_on_cpu(&self, cpu_slot: usize, proc: Arc<BsdProcess>, tid: u64) {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].lock().push((proc, tid));
    }

    pub fn pop_active_thread_on_cpu(&self, cpu_slot: usize) -> Option<(Arc<BsdProcess>, u64)> {
        let slot = cpu_slot.min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot].lock().pop()
    }

    pub fn push_active_process(&self, proc: Arc<BsdProcess>) {
        let tid = proc.main_tid();
        self.push_active_thread_on_cpu(current_cpu_slot(), proc, tid);
    }

    pub fn pop_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.pop_active_thread_on_cpu(current_cpu_slot())
            .map(|(p, _)| p)
    }

    pub fn current_active_process(&self) -> Option<Arc<BsdProcess>> {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot]
            .lock()
            .last()
            .map(|(p, _)| Arc::clone(p))
    }

    pub fn current_active_tid(&self) -> Option<u64> {
        let slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        self.per_cpu_proc_stacks[slot]
            .lock()
            .last()
            .map(|(_, tid)| *tid)
    }

    pub fn resolve_page_fault(&self, cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
        let cur_slot = current_cpu_slot().min(MAX_SMP_CPUS - 1);
        let local_match = {
            let stack = self.per_cpu_proc_stacks[cur_slot].lock();
            stack
                .iter()
                .rev()
                .find(|(p, _)| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                .map(|(p, _)| Arc::clone(p))
        };
        if let Some(p) = local_match {
            return p.task.vm.lock().handle_page_fault(cr2, err_code);
        }
        for slot in 0..MAX_SMP_CPUS {
            if slot == cur_slot {
                continue;
            }
            let found = {
                let stack = self.per_cpu_proc_stacks[slot].lock();
                stack
                    .iter()
                    .rev()
                    .find(|(p, _)| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                    .map(|(p, _)| Arc::clone(p))
            };
            if let Some(p) = found {
                return p.task.vm.lock().handle_page_fault(cr2, err_code);
            }
        }
        false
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
            vm.read_user_cstring(str_va, 256)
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
        drop(vm);
        let comm = proc.comm.lock().clone();
        kprintln!(
            "  [abort_with_payload] pid={} ({}) ns={} code=0x{:x} str=\"{}\" payload=\"{}\"",
            proc.pid,
            comm,
            ns,
            code,
            msg,
            payload_ascii.trim()
        );
    }

    pub fn evaluate_select_timeout_opt(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_pselect: bool,
        write_zero_on_empty: bool,
    ) -> BsdResult<(i64, Option<u64>)> {
        pump_hw_network_io();
        let raw_nfds = frame.arg0_rdi as i32;
        if raw_nfds < 0 {
            return Err(Errno::Einval);
        }
        let nfds = (raw_nfds as usize).min(1024);
        let rfds_va = frame.arg1_rsi;
        let wfds_va = frame.arg2_rdx;
        let efds_va = frame.arg3_r10;
        let timeout_va = frame.arg4_r8;

        let wait_opt = if timeout_va == 0 {
            None
        } else {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(timeout_va, 16)
                .map_err(Errno::from_kern_return)?;
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
            let sub_ns = if is_pselect {
                i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64
            } else {
                (i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]).max(0) as u64)
                    .saturating_mul(1_000)
            };
            Some(sec.saturating_mul(1_000_000_000).saturating_add(sub_ns))
        };

        let nbytes = ((nfds + 31) / 32) * 4;
        if nbytes == 0 {
            return Ok((0, wait_opt));
        }

        let (in_r, in_w, in_e) = {
            let mut vm = proc.task.vm.lock();
            let r = if rfds_va != 0 {
                vm.read_user_bytes(rfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let w = if wfds_va != 0 {
                vm.read_user_bytes(wfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let e = if efds_va != 0 {
                vm.read_user_bytes(efds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            (r, w, e)
        };

        let mut out_r = vec![0u8; nbytes];
        let mut out_w = vec![0u8; nbytes];
        let out_e = vec![0u8; nbytes];
        let mut total_bits = 0i64;

        {
            let fds_guard = proc.fds.lock();
            for fd in 0..nfds {
                let b_idx = fd / 8;
                let bit = 1u8 << (fd % 8);
                let want_r = !in_r.is_empty() && (in_r[b_idx] & bit) != 0;
                let want_w = !in_w.is_empty() && (in_w[b_idx] & bit) != 0;
                let want_e = !in_e.is_empty() && (in_e[b_idx] & bit) != 0;
                if !(want_r || want_w || want_e) {
                    continue;
                }
                let _ = fds_guard.get_fd_flags(fd as i32)?;
                let (rd_ok, wr_ok) = fds_guard.poll_select_readiness(fd as i32);
                if want_r && rd_ok {
                    out_r[b_idx] |= bit;
                    total_bits += 1;
                }
                if want_w && wr_ok {
                    out_w[b_idx] |= bit;
                    total_bits += 1;
                }
            }
        }

        if total_bits > 0 || write_zero_on_empty || wait_opt == Some(0) {
            let mut vm = proc.task.vm.lock();
            if rfds_va != 0 {
                vm.write_user_bytes(rfds_va, &out_r)
                    .map_err(Errno::from_kern_return)?;
            }
            if wfds_va != 0 {
                vm.write_user_bytes(wfds_va, &out_w)
                    .map_err(Errno::from_kern_return)?;
            }
            if efds_va != 0 {
                vm.write_user_bytes(efds_va, &out_e)
                    .map_err(Errno::from_kern_return)?;
            }
        }
        Ok((total_bits, wait_opt))
    }

    pub fn evaluate_select(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_pselect: bool,
        write_zero_on_empty: bool,
    ) -> BsdResult<(i64, u64)> {
        let (bits, wait_opt) =
            self.evaluate_select_timeout_opt(proc, frame, is_pselect, write_zero_on_empty)?;
        Ok((bits, wait_opt.unwrap_or(5_000_000_000)))
    }

    pub fn evaluate_poll_timeout_opt(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<(i64, Option<u64>)> {
        pump_hw_network_io();
        let fds_va = frame.arg0_rdi;
        let nfds = (frame.arg1_rsi as usize).min(1024);
        let timeout_ms = frame.arg2_rdx as i32;
        let wait_opt = if timeout_ms < 0 {
            None
        } else {
            Some((timeout_ms as u64).saturating_mul(1_000_000))
        };
        if nfds == 0 {
            return Ok((0, wait_opt));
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
                    revents = fds_guard.poll_fd_revents(fd, events);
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
        Ok((ready_cnt, wait_opt))
    }

    pub fn evaluate_poll(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<(i64, u64)> {
        let (cnt, wait_opt) = self.evaluate_poll_timeout_opt(proc, frame)?;
        Ok((cnt, wait_opt.unwrap_or(5_000_000_000)))
    }
}
