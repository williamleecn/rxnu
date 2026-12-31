#![forbid(unsafe_code)]

//! `BsdProcess` & Dual-Mode XNU-compliant `execve` image activator supporting:
//! 1. Native Apple `dyld4` (`dyld-1241.17`) dual-image demand-paged 6-segment activation
//!    (`0` upfront file reads, `0` kernel `__DATA` modification, `8 MiB` lazy user stack,
//!    and exact 8-key `apple[]` + `KernelArgs` ABI -> `dyld_base + 0x5000`).
//! 2. `#!` shebang script interpreter activation (`#!/bin/bash`, `#!/bin/sh`).
//! 3. Legacy RXNU synthetic `MH_DYLINKER` / kernel `LC_DYLD_CHAINED_FIXUPS` pre-linking for M4–M22 regression suites.

mod exec_macho;
mod fork_threads_p64;
#[path = "../proc_exec_stack.rs"]
mod proc_exec_stack;
pub use proc_exec_stack::{
    build_xnu_execve_stack, build_xnu_execve_stack_at, build_xnu_lazy_execve_stack_at,
};

use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::psynch::PsynchTable;
use crate::shared_region::SharedRegionState;
use crate::signal::SignalTable;
use crate::vfs::{FdTable, RamFs};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{IpcPort, KernelObject, PortName};

pub const USER_STACK_TOP_X86_64: u64 = 0x0000_7FFF_5FC0_0000;
pub const USER_STACK_SIZE_BYTES: usize = 64 * 1024;
pub const NATIVE_USER_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_PIE_SLIDE: u64 = 0x0001_0000;
pub const NATIVE_DYLD_BASE_X86_64: u64 = 0x0000_0001_0800_0000;
pub const DEFAULT_DYLIB_BASE_X86_64: u64 = 0x0000_0001_2000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsdThreadMeta {
    pub tid: u64,
    pub is_main: bool,
    pub user_gs_base: u64,
    pub last_cpu_slot: usize,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PthreadRegistration {
    pub threadstart: u64,
    pub wqthread: u64,
    pub pthsize: u32,
    pub stack_addr_hint: u64,
    pub targetconc_ptr: u64,
    pub dispatchqueue_offset: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ExecLaunchState {
    pub mh_execute_header_vaddr: u64,
    pub entry_rip: u64,
    pub initial_user_rsp: u64,
    pub dyld_header_vaddr: Option<u64>,
    pub loaded_dylib_count: usize,
    pub chained_binds: usize,
    pub chained_rebases: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastWqSlotState {
    Running,
    Parked,
    Blocked,
}

#[derive(Debug, Clone, Copy)]
pub struct FastWqSlot {
    pub task_idx: usize,
    pub tid: u64,
    pub kport: u32,
    pub stacklow_va: u64,
    pub initial_rsp: u64,
    pub self_va: u64,
    pub sigmask_epoch: u64,
    pub state: FastWqSlotState,
}

#[derive(Debug, Clone, Copy)]
pub struct FastPlainReq {
    pub prio: i32,
    pub cooperative: bool,
}

/// Per-process XNU `workqueue` fast-path state protected by its own `workq_fast` ticket spinlock
/// (`xnu/bsd/pthread/pthread_workqueue.c` `workq_lock_spin(wq)`), decoupling steady-state
/// `WQOPS_QUEUE_REQTHREADS` / `WQOPS_THREAD_RETURN` from `GLOBAL_PREEMPT_SCHED`.
#[derive(Debug, Default)]
pub struct ProcFastWorkq {
    pub compact_gen: u64,
    pub slots: Vec<FastWqSlot>,
    pub pending_plain: VecDeque<FastPlainReq>,
}

pub struct BsdProcess {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub ruid: AtomicU32,
    pub suid: AtomicU32,
    pub euid: Arc<AtomicU32>,
    pub gid: Arc<AtomicU32>,
    pub egid: Arc<AtomicU32>,
    pub sgid: AtomicU32,
    pub slot: u64,
    pub task: Arc<MachTaskContext>,
    pub vfs: Arc<RamFs>,
    pub fds: Arc<IrqSpinLock<FdTable>>,
    pub cwd: Arc<IrqSpinLock<String>>,
    pub comm: Arc<IrqSpinLock<String>>,
    pub exec_path: Arc<IrqSpinLock<String>>,
    pub cmdline_args: Arc<IrqSpinLock<Vec<String>>>,
    pub shared_region: IrqSpinLock<SharedRegionState>,
    pub pgid: Arc<AtomicU32>,
    pub sid: Arc<AtomicU32>,
    pub is_session_leader: AtomicBool,
    pub ctty_dev: IrqSpinLock<Option<String>>,
    pub code_sig: Arc<IrqSpinLock<crate::codesign::MachOCodeSignature>>,
    pub cthread_tls_base: IrqSpinLock<u64>,
    pub pthread_reg: IrqSpinLock<PthreadRegistration>,
    pub wqthread_rip_cached: AtomicU64,
    pub cr3_phys_cached: AtomicU64,
    pub nonmain_sigmask_epoch: AtomicU64,
    pub user_stack_top: AtomicU64,
    pub signals: Arc<IrqSpinLock<SignalTable>>,
    pub(crate) next_tid: AtomicU64,
    pub host_self_port: PortName,
    pub task_self_port: PortName,
    pub thread_self_port: PortName,
    pub workq_kqueue: IrqSpinLock<Arc<KqueueInstance>>,
    pub workloop_kqueues: IrqSpinLock<BTreeMap<u64, Arc<KqueueInstance>>>,
    pub wq_clean_pid_gen: AtomicU64,
    pub wq_clean_anon_gen: AtomicU64,
    pub wq_clean_fd_gen: AtomicU64,
    pub wq_clean_timer_dl_ns: AtomicU64,
    pub workq_fast_active: AtomicBool,
    pub workq_fast: IrqSpinLock<ProcFastWorkq>,
    pub threads: IrqSpinLock<Vec<BsdThreadMeta>>,
    pub psynch: PsynchTable,
    pub umask: AtomicU16,
    pub sandbox_active: AtomicBool,
    pub sandbox: IrqSpinLock<crate::sandbox::SandboxProcessState>,
    pub exit_phase: AtomicU8,
}

impl BsdProcess {
    fn from_task(
        pid: u32,
        ppid: u32,
        uid: u32,
        slot: u64,
        vfs: Arc<RamFs>,
        task: Arc<MachTaskContext>,
    ) -> Arc<Self> {
        crate::sandbox::clear_sandbox_pid_entry(pid);
        let (host_self_port, task_self_port, thread_self_port) = {
            let mut ipc = task.ipc.lock();
            let hp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let tp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid }))
                .unwrap();
            let thp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((pid as u64) << 16) | 1,
                    pid,
                }))
                .unwrap();
            (hp, tp, thp)
        };

        let init_gid = if uid == 0 { 0 } else { 20 };
        let euid = Arc::new(AtomicU32::new(uid));
        let gid = Arc::new(AtomicU32::new(init_gid));
        let egid = Arc::new(AtomicU32::new(init_gid));
        let pgid = Arc::new(AtomicU32::new(pid));
        let sid = Arc::new(AtomicU32::new(pid));
        let code_sig = Arc::new(IrqSpinLock::new(crate::codesign::MachOCodeSignature::default()));
        let comm = Arc::new(IrqSpinLock::new(format!("proc-{}", pid)));
        let exec_path = Arc::new(IrqSpinLock::new(String::new()));
        let cmdline_args = Arc::new(IrqSpinLock::new(Vec::new()));
        let signals = Arc::new(IrqSpinLock::new(SignalTable::new()));
        vfs.register_process_meta(
            pid,
            ppid,
            Arc::clone(&euid),
            Arc::clone(&gid),
            Arc::clone(&pgid),
            Arc::clone(&sid),
            Arc::clone(&code_sig),
            Arc::clone(&comm),
            Arc::clone(&exec_path),
            Arc::clone(&cmdline_args),
            &signals,
        );
        vfs.set_registered_task(pid, &task);
        if ppid > 0 {
            vfs.bsm_audit.inherit_on_fork_to_task(ppid, pid, &task);
        }
        let mut fdt = FdTable::new_with_stdio(Arc::clone(&vfs));
        fdt.set_owner_pid(pid);
        let init_fds = Arc::new(IrqSpinLock::new(fdt));
        let init_cwd = Arc::new(IrqSpinLock::new(String::from("/")));
        vfs.set_registered_fds_and_cwd(pid, &init_fds, &init_cwd);
        let init_cr3 = task.vm.lock().cr3_phys();
        let init_wkq = KqueueInstance::new();
        vfs.register_kqueue_watcher_for_pid(pid, &init_wkq);
        vfs.bind_proc_egid_and_workq(pid, &egid, &init_wkq);
        Arc::new(Self {
            pid,
            ppid,
            uid,
            ruid: AtomicU32::new(uid),
            suid: AtomicU32::new(uid),
            euid,
            gid,
            egid,
            sgid: AtomicU32::new(init_gid),
            slot,
            task,
            fds: init_fds,
            cwd: init_cwd,
            comm,
            exec_path,
            cmdline_args,
            vfs,
            shared_region: IrqSpinLock::new(SharedRegionState::default()),
            pgid,
            sid,
            is_session_leader: AtomicBool::new(false),
            ctty_dev: IrqSpinLock::new(None),
            code_sig,
            cthread_tls_base: IrqSpinLock::new(0),
            pthread_reg: IrqSpinLock::new(PthreadRegistration::default()),
            wqthread_rip_cached: AtomicU64::new(0),
            cr3_phys_cached: AtomicU64::new(init_cr3),
            nonmain_sigmask_epoch: AtomicU64::new(0),
            user_stack_top: AtomicU64::new(USER_STACK_TOP_X86_64),
            signals,
            next_tid: AtomicU64::new(((pid as u64) << 16) | 2),
            host_self_port,
            task_self_port,
            thread_self_port,
            workq_kqueue: IrqSpinLock::new(init_wkq),
            workloop_kqueues: IrqSpinLock::new(BTreeMap::new()),
            wq_clean_pid_gen: AtomicU64::new(0),
            wq_clean_anon_gen: AtomicU64::new(0),
            wq_clean_fd_gen: AtomicU64::new(u64::MAX),
            wq_clean_timer_dl_ns: AtomicU64::new(u64::MAX),
            workq_fast_active: AtomicBool::new(false),
            workq_fast: IrqSpinLock::new(ProcFastWorkq::default()),
            threads: IrqSpinLock::new(vec![BsdThreadMeta {
                tid: ((pid as u64) << 16) | 1,
                is_main: true,
                user_gs_base: 0,
                last_cpu_slot: 0,
                active: true,
            }]),
            psynch: PsynchTable::new(),
            umask: AtomicU16::new(0o022),
            sandbox_active: AtomicBool::new(false),
            sandbox: IrqSpinLock::new(crate::sandbox::SandboxProcessState::default()),
            exit_phase: AtomicU8::new(0),
        })
    }

    #[inline]
    pub fn invalidate_wq_clean_cache(&self) {
        self.wq_clean_pid_gen.store(0, Ordering::Release);
    }

    #[inline]
    pub fn current_umask(&self) -> u16 {
        self.umask.load(Ordering::Acquire) & 0o0777
    }

    #[inline]
    pub fn swap_umask(&self, new_mask: u16) -> u16 {
        self.umask.swap(new_mask & 0o0777, Ordering::AcqRel) & 0o0777
    }

    #[inline]
    pub fn is_sandboxed(&self) -> bool {
        self.sandbox_active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_sandboxed(&self, active: bool) {
        self.sandbox_active.store(active, Ordering::Release);
    }

    #[inline]
    pub fn is_exiting(&self) -> bool {
        self.exit_phase.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn try_claim_exit_drain(&self) -> bool {
        let claimed = self
            .exit_phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if claimed {
            crate::sched::note_task_marked_exited();
        }
        claimed
    }

    #[inline]
    pub fn try_commit_exit_bookkeeping(&self, owns_drain: bool) -> bool {
        let expected = if owns_drain { 1 } else { 0 };
        self.exit_phase
            .compare_exchange(expected, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn spawn_new(pid: u32, uid: u32, vfs: Arc<RamFs>, use_hardware_pmap: bool) -> Arc<Self> {
        Self::spawn_new_with_ppid(pid, 1, uid, vfs, use_hardware_pmap)
    }

    pub fn spawn_new_with_ppid(
        pid: u32,
        ppid: u32,
        uid: u32,
        vfs: Arc<RamFs>,
        use_hardware_pmap: bool,
    ) -> Arc<Self> {
        let slot = vfs.alloc_proc_slot();
        if use_hardware_pmap {
            vfs.shared_region_vm.lock().set_use_hardware_pmap(true);
        }
        let task = MachTaskContext::new_with_slot(pid, uid, use_hardware_pmap, slot);
        Self::from_task(pid, ppid, uid, slot, vfs, task)
    }

    /// Spawns a process with its own dedicated hardware `CR3` 4-level page table (`UserPmap`).
    pub fn spawn_isolated_cr3(pid: u32, uid: u32, vfs: Arc<RamFs>) -> BsdResult<Arc<Self>> {
        Self::spawn_isolated_cr3_with_ppid(pid, 1, uid, vfs)
    }

    pub fn spawn_isolated_cr3_with_ppid(
        pid: u32,
        ppid: u32,
        uid: u32,
        vfs: Arc<RamFs>,
    ) -> BsdResult<Arc<Self>> {
        vfs.shared_region_vm.lock().set_use_hardware_pmap(true);
        let task = MachTaskContext::new_isolated_cr3(pid, uid).map_err(Errno::from_kern_return)?;
        Ok(Self::from_task(pid, ppid, uid, 0, vfs, task))
    }
}
