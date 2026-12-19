#![forbid(unsafe_code)]

//! `BsdProcess` & Dual-Mode XNU-compliant `execve` image activator supporting:
//! 1. Native Apple `dyld4` (`dyld-1241.17`) dual-image demand-paged 6-segment activation
//!    (`0` upfront file reads, `0` kernel `__DATA` modification, `8 MiB` lazy user stack,
//!    and exact 8-key `apple[]` + `KernelArgs` ABI -> `dyld_base + 0x5000`).
//! 2. `#!` shebang script interpreter activation (`#!/bin/bash`, `#!/bin/sh`).
//! 3. Legacy RXNU synthetic `MH_DYLINKER` / kernel `LC_DYLD_CHAINED_FIXUPS` pre-linking for M4–M22 regression suites.


mod exec_macho;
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
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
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

pub struct BsdProcess {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub ruid: AtomicU32,
    pub suid: AtomicU32,
    pub euid: Arc<AtomicU32>,
    pub gid: Arc<AtomicU32>,
    pub egid: AtomicU32,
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
    pub user_stack_top: AtomicU64,
    pub signals: Arc<IrqSpinLock<SignalTable>>,
    pub(crate) next_tid: AtomicU64,
    pub host_self_port: PortName,
    pub task_self_port: PortName,
    pub thread_self_port: PortName,
    pub workq_kqueue: IrqSpinLock<Arc<KqueueInstance>>,
    pub workloop_kqueues: IrqSpinLock<BTreeMap<u64, Arc<KqueueInstance>>>,
    pub threads: IrqSpinLock<Vec<BsdThreadMeta>>,
    pub psynch: PsynchTable,
    pub umask: AtomicU16,
    pub sandbox_active: AtomicBool,
    pub sandbox: IrqSpinLock<crate::sandbox::SandboxProcessState>,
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
        let init_wkq = KqueueInstance::new();
        vfs.register_kqueue_watcher_for_pid(pid, &init_wkq);
        Arc::new(Self {
            pid,
            ppid,
            uid,
            ruid: AtomicU32::new(uid),
            suid: AtomicU32::new(uid),
            euid,
            gid,
            egid: AtomicU32::new(init_gid),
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
            user_stack_top: AtomicU64::new(USER_STACK_TOP_X86_64),
            signals,
            next_tid: AtomicU64::new(((pid as u64) << 16) | 2),
            host_self_port,
            task_self_port,
            thread_self_port,
            workq_kqueue: IrqSpinLock::new(init_wkq),
            workloop_kqueues: IrqSpinLock::new(BTreeMap::new()),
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
        })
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

    /// Clones this `BsdProcess` via hardware Copy-on-Write (`fork` `#2`), sharing all writable
    /// pages as read-only `SharedCowFrame`s across parent & child isolated `CR3` page tables!
    pub fn fork_cow_child(&self, child_pid: u32) -> BsdResult<Arc<Self>> {
        let _ = crate::sandbox::check_and_inherit_on_fork(self)?;
        self.vfs.rlimit_ledger.inherit_on_fork(self.pid, child_pid);
        self.vfs.mach_exc.inherit_on_fork(self.pid, child_pid);
        self.vfs.sysv_shm.inherit_on_fork(self.pid, child_pid);
        self.vfs.sfi_policy.inherit_on_fork(self.pid, child_pid);
        let child_task = self
            .task
            .fork_cow_from(child_pid)
            .map_err(Errno::from_kern_return)?;
        let (dyld_addr, dyld_size) = self.task.dyld_all_image_info();
        if dyld_addr != 0 {
            child_task.set_dyld_all_image_info(dyld_addr, dyld_size);
        }
        let cur_ruid = self.ruid.load(Ordering::Acquire);
        let cur_suid = self.suid.load(Ordering::Acquire);
        let cur_uid = self.euid.load(Ordering::Acquire);
        let cur_gid = self.gid.load(Ordering::Acquire);
        let cur_egid = self.egid.load(Ordering::Acquire);
        let cur_sgid = self.sgid.load(Ordering::Acquire);
        let (hp, tp, thp) = {
            let mut ipc = child_task.ipc.lock();
            let h = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let t = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                    pid: child_pid,
                    uid: cur_uid,
                }))
                .unwrap();
            let th = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((child_pid as u64) << 16) | 1,
                    pid: child_pid,
                }))
                .unwrap();
            (h, t, th)
        };
        let mut cloned_fds = self.fds.lock().clone_for_fork();
        cloned_fds.set_owner_pid(child_pid);
        self.vfs.posix_sem.clone_handles_for_fork(self.pid, child_pid);
        self.vfs.coalition_persona.inherit_on_fork(self.pid, child_pid);
        self.vfs.phase24.thread_cred_ugid.inherit_issetugid_on_fork(self.pid, child_pid);
        self.vfs.bsm_audit.inherit_on_fork_to_task(self.pid, child_pid, &child_task);
        let cloned_cwd = self.cwd.lock().clone();
        let cloned_sr = self.shared_region.lock().clone();
        let gs_cur = rxnu_hal::arch::current_syscall_user_gs_base();
        let caller_tid = if gs_cur != 0 {
            self.threads
                .lock()
                .iter()
                .find(|t| t.active && t.user_gs_base == gs_cur)
                .map(|t| t.tid)
                .unwrap_or_else(|| self.main_tid())
        } else {
            self.main_tid()
        };
        let cloned_tls = if gs_cur != 0 {
            gs_cur
        } else {
            self.thread_user_gs_base(caller_tid).unwrap_or(0)
        };
        let cloned_pth = *self.pthread_reg.lock();
        let cloned_ustack = self.user_stack_top.load(Ordering::Acquire);
        let mut cloned_sig_tbl = self.signals.lock().clone();
        cloned_sig_tbl.reset_for_fork(caller_tid);
        let cloned_sigs = Arc::new(IrqSpinLock::new(cloned_sig_tbl));
        let child_euid = Arc::new(AtomicU32::new(cur_uid));
        let child_gid = Arc::new(AtomicU32::new(cur_gid));
        let child_pgid = Arc::new(AtomicU32::new(self.pgid.load(Ordering::Acquire)));
        let child_comm = Arc::new(IrqSpinLock::new(self.comm.lock().clone()));
        let child_exec = Arc::new(IrqSpinLock::new(self.exec_path.lock().clone()));
        let child_argv = Arc::new(IrqSpinLock::new(self.cmdline_args.lock().clone()));
        let child_sid = Arc::new(AtomicU32::new(self.sid.load(Ordering::Acquire)));
        let child_cs = Arc::new(IrqSpinLock::new(self.code_sig.lock().clone()));
        let cloned_ctty = self.ctty_dev.lock().clone();
        self.vfs.register_process_meta(
            child_pid,
            self.pid,
            Arc::clone(&child_euid),
            Arc::clone(&child_gid),
            Arc::clone(&child_pgid),
            Arc::clone(&child_sid),
            Arc::clone(&child_cs),
            Arc::clone(&child_comm),
            Arc::clone(&child_exec),
            Arc::clone(&child_argv),
            &cloned_sigs,
        );
        self.vfs.set_registered_task(child_pid, &child_task);
        let child_fds = Arc::new(IrqSpinLock::new(cloned_fds));
        let child_cwd = Arc::new(IrqSpinLock::new(cloned_cwd));
        self.vfs
            .set_registered_fds_and_cwd(child_pid, &child_fds, &child_cwd);
        self.vfs
            .broadcast_proc_kevent(self.pid, crate::kqueue::NOTE_FORK, child_pid as i64);

        let child = Arc::new(Self {
            pid: child_pid,
            ppid: self.pid,
            uid: cur_ruid,
            ruid: AtomicU32::new(cur_ruid),
            suid: AtomicU32::new(cur_suid),
            euid: child_euid,
            gid: child_gid,
            egid: AtomicU32::new(cur_egid),
            sgid: AtomicU32::new(cur_sgid),
            slot: self.slot,
            task: child_task,
            vfs: Arc::clone(&self.vfs),
            fds: child_fds,
            cwd: child_cwd,
            comm: child_comm,
            exec_path: child_exec,
            cmdline_args: child_argv,
            shared_region: IrqSpinLock::new(cloned_sr),
            pgid: child_pgid,
            sid: child_sid,
            is_session_leader: AtomicBool::new(false),
            ctty_dev: IrqSpinLock::new(cloned_ctty),
            code_sig: child_cs,
            cthread_tls_base: IrqSpinLock::new(cloned_tls),
            pthread_reg: IrqSpinLock::new(cloned_pth),
            user_stack_top: AtomicU64::new(cloned_ustack),
            signals: cloned_sigs,
            next_tid: AtomicU64::new(((child_pid as u64) << 16) | 2),
            host_self_port: hp,
            task_self_port: tp,
            thread_self_port: thp,
            workq_kqueue: {
                let wkq = KqueueInstance::new();
                self.vfs.register_kqueue_watcher_for_pid(child_pid, &wkq);
                IrqSpinLock::new(wkq)
            },
            workloop_kqueues: IrqSpinLock::new(BTreeMap::new()),
            threads: IrqSpinLock::new(vec![BsdThreadMeta {
                tid: ((child_pid as u64) << 16) | 1,
                is_main: true,
                user_gs_base: cloned_tls,
                last_cpu_slot: 0,
                active: true,
            }]),
            psynch: PsynchTable::new(),
            umask: AtomicU16::new(self.current_umask()),
            sandbox_active: AtomicBool::new(false),
            sandbox: IrqSpinLock::new(crate::sandbox::SandboxProcessState::default()),
        });
        crate::sandbox::inherit_sandbox_to_child(self, &child);
        Ok(child)
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.task.vm.lock().cr3_phys()
    }

    pub fn register_thread(&self, tid: u64, user_gs_base: u64) {
        let main_tid = self.main_tid();
        {
            let mut g = self.threads.lock();
            if let Some(existing) = g.iter_mut().find(|t| t.tid == tid) {
                existing.user_gs_base = user_gs_base;
                existing.active = true;
            } else {
                g.push(BsdThreadMeta {
                    tid,
                    is_main: tid == main_tid,
                    user_gs_base,
                    last_cpu_slot: 0,
                    active: true,
                });
            }
        }
        self.signals.lock().ensure_thread_mask_entry(main_tid, tid);
    }

    pub fn thread_user_gs_base(&self, tid: u64) -> Option<u64> {
        if let Some(gs) = self
            .threads
            .lock()
            .iter()
            .find(|t| t.tid == tid && t.user_gs_base != 0)
            .map(|t| t.user_gs_base)
        {
            return Some(gs);
        }
        let main_tls = *self.cthread_tls_base.lock();
        if tid == self.main_tid() && main_tls != 0 {
            Some(main_tls)
        } else {
            None
        }
    }

    pub fn record_thread_cpu(&self, tid: u64, cpu_slot: usize) {
        let mut g = self.threads.lock();
        if let Some(t) = g.iter_mut().find(|t| t.tid == tid) {
            t.last_cpu_slot = cpu_slot;
        }
    }

    pub fn terminate_thread(&self, tid: u64) {
        let mut g = self.threads.lock();
        if let Some(t) = g.iter_mut().find(|t| t.tid == tid) {
            t.active = false;
        }
    }

    pub fn active_thread_count(&self) -> usize {
        self.threads.lock().iter().filter(|t| t.active).count()
    }

    pub fn main_tid(&self) -> u64 {
        ((self.pid as u64) << 16) | 1
    }

    pub fn alloc_tid(&self) -> u64 {
        self.next_tid.fetch_add(1, Ordering::Relaxed)
    }
}
