//! `BsdProcess` & Dual-Mode XNU-compliant `execve` image activator supporting:
//! 1. Native Apple `dyld4` (`dyld-1241.17`) dual-image demand-paged 6-segment activation
//!    (`0` upfront file reads, `0` kernel `__DATA` modification, `8 MiB` lazy user stack,
//!    and exact 8-key `apple[]` + `KernelArgs` ABI -> `dyld_base + 0x5000`).
//! 2. `#!` shebang script interpreter activation (`#!/bin/bash`, `#!/bin/sh`).
//! 3. Legacy RXNU synthetic `MH_DYLINKER` / kernel `LC_DYLD_CHAINED_FIXUPS` pre-linking for M4–M22 regression suites.

use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::mach_fat::{unwrap_fat_macho_bytes, unwrap_fat_macho_source};
use crate::macho::{
    apply_chained_fixups_in_vm, map_macho64_into_vm, map_macho64_lazy_from_source, parse_macho64,
    parse_macho64_from_source, LoadedDylibExports, ParsedMachO64, MH_DYLINKER,
};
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
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::{FilePageSource, MachTaskContext, TaskVmSpace, VmProt};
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
    next_tid: AtomicU64,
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
        let cloned_tls = *self.cthread_tls_base.lock();
        let cloned_pth = *self.pthread_reg.lock();
        let cloned_ustack = self.user_stack_top.load(Ordering::Acquire);
        let cloned_sigs = Arc::new(IrqSpinLock::new(self.signals.lock().clone()));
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
                user_gs_base: 0,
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
        let mut g = self.threads.lock();
        if let Some(existing) = g.iter_mut().find(|t| t.tid == tid) {
            existing.user_gs_base = user_gs_base;
            existing.active = true;
        } else {
            g.push(BsdThreadMeta {
                tid,
                is_main: tid == self.main_tid(),
                user_gs_base,
                last_cpu_slot: 0,
                active: true,
            });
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

    /// Replaces the calling process's user VM address space in place (`execve` `#59`)
    /// while preserving PID, open file descriptors, and current working directory!
    pub fn execve_replace_image(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let probe_src = self.vfs.open_file_page_source(exec_path)?;
        let mut head = [0u8; 256];
        let got = probe_src
            .read_at(0, &mut head)
            .map_err(Errno::from_kern_return)?;
        let sig_target_src = if got >= 2 && &head[0..2] == b"#!" {
            let (interp, _) = parse_shebang_line(&head[..got])?;
            let interp_src = self.vfs.open_file_page_source(&interp)?;
            let unwrapped_interp = unwrap_fat_macho_source(Arc::clone(&interp_src))?;
            let _ = parse_macho64_from_source(&unwrapped_interp)?;
            interp_src
        } else {
            let unwrapped_probe = unwrap_fat_macho_source(Arc::clone(&probe_src))?;
            let _ = parse_macho64_from_source(&unwrapped_probe)?;
            probe_src
        };
        let verified_cs = crate::codesign::MachOCodeSignature::verify_page0_and_extract(
            &sig_target_src,
            self.vfs.mounted_hfsplus_root().is_some(),
        )?;
        crate::sandbox::check_and_transition_on_exec(self, exec_path)?;
        *self.code_sig.lock() = verified_cs;

        crate::macos_cli_clang_git::flush_shared_file_mmaps_range(self, None);
        crate::macos_cli_clang_git::drop_shared_file_mmaps_for_pid(self.pid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_process_exec(self.pid);
        self.fds.lock().close_cloexec_on_exec();
        self.signals.lock().reset_for_exec();
        self.vfs.sysv_shm.cleanup_on_exec_or_exit(self.pid);
        self.vfs.posix_sem.close_all_for_pid(self.pid);
        *self.shared_region.lock() = SharedRegionState::default();
        self.task.vm.lock().reset_for_execve();
        *self.cthread_tls_base.lock() = 0;
        *self.pthread_reg.lock() = PthreadRegistration::default();
        self.psynch.reset_for_exec();
        let new_wkq = KqueueInstance::new();
        self.vfs.register_kqueue_watcher_for_pid(self.pid, &new_wkq);
        *self.workq_kqueue.lock() = new_wkq;
        self.workloop_kqueues.lock().clear();
        let launch = self.execve_from_vfs(exec_path, argv, envp)?;
        self.vfs
            .broadcast_proc_kevent(self.pid, crate::kqueue::NOTE_EXEC, 0);
        Ok(launch)
    }

    pub fn execve_from_vfs(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let exe_source = self.vfs.open_file_page_source(exec_path)?;

        let mut sb_probe = [0u8; 256];
        let sb_n = exe_source
            .read_at(0, &mut sb_probe)
            .map_err(Errno::from_kern_return)?;
        if sb_n >= 2 && &sb_probe[0..2] == b"#!" {
            let (interp, opt_arg) = parse_shebang_line(&sb_probe[..sb_n])?;
            let mut new_argv_owned: Vec<String> = Vec::with_capacity(argv.len() + 2);
            new_argv_owned.push(interp.clone());
            if let Some(a) = opt_arg {
                new_argv_owned.push(a);
            }
            new_argv_owned.push(String::from(exec_path));
            if argv.len() > 1 {
                for &rest in &argv[1..] {
                    new_argv_owned.push(String::from(rest));
                }
            }
            let refs: Vec<&str> = new_argv_owned.iter().map(|s| s.as_str()).collect();
            return self.execve_macho_inner(&interp, &refs, envp);
        }

        self.execve_macho_inner(exec_path, argv, envp)
    }

    fn execve_macho_inner(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let resolved_exec = self
            .vfs
            .resolve_path_with_symlinks(exec_path, true)
            .unwrap_or_else(|_| String::from(exec_path));
        let raw_exe_source = self.vfs.open_file_page_source(&resolved_exec)?;
        let exe_source = unwrap_fat_macho_source(Arc::clone(&raw_exe_source))?;
        let parsed_exe = parse_macho64_from_source(&exe_source)?;
        *self.code_sig.lock() = crate::codesign::MachOCodeSignature::verify_page0_and_extract(
            &raw_exe_source,
            self.vfs.mounted_hfsplus_root().is_some(),
        )?;
        self.vfs.phase24.thread_cred_ugid.clear_issetugid_on_exec(self.pid);
        if self.vfs.stat_path_ex(&resolved_exec, true).map_or(false, |st| (st.mode & 0o6000) != 0) {
            self.vfs.phase24.thread_cred_ugid.mark_issetugid_tainted(self.pid);
        }

        *self.comm.lock() = String::from(argv.first().copied().unwrap_or(exec_path));
        *self.exec_path.lock() = resolved_exec.clone();
        *self.cmdline_args.lock() = if argv.is_empty() {
            vec![String::from(exec_path)]
        } else {
            argv.iter().map(|&s| String::from(s)).collect()
        };

        if let Some(ref dyld_path) = parsed_exe.dylinker_path {
            if let Ok(dyld_source) = self.vfs.open_file_page_source(dyld_path) {
                if let Ok(parsed_dyld) = parse_macho64_from_source(&dyld_source) {
                    if parsed_dyld.filetype == MH_DYLINKER && parsed_dyld.chained_fixups.is_some() {
                        return self.execve_native_dyld4(
                            &resolved_exec,
                            &exe_source,
                            &parsed_exe,
                            dyld_path,
                            &dyld_source,
                            &parsed_dyld,
                            argv,
                            envp,
                        );
                    }
                }
            }
        }

        let _ = self.code_sig.lock().verify_all_source_pages(&raw_exe_source)?;
        self.task.set_single_user_null_bootstrap(false);
        let raw_exe_arc = self.vfs.read_file_bytes(&resolved_exec)?;
        let exe_bytes = unwrap_fat_macho_bytes(&raw_exe_arc)?;
        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let dyld_slide = self.slot * 0x0010_0000;
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0002_0000;
        self.user_stack_top.store(stack_top, Ordering::Release);

        let mut vm = self.task.vm.lock();
        let loaded_exe = map_macho64_into_vm(&exe_bytes, &parsed_exe, &mut vm, exe_slide)?;

        let mut dylib_blobs: Vec<(u64, Arc<Vec<u8>>, usize, usize)> =
            Vec::with_capacity(parsed_exe.loaded_dylibs.len());
        for (idx, dylib_path) in parsed_exe.loaded_dylibs.iter().enumerate() {
            let raw_dylib_arc = self.vfs.read_file_bytes(dylib_path)?;
            let dylib_bytes = Arc::new(unwrap_fat_macho_bytes(&raw_dylib_arc)?.to_vec());
            let parsed_dylib = parse_macho64(&dylib_bytes)?;
            let dylib_slide = DEFAULT_DYLIB_BASE_X86_64
                + self.slot * 0x0100_0000
                + (idx as u64) * 0x0020_0000;
            let mapped_dylib =
                map_macho64_into_vm(&dylib_bytes, &parsed_dylib, &mut vm, dylib_slide)?;
            let (trie_off, trie_end) = if let Some(r) = parsed_dylib.exports_trie {
                let s = r.dataoff as usize;
                let e = s
                    .checked_add(r.datasize as usize)
                    .ok_or(Errno::Enoexec)?;
                if e > dylib_bytes.len() {
                    return Err(Errno::Enoexec);
                }
                (s, e)
            } else {
                (0, 0)
            };
            dylib_blobs.push((mapped_dylib.mh_header_vaddr, dylib_bytes, trie_off, trie_end));
        }

        let dylib_refs: Vec<LoadedDylibExports<'_>> = dylib_blobs
            .iter()
            .map(|(hdr_va, bytes, s, e)| LoadedDylibExports {
                mh_header_vaddr: *hdr_va,
                exports_trie: &bytes[*s..*e],
            })
            .collect();

        let (chained_binds, chained_rebases) = apply_chained_fixups_in_vm(
            &exe_bytes,
            &parsed_exe,
            loaded_exe.mh_header_vaddr,
            loaded_exe.slide,
            &dylib_refs,
            &mut vm,
        )?;

        let (entry_rip, dyld_header_vaddr) = if let Some(ref dyld_path) = loaded_exe.dylinker_path {
            let raw_dyld = self.vfs.read_file_bytes(dyld_path)?;
            let dyld_slice = unwrap_fat_macho_bytes(&raw_dyld)?;
            let parsed_dyld = parse_macho64(dyld_slice)?;
            let loaded_dyld = map_macho64_into_vm(dyld_slice, &parsed_dyld, &mut vm, dyld_slide)?;
            let rip = loaded_dyld.direct_entry_rip.ok_or(Errno::Enoexec)?;
            (rip, Some(loaded_dyld.mh_header_vaddr))
        } else {
            let rip = loaded_exe.direct_entry_rip.ok_or(Errno::Enoexec)?;
            (rip, None)
        };

        let apple_entry = format!("executable_path={}", resolved_exec);
        let apple_slice = [apple_entry.as_str()];
        let initial_user_rsp = build_xnu_execve_stack_at(
            &mut vm,
            stack_top,
            loaded_exe.mh_header_vaddr,
            argv,
            envp,
            &apple_slice,
        )?;

        Ok(ExecLaunchState {
            mh_execute_header_vaddr: loaded_exe.mh_header_vaddr,
            entry_rip,
            initial_user_rsp,
            dyld_header_vaddr,
            loaded_dylib_count: dylib_blobs.len(),
            chained_binds,
            chained_rebases,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execve_native_dyld4(
        &self,
        resolved_exec: &str,
        exe_source: &Arc<dyn FilePageSource>,
        parsed_exe: &ParsedMachO64,
        dyld_path: &str,
        dyld_source: &Arc<dyn FilePageSource>,
        parsed_dyld: &ParsedMachO64,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        self.task.set_single_user_null_bootstrap(true);

        let exe_ino = self
            .vfs
            .stat_path_ex(resolved_exec, true)
            .map(|s| s.ino)
            .unwrap_or(1);
        let dyld_ino = self
            .vfs
            .stat_path_ex(dyld_path, true)
            .map(|s| s.ino)
            .unwrap_or(2);

        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let first_dyld_va = parsed_dyld
            .segments
            .iter()
            .find(|s| s.segname != "__PAGEZERO" && s.vmsize > 0)
            .map(|s| s.vmaddr)
            .unwrap_or(0);
        let dyld_slide = if first_dyld_va == 0 {
            NATIVE_DYLD_BASE_X86_64 + self.slot * 0x0040_0000
        } else {
            self.slot * 0x0040_0000
        };
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0090_0000;
        let stack_size = NATIVE_USER_STACK_SIZE_BYTES as u64;
        let stack_base = stack_top - stack_size;
        self.user_stack_top.store(stack_top, Ordering::Release);

        let mut rnd = [0u8; 32];
        self.vfs.fill_random_bytes(&mut rnd);
        let raw_guard = u64::from_le_bytes(rnd[0..8].try_into().unwrap())
            & 0x00FF_FFFF_FFFF_FF00
            | 0x0052_584E_5500_0100;
        let ent0 = u64::from_le_bytes(rnd[8..16].try_into().unwrap()) | 1;
        let ent1 = u64::from_le_bytes(rnd[16..24].try_into().unwrap()) | 3;
        let munge = u64::from_le_bytes(rnd[24..32].try_into().unwrap()) | 0x5258_4E55_0000_0001;

        let apple_owned = [
            format!("executable_path={}", resolved_exec),
            format!("executable_file=0x0000000000000001,0x{:016x}", exe_ino),
            format!("dyld_file=0x0000000000000001,0x{:016x}", dyld_ino),
            format!(
                "main_stack=0x{:x},0x{:x},0x{:x},0x{:x}",
                stack_top, stack_size, stack_base, stack_size
            ),
            format!("stack_guard=0x{:016x}", raw_guard),
            format!("malloc_entropy=0x{:016x},0x{:016x}", ent0, ent1),
            format!("ptr_munge=0x{:016x}", munge),
            format!("th_port=0x{:x}", self.thread_self_port.raw()),
        ];
        let apple_refs: Vec<&str> = apple_owned.iter().map(|s| s.as_str()).collect();

        let eff_argv_owned;
        let argv_slice: &[&str] = if argv.is_empty() {
            eff_argv_owned = [resolved_exec];
            &eff_argv_owned
        } else {
            argv
        };

        let verified_exe_src = crate::codesign::MachOCodeSignature::wrap_verified_source(
            Arc::clone(exe_source),
            &self.code_sig.lock(),
        );
        let verified_dyld_src = if let Some(ref dyld_cs) =
            crate::codesign::MachOCodeSignature::extract_from_source(dyld_source, true)
        {
            crate::codesign::MachOCodeSignature::wrap_verified_source(
                Arc::clone(dyld_source),
                dyld_cs,
            )
        } else {
            Arc::clone(dyld_source)
        };
        let mut vm = self.task.vm.lock();
        let loaded_exe =
            map_macho64_lazy_from_source(&verified_exe_src, parsed_exe, &mut vm, exe_slide)?;
        let loaded_dyld =
            map_macho64_lazy_from_source(&verified_dyld_src, parsed_dyld, &mut vm, dyld_slide)?;
        let entry_rip = loaded_dyld.direct_entry_rip.ok_or(Errno::Enoexec)?;

        let initial_user_rsp = build_xnu_lazy_execve_stack_at(
            &mut vm,
            stack_top,
            NATIVE_USER_STACK_SIZE_BYTES,
            loaded_exe.mh_header_vaddr,
            argv_slice,
            envp,
            &apple_refs,
        )?;

        Ok(ExecLaunchState {
            mh_execute_header_vaddr: loaded_exe.mh_header_vaddr,
            entry_rip,
            initial_user_rsp,
            dyld_header_vaddr: Some(loaded_dyld.mh_header_vaddr),
            loaded_dylib_count: 0,
            chained_binds: 0,
            chained_rebases: 0,
        })
    }
}

fn parse_shebang_line(buf: &[u8]) -> BsdResult<(String, Option<String>)> {
    let line_end = buf
        .iter()
        .position(|&b| b == b'\n' || b == b'\r' || b == 0)
        .unwrap_or(buf.len());
    let line = core::str::from_utf8(&buf[2..line_end])
        .map_err(|_| Errno::Enoexec)?
        .trim();
    if line.is_empty() || !line.starts_with('/') {
        return Err(Errno::Enoexec);
    }
    let mut parts = line.splitn(2, |c: char| c == ' ' || c == '\t');
    let interp = String::from(parts.next().ok_or(Errno::Enoexec)?);
    let opt_arg = parts
        .next()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(String::from);
    Ok((interp, opt_arg))
}

/// Maps an `8 MiB` lazy demand-zero user stack VMA `[stack_top - stack_size .. stack_top)`
/// and populates ONLY the top `32 KiB` frame holding `[mh_execute_header_va, argc, argv..., 0, envp..., 0, apple..., 0]`!
fn compute_execve_arg_window_bytes(argv: &[&str], envp: &[&str], apple: &[&str], min_bytes: usize) -> usize {
    let str_bytes: usize = argv
        .iter()
        .chain(envp.iter())
        .chain(apple.iter())
        .map(|s| s.len() + 1)
        .sum();
    let ptr_bytes = (argv.len() + envp.len() + apple.len() + 8) * 8;
    let raw_need = str_bytes.saturating_add(ptr_bytes).saturating_add(16 * 1024);
    ((raw_need.max(min_bytes) + 0xFFF) & !0xFFF).min(512 * 1024)
}

pub fn build_xnu_lazy_execve_stack_at(
    vm: &mut TaskVmSpace,
    stack_top: u64,
    stack_size: usize,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    let top_window: usize = compute_execve_arg_window_bytes(argv, envp, apple, 32 * 1024);
    if stack_size < top_window {
        return Err(Errno::Einval);
    }
    let stack_base = stack_top - (stack_size as u64);
    vm.map_mmap_anonymous_lazy(stack_base, true, stack_size, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    let window_base_va = stack_top - (top_window as u64);
    let mut top_buf = vec![0u8; top_window];
    let mut str_cursor = top_window - 256;

    let mut push_cstr = |s: &str| -> BsdResult<u64> {
        let needed = s.len() + 1;
        if str_cursor < PAGE_SIZE + needed {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        top_buf[str_cursor..str_cursor + s.len()].copy_from_slice(s.as_bytes());
        top_buf[str_cursor + s.len()] = 0;
        Ok(window_base_va + (str_cursor as u64))
    };

    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &a in apple.iter().rev() {
        apple_ptrs.push(push_cstr(a)?);
    }
    apple_ptrs.reverse();

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for &e in envp.iter().rev() {
        env_ptrs.push(push_cstr(e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for &a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(a)?);
    }
    arg_ptrs.reverse();

    let mut words =
        Vec::with_capacity(2 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + apple_ptrs.len() + 1);
    words.push(mh_execute_header_va);
    words.push(argv.len() as u64);
    words.extend_from_slice(&arg_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    words.extend_from_slice(&apple_ptrs);
    words.push(0);

    let frame_bytes = words.len() * 8;
    let raw_sp_off = (str_cursor.checked_sub(frame_bytes).ok_or(Errno::Enomem)?) & !0xFusize;
    if raw_sp_off < 64 {
        return Err(Errno::Enomem);
    }
    for (i, &w) in words.iter().enumerate() {
        let off = raw_sp_off + i * 8;
        top_buf[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }

    let write_va = window_base_va + (raw_sp_off as u64);
    vm.write_user_bytes(write_va, &top_buf[raw_sp_off..])
        .map_err(Errno::from_kern_return)?;

    Ok(write_va)
}

pub fn build_xnu_execve_stack(
    vm: &mut TaskVmSpace,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    build_xnu_execve_stack_at(
        vm,
        USER_STACK_TOP_X86_64,
        mh_execute_header_va,
        argv,
        envp,
        apple,
    )
}

pub fn build_xnu_execve_stack_at(
    vm: &mut TaskVmSpace,
    stack_top: u64,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    let eff_stack_bytes = compute_execve_arg_window_bytes(argv, envp, apple, USER_STACK_SIZE_BYTES);
    let stack_base = stack_top - (eff_stack_bytes as u64);
    let mut stack_buf = vec![0u8; eff_stack_bytes];
    let mut str_cursor = eff_stack_bytes - PAGE_SIZE / 2;

    let mut push_cstr = |s: &str| -> BsdResult<u64> {
        let needed = s.len() + 1;
        if str_cursor < PAGE_SIZE * 2 + needed {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        stack_buf[str_cursor..str_cursor + s.len()].copy_from_slice(s.as_bytes());
        stack_buf[str_cursor + s.len()] = 0;
        Ok(stack_base + (str_cursor as u64))
    };

    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &a in apple.iter().rev() {
        apple_ptrs.push(push_cstr(a)?);
    }
    apple_ptrs.reverse();

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for &e in envp.iter().rev() {
        env_ptrs.push(push_cstr(e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for &a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(a)?);
    }
    arg_ptrs.reverse();

    let mut words =
        Vec::with_capacity(2 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + apple_ptrs.len() + 1);
    words.push(mh_execute_header_va);
    words.push(argv.len() as u64);
    words.extend_from_slice(&arg_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    words.extend_from_slice(&apple_ptrs);
    words.push(0);

    let frame_bytes = words.len() * 8;
    let raw_sp_off = (str_cursor - frame_bytes) & !0xFusize;
    if raw_sp_off < PAGE_SIZE {
        return Err(Errno::Enomem);
    }
    for (i, &w) in words.iter().enumerate() {
        let off = raw_sp_off + i * 8;
        stack_buf[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }

    vm.map_fixed_range(stack_base, USER_STACK_SIZE_BYTES, &stack_buf, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    Ok(stack_base + (raw_sp_off as u64))
}
