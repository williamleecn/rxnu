#![forbid(unsafe_code)]

//! Phase LXIV (`v63.0.0` GA) Modularity Split — `BsdProcess::fork_cow_child` & Per-Thread TLS/CPU Metadata.

use super::*;

impl BsdProcess {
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
        let mut cloned_fds = self.fds.read().clone_for_fork();
        cloned_fds.set_owner_pid(child_pid);
        self.vfs.posix_sem.clone_handles_for_fork(self.pid, child_pid);
        self.vfs.coalition_persona.inherit_on_fork(self.pid, child_pid);
        self.vfs
            .phase24
            .thread_cred_ugid
            .inherit_issetugid_on_fork(self.pid, child_pid);
        self.vfs
            .bsm_audit
            .inherit_on_fork_to_task(self.pid, child_pid, &child_task);
        let cloned_cwd = self.cwd.read().clone();
        let cloned_sr = self.shared_region.read().clone();
        let gs_cur = rxnu_hal::arch::current_syscall_user_gs_base();
        let caller_tid = if gs_cur != 0 {
            self.threads
                .read()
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
        let cloned_pth = *self.pthread_reg.read();
        let cloned_ustack = self.user_stack_top.load(Ordering::Acquire);
        let mut cloned_sig_tbl = self.signals.lock().clone();
        cloned_sig_tbl.reset_for_fork(caller_tid);
        let cloned_sig_pending_mirror = cloned_sig_tbl.pending_mirror();
        let cloned_sigs = Arc::new(IrqSpinLock::new(cloned_sig_tbl));
        let child_euid = Arc::new(AtomicU32::new(cur_uid));
        let child_gid = Arc::new(AtomicU32::new(cur_gid));
        let child_egid = Arc::new(AtomicU32::new(cur_egid));
        let child_pgid = Arc::new(AtomicU32::new(self.pgid.load(Ordering::Acquire)));
        let child_comm = Arc::new(ProcRwField::new(self.comm.read().clone()));
        let child_exec = Arc::new(ProcRwField::new(self.exec_path.read().clone()));
        let child_argv = Arc::new(ProcRwField::new(self.cmdline_args.read().clone()));
        let child_sid = Arc::new(AtomicU32::new(self.sid.load(Ordering::Acquire)));
        let child_cs = Arc::new(ProcRwField::new(self.code_sig.read().clone()));
        let cloned_ctty = self.ctty_dev.read().clone();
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
        let child_fds = Arc::new(ProcRwField::new(cloned_fds));
        let child_cwd = Arc::new(ProcRwField::new(cloned_cwd));
        self.vfs
            .set_registered_fds_and_cwd(child_pid, &child_fds, &child_cwd);
        let wkq = KqueueInstance::new();
        self.vfs.register_kqueue_watcher_for_pid(child_pid, &wkq);
        self.vfs.bind_proc_egid_and_workq(child_pid, &child_egid, &wkq);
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
            egid: child_egid,
            sgid: AtomicU32::new(cur_sgid),
            slot: self.slot,
            task: child_task,
            vfs: Arc::clone(&self.vfs),
            fds: child_fds,
            cwd: child_cwd,
            comm: child_comm,
            exec_path: child_exec,
            cmdline_args: child_argv,
            shared_region: ProcRwField::new(cloned_sr),
            pgid: child_pgid,
            sid: child_sid,
            is_session_leader: AtomicBool::new(false),
            ctty_dev: ProcRwField::new(cloned_ctty),
            code_sig: child_cs,
            cthread_tls_base: AtomicTlsBase::new(cloned_tls),
            pthread_reg: ProcPthreadReg::new(cloned_pth),
            wqthread_rip_cached: AtomicU64::new(cloned_pth.wqthread),
            cr3_phys_cached: AtomicU64::new(0),
            nonmain_sigmask_epoch: AtomicU64::new(0),
            user_stack_top: AtomicU64::new(cloned_ustack),
            signals: cloned_sigs,
            sig_pending_mirror: cloned_sig_pending_mirror,
            next_tid: AtomicU64::new(((child_pid as u64) << 16) | 2),
            host_self_port: hp,
            task_self_port: tp,
            thread_self_port: thp,
            workq_kqueue: ProcRwField::new(wkq),
            workloop_kqueues: WorkloopKqueueTable::new(),
            cached_clutch_role: AtomicU8::new(self.cached_clutch_role.load(Ordering::Acquire)),
            wq_clean_pid_gen: AtomicU64::new(0),
            wq_clean_anon_gen: AtomicU64::new(0),
            wq_clean_fd_gen: AtomicU64::new(u64::MAX),
            wq_clean_timer_dl_ns: AtomicU64::new(u64::MAX),
            workq_fast_active: AtomicBool::new(false),
            workq_fast: IrqSpinLock::new(ProcFastWorkq::default()),
            threads: ProcRwField::new(vec![BsdThreadMeta {
                tid: ((child_pid as u64) << 16) | 1,
                is_main: true,
                user_gs_base: cloned_tls,
                last_cpu_slot: 0,
                active: true,
            }]),
            psynch: PsynchTable::new(),
            umask: AtomicU16::new(self.current_umask()),
            sandbox_active: AtomicBool::new(false),
            sandbox: ProcRwField::new(crate::sandbox::SandboxProcessState::default()),
            exit_phase: AtomicU8::new(0),
        });
        crate::sandbox::inherit_sandbox_to_child(self, &child);
        Ok(child)
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        let cached = self.cr3_phys_cached.load(Ordering::Acquire);
        if cached != 0 {
            cached
        } else {
            let v = self.task.vm.lock().cr3_phys();
            if v != 0 {
                self.cr3_phys_cached.store(v, Ordering::Release);
            }
            v
        }
    }

    #[inline]
    pub fn wqthread_rip_fast(&self) -> u64 {
        let cached = self.wqthread_rip_cached.load(Ordering::Acquire);
        if cached != 0 {
            cached
        } else {
            let v = self.pthread_reg.wqthread_lockfree();
            if v != 0 {
                self.wqthread_rip_cached.store(v, Ordering::Release);
            }
            v
        }
    }

    pub fn register_thread(&self, tid: u64, user_gs_base: u64) {
        let main_tid = self.main_tid();
        {
            let mut g = self.threads.write();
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
        let found_gs = self
            .threads
            .read()
            .iter()
            .find(|t| t.tid == tid && t.user_gs_base != 0)
            .map(|t| t.user_gs_base);
        if let Some(gs) = found_gs {
            return Some(gs);
        }
        let main_tls = self.cthread_tls_base.get();
        if tid == self.main_tid() && main_tls != 0 {
            Some(main_tls)
        } else {
            None
        }
    }

    pub fn record_thread_cpu(&self, tid: u64, cpu_slot: usize) {
        let mut g = self.threads.write();
        if let Some(t) = g.iter_mut().find(|t| t.tid == tid) {
            t.last_cpu_slot = cpu_slot;
        }
    }

    pub fn terminate_thread(&self, tid: u64) {
        let mut g = self.threads.write();
        if let Some(t) = g.iter_mut().find(|t| t.tid == tid) {
            t.active = false;
        }
    }

    pub fn active_thread_count(&self) -> usize {
        self.threads.read().iter().filter(|t| t.active).count()
    }

    pub fn main_tid(&self) -> u64 {
        ((self.pid as u64) << 16) | 1
    }

    pub fn alloc_tid(&self) -> u64 {
        self.next_tid.fetch_add(1, Ordering::Relaxed)
    }
}
