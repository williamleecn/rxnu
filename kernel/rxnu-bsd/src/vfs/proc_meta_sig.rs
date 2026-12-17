#![forbid(unsafe_code)]

//! Process `proc_info` Queries, POSIX Signal Delivery, Process Group Queries, and Child Exit / Reaping Helpers for `RamFs`.

use super::*;

#[inline]
pub(crate) fn is_protected_gui_daemon_comm(comm: &str) -> bool {
    let base = comm.rsplit('/').next().unwrap_or(comm);
    matches!(
        base,
        "configd"
            | "WindowServer"
            | "Recovery Springboard"
            | "recoveryosd"
            | "RecoveryOS Agent"
            | "sysmond"
            | "storagekitd"
            | "opendirectoryd"
            | "diskarbitrationd"
    )
}

#[inline]
fn resolve_effective_daemon_signal(comm: &str, signo: u32) -> Option<u32> {
    if signo == 0 {
        return None;
    }
    if crate::rootfs_overlay::is_gui_overlay_active() {
        if is_protected_gui_daemon_comm(comm)
            && matches!(
                signo,
                crate::signal::SIGTERM
                    | crate::signal::SIGINT
                    | crate::signal::SIGHUP
                    | crate::signal::SIGKILL
            )
        {
            return None;
        }
        return Some(signo);
    }
    if comm.rsplit('/').next().unwrap_or(comm) == "configd"
        && matches!(signo, crate::signal::SIGTERM | crate::signal::SIGINT)
    {
        return Some(crate::signal::SIGKILL);
    }
    Some(signo)
}

impl RamFs {
    pub fn query_proc_info(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        self.query_proc_info_with_arg(callnum, pid, flavor, 0, buffersize)
    }

    pub fn query_proc_info_with_arg(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        arg: u64,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        if let Some(res) =
            crate::macos_cli_top_ps::try_query_top_ps_proc_info(self, callnum, pid, flavor, buffersize)
        {
            return res;
        }
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        match callnum {
            2 => {
                if matches!(flavor, 24 | 25) && self.exited_children.lock().contains_key(&(pid as u32)) {
                    return Err(Errno::Enoent);
                }
                let Some(m) = g.get(&(pid as u32)) else {
                    drop(g);
                    if self.exited_children.lock().contains_key(&(pid as u32))
                        && matches!(flavor, 24 | 25)
                    {
                        return Err(Errno::Enoent);
                    }
                    return Err(Errno::Esrch);
                };
                if let Some(ext_res) =
                    self.query_proc_pidinfo_extended(pid as u32, m, flavor, arg, buffersize)
                {
                    return ext_res;
                }
                let n = buffersize.min(256);
                Ok((vec![0u8; n], n as i64))
            }
            3 => {
                let m = g.get(&(pid as u32)).ok_or(Errno::Esrch)?;
                let res = self.query_proc_pidfdinfo(m, arg as i32, flavor, buffersize);
                drop(g);
                res
            }
            4 => {
                drop(g);
                let ring = self.oslog.snapshot_ring_text();
                if buffersize == 0 {
                    return Ok((Vec::new(), ring.len() as i64));
                }
                let take = ring.len().min(buffersize);
                Ok((ring[..take].to_vec(), take as i64))
            }
            8 => Ok((Vec::new(), 0)),
            9 => {
                drop(g);
                self.rlimit_ledger
                    .encode_proc_pid_rusage(self, pid as u32, flavor, buffersize)
            }
            _ => Ok((Vec::new(), 0)),
        }
    }

    pub fn format_df_table(&self) -> Vec<u8> {
        let g = self.files.lock();
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in g.values() {
            match entry {
                VfsEntry::RegularFile { buf, .. } => {
                    file_count += 1;
                    total_bytes += buf.lock().len() as u64;
                }
                VfsEntry::StreamingApfsFile { source, .. } => {
                    file_count += 1;
                    total_bytes += source.file_len();
                }
                _ => {}
            }
        }
        format!(
            "Filesystem\tFiles\tBytes\tMounted on\nRamFs+APFS\t{}\t{}\t/\n",
            file_count, total_bytes
        )
        .into_bytes()
    }

    pub fn signal_pid(&self, target_pid: u32, signo: u32) -> BsdResult<()> {
        let (sigs, task_opt, uid_val, comm_arc) = {
            let g = self.proc_signals.lock();
            let Some(m) = g.get(&target_pid) else {
                return Err(Errno::Esrch);
            };
            (
                m.sigs.upgrade().ok_or(Errno::Esrch)?,
                m.task.upgrade(),
                m.uid.load(Ordering::Acquire),
                Arc::clone(&m.comm),
            )
        };
        let comm_s = comm_arc.lock().clone();
        let Some(eff_sig) = resolve_effective_daemon_signal(&comm_s, signo) else {
            return Ok(());
        };
        if let Some(ref t) = task_opt {
            self.mach_exc
                .maybe_deliver_signal_exception(t, target_pid, uid_val, eff_sig);
            if eff_sig == crate::signal::SIGCONT || eff_sig == crate::signal::SIGKILL {
                t.set_suspended(false);
            }
        }
        sigs.lock().post_signal(eff_sig)?;
        let watchers: Vec<Arc<KqueueInstance>> = {
            let mut wk = self.proc_kqueues.lock();
            wk.retain(|(_, w)| w.strong_count() > 0);
            wk.iter()
                .filter(|(owner, _)| *owner == 0 || *owner == target_pid)
                .filter_map(|(_, w)| w.upgrade())
                .collect()
        };
        for kq in watchers {
            kq.notify_signal(eff_sig);
        }
        Ok(())
    }

    pub fn set_pid_pgid(&self, target_pid: u32, new_pgid: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some(m) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        m.pgid.store(new_pgid, Ordering::Release);
        Ok(())
    }

    pub fn get_pid_pgid(&self, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        Ok(m.pgid.load(Ordering::Acquire))
    }

    pub fn is_pgid_alive(&self, pgid: u32) -> bool {
        if pgid <= 1 {
            return false;
        }
        let g = self.proc_signals.lock();
        g.iter().any(|(&pid, m)| {
            pid > 1 && m.sigs.strong_count() > 0 && m.pgid.load(Ordering::Acquire) == pgid
        })
    }

    pub fn get_pid_sid(&self, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        Ok(m.sid.load(Ordering::Acquire))
    }

    pub fn get_pid_code_sig(
        &self,
        target_pid: u32,
    ) -> Option<Arc<IrqSpinLock<crate::codesign::MachOCodeSignature>>> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid)?;
        if m.sigs.strong_count() == 0 {
            return None;
        }
        Some(Arc::clone(&m.code_sig))
    }

    pub fn signal_process_group(&self, target_pgid: u32, signo: u32) -> BsdResult<usize> {
        let targets: Vec<(
            u32,
            Arc<IrqSpinLock<SignalTable>>,
            Option<Arc<rxnu_mach::vm::MachTaskContext>>,
            Arc<IrqSpinLock<String>>,
        )> = {
            let g = self.proc_signals.lock();
            g.iter()
                .filter(|(&pid, m)| pid != 1 && m.pgid.load(Ordering::Acquire) == target_pgid)
                .filter_map(|(&pid, m)| {
                    m.sigs
                        .upgrade()
                        .map(|s| (pid, s, m.task.upgrade(), Arc::clone(&m.comm)))
                })
                .collect()
        };
        if targets.is_empty() {
            return if target_pgid == 1 { Ok(0) } else { Err(Errno::Esrch) };
        }
        if signo != 0 {
            let mut delivered: Vec<(u32, u32)> = Vec::with_capacity(targets.len());
            for (tpid, sigs, task_opt, comm_arc) in &targets {
                let comm_s = comm_arc.lock().clone();
                let Some(eff_sig) = resolve_effective_daemon_signal(&comm_s, signo) else {
                    continue;
                };
                if eff_sig == crate::signal::SIGCONT || eff_sig == crate::signal::SIGKILL {
                    if let Some(t) = task_opt {
                        t.set_suspended(false);
                    }
                }
                sigs.lock().post_signal(eff_sig)?;
                delivered.push((*tpid, eff_sig));
            }
            if !delivered.is_empty() {
                let mut wk = self.proc_kqueues.lock();
                wk.retain(|(_, w)| w.strong_count() > 0);
                let watchers: Vec<(u32, Arc<KqueueInstance>)> = wk
                    .iter()
                    .filter_map(|(owner, w)| w.upgrade().map(|kq| (*owner, kq)))
                    .collect();
                drop(wk);
                for (owner, kq) in watchers {
                    if owner == 0 {
                        let mut last_sig = 0u32;
                        for &(_, eff_sig) in &delivered {
                            if eff_sig != last_sig {
                                kq.notify_signal(eff_sig);
                                last_sig = eff_sig;
                            }
                        }
                    } else if let Some(&(_, eff_sig)) =
                        delivered.iter().find(|&&(tpid, _)| tpid == owner)
                    {
                        kq.notify_signal(eff_sig);
                    }
                }
            }
        }
        Ok(targets.len())
    }

    pub fn record_child_exit_for_proc(
        &self,
        pid: u32,
        fallback_ppid: u32,
        fallback_pgid: u32,
        fallback_uid: u32,
        wstatus: i32,
    ) {
        let (ppid, pgid, uid, dirty_st, gid, comm_s) = {
            let mut g = self.proc_signals.lock();
            let resolved = if let Some(m) = g.get(&pid) {
                (
                    m.ppid.load(Ordering::Acquire),
                    m.pgid.load(Ordering::Acquire),
                    m.uid.load(Ordering::Acquire),
                    m.dirty_state.load(Ordering::Acquire),
                    m.gid.load(Ordering::Acquire),
                    m.comm.lock().clone(),
                )
            } else {
                (fallback_ppid, fallback_pgid, fallback_uid, 0, 0, String::new())
            };
            if pid != 1 {
                for (&other_pid, meta) in g.iter_mut() {
                    if other_pid != pid && meta.ppid.load(Ordering::Acquire) == pid {
                        meta.ppid.store(1, Ordering::Release);
                    }
                }
            }
            g.remove(&pid);
            resolved
        };

        {
            let mut ex = self.exited_children.lock();
            if pid != 1 {
                for rec in ex.values_mut() {
                    if rec.ppid == pid {
                        rec.ppid = 1;
                    }
                }
            }
            ex.insert(
                pid,
                ExitedChildInfo {
                    pid,
                    ppid,
                    pgid,
                    uid,
                    wstatus,
                },
            );
        }

        self.exited_dirty.lock().insert(pid, (dirty_st, gid, comm_s));
        if ppid != 0 && ppid != pid {
            let _ = self.signal_pid(ppid, SIGCHLD);
        }
        self.mach_exc.cleanup_on_exit(pid);
        self.sysv_shm.cleanup_on_exec_or_exit(pid);
        self.phase21.on_process_exit(pid);
        self.phase22.on_process_exit(self, pid, uid, wstatus);
        self.phase23.on_process_exit(pid);
        self.phase24.on_process_exit(pid);
        self.phase25.on_process_exit(pid);
        self.phase26.on_process_exit(pid);
        self.phase27.on_process_exit(pid);
        self.phase28.on_process_exit(pid);
        self.phase29.on_process_exit(pid);
        self.phase30.on_process_exit(pid);
        self.phase31.on_process_exit(pid);
        self.phase32.on_process_exit(pid);
        self.phase33.on_process_exit(pid);
        self.phase34.on_process_exit(pid);
        self.phase35.on_process_exit(pid);
        self.phase36.on_process_exit(pid);
        self.phase37.on_process_exit(pid);
        self.phase38.on_process_exit(pid);
        self.phase39.on_process_exit(pid);
        self.phase40.on_process_exit(pid);
        self.phase41.on_process_exit(pid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_process_exit(pid);
        crate::macos_cli_clang_git::drop_shared_file_mmaps_for_pid(pid);
        self.broadcast_proc_kevent(pid, NOTE_EXIT, wstatus as i64);
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.record_child_exit_for_proc(pid, 1, pid, 0, exit_code);
    }

    #[inline]
    pub(super) fn child_matches_wait_selector(
        rec_pid: u32,
        rec_ppid: u32,
        rec_pgid: u32,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
    ) -> bool {
        if caller_pid != 0 && rec_ppid != caller_pid {
            return false;
        }
        if req_pid > 0 {
            rec_pid == (req_pid as u32)
        } else if req_pid == -1 {
            true
        } else if req_pid == 0 {
            rec_pgid == caller_pgid
        } else {
            rec_pgid == ((-req_pid) as u32)
        }
    }

    pub fn reap_child_or_traced_stop(
        &self,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
        options: i32,
        peek_only: bool,
    ) -> Option<ExitedChildInfo> {
        if let Some(stopped) =
            self.mach_exc
                .take_traced_stop_for_wait(self, caller_pid, req_pid, options, peek_only)
        {
            return Some(stopped);
        }
        self.reap_child_for_parent(caller_pid, caller_pgid, req_pid, peek_only)
    }
}
