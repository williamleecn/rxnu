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
fn resolve_effective_daemon_signal(comm: &str, signo: u32, shutting_down: bool) -> Option<u32> {
    if signo == 0 {
        return None;
    }
    // Once PID 1 `/sbin/launchd` enters shutdown/reboot quiesce (`Fast logout`),
    // deliver all termination signals cleanly so core GUI daemons exit promptly
    // instead of stalling `launchd` for ~18s and triggering `spindump`.
    if shutting_down {
        return Some(signo);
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
        match callnum {
            2 => {
                let g = self.proc_signals.read();
                if matches!(flavor, 24 | 25) && self.exited_children.read().contains_key(&(pid as u32)) {
                    return Err(Errno::Enoent);
                }
                let Some(m) = g.get(&(pid as u32)).filter(|m| m.sigs.strong_count() > 0) else {
                    drop(g);
                    if self.exited_children.read().contains_key(&(pid as u32))
                        && matches!(flavor, 24 | 25)
                    {
                        return Err(Errno::Enoent);
                    }
                    return Err(Errno::Esrch);
                };
                let meta_snap = m.clone_snapshot();
                drop(g);
                if let Some(ext_res) =
                    self.query_proc_pidinfo_extended(pid as u32, &meta_snap, flavor, arg, buffersize)
                {
                    return ext_res;
                }
                let n = buffersize.min(256);
                Ok((vec![0u8; n], n as i64))
            }
            3 => {
                let g = self.proc_signals.read();
                let meta_snap = g
                    .get(&(pid as u32))
                    .filter(|m| m.sigs.strong_count() > 0)
                    .ok_or(Errno::Esrch)?
                    .clone_snapshot();
                drop(g);
                self.query_proc_pidfdinfo(&meta_snap, arg as i32, flavor, buffersize)
            }
            4 => {
                let ring = self.oslog.snapshot_ring_text();
                if buffersize == 0 {
                    return Ok((Vec::new(), ring.len() as i64));
                }
                let take = ring.len().min(buffersize);
                Ok((ring[..take].to_vec(), take as i64))
            }
            8 | 11 | 13 | 14 => Ok((Vec::new(), 0)),
            12 => Ok((Vec::new(), 1)),
            10 => {
                let want = match flavor {
                    1 => 16usize,
                    2 => 4usize,
                    3 => 24usize,
                    _ => return Err(Errno::Einval),
                };
                if buffersize == 0 {
                    return Ok((Vec::new(), want as i64));
                }
                let mut out = vec![0u8; want];
                if flavor == 3 {
                    out[16..20].copy_from_slice(&(pid.max(1) as i32).to_le_bytes());
                }
                let take = want.min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            9 => self
                .rlimit_ledger
                .encode_proc_pid_rusage(self, pid as u32, flavor, buffersize),
            _ => Err(Errno::Einval),
        }
    }

    pub fn format_df_table(&self) -> Vec<u8> {
        let g = self.files.read();
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in g.values() {
            match entry {
                VfsEntry::RegularFile { buf, .. } => {
                    file_count += 1;
                    total_bytes += buf.read().len() as u64;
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
            let g = self.proc_signals.read();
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
        let comm_s = comm_arc.read().clone();
        let shutting_down = self.os_reason.is_system_shutdown_initiated();
        let Some(eff_sig) = resolve_effective_daemon_signal(&comm_s, signo, shutting_down) else {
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
        if self.proc_kqueues.has_watchers() {
            let (watchers, need_prune): (Vec<Arc<KqueueInstance>>, bool) = {
                let wk = self.proc_kqueues.read();
                let dead = wk.iter().any(|(_, w)| w.strong_count() == 0);
                let list = wk
                    .iter()
                    .filter(|(owner, _)| *owner == 0 || *owner == target_pid)
                    .filter_map(|(_, w)| w.upgrade())
                    .collect();
                (list, dead)
            };
            if need_prune {
                self.proc_kqueues.write().retain(|(_, w)| w.strong_count() > 0);
            }
            for kq in watchers {
                kq.notify_signal(eff_sig);
            }
        }
        Ok(())
    }

    pub fn set_pid_pgid(&self, target_pid: u32, new_pgid: u32) -> BsdResult<()> {
        let g = self.proc_signals.read();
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
        let g = self.proc_signals.read();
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
        let g = self.proc_signals.read();
        g.iter().any(|(&pid, m)| {
            pid > 1 && m.sigs.strong_count() > 0 && m.pgid.load(Ordering::Acquire) == pgid
        })
    }

    pub fn get_pid_sid(&self, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.read();
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        Ok(m.sid.load(Ordering::Acquire))
    }

    pub fn get_pid_code_sig(
        &self,
        target_pid: u32,
    ) -> Option<Arc<crate::proc::ProcRwField<crate::codesign::MachOCodeSignature>>> {
        let g = self.proc_signals.read();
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
            Arc<crate::proc::ProcRwField<String>>,
        )> = {
            let g = self.proc_signals.read();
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
            let shutting_down = self.os_reason.is_system_shutdown_initiated();
            for (tpid, sigs, task_opt, comm_arc) in &targets {
                let comm_s = comm_arc.read().clone();
                let Some(eff_sig) = resolve_effective_daemon_signal(&comm_s, signo, shutting_down) else {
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
            if !delivered.is_empty() && self.proc_kqueues.has_watchers() {
                let (watchers, need_prune): (Vec<(u32, Arc<KqueueInstance>)>, bool) = {
                    let wk = self.proc_kqueues.read();
                    let dead = wk.iter().any(|(_, w)| w.strong_count() == 0);
                    let list = wk
                        .iter()
                        .filter_map(|(owner, w)| w.upgrade().map(|kq| (*owner, kq)))
                        .collect();
                    (list, dead)
                };
                if need_prune {
                    self.proc_kqueues.write().retain(|(_, w)| w.strong_count() > 0);
                }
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
}

#[path = "proc_meta_exit_p65.rs"]
mod proc_meta_exit_p65;
