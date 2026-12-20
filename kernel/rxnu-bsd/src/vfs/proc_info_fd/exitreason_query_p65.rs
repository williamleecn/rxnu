#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — exit reason syscall & query handler.

use super::*;

impl RamFs {
    pub(crate) fn handle_sys_proc_exitreason(
        &self, proc: &BsdProcess, pid: i32, flavor: i32, buf_va: u64, raw_bufsize: usize,
    ) -> BsdResult<i64> {
        if pid <= 0 { return Err(Errno::Esrch); }
        let target_pid = pid as u32;
        let is_live = self.proc_signals.lock().get(&target_pid).is_some_and(|m| m.sigs.strong_count() > 0);
        let is_zombie = !is_live && self.exited_children.lock().contains_key(&target_pid);
        if !is_live && !is_zombie { return Err(Errno::Esrch); }
        let want_sz = if flavor == PROC_PIDEXITREASONINFO {
            SIZEOF_PROC_EXITREASONINFO
        } else {
            SIZEOF_PROC_EXITREASONBASICINFO
        };
        if buf_va == 0 { return Ok(want_sz as i64); }
        let er = self.resolve_exit_reason_for_pid(target_pid).ok_or(Errno::Enoent)?;
        let eff_bufsize = raw_bufsize.min(131_072);
        if eff_bufsize == 0 { return Ok(0); }
        let mut saved_kcd_va = 0u64;
        if flavor == PROC_PIDEXITREASONINFO && eff_bufsize >= SIZEOF_PROC_EXITREASONINFO_WITH_KCDBUF {
            let kcd_res = proc.task.vm.lock().read_user_bytes(buf_va + 24, 8);
            if let Ok(kcd_ptr_bytes) = kcd_res {
                saved_kcd_va = u64::from_le_bytes(kcd_ptr_bytes.try_into().unwrap());
                if saved_kcd_va != 0 && !er.reason_text.is_empty() && er.reason_buf_size > 0 {
                    let mut kbuf = vec![0u8; (er.reason_buf_size as usize).min(1024)];
                    let tb = er.reason_text.as_bytes();
                    let n = tb.len().min(kbuf.len().saturating_sub(1));
                    kbuf[..n].copy_from_slice(&tb[..n]);
                    let _ = proc.task.vm.lock().write_user_bytes(saved_kcd_va, &kbuf);
                }
            }
        }
        let (bytes, ret) = Self::encode_exitreason_bytes(flavor, &er, eff_bufsize, saved_kcd_va);
        if !bytes.is_empty() {
            proc.task.vm.lock().write_user_bytes(buf_va, &bytes).map_err(Errno::from_kern_return)?;
        }
        Ok(ret)
    }

    pub(crate) fn query_proc_thread_or_exitreason_info(
        &self, pid: u32, meta: &RegisteredProcMeta, flavor: i32, arg: u64, buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        match flavor {
            PROC_PIDLISTTHREADS | PROC_PIDLISTTHREADIDS => {
                let tids = meta.live_thread_ids(pid);
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), ((tids.len() + 4) * 8) as i64)));
                }
                let max_threads = buffersize / 8;
                let mut out = Vec::with_capacity(tids.len().min(max_threads) * 8);
                for tid in tids.into_iter().take(max_threads) {
                    out.extend_from_slice(&tid.to_le_bytes());
                }
                let ret = out.len() as i64;
                Some(Ok((out, ret)))
            }
            PROC_PIDTHREADINFO | PROC_PIDTHREADID64INFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_THREADINFO_DARWIN as i64)));
                }
                let (_, pth) = match self.encode_proc_threadinfo_128(pid, meta, arg) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let take = pth.len().min(buffersize);
                Some(Ok((pth[..take].to_vec(), take as i64)))
            }
            PROC_PIDTHREADPATHINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_THREADWITHPATHINFO as i64)));
                }
                let (resolved_tid, pth) = match self.encode_proc_threadinfo_128(pid, meta, arg) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let vpath = self
                    .phase24
                    .pthread_cwd_cancel
                    .thread_cwd_override(pid, resolved_tid)
                    .or_else(|| meta.cwd.upgrade().map(|c| c.lock().clone()).filter(|s| !s.is_empty()))
                    .unwrap_or_else(|| {
                        let ep = meta.exec_path.lock().clone();
                        if ep.is_empty() { String::from("/") } else { ep }
                    });
                let st = self.stat_path_ex(&vpath, true).unwrap_or(VfsStatInfo {
                    mode: if vpath == "/" { 0o040755 } else { 0o100755 },
                    ino: if vpath == "/" { 2 } else { fnv1a_ino(&vpath) },
                    size: 0,
                    mtime_sec: 1_733_529_600,
                    mtime_nsec: 0,
                });
                let (uid, gid) = (meta.uid.load(Ordering::Acquire), meta.gid.load(Ordering::Acquire));
                let vip = crate::vfs::proc_info_fd::encode_vnode_info_path(self, &vpath, st.mode, st.ino, uid, gid, st.size, 0);
                let pt_len = if buffersize == SIZEOF_PROC_THREADWITHPATHINFO_C_ABI {
                    SIZEOF_PROC_THREADINFO_C_ABI
                } else {
                    SIZEOF_PROC_THREADINFO_DARWIN
                };
                let total_sz = pt_len + SIZEOF_VNODE_INFO_PATH;
                let mut out = vec![0u8; total_sz];
                out[0..pt_len].copy_from_slice(&pth[0..pt_len]);
                out[pt_len..total_sz].copy_from_slice(&vip);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Some(Ok((out, take as i64)))
            }
            PROC_PIDTHREADSCHEDINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 64)));
                }
                let rec = meta.thread_telemetry_snapshot(pid, arg)?;
                let snap = thread_priority_snapshot(rec.tid);
                let mut out = [0u8; 64];
                out[0..4].copy_from_slice(&(snap.base_prio as i32).to_le_bytes());
                out[4..8].copy_from_slice(&(snap.effective_prio() as i32).to_le_bytes());
                out[8..12].copy_from_slice(&rec.max_priority.to_le_bytes());
                let take = 64.min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDTHREADCOUNTS => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_THREADCOUNTS as i64)));
                }
                let Some(rec) = meta.thread_telemetry_snapshot(pid, arg) else {
                    return Some(Err(Errno::Esrch));
                };
                let user_mach = rec.user_time_ns.max(1_000);
                let sys_mach = rec.system_time_ns.max(500);
                let total_mach = user_mach.saturating_add(sys_mach);
                let (cycles, instructions, energy_nj) = (
                    total_mach.saturating_mul(3),
                    total_mach.saturating_mul(4),
                    (total_mach / 2).max(250),
                );
                let mut out = [0u8; SIZEOF_PROC_THREADCOUNTS];
                out[0..2].copy_from_slice(&1u16.to_le_bytes());
                out[8..16].copy_from_slice(&instructions.to_le_bytes());
                out[16..24].copy_from_slice(&cycles.to_le_bytes());
                out[24..32].copy_from_slice(&user_mach.to_le_bytes());
                out[32..40].copy_from_slice(&sys_mach.to_le_bytes());
                out[40..48].copy_from_slice(&energy_nj.to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDEXITREASONINFO | PROC_PIDEXITREASONBASICINFO => {
                let want_sz = if flavor == PROC_PIDEXITREASONINFO {
                    SIZEOF_PROC_EXITREASONINFO
                } else {
                    SIZEOF_PROC_EXITREASONBASICINFO
                };
                if buffersize == 0 { return Some(Ok((Vec::new(), want_sz as i64))); }
                let Some(er) = self.resolve_exit_reason_for_pid(pid) else {
                    return Some(Err(Errno::Enoent));
                };
                Some(Ok(Self::encode_exitreason_bytes(flavor, &er, buffersize, 0)))
            }
            _ => None,
        }
    }
}
