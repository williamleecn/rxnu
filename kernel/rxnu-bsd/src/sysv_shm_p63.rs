#![forbid(unsafe_code)]

//! BSD `#264 shmdt`, `#263 shmctl`, `fork()` inheritance, `execve`/`exit` detach,
//! and `sysctl` summary formatting for `SysvShmSubsystem`.

use super::*;
use crate::shared_region::SharedRegionTelemetry;
use alloc::string::String;

impl SysvShmSubsystem {
    /// BSD `#264 shmdt(const void *shmaddr) -> int`.
    pub fn shmdt(&self, proc: &BsdProcess, shmaddr: u64) -> BsdResult<()> {
        self.shmdt_ops.fetch_add(1, Ordering::Relaxed);
        if self.inner.active_attachments.load(Ordering::Acquire) == 0 {
            return Err(Errno::Einval);
        }
        let removed_att = {
            let mut g = self.inner.write();
            let list = g.proc_attaches.get_mut(&proc.pid).ok_or(Errno::Einval)?;
            let pos = list
                .iter()
                .position(|a| a.base_va == shmaddr)
                .ok_or(Errno::Einval)?;
            let att = list.remove(pos);
            if list.is_empty() {
                g.proc_attaches.remove(&proc.pid);
            }
            att
        };

        let _ = proc
            .task
            .vm
            .lock()
            .unmap_range(removed_att.base_va, removed_att.mapped_len);

        let mut g = self.inner.write();
        let mut reclaim_id = None;
        if let Some(seg) = g.segments.get_mut(&removed_att.shmid) {
            seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_sub(1);
            seg.ds.shm_lpid = proc.pid as i32;
            seg.ds.shm_dtime = current_unix_sec();
            if seg.rmid_pending && seg.ds.shm_nattch == 0 {
                reclaim_id = Some(seg.shmid);
            }
        }
        if let Some(id) = reclaim_id {
            g.segments.remove(&id);
            self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// BSD `#263 shmctl(int shmid, int cmd, struct shmid_ds *buf) -> int`.
    pub fn shmctl(
        &self,
        proc: &BsdProcess,
        shmid: i32,
        cmd: i32,
        buf_uptr: u64,
    ) -> BsdResult<()> {
        self.shmctl_ops.fetch_add(1, Ordering::Relaxed);
        let euid = proc.euid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);

        match cmd {
            IPC_STAT => {
                if buf_uptr == 0 {
                    return Err(Errno::Efault);
                }
                if self.inner.active_segments.load(Ordering::Acquire) == 0 {
                    return Err(Errno::Einval);
                }
                let wire = {
                    let g = self.inner.read();
                    let seg = g.segments.get(&shmid).ok_or(Errno::Einval)?;
                    Self::check_ipc_perm(&seg.ds, euid, egid, false)?;
                    let mut out = seg.ds;
                    out.mode &= 0o777;
                    out.encode()
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_uptr, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(())
            }
            IPC_SET => {
                if buf_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(buf_uptr, DARWIN_SHMID_DS_SIZE)
                    .map_err(Errno::from_kern_return)?;
                let upd = DarwinShmidDs::decode(&raw)?;
                let mut g = self.inner.write();
                let seg = g.segments.get_mut(&shmid).ok_or(Errno::Einval)?;
                if euid != 0 && euid != seg.ds.cuid && euid != seg.ds.uid {
                    return Err(Errno::Eperm);
                }
                seg.ds.uid = upd.uid;
                seg.ds.gid = upd.gid;
                seg.ds.mode = (seg.ds.mode & !0o777) | (upd.mode & 0o777);
                seg.ds.shm_ctime = current_unix_sec();
                Ok(())
            }
            IPC_RMID => {
                let mut g = self.inner.write();
                let (key_to_drop, reclaim_now) = {
                    let seg = g.segments.get_mut(&shmid).ok_or(Errno::Einval)?;
                    if euid != 0 && euid != seg.ds.cuid && euid != seg.ds.uid {
                        return Err(Errno::Eperm);
                    }
                    seg.rmid_pending = true;
                    seg.ds.mode |= SHMSEG_REMOVED;
                    seg.ds.shm_ctime = current_unix_sec();
                    (seg.ds.key, seg.ds.shm_nattch == 0)
                };
                if key_to_drop != IPC_PRIVATE && g.key_to_shmid.get(&key_to_drop) == Some(&shmid) {
                    g.key_to_shmid.remove(&key_to_drop);
                }
                if reclaim_now {
                    g.segments.remove(&shmid);
                    self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Inherits active SysV SHM mappings across `fork()` (`#2`) by incrementing `shm_nattch`.
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.inner.active_attachments.load(Ordering::Acquire) == 0 {
            return;
        }
        let has_parent_attaches = self
            .inner
            .read()
            .proc_attaches
            .get(&parent_pid)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if !has_parent_attaches {
            return;
        }
        let mut g = self.inner.write();
        let Some(cloned) = g.proc_attaches.get(&parent_pid).cloned() else {
            return;
        };
        if cloned.is_empty() {
            return;
        }
        for att in &cloned {
            if let Some(seg) = g.segments.get_mut(&att.shmid) {
                seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_add(1);
            }
        }
        g.proc_attaches.insert(child_pid, cloned);
    }

    /// Detaches all SysV SHM mappings held by `pid` on `execve` (`#59`) or process exit (`#1`).
    pub fn cleanup_on_exec_or_exit(&self, pid: u32) {
        if self.inner.active_attachments.load(Ordering::Acquire) == 0 {
            return;
        }
        if !self.inner.read().proc_attaches.contains_key(&pid) {
            return;
        }
        let mut g = self.inner.write();
        let Some(list) = g.proc_attaches.remove(&pid) else {
            return;
        };
        let now = current_unix_sec();
        let mut to_reclaim = Vec::new();
        for att in list {
            if let Some(seg) = g.segments.get_mut(&att.shmid) {
                seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_sub(1);
                seg.ds.shm_lpid = pid as i32;
                seg.ds.shm_dtime = now;
                if seg.rmid_pending && seg.ds.shm_nattch == 0 && !to_reclaim.contains(&att.shmid) {
                    to_reclaim.push(att.shmid);
                }
            }
        }
        for id in to_reclaim {
            g.segments.remove(&id);
            self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn format_combined_summary(&self, sr: &SharedRegionTelemetry) -> String {
        let active_segs = self.inner.active_segments.load(Ordering::Acquire);
        let active_attaches = self.inner.active_attachments.load(Ordering::Acquire);
        format!(
            "sr_checks={} sr_maps={} sr_hdrs={} sr_segs={} sr_v2={} sr_v3={} sr_zf={} sr_rebased={} shm_active={} shm_attaches={} shm_created={} shm_reclaimed={} shmget={} shmat={} shmdt={} shmctl={}",
            sr.check_calls.load(Ordering::Relaxed),
            sr.map_calls.load(Ordering::Relaxed),
            sr.validated_headers.load(Ordering::Relaxed),
            sr.mapped_segments.load(Ordering::Relaxed),
            sr.v2_slid_segments.load(Ordering::Relaxed),
            sr.v3_slid_segments.load(Ordering::Relaxed),
            sr.zero_fill_segments.load(Ordering::Relaxed),
            sr.rebased_pointers.load(Ordering::Relaxed),
            active_segs,
            active_attaches,
            self.segments_created.load(Ordering::Relaxed),
            self.segments_reclaimed.load(Ordering::Relaxed),
            self.shmget_ops.load(Ordering::Relaxed),
            self.shmat_ops.load(Ordering::Relaxed),
            self.shmdt_ops.load(Ordering::Relaxed),
            self.shmctl_ops.load(Ordering::Relaxed),
        )
    }
}
