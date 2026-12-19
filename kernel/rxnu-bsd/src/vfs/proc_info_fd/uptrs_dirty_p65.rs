#![forbid(unsafe_code)]

//! Phase LXV (`M322` Modularity Split) — `PROC_INFO_CALL_DIRTYCONTROL` handler.

use super::*;
use crate::proc::BsdProcess;
use super::uptrs_arch_p64::PROC_EXTRA_KQUEUES_MAP;

impl RamFs {
    pub(super) fn handle_proc_dirtycontrol(
        &self,
        proc: &BsdProcess,
        pid: i32,
        flavor: i32,
        flags: u32,
    ) -> BsdResult<i64> {
        if pid <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = pid as u32;
        let g = self.proc_signals.lock();
        let Some(meta) = g.get(&target_pid) else {
            drop(g);
            if flavor == PROC_DIRTYCONTROL_GET {
                let exited_opt = self.exited_dirty.lock().get(&target_pid).cloned();
                if let Some((d, _, _)) = exited_opt {
                    return Ok(d as i64);
                }
            }
            return Err(Errno::Esrch);
        };
        if meta.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        let target_uid = meta.uid.load(Ordering::Acquire);
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if flavor != PROC_DIRTYCONTROL_GET
            && caller_euid != 0
            && target_pid != proc.pid
            && caller_euid != target_uid
        {
            return Err(Errno::Eperm);
        }
        match flavor {
            PROC_DIRTYCONTROL_TRACK => {
                let mut mapped = 0u32;
                if (flags & PROC_DIRTY_TRACK) != 0 { mapped |= PROC_DIRTY_TRACKED; }
                if (flags & PROC_DIRTY_ALLOW_IDLE_EXIT) != 0 { mapped |= PROC_DIRTY_ALLOWS_IDLE_EXIT; }
                if (flags & PROC_DIRTY_LAUNCH_IN_PROGRESS) != 0 { mapped |= PROC_DIRTY_LAUNCH_IS_IN_PROGRESS; }
                let prev = meta.dirty_state.load(Ordering::Acquire) & PROC_DIRTY_IS_DIRTY;
                meta.dirty_state.store(mapped | prev, Ordering::Release);
                Ok(0)
            }
            PROC_DIRTYCONTROL_SET => {
                if (flags & 1) != 0 {
                    let cur = meta.dirty_state.load(Ordering::Acquire);
                    meta.dirty_state.store(
                        (cur | PROC_DIRTY_IS_DIRTY) & !PROC_DIRTY_LAUNCH_IS_IN_PROGRESS,
                        Ordering::Release,
                    );
                } else {
                    meta.dirty_state.fetch_and(!PROC_DIRTY_IS_DIRTY, Ordering::AcqRel);
                }
                Ok(0)
            }
            PROC_DIRTYCONTROL_GET => Ok(meta.dirty_state.load(Ordering::Acquire) as i64),
            PROC_DIRTYCONTROL_CLEAR => {
                meta.dirty_state.fetch_and(!flags, Ordering::AcqRel);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub(in crate::vfs::proc_info_fd) fn live_workloop_count_for_meta(
        &self,
        pid: u32,
        meta: &RegisteredProcMeta,
    ) -> u32 {
        let key = meta.proc_instance_key();
        let wl_weaks: Vec<(u64, Weak<KqueueInstance>)> = PROC_EXTRA_KQUEUES_MAP
            .lock()
            .get(&key)
            .map(|ex| ex.workloops.iter().map(|(&id, w)| (id, w.clone())).collect())
            .unwrap_or_default();
        wl_weaks
            .into_iter()
            .filter(|(wl_id, w)| {
                w.upgrade().is_some() || self.phase26.kqueue_gcd_v25.has_workloop(pid, *wl_id)
            })
            .count() as u32
    }

    pub(in crate::vfs::proc_info_fd) fn workq_kqueue_active_for_meta(
        &self,
        meta: &RegisteredProcMeta,
    ) -> bool {
        let key = meta.proc_instance_key();
        PROC_EXTRA_KQUEUES_MAP
            .lock()
            .get(&key)
            .and_then(|ex| ex.workq.as_ref())
            .and_then(|w| w.upgrade())
            .is_some()
    }
}
