#![forbid(unsafe_code)]

//! Phase LXV (`M322` Modularity Split) — `PROC_INFO_CALL_DIRTYCONTROL` handler.

use super::*;
use crate::proc::BsdProcess;
use super::uptrs_arch_p64::PROC_EXTRA_KQUEUES_MAP;

pub(super) const P_DIRTY_SELF_BIT: u32 = 0x0100;
pub(super) const P_DIRTY_SHUTDOWN_BIT: u32 = 0x0200;
pub(super) const P_DIRTY_TERMINATED_BIT: u32 = 0x0400;
pub(super) const P_DIRTY_PUBLIC_MASK: u32 = 0x000F;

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
                    return Ok((d & P_DIRTY_PUBLIC_MASK) as i64);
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
                let keep = meta.dirty_state.load(Ordering::Acquire)
                    & (PROC_DIRTY_IS_DIRTY | P_DIRTY_SELF_BIT | P_DIRTY_SHUTDOWN_BIT | P_DIRTY_TERMINATED_BIT);
                meta.dirty_state.store(mapped | keep, Ordering::Release);
                Ok(0)
            }
            PROC_DIRTYCONTROL_SET => {
                // XNU `bsd/kern/kern_memorystatus.c:memorystatus_dirty_set`:
                // Track `P_DIRTY` (self) and `P_DIRTY_SHUTDOWN` (launchd/other) independently,
                // and immediately `SIGKILL` a terminated or shutdown-cleared clean daemon.
                let is_self = target_pid == proc.pid;
                let flag_bit = if is_self { P_DIRTY_SELF_BIT } else { P_DIRTY_SHUTDOWN_BIT };
                let cur = meta.dirty_state.load(Ordering::Acquire);
                if (flags & 1) != 0 {
                    if (cur & P_DIRTY_TERMINATED_BIT) != 0 {
                        return Err(Errno::Ebusy);
                    }
                    meta.dirty_state.store(
                        (cur | flag_bit | PROC_DIRTY_IS_DIRTY) & !PROC_DIRTY_LAUNCH_IS_IN_PROGRESS,
                        Ordering::Release,
                    );
                    Ok(0)
                } else {
                    let mut next = cur & !flag_bit;
                    let still_dirty = (next & (P_DIRTY_SELF_BIT | P_DIRTY_SHUTDOWN_BIT)) != 0;
                    if !still_dirty {
                        next &= !PROC_DIRTY_IS_DIRTY;
                    }
                    let should_kill = (!is_self
                        && (cur & P_DIRTY_SHUTDOWN_BIT) != 0
                        && (cur & P_DIRTY_SELF_BIT) == 0)
                        || (is_self
                            && (cur & P_DIRTY_TERMINATED_BIT) != 0
                            && !still_dirty);
                    if should_kill {
                        next |= P_DIRTY_TERMINATED_BIT;
                    }
                    meta.dirty_state.store(next, Ordering::Release);
                    drop(g);
                    if should_kill {
                        let _ = self.signal_pid(target_pid, crate::signal::SIGKILL);
                    }
                    Ok(0)
                }
            }
            PROC_DIRTYCONTROL_GET => {
                Ok((meta.dirty_state.load(Ordering::Acquire) & P_DIRTY_PUBLIC_MASK) as i64)
            }
            PROC_DIRTYCONTROL_CLEAR => {
                let clear_mask = (flags & P_DIRTY_PUBLIC_MASK)
                    | if (flags & PROC_DIRTY_IS_DIRTY) != 0 {
                        P_DIRTY_SELF_BIT | P_DIRTY_SHUTDOWN_BIT
                    } else {
                        0
                    };
                meta.dirty_state.fetch_and(!clear_mask, Ordering::AcqRel);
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
            .read()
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
            .read()
            .get(&key)
            .and_then(|ex| ex.workq.as_ref())
            .and_then(|w| w.upgrade())
            .is_some()
    }
}
