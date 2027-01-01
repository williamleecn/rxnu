#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `coalition_persona/mod.rs`.

use super::*;
use rxnu_hal::mm::PAGE_SIZE;

impl CoalitionPersonaSubsystem {
    /// `#459 coalition_info(uint32_t flavor, uint64_t *cid, void *buffer, size_t *bufsize)`
    pub fn handle_coalition_info(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        self.coalition_info_calls.fetch_add(1, Ordering::Relaxed);
        let flavor = frame.arg0_rdi as u32;
        let raw_cid = Self::read_cid_param(proc, frame.arg1_rsi)?;
        let cid = if raw_cid == 0 {
            self.pid_coalition_shard(proc.pid)
                .read()
                .get(&proc.pid)
                .copied()
                .unwrap_or(COALITION_ID_KERNEL)
        } else {
            raw_cid
        };
        let buf_va = frame.arg2_rdx;
        let bufsz_va = frame.arg3_r10;

        let req_sz = if bufsz_va >= 0x1000 {
            let b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(bufsz_va, 8)
                .map_err(Errno::from_kern_return)?;
            u64::from_le_bytes(b.try_into().unwrap()) as usize
        } else {
            bufsz_va as usize
        };

        match flavor {
            COALITION_INFO_RESOURCE_USAGE => {
                let snap = self
                    .coalition_shard(cid)
                    .read()
                    .get(&cid)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                let mut footprint = 0u64;
                for &mpid in &snap.active_pids {
                    if let Some(t) = proc.vfs.get_registered_task(mpid) {
                        footprint = footprint.saturating_add(
                            (t.vm.lock().resident_page_count().max(1) * PAGE_SIZE) as u64,
                        );
                    }
                }
                if footprint == 0 {
                    footprint = (proc.task.vm.lock().resident_page_count().max(1) * PAGE_SIZE) as u64;
                }
                let mut cru = [0u8; COALITION_RESOURCE_USAGE_SIZE];
                let now_ns = monotonic_ns();
                let nonempty = now_ns.saturating_sub(snap.created_ns).max(1_000);
                cru[0..8].copy_from_slice(&snap.tasks_started.to_le_bytes());
                cru[8..16].copy_from_slice(&snap.tasks_exited.to_le_bytes());
                cru[16..24].copy_from_slice(&nonempty.to_le_bytes());
                cru[24..32].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[48..56].copy_from_slice(&snap.bytes_read.to_le_bytes());
                cru[56..64].copy_from_slice(&snap.bytes_written.to_le_bytes());
                cru[72..80].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[184..192].copy_from_slice(&COALITION_NUM_THREAD_QOS_TYPES.to_le_bytes());
                cru[192..200].copy_from_slice(&snap.cpu_time_ns.to_le_bytes());
                cru[312..320].copy_from_slice(&footprint.to_le_bytes());

                let take = req_sz.min(COALITION_RESOURCE_USAGE_SIZE);
                if buf_va != 0 && take > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &cru[..take])
                        .map_err(Errno::from_kern_return)?;
                }
                if bufsz_va >= 0x1000 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(bufsz_va, &(take as u64).to_le_bytes());
                }
                Ok(0)
            }
            COALITION_INFO_SET_NAME => {
                if buf_va == 0 {
                    return Err(Errno::Einval);
                }
                let name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(buf_va, req_sz.clamp(1, 64))
                    .map_err(Errno::from_kern_return)?;
                let mut g = self.coalition_shard(cid).write();
                let ent = g.get_mut(&cid).ok_or(Errno::Esrch)?;
                ent.name = name;
                Ok(0)
            }
            COALITION_INFO_SET_EFFICIENCY => {
                let eff_flags = if buf_va >= 0x1000 && req_sz >= 8 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(buf_va, 8)
                        .map_err(Errno::from_kern_return)?;
                    u64::from_le_bytes(b.try_into().unwrap())
                } else {
                    buf_va
                };
                let mut g = self.coalition_shard(cid).write();
                let ent = g.get_mut(&cid).ok_or(Errno::Esrch)?;
                ent.efficient = (eff_flags & COALITION_FLAGS_EFFICIENT) != 0;
                Ok(0)
            }
            COALITION_INFO_GET_DEBUG_INFO => {
                let snap = self
                    .coalition_shard(cid)
                    .read()
                    .get(&cid)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                let mut dbg = [0u8; COALINFO_DEBUGINFO_SIZE];
                dbg[0..8].copy_from_slice(&snap.cid.to_le_bytes());
                dbg[8..12].copy_from_slice(&u32::from(snap.efficient).to_le_bytes());
                dbg[12..16].copy_from_slice(&(snap.active_pids.len() as u32).to_le_bytes());
                let take = req_sz.min(COALINFO_DEBUGINFO_SIZE);
                if buf_va != 0 && take > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &dbg[..take])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// `#532 coalition_ledger(uint32_t operation, uint64_t *cid, void *buffer, size_t *bufsize)`
    pub fn handle_coalition_ledger(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let cid = Self::read_cid_param(proc, frame.arg1_rsi)?;
        if op == COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT && frame.arg2_rdx >= 0x1000 {
            let b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(frame.arg2_rdx, 8)
                .map_err(Errno::from_kern_return)?;
            let lim = i64::from_le_bytes(b.try_into().unwrap());
            if let Some(ent) = self.coalition_shard(cid).write().get_mut(&cid) {
                ent.logical_writes_limit = lim;
            }
        }
        Ok(0)
    }

    /// Formats `sysctl kern.coalition_persona_summary` (`[1, 149]`).
    pub fn telemetry_summary(&self) -> String {
        let active_coals: usize = self.coalitions.iter().map(|s| s.0.read().len()).sum();
        let active_pers: usize = self.personas.iter().map(|s| s.0.read().len()).sum();
        format!(
            "active_coalitions={} created={} terminated={} reaped={} info_calls={} active_personas={} personas_alloc={} personas_dealloc={} persona_ops={}",
            active_coals,
            self.coalitions_created.load(Ordering::Relaxed),
            self.coalitions_terminated.load(Ordering::Relaxed),
            self.coalitions_reaped.load(Ordering::Relaxed),
            self.coalition_info_calls.load(Ordering::Relaxed),
            active_pers,
            self.personas_allocated.load(Ordering::Relaxed),
            self.personas_deallocated.load(Ordering::Relaxed),
            self.persona_lookups.load(Ordering::Relaxed),
        )
    }
}
