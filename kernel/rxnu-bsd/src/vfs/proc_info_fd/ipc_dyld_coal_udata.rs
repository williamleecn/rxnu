#![forbid(unsafe_code)]

//! Phase LXIII (`M312`, `v62.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `#336 proc_info` IPC Port Table (`PROC_PIDIPCTABLEINFO = 16`), Dyld Image Info
//! (`PROC_PIDDYLDINFO = 27`), Coalition Enumeration (`PROC_INFO_CALL_LISTCOALITIONS = 10`),
//! Foreground-HW Access Oracle (`PROC_INFO_CALL_CANUSEFGHW = 11`), & Per-Process `UDATA` Token
//! (`PROC_INFO_CALL_UDATA_INFO = 13`) Engine.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::coalition_persona_consts::{
    COALITION_ID_KERNEL, COALITION_TYPE_JETSAM, COALITION_TYPE_RESOURCE,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::proc_info_consts::*;
use crate::vfs::{RamFs, RegisteredProcMeta};

impl RamFs {
    /// Handles `PROC_PIDIPCTABLEINFO (16)` (`8`-byte `struct proc_ipctableinfo`) and
    /// `PROC_PIDDYLDINFO (27)` (`24`-byte `struct proc_dyldinfo`) under `PROC_INFO_CALL_PIDINFO (2)`.
    pub(in crate::vfs::proc_info_fd) fn query_proc_ipc_or_dyld_info(
        &self,
        meta: &RegisteredProcMeta,
        flavor: i32,
        buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        match flavor {
            PROC_PIDIPCTABLEINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_IPCTABLEINFO as i64)));
                }
                let active_ports = if let Some(task) = meta.task.upgrade() {
                    let (names, _) = task.ipc.lock().port_names_and_types();
                    names.len() as u32
                } else {
                    3u32
                };
                let table_size = ((active_ports.max(8) + 15) & !15).max(16);
                let table_free = table_size.saturating_sub(active_ports);
                let mut out = [0u8; SIZEOF_PROC_IPCTABLEINFO];
                out[0..4].copy_from_slice(&table_size.to_le_bytes());
                out[4..8].copy_from_slice(&table_free.to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDDYLDINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_DYLDINFO as i64)));
                }
                let (live_addr, live_size) = meta
                    .task
                    .upgrade()
                    .map_or((0, 0), |t| t.dyld_all_image_info());
                let addr = if live_addr != 0 {
                    live_addr
                } else {
                    DYLD_ALL_IMAGE_INFO_FALLBACK_ADDR
                };
                let size = if live_size != 0 {
                    live_size
                } else {
                    DYLD_ALL_IMAGE_INFO_FALLBACK_SIZE
                };
                let mut out = [0u8; SIZEOF_PROC_DYLDINFO];
                out[0..8].copy_from_slice(&addr.to_le_bytes());
                out[8..16].copy_from_slice(&size.to_le_bytes());
                out[16..20].copy_from_slice(&DYLD_ALL_IMAGE_INFO_64.to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            _ => None,
        }
    }

    fn handle_proc_listcoalitions(
        &self,
        proc: &BsdProcess,
        raw_pid: i32,
        flavor: i32,
        arg: u64,
        buf_va: u64,
        raw_bufsize: usize,
        raw_r9: u64,
    ) -> BsdResult<i64> {
        if buf_va == 0 && raw_r9 != 0 {
            return Err(Errno::Efault);
        }
        let (list_flavor, coal_type) = if raw_pid == 0
            && matches!(flavor, LISTCOALITIONS_ALL_COALS | LISTCOALITIONS_SINGLE_TYPE)
        {
            (flavor, arg as u32)
        } else {
            (raw_pid, flavor as u32)
        };
        if !matches!(list_flavor, LISTCOALITIONS_ALL_COALS | LISTCOALITIONS_SINGLE_TYPE) {
            return Err(Errno::Einval);
        }
        if list_flavor == LISTCOALITIONS_SINGLE_TYPE && coal_type > COALITION_TYPE_JETSAM {
            return Err(Errno::Einval);
        }
        if buf_va >= 0x1000 && raw_bufsize >= 8 {
            self.maybe_sync_caller_coalition_cache(proc, proc.pid, buf_va, raw_bufsize);
        }

        let live_procs: Vec<(u32, u32)> = {
            let g = self.proc_signals.lock();
            g.iter()
                .filter(|(_, m)| m.sigs.strong_count() > 0)
                .map(|(&lpid, m)| (lpid, m.ppid.load(Ordering::Acquire)))
                .collect()
        };

        let mut counts: BTreeMap<(u64, u32), u64> = BTreeMap::new();
        if live_procs.is_empty() {
            counts.insert((COALITION_ID_KERNEL, COALITION_TYPE_RESOURCE), 1);
            counts.insert((COALITION_ID_KERNEL, COALITION_TYPE_JETSAM), 1);
        } else {
            for (lpid, lppid) in live_procs {
                let cid = self.coalition_id_for_pid_in_list(lpid, lppid, proc.pid);
                *counts.entry((cid, COALITION_TYPE_RESOURCE)).or_insert(0) += 1;
                *counts.entry((cid, COALITION_TYPE_JETSAM)).or_insert(0) += 1;
            }
        }

        let filtered: Vec<(u64, u32, u64)> = counts
            .into_iter()
            .filter(|&((_, ctype), _)| {
                list_flavor == LISTCOALITIONS_ALL_COALS || ctype == coal_type
            })
            .map(|((cid, ctype), tasks)| (cid, ctype, tasks))
            .collect();

        let total_bytes = filtered.len() * SIZEOF_PROCINFO_COALINFO;
        if buf_va == 0 {
            return Ok(total_bytes as i64);
        }
        let max_recs = raw_bufsize.min(131_072) / SIZEOF_PROCINFO_COALINFO;
        let mut out = Vec::with_capacity(filtered.len().min(max_recs) * SIZEOF_PROCINFO_COALINFO);
        for (cid, ctype, tasks) in filtered.into_iter().take(max_recs) {
            let mut rec = [0u8; SIZEOF_PROCINFO_COALINFO];
            rec[0..8].copy_from_slice(&cid.to_le_bytes());
            rec[8..12].copy_from_slice(&ctype.to_le_bytes());
            rec[16..24].copy_from_slice(&tasks.to_le_bytes());
            out.extend_from_slice(&rec);
        }
        if !out.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &out)
                .map_err(Errno::from_kern_return)?;
        }
        Ok(out.len() as i64)
    }

    fn handle_proc_canusefghw(
        &self,
        proc: &BsdProcess,
        raw_pid: i32,
        buf_va: u64,
        raw_bufsize: usize,
        raw_r9: u64,
    ) -> BsdResult<i64> {
        if raw_pid <= 0 {
            return Err(Errno::Einval);
        }
        if buf_va == 0 && raw_r9 != 0 {
            return Err(Errno::Efault);
        }
        let is_live = {
            let g = self.proc_signals.lock();
            g.get(&(raw_pid as u32))
                .is_some_and(|m| m.sigs.strong_count() > 0)
        };
        if !is_live {
            return Err(Errno::Esrch);
        }
        if buf_va != 0 && raw_bufsize >= 4 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &PROC_FGHW_OK_AQUA.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(1)
    }

    fn handle_proc_udata_info(
        &self,
        proc: &BsdProcess,
        raw_pid: i32,
        flavor: i32,
        buf_va: u64,
        raw_bufsize: usize,
    ) -> BsdResult<i64> {
        if raw_pid < 0 || !matches!(flavor, PROC_UDATA_INFO_GET | PROC_UDATA_INFO_SET) {
            return Err(Errno::Einval);
        }
        if buf_va == 0 {
            return Err(Errno::Efault);
        }
        if raw_bufsize != SIZEOF_PROC_UDATA_INFO {
            return Err(Errno::Einval);
        }
        let target_pid = if raw_pid == 0 { proc.pid } else { raw_pid as u32 };
        if flavor == PROC_UDATA_INFO_SET && target_pid != proc.pid {
            return Err(Errno::Eperm);
        }
        let meta = {
            let g = self.proc_signals.lock();
            g.get(&target_pid)
                .filter(|m| m.sigs.strong_count() > 0)
                .map(|m| m.clone_snapshot())
                .ok_or(Errno::Esrch)?
        };
        if flavor == PROC_UDATA_INFO_SET {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(buf_va, SIZEOF_PROC_UDATA_INFO)
                .map_err(Errno::from_kern_return)?;
            let tok = u64::from_le_bytes(raw.try_into().unwrap());
            meta.store_udata_token(tok);
        } else {
            let tok = meta.load_udata_token();
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &tok.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::vfs::proc_info_fd) fn try_handle_proc_coal_fghw_udata(
        &self,
        proc: &BsdProcess,
        callnum: i32,
        raw_pid: i32,
        flavor: i32,
        arg: u64,
        buf_va: u64,
        raw_bufsize: usize,
        raw_r9: u64,
    ) -> Option<BsdResult<i64>> {
        match callnum {
            PROC_INFO_CALL_PIDORIGINATORINFO => Some((|| {
                if buf_va == 0 && raw_r9 != 0 { return Err(Errno::Efault); }
                let tpid = if raw_pid == 0 { proc.pid } else if raw_pid > 0 { raw_pid as u32 } else { return Err(Errno::Einval); };
                let meta = self.proc_signals.lock().get(&tpid).filter(|m| m.sigs.strong_count() > 0).map(|m| m.clone_snapshot()).ok_or(Errno::Esrch)?;
                let uuid = self.resolve_proc_executable_uuid(tpid, &meta);
                let (bytes, want): (Vec<u8>, usize) = match flavor {
                    PROC_PIDORIGINATOR_UUID => (uuid.to_vec(), 16),
                    PROC_PIDORIGINATOR_BGSTATE => (0u32.to_le_bytes().to_vec(), 4),
                    PROC_PIDORIGINATOR_PID_UUID | 0 => {
                        let mut out = [0u8; SIZEOF_PROC_ORIGINATORINFO];
                        out[0..16].copy_from_slice(&uuid);
                        out[16..20].copy_from_slice(&(tpid as i32).to_le_bytes());
                        (out.to_vec(), SIZEOF_PROC_ORIGINATORINFO)
                    }
                    _ => return Err(Errno::Einval),
                };
                if buf_va == 0 { return Ok(want as i64); }
                let take = want.min(raw_bufsize);
                if take > 0 { proc.task.vm.lock().write_user_bytes(buf_va, &bytes[..take]).map_err(Errno::from_kern_return)?; }
                Ok(take as i64)
            })()),
            PROC_INFO_CALL_LISTCOALITIONS => Some(self.handle_proc_listcoalitions(
                proc, raw_pid, flavor, arg, buf_va, raw_bufsize, raw_r9,
            )),
            PROC_INFO_CALL_CANUSEFGHW => {
                Some(self.handle_proc_canusefghw(proc, raw_pid, buf_va, raw_bufsize, raw_r9))
            }
            PROC_INFO_CALL_PIDDYNKQUEUEINFO => Some(Ok(0)),
            PROC_INFO_CALL_UDATA_INFO => {
                Some(self.handle_proc_udata_info(proc, raw_pid, flavor, buf_va, raw_bufsize))
            }
            _ => None,
        }
    }
}
