#![forbid(unsafe_code)]

//! Phase LXII (`M307`, `v61.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Multi-Thread `#336 proc_info` Telemetry, `pthread_setname_np` (`PROC_SELFSET_THREADNAME(2)` &
//! `BSDTHREAD_CTL_SET_SELF_THREADNAME`), & Structured Exit-Reason Introspection (`24`/`25`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::current_syscall_user_gs_base;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::macos_cli_top_ps_consts::{POLICY_TIMESHARE_DARWIN, TH_STATE_RUNNING, TH_STATE_WAITING};
use crate::proc::BsdProcess;
use crate::sched::ulock_turnstile::thread_priority_snapshot;
use crate::syscall::proc_info_consts::*;
use crate::vfs::types::{load_proc_exit_reason, store_proc_exit_reason, ProcExitReasonEntry};
use crate::vfs::{fnv1a_ino, RamFs, RegisteredProcMeta, VfsStatInfo};

const ACTIVE_TID_HINT_SHARDS: usize = 16;

#[repr(align(64))]
struct ActiveTidHintShard(IrqRwLock<BTreeMap<usize, u64>>);

impl ActiveTidHintShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn active_tid_hint_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn active_tid_hint_shard_idx(pkey: usize) -> usize {
    (active_tid_hint_splitmix64(pkey as u64) as usize) & (ACTIVE_TID_HINT_SHARDS - 1)
}

static ACTIVE_CALLER_TID_HINT: [ActiveTidHintShard; ACTIVE_TID_HINT_SHARDS] =
    [const { ActiveTidHintShard::new() }; ACTIVE_TID_HINT_SHARDS];

#[inline]
fn vfs_addr_key(vfs: &RamFs) -> usize {
    core::ptr::from_ref(vfs) as usize
}

/// Page-boundary-safe copyin of up to `PROC_SELFSET_THREADNAME_SIZE` (`63`) thread-name bytes.
fn copyin_thread_name_bytes(proc: &BsdProcess, buf_va: u64, raw_bufsize: usize) -> BsdResult<Vec<u8>> {
    if buf_va == 0 { return Err(Errno::Efault); }
    let mut vm = proc.task.vm.lock();
    if raw_bufsize == 0 {
        let _ = vm.read_user_bytes(buf_va, 1).map_err(Errno::from_kern_return)?;
        return Ok(Vec::new());
    }
    let max_take = raw_bufsize.min(PROC_SELFSET_THREADNAME_SIZE);
    let mut out = Vec::with_capacity(max_take);
    let mut cur_va = buf_va;
    while out.len() < max_take {
        let page_off = (cur_va as usize) & (PAGE_SIZE - 1);
        let chunk_len = (max_take - out.len()).min(PAGE_SIZE - page_off);
        let chunk = vm.read_user_bytes(cur_va, chunk_len).map_err(Errno::from_kern_return)?;
        if let Some(nul_idx) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_idx]);
            break;
        }
        out.extend_from_slice(&chunk);
        let Some(next_va) = cur_va.checked_add(chunk_len as u64) else { break };
        cur_va = next_va;
    }
    Ok(out)
}

impl RamFs {
    pub(crate) fn clone_live_meta(&self, pid: u32) -> BsdResult<RegisteredProcMeta> {
        self.proc_signals
            .lock()
            .get(&pid)
            .filter(|m| m.sigs.strong_count() > 0)
            .map(|m| m.clone_snapshot())
            .ok_or(Errno::Esrch)
    }

    /// Resolves calling thread ID on `proc` across `%gs`, preemptive scheduler, active-TID hint, and `main_tid()`.
    pub(crate) fn resolve_caller_tid_for_proc(proc: &BsdProcess) -> u64 {
        let gs = current_syscall_user_gs_base();
        if gs != 0 {
            if let Some(t) = proc.threads.read().iter().find(|t| t.active && t.user_gs_base == gs) {
                return t.tid;
            }
        }
        if let Some(tid) = crate::sched::with_global_preempt_sched(|opt| {
            opt.as_ref().and_then(|s| {
                let r_tid = s
                    .router
                    .current_active_process()
                    .filter(|p| p.pid == proc.pid)
                    .and_then(|_| s.router.current_active_tid());
                r_tid.or_else(|| s.tasks.get(s.active_idx()).filter(|t| t.proc.pid == proc.pid).map(|t| t.tid))
            })
        }) {
            return tid;
        }
        let pkey = alloc::sync::Arc::as_ptr(&proc.comm) as usize;
        if let Some(&hint_tid) = ACTIVE_CALLER_TID_HINT[active_tid_hint_shard_idx(pkey)]
            .0
            .read()
            .get(&pkey)
        {
            if hint_tid != 0 { return hint_tid; }
        }
        proc.main_tid()
    }

    /// Sets or clears (`None`) the active thread ID hint for `proc` on standalone syscall routers.
    pub fn set_proc_active_tid_hint(&self, proc: &BsdProcess, tid: Option<u64>) {
        let pkey = alloc::sync::Arc::as_ptr(&proc.comm) as usize;
        match tid {
            Some(t) if t != 0 => {
                ACTIVE_CALLER_TID_HINT[active_tid_hint_shard_idx(pkey)]
                    .0
                    .write()
                    .insert(pkey, t);
                let _ = self.register_proc_thread(proc.pid, t);
            }
            _ => {
                ACTIVE_CALLER_TID_HINT[active_tid_hint_shard_idx(pkey)]
                    .0
                    .write()
                    .remove(&pkey);
            }
        }
    }

    /// Synchronizes live `BsdProcess::threads` and `#360 bsdthread_create` threads into `RegisteredProcMeta`.
    pub(crate) fn sync_proc_threads_from_bsd(&self, proc: &BsdProcess) {
        let Ok(meta) = self.clone_live_meta(proc.pid) else { return };
        let (active_tids, inactive_tids): (Vec<u64>, Vec<u64>) = {
            let tg = proc.threads.read();
            (
                tg.iter().filter(|t| t.active).map(|t| t.tid).collect(),
                tg.iter().filter(|t| !t.active).map(|t| t.tid).collect(),
            )
        };
        for tid in active_tids { meta.register_thread_telemetry(proc.pid, tid); }
        for tid in inactive_tids { meta.unregister_thread_telemetry(proc.pid, tid); }
        let next_seq = proc.next_tid.load(Ordering::Acquire) & 0xFFFF;
        if next_seq > 2 && self.phase20.centennial.active_threads_count() > 0 {
            let live_cent = self.phase20.centennial.active_threads_count().min((next_seq - 2) as usize);
            for i in 0..live_cent {
                meta.register_thread_telemetry(proc.pid, ((proc.pid as u64) << 16) | (2 + i as u64));
            }
        }
    }

    /// Synchronizes `#478 bsdthread_ctl` QoS & priority updates into `#336 proc_info` thread telemetry.
    pub(crate) fn sync_bsdthread_qos_to_proc_info(&self, proc: &BsdProcess, tid: u64) {
        if let Ok(meta) = self.clone_live_meta(proc.pid) {
            let snap = thread_priority_snapshot(tid);
            meta.set_thread_qos_priority(proc.pid, tid, snap.qos_tier, snap.base_prio as i32, snap.effective_prio() as i32);
        }
    }

    pub fn register_proc_thread(&self, pid: u32, tid: u64) -> BsdResult<()> {
        self.clone_live_meta(pid)?.register_thread_telemetry(pid, tid);
        Ok(())
    }

    pub fn unregister_proc_thread(&self, pid: u32, tid: u64) -> BsdResult<()> {
        self.clone_live_meta(pid)?.unregister_thread_telemetry(pid, tid);
        Ok(())
    }

    pub fn set_proc_thread_name(&self, pid: u32, tid: u64, name: &str) -> BsdResult<()> {
        self.clone_live_meta(pid)?.set_thread_name_bytes(pid, tid, name.as_bytes());
        Ok(())
    }

    pub fn record_proc_thread_cpu_ns(&self, pid: u32, tid: u64, add_user_ns: u64, add_sys_ns: u64) -> BsdResult<()> {
        self.clone_live_meta(pid)?.add_thread_cpu_time_ns(pid, tid, add_user_ns, add_sys_ns);
        Ok(())
    }

    pub fn set_proc_exit_reason(&self, pid: u32, namespace: u32, code: u64, flags: u64, reason_text: &str) {
        let reason_buf_size = if reason_text.is_empty() { 0 } else { (reason_text.len() + 1) as u32 };
        store_proc_exit_reason(
            vfs_addr_key(self),
            pid,
            ProcExitReasonEntry { namespace, code, flags, reason_buf_size, reason_text: String::from(reason_text) },
        );
    }

    /// Shared user-VA thread-name setter for `#478 bsdthread_ctl` and `#336 PROC_SELFSET_THREADNAME`.
    pub fn set_self_threadname_from_user(
        &self, proc: &BsdProcess, target_tid: u64, buf_va: u64, max_len_or_zero: usize,
    ) -> BsdResult<i64> {
        let eff_max = if max_len_or_zero == 0 { PROC_SELFSET_THREADNAME_SIZE } else { max_len_or_zero };
        let raw_bytes = copyin_thread_name_bytes(proc, buf_va, eff_max)?;
        self.clone_live_meta(proc.pid)?.set_thread_name_bytes(proc.pid, target_tid, &raw_bytes);
        Ok(0)
    }

    /// Handles Darwin `#336 proc_info(PROC_INFO_CALL_SETCONTROL = 5, pid, flavor, arg, buf_va, bufsize)`.
    pub(super) fn handle_proc_setcontrol(
        &self, proc: &BsdProcess, pid: i32, flavor: i32, arg: u64, buf_va: u64, raw_bufsize: usize,
    ) -> BsdResult<i64> {
        if pid < 0 { return Err(Errno::Einval); }
        if pid != 0 && (pid as u32) != proc.pid { return Err(Errno::Eperm); }
        match flavor {
            PROC_SELFSET_THREADNAME => {
                self.sync_proc_threads_from_bsd(proc);
                let raw_bytes = copyin_thread_name_bytes(proc, buf_va, raw_bufsize)?;
                let target_tid = if arg != 0 { arg } else { Self::resolve_caller_tid_for_proc(proc) };
                self.clone_live_meta(proc.pid)?.set_thread_name_bytes(proc.pid, target_tid, &raw_bytes);
                Ok(0)
            }
            PROC_SELFSET_PCONTROL | PROC_SELFSET_VMRSRCOWNER | PROC_SELFSET_DELAYIDLESLEEP => Ok(0),
            _ => Err(Errno::Einval),
        }
    }

    fn encode_proc_threadinfo_128(
        &self, pid: u32, meta: &RegisteredProcMeta, arg_tid: u64,
    ) -> BsdResult<(u64, [u8; SIZEOF_PROC_THREADINFO_DARWIN])> {
        let rec = meta.thread_telemetry_snapshot(pid, arg_tid).ok_or(Errno::Esrch)?;
        let resolved_tid = rec.tid;
        let snap = thread_priority_snapshot(resolved_tid);
        let has_sched_ovr = snap.qos_tier != 0
            || snap.base_prio != 31
            || snap.turnstile_boost_prio != 0
            || snap.qos_override_prio != 0
            || rec.qos_tier != 0;
        let (cur_pri, base_pri) = if has_sched_ovr {
            let bp = if snap.base_prio != 31 || snap.qos_tier != 0 { snap.base_prio as i32 } else { rec.base_priority };
            ((snap.effective_prio() as i32).max(rec.cur_priority), bp)
        } else {
            (rec.cur_priority, rec.base_priority)
        };
        let run_state = if snap.blocked_on_key.is_some() {
            TH_STATE_WAITING as i32
        } else if rec.run_state != 0 {
            rec.run_state
        } else {
            TH_STATE_RUNNING as i32
        };

        let mut b = [0u8; SIZEOF_PROC_THREADINFO_DARWIN];
        b[0..8].copy_from_slice(&rec.user_time_ns.max(1_000).to_le_bytes());
        b[8..16].copy_from_slice(&rec.system_time_ns.max(500).to_le_bytes());
        b[16..20].copy_from_slice(&rec.cpu_usage.to_le_bytes());
        b[20..24].copy_from_slice(&POLICY_TIMESHARE_DARWIN.to_le_bytes());
        b[24..28].copy_from_slice(&run_state.to_le_bytes());
        b[28..32].copy_from_slice(&rec.flags.to_le_bytes());
        b[32..36].copy_from_slice(&rec.sleep_time.to_le_bytes());
        b[36..40].copy_from_slice(&cur_pri.to_le_bytes());
        b[40..44].copy_from_slice(&base_pri.to_le_bytes());
        b[44..48].copy_from_slice(&rec.max_priority.to_le_bytes());
        if rec.has_explicit_name {
            b[48..112].copy_from_slice(&rec.name);
        } else {
            let comm = meta.comm.read().clone();
            let short = comm.rsplit('/').next().unwrap_or(comm.as_str());
            let fb = (if short.is_empty() { "rxnu" } else { short }).as_bytes();
            let take = fb.len().min(PROC_SELFSET_THREADNAME_SIZE);
            b[48..48 + take].copy_from_slice(&fb[..take]);
        }
        Ok((resolved_tid, b))
    }

    fn resolve_exit_reason_for_pid(&self, pid: u32) -> Option<ProcExitReasonEntry> {
        if let Some(explicit) = load_proc_exit_reason(vfs_addr_key(self), pid) {
            return Some(explicit);
        }
        self.os_reason.recent_records().into_iter().rev().find(|r| r.target_pid == pid).map(|r| {
            let reason_buf_size = if r.payload_len > 0 {
                r.payload_len as u32
            } else if !r.reason_string.is_empty() {
                (r.reason_string.len() + 1) as u32
            } else {
                0
            };
            ProcExitReasonEntry {
                namespace: r.namespace,
                code: r.code,
                flags: r.effective_flags,
                reason_buf_size,
                reason_text: r.reason_string,
            }
        })
    }

    fn encode_exitreason_bytes(
        flavor: i32,
        er: &ProcExitReasonEntry,
        buffersize: usize,
        saved_kcd_va: u64,
    ) -> (Vec<u8>, i64) {
        if flavor == PROC_PIDEXITREASONINFO {
            let mut hdr = [0u8; SIZEOF_PROC_EXITREASONINFO];
            hdr[0..4].copy_from_slice(&er.namespace.to_le_bytes());
            hdr[4..12].copy_from_slice(&er.code.to_le_bytes());
            hdr[12..20].copy_from_slice(&er.flags.to_le_bytes());
            hdr[20..24].copy_from_slice(&er.reason_buf_size.to_le_bytes());
            hdr[24..32].copy_from_slice(&saved_kcd_va.to_le_bytes());
            let take = hdr.len().min(buffersize);
            return (hdr[..take].to_vec(), take as i64);
        }
        let mut packed = [0u8; SIZEOF_PROC_EXITREASONBASICINFO];
        packed[0..4].copy_from_slice(&er.namespace.to_le_bytes());
        packed[4..12].copy_from_slice(&er.code.to_le_bytes());
        packed[12..20].copy_from_slice(&er.flags.to_le_bytes());
        packed[20..24].copy_from_slice(&er.reason_buf_size.to_le_bytes());
        let take = packed.len().min(buffersize);
        (packed[..take].to_vec(), take as i64)
    }

}

#[path = "exitreason_query_p65.rs"]
mod exitreason_query_p65;
