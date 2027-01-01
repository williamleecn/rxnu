#![forbid(unsafe_code)]

//! Stage M57 (`v10.2.0`) — Darwin Mach Exception Upcall Engine (`exc 2401` / `mach_exc 2405`)
//! & BSD `#26 ptrace` (`PT_TRACE_ME`, `PT_READ_I`/`D`, `PT_WRITE_I`/`D`, `PT_CONTINUE`, `PT_STEP`,
//! `PT_KILL`, `PT_ATTACH`, `PT_ATTACHEXC`, `PT_DETACH`, `PT_SIGEXC`, `PT_THUPDATE`, `PT_DENY_ATTACH`)
//! with Live `kinfo_proc` `P_TRACED` (`0x800`) Reflection & `wait4(..., WUNTRACED)` Stop Reporting.

#[path = "mach_exc_ext.rs"]
mod mach_exc_ext;

use crate::mach_exc_consts::*;
use crate::signal::SIGKILL;
use crate::vfs::{ExitedChildInfo, RamFs};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use rxnu_mach::kmsg::enqueue_mach_exception_upcall;
use rxnu_mach::vm::MachTaskContext;

#[derive(Debug, Clone, Default)]
struct ProcTraceRecord {
    p_flags: u32,
    tracer_pid: Option<u32>,
    pending_stop_wstatus: Option<i32>,
    uexc_handler_va: u64,
    uexc_handler_sp: u64,
}

struct SyncedTraceRecords {
    lock: IrqRwLock<BTreeMap<u32, ProcTraceRecord>>,
    active_records: AtomicUsize,
    active_traced_stops: AtomicUsize,
}

struct SyncedTraceRecordsWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, ProcTraceRecord>>,
    active_records: &'a AtomicUsize,
    active_traced_stops: &'a AtomicUsize,
}

impl Deref for SyncedTraceRecordsWriteGuard<'_> {
    type Target = BTreeMap<u32, ProcTraceRecord>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedTraceRecordsWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedTraceRecordsWriteGuard<'_> {
    fn drop(&mut self) {
        let map = &*self.guard;
        let rec_count = map.len();
        let stop_count = map
            .values()
            .filter(|r| r.tracer_pid.is_some() && r.pending_stop_wstatus.is_some())
            .count();
        self.active_records.store(rec_count, Ordering::Release);
        self.active_traced_stops.store(stop_count, Ordering::Release);
    }
}

impl SyncedTraceRecords {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
            active_records: AtomicUsize::new(0),
            active_traced_stops: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, ProcTraceRecord>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> SyncedTraceRecordsWriteGuard<'_> {
        SyncedTraceRecordsWriteGuard {
            guard: self.lock.write(),
            active_records: &self.active_records,
            active_traced_stops: &self.active_traced_stops,
        }
    }
}

pub struct MachExceptionPtraceSubsystem {
    records: SyncedTraceRecords,
    ptrace_ops: AtomicU64,
    deny_attach_calls: AtomicU64,
    attach_blocked: AtomicU64,
    attaches: AtomicU64,
    detaches: AtomicU64,
    continues: AtomicU64,
    kills: AtomicU64,
    memory_peeks_pokes: AtomicU64,
    exc_upcalls_delivered: AtomicU64,
}

impl Default for MachExceptionPtraceSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachExceptionPtraceSubsystem {
    pub const fn new() -> Self {
        Self {
            records: SyncedTraceRecords::new(),
            ptrace_ops: AtomicU64::new(0),
            deny_attach_calls: AtomicU64::new(0),
            attach_blocked: AtomicU64::new(0),
            attaches: AtomicU64::new(0),
            detaches: AtomicU64::new(0),
            continues: AtomicU64::new(0),
            kills: AtomicU64::new(0),
            memory_peeks_pokes: AtomicU64::new(0),
            exc_upcalls_delivered: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_records_count(&self) -> usize {
        self.records.active_records.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_traced_stops_count(&self) -> usize {
        self.records.active_traced_stops.load(Ordering::Acquire)
    }

    /// Returns additional `p_flag` bits (`P_TRACED | P_LNOATTACH | P_SIGEXC`) for `pid`.
    pub fn proc_p_flags(&self, pid: u32) -> u32 {
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.records
            .read()
            .get(&pid)
            .map(|r| r.p_flags)
            .unwrap_or(0)
    }

    /// Copies `P_LNOATTACH` inheritance on `fork` (note: `P_TRACED` is NOT inherited across `fork`).
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return;
        }
        let parent_noattach = self
            .records
            .read()
            .get(&parent_pid)
            .map(|r| r.p_flags & P_LNOATTACH)
            .unwrap_or(0);
        if parent_noattach != 0 {
            self.records
                .write()
                .entry(child_pid)
                .or_default()
                .p_flags |= P_LNOATTACH;
        }
    }

    /// Registers `#519 SYS_REGISTER_UEXC_HANDLER` user-space exception handler stack & PC.
    pub fn register_uexc_handler(&self, pid: u32, stack_sp: u64, handler_pc: u64) {
        let mut g = self.records.write();
        let rec = g.entry(pid).or_default();
        rec.uexc_handler_sp = stack_sp;
        rec.uexc_handler_va = handler_pc;
    }

    pub fn uexc_handler(&self, pid: u32) -> Option<(u64, u64)> {
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return None;
        }
        let g = self.records.read();
        let rec = g.get(&pid)?;
        if rec.uexc_handler_va != 0 {
            Some((rec.uexc_handler_sp, rec.uexc_handler_va))
        } else {
            None
        }
    }

    /// Cleans up tracing metadata when `exiting_pid` terminates (also detaching any tracees it owned).
    pub fn cleanup_on_exit(&self, exiting_pid: u32) {
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return;
        }
        let needs_write = {
            let g = self.records.read();
            g.contains_key(&exiting_pid)
                || g.values().any(|r| r.tracer_pid == Some(exiting_pid))
        };
        if !needs_write {
            return;
        }
        let mut g = self.records.write();
        g.remove(&exiting_pid);
        for rec in g.values_mut() {
            if rec.tracer_pid == Some(exiting_pid) {
                rec.tracer_pid = None;
                rec.p_flags &= !(P_TRACED | P_SIGEXC);
                rec.pending_stop_wstatus = None;
            }
        }
    }

    /// Delivers a real Mach `exception_raise` (`2401`) or `mach_exception_raise` (`2405`) complex message
    /// carrying `thread` + `task` send rights + `reply` send-once right to the matching task exception port!
    pub fn deliver_task_exception(
        &self,
        target_task: &Arc<MachTaskContext>,
        target_pid: u32,
        target_tid: u64,
        target_uid: u32,
        exc_type: i32,
        code0: i64,
        code1: i64,
    ) -> bool {
        if !(1..=13).contains(&exc_type) {
            return false;
        }
        let mask_bit = 1u32 << (exc_type as u32);
        let handlers = target_task.get_exception_ports(mask_bit);
        let Some(&(_, ref exc_port, behavior, _flavor)) = handlers.last() else {
            return false;
        };
        let use_64bit = ((behavior as u32) & MACH_EXCEPTION_CODES_U32) != 0;
        let msgh_id = if use_64bit {
            MIG_MACH_EXCEPTION_RAISE_ID
        } else {
            MIG_EXCEPTION_RAISE_ID
        };
        if enqueue_mach_exception_upcall(
            exc_port,
            target_task.current_audit_token(),
            target_pid,
            target_tid,
            target_uid,
            msgh_id,
            exc_type,
            use_64bit,
            code0,
            code1,
        )
        .is_ok()
        {
            self.exc_upcalls_delivered.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Called by `RamFs::signal_pid`: when `target_pid` has `P_SIGEXC` active (`PT_SIGEXC` or `PT_ATTACHEXC`),
    /// emits a `EXC_SOFTWARE` (`EXC_SOFT_SIGNAL = 0x10003`, `signo`) Mach exception upcall!
    pub fn maybe_deliver_signal_exception(
        &self,
        target_task: &Arc<MachTaskContext>,
        target_pid: u32,
        target_uid: u32,
        signo: u32,
    ) {
        if signo == 0 || signo == SIGKILL {
            return;
        }
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return;
        }
        let has_sigexc = self
            .records
            .read()
            .get(&target_pid)
            .map(|r| (r.p_flags & P_SIGEXC) != 0)
            .unwrap_or(false);
        if has_sigexc {
            let tid = ((target_pid as u64) << 16) | 1;
            let _ = self.deliver_task_exception(
                target_task,
                target_pid,
                tid,
                target_uid,
                EXC_SOFTWARE,
                EXC_SOFT_SIGNAL,
                signo as i64,
            );
        }
    }

    /// Consumes a pending `WIFSTOPPED` (`(signo << 8) | 0x7F`) status for `wait4(..., WUNTRACED)`
    /// when `caller_pid` is the active tracer (or parent of a traced child).
    pub fn take_traced_stop_for_wait(
        &self,
        vfs: &RamFs,
        caller_pid: u32,
        req_pid: i32,
        options: i32,
        peek_only: bool,
    ) -> Option<ExitedChildInfo> {
        if (options & WUNTRACED_DARWIN) == 0 {
            return None;
        }
        if self.records.active_traced_stops.load(Ordering::Acquire) == 0 {
            return None;
        }
        let matched_peek = {
            let g = self.records.read();
            g.iter()
                .find(|(&tpid, rec)| {
                    rec.tracer_pid == Some(caller_pid)
                        && (req_pid <= 0 || tpid == (req_pid as u32))
                        && rec.pending_stop_wstatus.is_some()
                })
                .map(|(&tpid, rec)| (tpid, rec.pending_stop_wstatus.unwrap()))
        };
        let Some((peek_tpid, peek_ws)) = matched_peek else {
            return None;
        };
        let matched = if peek_only {
            Some((peek_tpid, peek_ws))
        } else {
            let mut g = self.records.write();
            let mut found = None;
            for (&tpid, rec) in g.iter_mut() {
                if rec.tracer_pid != Some(caller_pid) {
                    continue;
                }
                if req_pid > 0 && tpid != (req_pid as u32) {
                    continue;
                }
                if let Some(ws) = rec.pending_stop_wstatus.take() {
                    found = Some((tpid, ws));
                    break;
                }
            }
            found
        };
        let (tpid, wstatus) = matched?;
        let (pgid, uid) = {
            let pg = vfs.proc_signals.lock();
            pg.get(&tpid)
                .map(|m| (m.pgid.load(Ordering::Acquire), m.uid.load(Ordering::Acquire)))
                .unwrap_or((tpid, 0))
        };
        Some(ExitedChildInfo {
            pid: tpid,
            ppid: caller_pid,
            pgid,
            uid,
            wstatus,
        })
    }

    pub fn has_live_tracee_for_tracer(&self, vfs: &RamFs, tracer_pid: u32, req_pid: i32) -> bool {
        if self.records.active_records.load(Ordering::Acquire) == 0 {
            return false;
        }
        let tracees: alloc::vec::Vec<u32> = self
            .records
            .read()
            .iter()
            .filter(|(&tpid, r)| {
                r.tracer_pid == Some(tracer_pid) && (req_pid <= 0 || tpid == (req_pid as u32))
            })
            .map(|(&tpid, _)| tpid)
            .collect();
        if tracees.is_empty() {
            return false;
        }
        let pg = vfs.proc_signals.lock();
        tracees
            .into_iter()
            .any(|tpid| pg.get(&tpid).map(|m| m.sigs.strong_count() > 0).unwrap_or(false))
    }

    pub fn format_summary(&self) -> String {
        let exc_ports = rxnu_mig_iokit::mach_exc_ports_ops_count();
        format!(
            "exc_port_ops={} exc_upcalls={} ptrace_ops={} deny_attach={} attach_blocked={} attaches={} detaches={} continues={} kills={} mem_ops={}",
            exc_ports,
            self.exc_upcalls_delivered.load(Ordering::Acquire),
            self.ptrace_ops.load(Ordering::Acquire),
            self.deny_attach_calls.load(Ordering::Acquire),
            self.attach_blocked.load(Ordering::Acquire),
            self.attaches.load(Ordering::Acquire),
            self.detaches.load(Ordering::Acquire),
            self.continues.load(Ordering::Acquire),
            self.kills.load(Ordering::Acquire),
            self.memory_peeks_pokes.load(Ordering::Acquire)
        )
    }
}
