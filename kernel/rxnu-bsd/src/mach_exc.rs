//! Stage M57 (`v10.2.0`) — Darwin Mach Exception Upcall Engine (`exc 2401` / `mach_exc 2405`)
//! & BSD `#26 ptrace` (`PT_TRACE_ME`, `PT_READ_I`/`D`, `PT_WRITE_I`/`D`, `PT_CONTINUE`, `PT_STEP`,
//! `PT_KILL`, `PT_ATTACH`, `PT_ATTACHEXC`, `PT_DETACH`, `PT_SIGEXC`, `PT_THUPDATE`, `PT_DENY_ATTACH`)
//! with Live `kinfo_proc` `P_TRACED` (`0x800`) Reflection & `wait4(..., WUNTRACED)` Stop Reporting.

use crate::errno::{BsdResult, Errno};
use crate::mach_exc_consts::*;
use crate::proc::BsdProcess;
use crate::signal::{SIGCHLD, SIGKILL, SIGSEGV};
use crate::vfs::{ExitedChildInfo, RamFs};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;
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

pub struct MachExceptionPtraceSubsystem {
    records: IrqSpinLock<BTreeMap<u32, ProcTraceRecord>>,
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
            records: IrqSpinLock::new(BTreeMap::new()),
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

    /// Returns additional `p_flag` bits (`P_TRACED | P_LNOATTACH | P_SIGEXC`) for `pid`.
    pub fn proc_p_flags(&self, pid: u32) -> u32 {
        self.records
            .lock()
            .get(&pid)
            .map(|r| r.p_flags)
            .unwrap_or(0)
    }

    /// Copies `P_LNOATTACH` inheritance on `fork` (note: `P_TRACED` is NOT inherited across `fork`).
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let parent_noattach = self
            .records
            .lock()
            .get(&parent_pid)
            .map(|r| r.p_flags & P_LNOATTACH)
            .unwrap_or(0);
        if parent_noattach != 0 {
            self.records
                .lock()
                .entry(child_pid)
                .or_default()
                .p_flags |= P_LNOATTACH;
        }
    }

    /// Registers `#519 SYS_REGISTER_UEXC_HANDLER` user-space exception handler stack & PC.
    pub fn register_uexc_handler(&self, pid: u32, stack_sp: u64, handler_pc: u64) {
        let mut g = self.records.lock();
        let rec = g.entry(pid).or_default();
        rec.uexc_handler_sp = stack_sp;
        rec.uexc_handler_va = handler_pc;
    }

    pub fn uexc_handler(&self, pid: u32) -> Option<(u64, u64)> {
        let g = self.records.lock();
        let rec = g.get(&pid)?;
        if rec.uexc_handler_va != 0 {
            Some((rec.uexc_handler_sp, rec.uexc_handler_va))
        } else {
            None
        }
    }

    /// Cleans up tracing metadata when `exiting_pid` terminates (also detaching any tracees it owned).
    pub fn cleanup_on_exit(&self, exiting_pid: u32) {
        let mut g = self.records.lock();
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
        let has_sigexc = self
            .records
            .lock()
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
        let mut matched: Option<(u32, i32)> = None;
        {
            let mut g = self.records.lock();
            for (&tpid, rec) in g.iter_mut() {
                if rec.tracer_pid != Some(caller_pid) {
                    continue;
                }
                if req_pid > 0 && tpid != (req_pid as u32) {
                    continue;
                }
                if let Some(ws) = rec.pending_stop_wstatus {
                    if !peek_only {
                        rec.pending_stop_wstatus = None;
                    }
                    matched = Some((tpid, ws));
                    break;
                }
            }
        }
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
        let tracees: alloc::vec::Vec<u32> = self
            .records
            .lock()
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

    fn resolve_live_target(
        vfs: &RamFs,
        target_pid: u32,
    ) -> BsdResult<(Arc<MachTaskContext>, u32)> {
        let g = vfs.proc_signals.lock();
        let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if meta.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        let task = meta.task.upgrade().ok_or(Errno::Esrch)?;
        let uid = meta.uid.load(Ordering::Acquire);
        Ok((task, uid))
    }

    /// Evaluates `#26 SYS_PTRACE` (`ptrace(int request, pid_t pid, caddr_t addr, int data)`).
    pub fn handle_ptrace(
        &self,
        vfs: &RamFs,
        caller: &Arc<BsdProcess>,
        request: i32,
        pid_raw: i32,
        addr: u64,
        data: i32,
    ) -> BsdResult<i64> {
        self.ptrace_ops.fetch_add(1, Ordering::Relaxed);
        match request {
            PT_DENY_ATTACH => {
                self.deny_attach_calls.fetch_add(1, Ordering::Relaxed);
                let already_traced = {
                    let mut g = self.records.lock();
                    let rec = g.entry(caller.pid).or_default();
                    if (rec.p_flags & P_TRACED) != 0 {
                        true
                    } else {
                        rec.p_flags |= P_LNOATTACH;
                        false
                    }
                };
                if already_traced {
                    let _ = vfs.signal_pid(caller.pid, SIGSEGV);
                }
                Ok(0)
            }

            PT_TRACE_ME => {
                if caller.pid <= 1 {
                    return Err(Errno::Eperm);
                }
                let mut g = self.records.lock();
                let rec = g.entry(caller.pid).or_default();
                if (rec.p_flags & (P_TRACED | P_LNOATTACH)) != 0 {
                    return Err(Errno::Ebusy);
                }
                rec.p_flags |= P_TRACED;
                rec.tracer_pid = Some(caller.ppid);
                Ok(0)
            }

            PT_SIGEXC => {
                let mut g = self.records.lock();
                g.entry(caller.pid).or_default().p_flags |= P_SIGEXC;
                Ok(0)
            }

            PT_FORCEQUOTA => {
                if caller.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                Ok(0)
            }

            PT_ATTACH | PT_ATTACHEXC => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                if target_pid == caller.pid {
                    return Err(Errno::Einval);
                }
                let (target_task, target_uid) = Self::resolve_live_target(vfs, target_pid)?;
                let caller_euid = caller.euid.load(Ordering::Acquire);
                if caller_euid != 0 && caller_euid != target_uid {
                    return Err(Errno::Eperm);
                }

                {
                    let mut g = self.records.lock();
                    let rec = g.entry(target_pid).or_default();
                    if (rec.p_flags & (P_LNOATTACH | P_TRACED)) != 0 {
                        self.attach_blocked.fetch_add(1, Ordering::Relaxed);
                        return Err(Errno::Ebusy);
                    }
                    rec.p_flags |= P_TRACED;
                    if request == PT_ATTACHEXC {
                        rec.p_flags |= P_SIGEXC;
                    }
                    rec.tracer_pid = Some(caller.pid);
                    rec.pending_stop_wstatus =
                        Some(((DARWIN_SIGSTOP as i32) << 8) | WSTOPPED_STATUS_LOW);
                }

                target_task.set_suspended(true);
                self.attaches.fetch_add(1, Ordering::Relaxed);

                if request == PT_ATTACHEXC {
                    let tid = ((target_pid as u64) << 16) | 1;
                    // Deliver to target's registered exception port (inherited or explicit), or fallback to tracer's!
                    if !self.deliver_task_exception(
                        &target_task,
                        target_pid,
                        tid,
                        target_uid,
                        EXC_SOFTWARE,
                        EXC_SOFT_SIGNAL,
                        DARWIN_SIGSTOP as i64,
                    ) {
                        let _ = self.deliver_task_exception(
                            &caller.task,
                            target_pid,
                            tid,
                            target_uid,
                            EXC_SOFTWARE,
                            EXC_SOFT_SIGNAL,
                            DARWIN_SIGSTOP as i64,
                        );
                    }
                }
                let _ = vfs.signal_pid(caller.pid, SIGCHLD);
                Ok(0)
            }

            PT_DETACH => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                if !(0..=31).contains(&data) {
                    return Err(Errno::Einval);
                }
                let (target_task, _) = Self::resolve_live_target(vfs, target_pid)?;
                {
                    let mut g = self.records.lock();
                    let rec = g.get_mut(&target_pid).ok_or(Errno::Eperm)?;
                    if rec.tracer_pid != Some(caller.pid) || (rec.p_flags & P_TRACED) == 0 {
                        return Err(Errno::Eperm);
                    }
                    rec.p_flags &= !(P_TRACED | P_SIGEXC);
                    rec.tracer_pid = None;
                    rec.pending_stop_wstatus = None;
                }
                target_task.set_suspended(false);
                if data > 0 {
                    let _ = vfs.signal_pid(target_pid, data as u32);
                }
                self.detaches.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }

            PT_CONTINUE | PT_STEP | PT_THUPDATE => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                let sig = if request == PT_THUPDATE {
                    if addr == 0 {
                        0
                    } else {
                        data
                    }
                } else {
                    data
                };
                if !(0..=31).contains(&sig) {
                    return Err(Errno::Einval);
                }
                let (target_task, _) = Self::resolve_live_target(vfs, target_pid)?;
                {
                    let mut g = self.records.lock();
                    let rec = g.get_mut(&target_pid).ok_or(Errno::Eperm)?;
                    if rec.tracer_pid != Some(caller.pid) || (rec.p_flags & P_TRACED) == 0 {
                        return Err(Errno::Eperm);
                    }
                    rec.pending_stop_wstatus = if request == PT_STEP {
                        Some(((DARWIN_SIGTRAP as i32) << 8) | WSTOPPED_STATUS_LOW)
                    } else {
                        None
                    };
                }
                target_task.set_suspended(false);
                if sig > 0 {
                    let _ = vfs.signal_pid(target_pid, sig as u32);
                }
                self.continues.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }

            PT_KILL => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                let (target_task, _) = Self::resolve_live_target(vfs, target_pid)?;
                {
                    let mut g = self.records.lock();
                    let rec = g.get_mut(&target_pid).ok_or(Errno::Eperm)?;
                    if rec.tracer_pid != Some(caller.pid) || (rec.p_flags & P_TRACED) == 0 {
                        return Err(Errno::Eperm);
                    }
                    rec.p_flags &= !(P_TRACED | P_SIGEXC);
                    rec.tracer_pid = None;
                    rec.pending_stop_wstatus = None;
                }
                target_task.set_suspended(false);
                vfs.signal_pid(target_pid, SIGKILL)?;
                self.kills.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }

            PT_READ_I | PT_READ_D | PT_READ_U => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                let (target_task, _) = Self::resolve_live_target(vfs, target_pid)?;
                {
                    let g = self.records.lock();
                    let rec = g.get(&target_pid).ok_or(Errno::Eperm)?;
                    if rec.tracer_pid != Some(caller.pid) || (rec.p_flags & P_TRACED) == 0 {
                        return Err(Errno::Eperm);
                    }
                }
                if request == PT_READ_U {
                    return Ok(0);
                }
                let bytes = target_task
                    .vm
                    .lock()
                    .read_user_bytes(addr, 4)
                    .map_err(|_| Errno::Efault)?;
                self.memory_peeks_pokes.fetch_add(1, Ordering::Relaxed);
                let word = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                Ok(word as i64)
            }

            PT_WRITE_I | PT_WRITE_D | PT_WRITE_U => {
                if pid_raw <= 1 {
                    return Err(Errno::Eperm);
                }
                let target_pid = pid_raw as u32;
                let (target_task, _) = Self::resolve_live_target(vfs, target_pid)?;
                {
                    let g = self.records.lock();
                    let rec = g.get(&target_pid).ok_or(Errno::Eperm)?;
                    if rec.tracer_pid != Some(caller.pid) || (rec.p_flags & P_TRACED) == 0 {
                        return Err(Errno::Eperm);
                    }
                }
                if request != PT_WRITE_U {
                    let cr3 = {
                        let mut vm = target_task.vm.lock();
                        vm.write_user_bytes(addr, &data.to_le_bytes())
                            .map_err(|_| Errno::Efault)?;
                        vm.cr3_phys()
                    };
                    if cr3 != 0 {
                        let _ = rxnu_hal::smp_tlb::shootdown_tlb_for_cr3(cr3, addr & !0xFFF, 1);
                    }
                    self.memory_peeks_pokes.fetch_add(1, Ordering::Relaxed);
                }
                Ok(0)
            }

            _ => Err(Errno::Einval),
        }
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
