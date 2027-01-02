#![forbid(unsafe_code)]

//! BSD `#26 SYS_PTRACE` (`ptrace(int request, pid_t pid, caddr_t addr, int data)`)
//! Attach / Detach / Continue / Step / Kill / Peek-Poke & `PT_DENY_ATTACH` Dispatcher.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::MachTaskContext;

use crate::errno::{BsdResult, Errno};
use crate::mach_exc_consts::*;
use crate::proc::BsdProcess;
use crate::signal::{SIGCHLD, SIGKILL, SIGSEGV};
use crate::vfs::RamFs;

use super::MachExceptionPtraceSubsystem;

impl MachExceptionPtraceSubsystem {
    fn resolve_live_target(
        vfs: &RamFs,
        target_pid: u32,
    ) -> BsdResult<(Arc<MachTaskContext>, u32)> {
        let g = vfs.proc_signals.read();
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
                    let mut g = self.records.write();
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
                let mut g = self.records.write();
                let rec = g.entry(caller.pid).or_default();
                if (rec.p_flags & (P_TRACED | P_LNOATTACH)) != 0 {
                    return Err(Errno::Ebusy);
                }
                rec.p_flags |= P_TRACED;
                rec.tracer_pid = Some(caller.ppid);
                Ok(0)
            }

            PT_SIGEXC => {
                let mut g = self.records.write();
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
                    let mut g = self.records.write();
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
                    let mut g = self.records.write();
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
                    let mut g = self.records.write();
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
                    let mut g = self.records.write();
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
                    let g = self.records.read();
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
                    let g = self.records.read();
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
}
