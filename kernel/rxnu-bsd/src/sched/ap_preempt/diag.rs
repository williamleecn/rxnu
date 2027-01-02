//! HID Mach Port Interactive Wakeup & Scheduler Exit/State Ring Telemetry Formatters.

use crate::sched::{qos_clutch, smp_preempt, SchedProcState, GLOBAL_PREEMPT_SCHED};
use alloc::sync::Arc;

use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

type ExitedRingEntry = (u32, u64, i32, u64, [u8; 28]);

#[repr(align(64))]
struct LastExitedRing(IrqRwLock<([ExitedRingEntry; 24], usize)>);

#[repr(align(64))]
struct LastStderrRing(IrqRwLock<([(u32, [u8; 160], usize); 16], usize)>);

static LAST_EXITED_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_STDERR_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_EXITED_RING: LastExitedRing =
    LastExitedRing(IrqRwLock::new(([(0, 0, 0, 0, [0; 28]); 24], 0)));
static LAST_STDERR_RING: LastStderrRing =
    LastStderrRing(IrqRwLock::new(([(0, [0; 160], 0); 16], 0)));

#[inline]
pub fn last_exited_count() -> usize {
    LAST_EXITED_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn last_stderr_count() -> usize {
    LAST_STDERR_COUNT.load(Ordering::Acquire)
}

fn snapshot_diag_rings() -> (([ExitedRingEntry; 24], usize), [(u32, [u8; 160], usize); 16]) {
    let exited = if LAST_EXITED_COUNT.load(Ordering::Acquire) == 0 {
        ([(0, 0, 0, 0, [0; 28]); 24], 0)
    } else {
        *LAST_EXITED_RING.0.read()
    };
    let stderr_snap = if LAST_STDERR_COUNT.load(Ordering::Acquire) == 0 {
        [(0, [0; 160], 0); 16]
    } else {
        LAST_STDERR_RING.0.read().0
    };
    (exited, stderr_snap)
}

pub fn record_pid_fd2_tail(pid: u32, bytes: &[u8]) {
    if pid <= 1 || bytes.is_empty() {
        return;
    }
    let mut g = LAST_STDERR_RING.0.write();
    let slot = g.0.iter().position(|e| e.0 == pid).unwrap_or_else(|| {
        let s = g.1 % 16;
        g.1 = g.1.wrapping_add(1);
        LAST_STDERR_COUNT.store(g.1, Ordering::Release);
        g.0[s] = (pid, [0; 160], 0);
        s
    });
    for &b in bytes {
        let ch = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
        let len = g.0[slot].2;
        if ch == b' ' && (len == 0 || g.0[slot].1[len - 1] == b' ') {
            continue;
        }
        if len < 160 {
            g.0[slot].1[len] = ch;
            g.0[slot].2 = len + 1;
        } else {
            g.0[slot].1.copy_within(1..160, 0);
            g.0[slot].1[159] = ch;
        }
    }
}

pub fn wake_hid_mach_port(port: &Arc<rxnu_mach::IpcPort>) {
    {
        let Some(mut g) = GLOBAL_PREEMPT_SCHED.try_lock() else {
            return;
        };
        let Some(sched) = g.as_mut() else {
            return;
        };
        let dst_pid = port.receiver_pid();
        if dst_pid > 0 {
            let dst_proc_opt = sched
                .tasks
                .iter()
                .find(|t| t.proc.pid == dst_pid && !matches!(t.state, SchedProcState::Exited(_)))
                .map(|t| Arc::clone(&t.proc));
            if let Some(dst_proc) = dst_proc_opt {
                let dst_kuid = port.kuid();
                let _ = sched.pump_process_workqueues(&dst_proc);
                for t in &mut sched.tasks {
                    if t.proc.pid != dst_pid
                        || !matches!(t.state, SchedProcState::SleepingUntilNs(_))
                        || t.sleep_is_post_syscall
                    {
                        continue;
                    }
                    if matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020) {
                        let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                        let (direct_match, ready) = {
                            let ipc = t.proc.task.ipc.read();
                            let direct = match ipc.lookup_receive_only(rp) {
                                Ok(p) => p.kuid() == dst_kuid,
                                Err(_) => false,
                            };
                            let is_ready = if direct {
                                !port.is_active() || port.pending_messages() > 0
                            } else {
                                !ipc.is_active_receive_or_pset(rp)
                                    || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
                            };
                            (direct, is_ready)
                        };
                        if ready {
                            t.state = SchedProcState::Ready;
                            sched.smp_balancer.invalidate_ready_bitmap();
                            qos_clutch::note_thread_interactive_wakeup(t.tid);
                            if direct_match {
                                break;
                            }
                        }
                    }
                }
                sched.notify_idle_aps_if_ready();
                drop(g);
                super::flush_deferred_ap_wake_on_current_cpu();
                return;
            }
        }
        let _ = sched.pump_all_workqueues();
        for (idx, t) in sched.tasks.iter_mut().enumerate() {
            if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall {
                continue;
            }
            if matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020) {
                let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
                let ready = {
                    let ipc = t.proc.task.ipc.read();
                    !ipc.is_active_receive_or_pset(rp)
                        || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
                };
                if ready {
                    t.state = SchedProcState::Ready;
                    sched.smp_balancer.note_ready_idx(idx);
                    qos_clutch::note_thread_interactive_wakeup(t.tid);
                }
            }
        }
        sched.notify_idle_aps_if_ready();
    }
    super::flush_deferred_ap_wake_on_current_cpu();
}

pub fn record_last_exited_proc(pid: u32, tid: u64, code_or_sig: i32, rip: u64, comm: &str) {
    let mut name = [0u8; 28];
    let src = comm.as_bytes();
    let n = src.len().min(28);
    name[..n].copy_from_slice(&src[..n]);
    let mut g = LAST_EXITED_RING.0.write();
    let idx = g.1 % 24;
    g.0[idx] = (pid, tid, code_or_sig, rip, name);
    g.1 = g.1.wrapping_add(1);
    LAST_EXITED_COUNT.store(g.1, Ordering::Release);
}

pub fn format_rxnu_sched_dump() -> alloc::string::String {
    use core::fmt::Write;
    let (all_len, rows) = {
        let g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_ref() else {
            return alloc::string::String::from("EMPTY\n");
        };
        let mut rows = alloc::vec::Vec::with_capacity(sched.tasks.len());
        for t in &sched.tasks {
            if matches!(t.state, SchedProcState::Exited(_) | SchedProcState::ParkedWorkq) {
                continue;
            }
            let role = sched.workq_pool.get(&t.tid).map(|b| b.owner);
            rows.push((
                alloc::sync::Arc::clone(&t.proc),
                t.tid,
                role,
                t.ctx.rip,
                t.ctx.rax,
                t.ctx.rdi,
                t.ctx.r8 as u32,
                t.state,
                t.sleep_is_post_syscall,
            ));
        }
        (sched.tasks.len(), rows)
    };
    let mut out = alloc::format!("PID\tTID\tWQ_ROLE\tRIP\tCOMM\tSTATE (all={})\n", all_len);
    for (proc, tid, role, rip, rax, rdi, pn, state, sleep_is_post) in rows {
        let st = match state {
            SchedProcState::Exited(_) | SchedProcState::ParkedWorkq => continue,
            SchedProcState::Running => alloc::string::String::from("Running"),
            SchedProcState::Ready if proc.task.is_task_or_thread_suspended(tid) => {
                alloc::string::String::from("Suspended")
            }
            SchedProcState::Ready => alloc::string::String::from("Runnable"),
            SchedProcState::BlockedWorkloopSync { wl_id, waiter_ident } => {
                alloc::format!("BlockedKeventWlSync(wl=0x{:x},waiter=0x{:x})", wl_id, waiter_ident)
            }
            SchedProcState::BlockedWait4 { target_pid, is_waitid, .. } => {
                alloc::format!("BlockedWait4(target={},waitid={})", target_pid, u8::from(is_waitid))
            }
            SchedProcState::BlockedUlock { key, deadline_ns, .. } => {
                alloc::format!("BlockedUlock(key=0x{:x},timed={})", key, u8::from(deadline_ns.is_some()))
            }
            SchedProcState::BlockedSemaphore { sem_kuid, deadline_ns } => {
                alloc::format!("BlockedSem(kuid={},timed={})", sem_kuid, u8::from(deadline_ns.is_some()))
            }
            SchedProcState::BlockedPsynch { is_cv, uaddr, .. } => {
                alloc::format!("BlockedPsynch{}(0x{:x})", if is_cv { "Cv" } else { "Mtx" }, uaddr)
            }
            SchedProcState::SleepingUntilNs(_)
                if !sleep_is_post && matches!(rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020) =>
            {
                let gid = proc.task.ipc.read().lookup_any_port(rxnu_mach::PortName(pn)).map(|p| p.kuid()).unwrap_or(0);
                alloc::format!("BlockedMachMsgRecv{{port_name=0x{:x},global_id={}}}", pn, gid)
            }
            SchedProcState::SleepingUntilNs(dl) if !sleep_is_post => {
                alloc::format!("BlockedSysRestart(rax=0x{:x},rdi=0x{:x},dl={})", rax & 0xFFFF_FFFF, rdi, dl)
            }
            SchedProcState::SleepingUntilNs(dl) => alloc::format!("BlockedSleepUntilNs({})", dl),
        };
        let comm = proc.comm.read().clone();
        let _ = writeln!(out, "{}\t0x{:x}\t{:?}\t0x{:x}\t{}\t{}", proc.pid, tid, role, rip, comm, st);
    }
    let ((ring, total), stderr_snap) = snapshot_diag_rings();
    let count = total.min(24);
    let start = total.saturating_sub(count);
    let _ = writeln!(out, "=== LAST_EXITED ({}) ===", count);
    for seq in start..total {
        let (pid, tid, code, rip, raw_comm) = ring[seq % 24];
        let end = raw_comm.iter().position(|&b| b == 0).unwrap_or(28);
        let comm = core::str::from_utf8(&raw_comm[..end]).unwrap_or("?");
        let err_tail = stderr_snap
            .iter()
            .find(|e| e.0 == pid && e.2 > 0)
            .and_then(|e| core::str::from_utf8(&e.1[..e.2]).ok())
            .unwrap_or("");
        let _ = writeln!(out, "EXIT pid={} tid=0x{:x} code={} rip=0x{:x} comm={} stderr={:?}", pid, tid, code, rip, comm, err_tail);
    }
    out
}

/// Lock-minimal active process (`PID\tCOMM`) + recent `LAST_EXITED` summary for
/// `kern.rxnu_sched_exit_summary` (`[1, 288]`), avoiding per-thread `ipc` lock scans.
pub fn format_rxnu_sched_exit_summary() -> alloc::string::String {
    format_rxnu_sched_exit_summary_for_proc(None)
}

pub fn format_rxnu_sched_exit_summary_for_proc(
    proc_opt: Option<&crate::proc::BsdProcess>,
) -> alloc::string::String {
    use core::fmt::Write;
    let procs = {
        let g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_ref() {
            let mut seen = smp_preempt::PidSeenSet::new();
            let mut list = alloc::vec::Vec::new();
            for t in &sched.tasks {
                if matches!(t.state, SchedProcState::Exited(_) | SchedProcState::ParkedWorkq) {
                    continue;
                }
                if seen.insert(t.proc.pid) {
                    list.push((t.proc.pid, Arc::clone(&t.proc.comm)));
                }
            }
            list
        } else {
            drop(g);
            if let Some(caller) = proc_opt {
                let ps = caller.vfs.proc_signals.read();
                ps.iter()
                    .filter(|(_, m)| m.sigs.strong_count() > 0)
                    .map(|(&pid, m)| (pid, Arc::clone(&m.comm)))
                    .collect()
            } else {
                alloc::vec::Vec::new()
            }
        }
    };
    let mut out = alloc::format!("PID\tCOMM (procs={})\n", procs.len());
    for (pid, comm_lock) in procs {
        let comm = comm_lock.read().clone();
        let _ = writeln!(out, "{}\t{}", pid, comm);
    }
    let ((ring, total), stderr_snap) = snapshot_diag_rings();
    let count = total.min(24);
    let start = total.saturating_sub(count);
    let _ = writeln!(out, "=== LAST_EXITED ({}) ===", count);
    for seq in start..total {
        let (pid, tid, code, rip, raw_comm) = ring[seq % 24];
        let end = raw_comm.iter().position(|&b| b == 0).unwrap_or(28);
        let comm = core::str::from_utf8(&raw_comm[..end]).unwrap_or("?");
        let err_tail = stderr_snap
            .iter()
            .find(|e| e.0 == pid && e.2 > 0)
            .and_then(|e| core::str::from_utf8(&e.1[..e.2]).ok())
            .unwrap_or("");
        let _ = writeln!(
            out,
            "EXIT pid={} tid=0x{:x} code={} rip=0x{:x} comm={} stderr={:?}",
            pid, tid, code, rip, comm, err_tail
        );
    }
    out
}
