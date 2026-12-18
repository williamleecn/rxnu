#![forbid(unsafe_code)]

//! Stage M47 (`v8.2.0`) & Wave 15 (`Phase LI`, `M254`, `v50.0.0`) — True 4-Core Hardware AP
//! Ring 3 Concurrent Preemptive User Execution (`CPU#0..CPU#3` symmetric Ring-0 supervisor/worker
//! dispatch via `Vector 0x44` + per-CPU LAPIC timer).

use super::{
    wait_sig::{
        build_ring3_signal_handler_context_for_thread, prepare_interrupted_restart_ctx_for_signal,
    },
    SchedProcState, SchedulerInner, GLOBAL_PREEMPT_SCHED,
};
use crate::errno::Errno;
use crate::signal::SignalDisposition;
use crate::vfs::pump_hw_network_io;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use rxnu_hal::apic::{start_lapic_periodic_timer, stop_lapic_timer};
use rxnu_hal::arch::{current_cpu_slot, run_forked_ring3_context, wait_for_interrupt_once, SavedRing3Context};
use rxnu_hal::smp_tlb::{
    cpu_active_cr3, online_cpu_mask, register_ap_ring3_worker, wake_aps_on_mask, MAX_SMP_CPUS,
};
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

const IDLE_TASK_IDX: usize = usize::MAX;

static AP_PREEMPT_SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static AP_PREEMPT_LAPIC_COUNT: AtomicU32 = AtomicU32::new(50_000);
static LAST_MAIN_EXIT_CODE: AtomicI64 = AtomicI64::new(0);
static PER_CPU_ACTIVE_TASK_IDX: [AtomicUsize; MAX_SMP_CPUS] = [
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
    AtomicUsize::new(IDLE_TASK_IDX),
];

#[inline]
pub fn is_ap_preempt_session_active() -> bool {
    AP_PREEMPT_SESSION_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn cpu_active_task_idx(cpu_slot: usize) -> usize {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[cpu_slot].load(Ordering::Acquire)
    } else {
        IDLE_TASK_IDX
    }
}

#[inline]
pub fn set_cpu_active_task_idx(cpu_slot: usize, task_idx: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[cpu_slot].store(task_idx, Ordering::Release);
    }
}

#[inline]
pub fn record_last_main_exit_code(code: i64) {
    LAST_MAIN_EXIT_CODE.store(code, Ordering::Release);
}

pub fn active_ap_runner_count() -> usize {
    let mut cnt = 0usize;
    for slot in 1..MAX_SMP_CPUS {
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) != IDLE_TASK_IDX {
            cnt += 1;
        }
    }
    cnt
}

pub fn is_idx_or_cr3_active_on_any_cpu(idx: usize, cr3_phys: u64) -> bool {
    let online = online_cpu_mask();
    for slot in 0..MAX_SMP_CPUS {
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == idx {
            return true;
        }
        if cr3_phys != 0 && cpu_active_cr3(slot) == cr3_phys {
            return true;
        }
    }
    false
}

pub fn adjust_active_indices_after_remove(removed_idx: usize) {
    for slot in 0..MAX_SMP_CPUS {
        let cur = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if cur != IDLE_TASK_IDX && cur > removed_idx {
            PER_CPU_ACTIVE_TASK_IDX[slot].store(cur - 1, Ordering::Release);
        }
    }
}

pub(crate) fn snapshot_active_state_for_compaction() -> ([usize; MAX_SMP_CPUS], [u64; MAX_SMP_CPUS]) {
    let online = online_cpu_mask();
    let mut idxs = [IDLE_TASK_IDX; MAX_SMP_CPUS];
    let mut cr3s = [0u64; MAX_SMP_CPUS];
    for slot in 0..MAX_SMP_CPUS {
        idxs[slot] = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if (online & (1u64 << slot)) != 0 {
            cr3s[slot] = cpu_active_cr3(slot);
        }
    }
    (idxs, cr3s)
}

pub(crate) fn remap_active_indices_after_compaction(
    old_idxs: &[usize; MAX_SMP_CPUS],
    new_idxs: &[usize; MAX_SMP_CPUS],
) {
    for slot in 0..MAX_SMP_CPUS {
        let old = old_idxs[slot];
        let new = new_idxs[slot];
        if old != IDLE_TASK_IDX && old != new {
            let _ = PER_CPU_ACTIVE_TASK_IDX[slot].compare_exchange(
                old,
                new,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }
}

pub fn any_other_cpu_running_pid(caller_cpu: usize, pid: u32) -> bool {
    let g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_ref() else {
        return false;
    };
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller_cpu {
            continue;
        }
        let idx = PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire);
        if let Some(t) = sched.tasks.get(idx) {
            if t.proc.pid == pid {
                return true;
            }
        }
    }
    false
}

/// Marks all sibling threads of `pid` (`i != cur`) as `Exited(0)` and waits briefly outside
/// `GLOBAL_PREEMPT_SCHED` for any remote core executing a sibling thread to vacate `pid`'s `CR3`.
pub fn drain_sibling_threads_before_exec(pid: u32) {
    let caller_cpu = current_cpu_slot();
    {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_mut() {
            let cur = sched.active_idx();
            sched.cleanup_workq_for_pid(pid);
            sched.smp_balancer.note_pending_exec(pid);
            let mut marked_any = false;
            for (i, t) in sched.tasks.iter_mut().enumerate() {
                if i != cur && t.proc.pid == pid {
                    t.state = SchedProcState::Exited(0);
                    marked_any = true;
                }
            }
            if marked_any {
                sched.note_has_exited_tasks();
            }
        }
    }
    if !is_ap_preempt_session_active() {
        return;
    }
    for _ in 0..2_000_000 {
        if !any_other_cpu_running_pid(caller_cpu, pid) {
            break;
        }
        core::hint::spin_loop();
    }
}

/// Wakes up to `ready_count` genuinely idle online Application Processors (`CPU 1..N-1`) via `Vector 0x44`.
pub fn wake_idle_aps_for_ready_count(ready_count: usize) {
    if ready_count == 0 || !is_ap_preempt_session_active() {
        return;
    }
    let caller = current_cpu_slot();
    let online = online_cpu_mask();
    let mut target_mask = 0u64;
    let mut picked = 0usize;
    for slot in 0..MAX_SMP_CPUS {
        if slot == caller {
            continue;
        }
        if picked >= ready_count {
            break;
        }
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if PER_CPU_ACTIVE_TASK_IDX[slot].load(Ordering::Acquire) == IDLE_TASK_IDX {
            target_mask |= 1u64 << slot;
            picked += 1;
        }
    }
    if target_mask != 0 {
        let _ = wake_aps_on_mask(target_mask);
    }
}

impl SchedulerInner {
    pub fn claim_ready_task_for_cpu(
        &mut self,
        cpu_slot: usize,
    ) -> Option<(SavedRing3Context, usize)> {
        let limit = self.tasks.len().saturating_add(1);
        for _ in 0..limit {
            let (next_idx, _cpu, _stole) = self
                .smp_balancer
                .select_next_ready_task_for_cpu(cpu_slot, &self.tasks, IDLE_TASK_IDX)?;
            self.tasks[next_idx].state = SchedProcState::Running;
            set_cpu_active_task_idx(cpu_slot, next_idx);
            if cpu_slot == 0 {
                self.current_idx = next_idx;
            }
            self.context_switches += 1;

            let next_tid = self.tasks[next_idx].tid;
            let proc = Arc::clone(&self.tasks[next_idx].proc);
            let disp_opt = proc
                .signals
                .lock()
                .take_next_disposition_for_thread(proc.pid, next_tid);
            if let Some(disp) = disp_opt {
                match disp {
                    SignalDisposition::InvokeHandler { sig, action } => {
                        if self.tasks[next_idx].io_wait_deadline_ns.is_some()
                            && !self.tasks[next_idx].sleep_is_post_syscall
                        {
                            prepare_interrupted_restart_ctx_for_signal(
                                &mut self.tasks[next_idx],
                                action.sa_flags,
                            );
                        }
                        let saved = self.tasks[next_idx].ctx;
                        if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
                            &proc, next_tid, sig, &action, 0, 0, 0, 0, saved,
                        ) {
                            sig_ctx.rflags |= 0x200;
                            self.tasks[next_idx].ctx = sig_ctx;
                        }
                    }
                    SignalDisposition::TerminateDefault { sig } => {
                        self.record_task_exit_bookkeeping(next_idx, -(sig as i32), true);
                        set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
                        continue;
                    }
                }
            }
            return Some((self.tasks[next_idx].ctx, self.ready_runnable_count()));
        }
        None
    }

    pub(crate) fn has_any_timed_sleeper_or_workq_timer(&self) -> bool {
        if self.earliest_workq_timer_deadline_ns().is_some() {
            return true;
        }
        self.tasks.iter().any(|t| {
            matches!(
                t.state,
                SchedProcState::SleepingUntilNs(_)
                    | SchedProcState::BlockedUlock {
                        deadline_ns: Some(_),
                        ..
                    }
                    | SchedProcState::BlockedSemaphore {
                        deadline_ns: Some(_),
                        ..
                    }
                    | SchedProcState::BlockedPsynch {
                        is_cv: true,
                        deadline_ns: Some(_),
                        ..
                    }
            )
        })
    }

    /// Breaks an unrecoverable single-threaded self-wait when 0 CPUs are running, 0 tasks are ready,
    /// and 0 timers remain.
    pub(crate) fn break_deadlocked_untimed_waiter(&mut self) -> bool {
        for t in &mut self.tasks {
            match t.state {
                SchedProcState::BlockedSemaphore { .. } => {
                    t.ctx.rax = 0;
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedPsynch { is_cv, uaddr, .. } => {
                    crate::psynch::global_psynch_detach_thread(t.tid, Some(uaddr), false);
                    super::ulock_turnstile::detach_turnstile_thread(t.tid, false);
                    t.proc.psynch.remove_waiter(uaddr, t.tid);
                    t.ctx.rax = if is_cv { crate::psynch_consts::PTHRW_INC as u64 } else { 0 };
                    t.ctx.rflags &= !1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedUlock { no_errno, .. } => {
                    super::ulock_turnstile::detach_turnstile_thread(t.tid, true);
                    if no_errno {
                        t.ctx.rax = (-(Errno::Etimedout.code() as i64)) as u64;
                        t.ctx.rflags &= !1u64;
                    } else {
                        t.ctx.rax = Errno::Etimedout.code() as u64;
                        t.ctx.rflags |= 1u64;
                    }
                    t.state = SchedProcState::Ready;
                    return true;
                }
                SchedProcState::BlockedWait4 { .. } => {
                    t.ctx.rax = Errno::Echild.code() as u64;
                    t.ctx.rflags |= 1u64;
                    t.state = SchedProcState::Ready;
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

fn ap_preempt_worker_entry(cpu_slot: usize, _apic_id: u8) {
    let lapic_cnt = AP_PREEMPT_LAPIC_COUNT.load(Ordering::Acquire);
    while is_ap_preempt_session_active() {
        let claimed = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            g.as_mut().and_then(|s| s.claim_ready_task_for_cpu(cpu_slot))
        };
        drop(super::smp_preempt::take_deferred_reaped_tasks());
        let Some((ctx, rem_ready)) = claimed else {
            set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
            break;
        };
        wake_idle_aps_for_ready_count(rem_ready);
        start_lapic_periodic_timer(lapic_cnt);
        let _ = run_forked_ring3_context(&ctx);
        stop_lapic_timer();
        set_cpu_active_task_idx(cpu_slot, IDLE_TASK_IDX);
        drop(super::smp_preempt::take_deferred_reaped_tasks());
    }
}

pub(crate) fn bsp_preempt_supervisor_loop(lapic_initial_count: u32) -> Result<i64, HalError> {
    for slot in 0..MAX_SMP_CPUS {
        PER_CPU_ACTIVE_TASK_IDX[slot].store(IDLE_TASK_IDX, Ordering::Release);
    }
    LAST_MAIN_EXIT_CODE.store(0, Ordering::Release);
    AP_PREEMPT_LAPIC_COUNT.store(lapic_initial_count, Ordering::Release);
    register_ap_ring3_worker(Some(ap_preempt_worker_entry));
    AP_PREEMPT_SESSION_ACTIVE.store(true, Ordering::SeqCst);

    loop {
        pump_hw_network_io();
        let (vfs_opt, reaped_tasks, step) = {
            let mut g = GLOBAL_PREEMPT_SCHED.lock();
            let Some(sched) = g.as_mut() else {
                break;
            };
            let vfs_opt = sched.tasks.first().map(|t| Arc::clone(&t.proc.vfs));
            sched.wake_expired_sleepers(monotonic_ns());
            let _ = sched.pump_all_workqueues();
            let reaped_tasks = sched.take_pruned_inactive_exited_tasks();

            let next_step = if let Some((ctx, rem_ready)) = sched.claim_ready_task_for_cpu(0) {
                Some(Ok((ctx, rem_ready)))
            } else {
                set_cpu_active_task_idx(0, IDLE_TASK_IDX);
                let any_running = active_ap_runner_count() > 0
                    || sched.tasks.iter().any(|t| t.state == SchedProcState::Running);
                let any_timed = sched.has_any_timed_sleeper_or_workq_timer();
                if !any_running && !any_timed {
                    if sched.break_deadlocked_untimed_waiter() {
                        Some(Err(true))
                    } else {
                        None
                    }
                } else {
                    let rem = sched.ready_runnable_count();
                    if rem > 0 {
                        wake_idle_aps_for_ready_count(rem);
                    }
                    Some(Err(false))
                }
            };
            (vfs_opt, reaped_tasks, next_step)
        };
        drop(reaped_tasks);
        if let Some(ref vfs) = vfs_opt {
            let _ = vfs.poll_console_serial_rx();
        }

        match step {
            Some(Ok((ctx, rem_ready))) => {
                wake_idle_aps_for_ready_count(rem_ready);
                start_lapic_periodic_timer(lapic_initial_count);
                let _ = run_forked_ring3_context(&ctx)?;
                stop_lapic_timer();
                set_cpu_active_task_idx(0, IDLE_TASK_IDX);
            }
            Some(Err(true)) => continue,
            Some(Err(false)) => {
                // Use a fast idle wakeup cadence (~2.5ms on QEMU HVF) so VirtIO-HID mouse/keyboard
                // polling and 60Hz VBL notifications are never delayed by the full preemption slice.
                let idle_lapic_cnt = (lapic_initial_count / 4).clamp(62_500, 250_000);
                start_lapic_periodic_timer(idle_lapic_cnt);
                pump_hw_network_io();
                if let Some(vfs) = vfs_opt {
                    let _ = vfs.poll_console_serial_rx();
                }
                wait_for_interrupt_once();
            }
            None => break,
        }
    }

    AP_PREEMPT_SESSION_ACTIVE.store(false, Ordering::SeqCst);
    for _ in 0..2_000_000 {
        if active_ap_runner_count() == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    register_ap_ring3_worker(None);
    drop(super::smp_preempt::take_deferred_reaped_tasks());
    Ok(LAST_MAIN_EXIT_CODE.load(Ordering::Acquire))
}

type ExitedRingEntry = (u32, u64, i32, u64, [u8; 28]);
static LAST_EXITED_RING: rxnu_hal::sync::IrqSpinLock<([ExitedRingEntry; 24], usize)> =
    rxnu_hal::sync::IrqSpinLock::new(([(0, 0, 0, 0, [0; 28]); 24], 0));
static LAST_STDERR_RING: rxnu_hal::sync::IrqSpinLock<([(u32, [u8; 160], usize); 16], usize)> =
    rxnu_hal::sync::IrqSpinLock::new(([(0, [0; 160], 0); 16], 0));

pub fn record_pid_fd2_tail(pid: u32, bytes: &[u8]) {
    if pid <= 1 || bytes.is_empty() {
        return;
    }
    let mut g = LAST_STDERR_RING.lock();
    let slot = g.0.iter().position(|e| e.0 == pid).unwrap_or_else(|| {
        let s = g.1 % 16;
        g.1 = g.1.wrapping_add(1);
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
    let Some(mut g) = super::GLOBAL_PREEMPT_SCHED.try_lock() else {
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
                        let ipc = t.proc.task.ipc.lock();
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
                        super::qos_clutch::note_thread_interactive_wakeup(t.tid);
                        if direct_match {
                            break;
                        }
                    }
                }
            }
            sched.notify_idle_aps_if_ready();
            return;
        }
    }
    let _ = sched.pump_all_workqueues();
    for t in &mut sched.tasks {
        if !matches!(t.state, SchedProcState::SleepingUntilNs(_)) || t.sleep_is_post_syscall {
            continue;
        }
        if matches!(t.ctx.rax & 0xFFFF_FFFF, 0x0100_001F | 0x0100_0020) {
            let rp = rxnu_mach::PortName(t.ctx.r8 as u32);
            let ready = {
                let ipc = t.proc.task.ipc.lock();
                !ipc.is_active_receive_or_pset(rp)
                    || ipc.pending_messages_on_port_or_pset(rp).unwrap_or(0) > 0
            };
            if ready {
                t.state = SchedProcState::Ready;
                super::qos_clutch::note_thread_interactive_wakeup(t.tid);
            }
        }
    }
    sched.notify_idle_aps_if_ready();
}

pub fn record_last_exited_proc(pid: u32, tid: u64, code_or_sig: i32, rip: u64, comm: &str) {
    let mut name = [0u8; 28];
    let src = comm.as_bytes();
    let n = src.len().min(28);
    name[..n].copy_from_slice(&src[..n]);
    let mut g = LAST_EXITED_RING.lock();
    let idx = g.1 % 24;
    g.0[idx] = (pid, tid, code_or_sig, rip, name);
    g.1 = g.1.wrapping_add(1);
}

pub fn format_rxnu_sched_dump() -> alloc::string::String {
    use core::fmt::Write;
    let (all_len, rows) = {
        let g = super::GLOBAL_PREEMPT_SCHED.lock();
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
                let gid = proc.task.ipc.lock().lookup_any_port(rxnu_mach::PortName(pn)).map(|p| p.kuid()).unwrap_or(0);
                alloc::format!("BlockedMachMsgRecv{{port_name=0x{:x},global_id={}}}", pn, gid)
            }
            SchedProcState::SleepingUntilNs(dl) if !sleep_is_post => {
                alloc::format!("BlockedSysRestart(rax=0x{:x},rdi=0x{:x},dl={})", rax & 0xFFFF_FFFF, rdi, dl)
            }
            SchedProcState::SleepingUntilNs(dl) => alloc::format!("BlockedSleepUntilNs({})", dl),
        };
        let comm = proc.comm.lock().clone();
        let _ = writeln!(out, "{}\t0x{:x}\t{:?}\t0x{:x}\t{}\t{}", proc.pid, tid, role, rip, comm, st);
    }
    let (ring, total) = *LAST_EXITED_RING.lock();
    let stderr_snap = LAST_STDERR_RING.lock().0;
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
        let g = super::GLOBAL_PREEMPT_SCHED.lock();
        if let Some(sched) = g.as_ref() {
            let mut seen = super::smp_preempt::PidSeenSet::new();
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
                let ps = caller.vfs.proc_signals.lock();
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
        let comm = comm_lock.lock().clone();
        let _ = writeln!(out, "{}\t{}", pid, comm);
    }
    let (ring, total) = *LAST_EXITED_RING.lock();
    let stderr_snap = LAST_STDERR_RING.lock().0;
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
