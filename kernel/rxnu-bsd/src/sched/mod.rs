#![forbid(unsafe_code)]

//! `rxnu-bsd::sched` — 100% `#![forbid(unsafe_code)]` Hardware-Preemptive Multi-Process & Multi-Thread Scheduler
//! supporting `#PF` Demand Paging / CoW, user-mode CPU exception isolation, stackless blocking I/O & `kevent`
//! rescheduling, `ppid`-scoped `wait4`/`waitid`, true `monotonic_ns()` deadline sleep (`hlt`), `bsdthread`,
//! `workq` / `workloop` upcalls (`workq_sched`), `psynch`, and `ulock`!

use crate::errno::Errno;
use crate::proc::{BsdProcess, ExecLaunchState};
use crate::signal::{encode_exit_or_signal_wstatus, SignalDisposition};
use crate::syscall::{
    encode_waitid_siginfo, translate_waitid_target, SyscallStats, XnuSyscallRouter,
    DARWIN_SIGINFO_SIZE, SYS_ACCEPT, SYS_ACCEPT_NOCANCEL, SYS_EXECVE, SYS_EXIT, SYS_FORK,
    SYS_POLL, SYS_POLL_NOCANCEL, SYS_PSELECT, SYS_PSELECT_NOCANCEL, SYS_READ,
    SYS_READV, SYS_READV_NOCANCEL, SYS_READ_NOCANCEL, SYS_RECVFROM, SYS_RECVFROM_NOCANCEL,
    SYS_RECVMSG, SYS_RECVMSG_NOCANCEL, SYS_SELECT, SYS_SELECT_NOCANCEL, SYS_SEMWAIT_SIGNAL,
    SYS_SEMWAIT_SIGNAL_NOCANCEL, SYS_ULOCK_WAIT2_BSD, SYS_VFORK, SYS_WAIT4, SYS_WAIT4_NOCANCEL,
    SYS_WAITID, SYS_WAITID_NOCANCEL,
};
use crate::vfs::{pump_hw_network_io, ExitedChildInfo};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::{
    current_cpu_slot, current_syscall_user_gs_base, decode_xnu_syscall, PreemptDecision,
    SavedRing3Context, SyscallAction, SyscallFrame, XnuSyscall,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::HalError;

pub mod ap_preempt;
pub mod boot_audit;
pub mod debug_hooks;
#[path = "exit_reap.rs"]
mod exit_reap;
pub mod proc_rusage;
pub mod psynch_sched;
pub mod qos_clutch;
pub mod qos_clutch_consts;
pub mod rxnu_trace;
mod sched_ext;
pub mod smp_preempt;
mod timer_runner;
pub mod ulock_consts;
pub mod ulock_turnstile;
pub(crate) mod wait_sig;
pub mod workq_sched;

pub use exit_reap::note_cross_proc_signal_posted;
pub(crate) use exit_reap::notify_proc_all_kqueues_exit;
pub use self::sched_ext::*;
pub use timer_runner::{run_concurrent_preemptive_processes, run_interactive_preemptive_process};
pub use wait_sig::{prepare_interrupted_restart_ctx_for_signal, sigsuspend_temp_mask_for_thread};
pub(crate) use wait_sig::sleep_until_deadline_or_signal;
use workq_sched::{PlainWorkqRequest, WorkqThreadBinding};

pub const SYS_BSDTHREAD_CREATE: u32 = 360;
pub const SYS_BSDTHREAD_TERMINATE: u32 = 361;
pub const SYS_THREAD_SELFID: u32 = 372;
pub const SYS_ULOCK_WAIT: u32 = 515;
pub const SYS_ULOCK_WAKE: u32 = 516;

pub(crate) static SCHED_ASYNC_WAKE_GEN: AtomicU64 = AtomicU64::new(1);
static TASK_EXIT_GEN: AtomicU64 = AtomicU64::new(1);
static PER_CPU_SYSCALL_EXIT_GEN: [AtomicU64; rxnu_hal::smp_tlb::MAX_SMP_CPUS] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
static HW_NET_RX_GEN: AtomicU64 = AtomicU64::new(1);
static FD_IO_WAKE_GEN: AtomicU64 = AtomicU64::new(1);
static FAST_PATH_SYSCALLS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn note_fd_io_wake() {
    FD_IO_WAKE_GEN.fetch_add(1, Ordering::Release);
}

#[inline]
pub(crate) fn fd_io_wake_gen() -> u64 {
    FD_IO_WAKE_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn note_sched_async_wake() {
    SCHED_ASYNC_WAKE_GEN.fetch_add(1, Ordering::Release);
}

/// Called by hardware NIC RX pumps (e.g. `e1000e`) when one or more inbound Ethernet frames
/// were ingested so `select`/`pselect`/`poll`/`accept`/`read` waiters wake immediately (< 1ms).
#[inline]
pub fn note_hw_net_rx_activity() {
    HW_NET_RX_GEN.fetch_add(1, Ordering::Release);
    FD_IO_WAKE_GEN.fetch_add(1, Ordering::Release);
    SCHED_ASYNC_WAKE_GEN.fetch_add(1, Ordering::Release);
}

#[inline]
pub(crate) fn hw_net_rx_gen() -> u64 {
    HW_NET_RX_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn note_task_marked_exited() {
    TASK_EXIT_GEN.fetch_add(1, Ordering::Release);
}

#[inline]
pub(crate) fn task_exit_gen() -> u64 {
    TASK_EXIT_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn cpu_syscall_exit_gen_clean(cpu_slot: usize) -> bool {
    cpu_slot < rxnu_hal::smp_tlb::MAX_SMP_CPUS
        && PER_CPU_SYSCALL_EXIT_GEN[cpu_slot].load(Ordering::Acquire)
            == TASK_EXIT_GEN.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn record_cpu_syscall_exit_gen(cpu_slot: usize, gen: u64) {
    if cpu_slot < rxnu_hal::smp_tlb::MAX_SMP_CPUS {
        PER_CPU_SYSCALL_EXIT_GEN[cpu_slot].store(gen, Ordering::Release);
    }
}

#[inline]
pub(crate) fn invalidate_cpu_syscall_exit_gen(cpu_slot: usize) {
    if cpu_slot < rxnu_hal::smp_tlb::MAX_SMP_CPUS {
        PER_CPU_SYSCALL_EXIT_GEN[cpu_slot].store(0, Ordering::Release);
    }
}

#[inline]
pub(crate) fn reset_fast_path_syscalls() {
    FAST_PATH_SYSCALLS.store(0, Ordering::Release);
}

#[inline]
pub(crate) fn record_fast_path_syscalls(count: u64) {
    if count != 0 {
        FAST_PATH_SYSCALLS.fetch_add(count, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) fn take_fast_path_syscalls() -> u64 {
    FAST_PATH_SYSCALLS.swap(0, Ordering::AcqRel)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedProcState {
    Ready,
    Running,
    ParkedWorkq,
    BlockedUlock { key: u64, deadline_ns: Option<u64>, no_errno: bool, interruptible: bool },
    BlockedSemaphore { sem_kuid: u64, deadline_ns: Option<u64> },
    BlockedPsynch { is_cv: bool, uaddr: u64, deadline_ns: Option<u64> },
    BlockedWorkloopSync { wl_id: u64, waiter_ident: u64 },
    BlockedWait4 { target_pid: i32, status_uptr: u64, rusage_uptr: u64, siginfo_uptr: u64, is_waitid: bool, peek_only: bool },
    SleepingUntilNs(u64),
    Exited(i32),
}

pub struct ScheduledProcess {
    pub proc: Arc<BsdProcess>,
    pub tid: u64,
    pub is_main_thread: bool,
    pub ctx: SavedRing3Context,
    pub state: SchedProcState,
    pub preemptions_taken: u64,
    pub syscalls_made: u64,
    pub io_wait_deadline_ns: Option<u64>,
    pub sleep_is_post_syscall: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PreemptSchedulerReport {
    pub total_processes: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub total_syscalls: u64,
    pub online_cpus: usize,
    pub smp_work_steals: u64,
}

pub struct SchedulerInner {
    pub router: Arc<XnuSyscallRouter>,
    pub tasks: Vec<ScheduledProcess>,
    pub current_idx: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub stats: SyscallStats,
    pub prune_exited: bool,
    pub workq_pool: BTreeMap<u64, WorkqThreadBinding>,
    pub workq_pending_plain: BTreeMap<u32, VecDeque<PlainWorkqRequest>>,
    pub tid_to_idx: BTreeMap<u64, usize>,
    pub smp_balancer: smp_preempt::SmpPreemptBalancer,
}

impl SchedulerInner {
    #[inline]
    pub(crate) fn active_idx(&self) -> usize {
        if ap_preempt::is_ap_preempt_session_active() {
            let slot_idx = ap_preempt::cpu_active_task_idx(current_cpu_slot());
            if slot_idx < self.tasks.len() {
                return slot_idx;
            }
        }
        self.current_idx.min(self.tasks.len().saturating_sub(1))
    }

    #[inline]
    pub(crate) fn set_active_idx(&mut self, next_idx: usize) {
        let cpu = current_cpu_slot();
        invalidate_cpu_syscall_exit_gen(cpu);
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::set_cpu_active_task_idx(cpu, next_idx);
            if cpu == 0 {
                self.current_idx = next_idx;
            }
        } else {
            self.current_idx = next_idx;
        }
    }

    #[inline]
    pub(crate) fn clear_active_idx_on_current_cpu(&mut self) {
        let cpu = current_cpu_slot();
        invalidate_cpu_syscall_exit_gen(cpu);
        if ap_preempt::is_ap_preempt_session_active() {
            ap_preempt::set_cpu_active_task_idx(cpu, usize::MAX);
        }
    }

    #[inline]
    pub(crate) fn push_task(&mut self, task: ScheduledProcess) -> usize {
        let (pid, tid) = (task.proc.pid, task.tid);
        let idx = self.tasks.len();
        self.tasks.push(task);
        self.tid_to_idx.insert(tid, idx);
        self.smp_balancer.tasks_by_pid.entry(pid).or_default().push(idx);
        idx
    }

    #[inline]
    pub(crate) fn find_task_idx_by_tid(&self, tid: u64) -> Option<usize> {
        if let Some(&idx) = self.tid_to_idx.get(&tid) {
            if self.tasks.get(idx).is_some_and(|t| t.tid == tid) {
                return Some(idx);
            }
        }
        self.tasks.iter().position(|t| t.tid == tid)
    }

    #[inline]
    pub fn rebuild_tid_index(&mut self) {
        self.tid_to_idx.clear();
        for (idx, t) in self.tasks.iter().enumerate() {
            self.tid_to_idx.insert(t.tid, idx);
        }
    }

    #[inline]
    pub(crate) fn ready_runnable_count_capped(&self, cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let mut cnt = 0usize;
        let n = self.tasks.len();
        if self.smp_balancer.ready_bitmap_enabled && self.smp_balancer.ready_bitmap_synced && n <= smp_preempt::READY_BITMAP_CAP {
            for w in 0..((n + 63) >> 6) {
                let mut bits = self.smp_balancer.ready_bitmap[w];
                while bits != 0 {
                    let idx = (w << 6) | (bits.trailing_zeros() as usize);
                    bits &= bits - 1;
                    if let Some(t) = self.tasks.get(idx) {
                        if t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid) {
                            cnt += 1;
                            if cnt >= cap { return cnt; }
                        }
                    }
                }
            }
            return cnt;
        }
        for t in &self.tasks {
            if t.state == SchedProcState::Ready && !t.proc.task.is_task_or_thread_suspended(t.tid) {
                cnt += 1;
                if cnt >= cap { break; }
            }
        }
        cnt
    }

    #[inline]
    pub(crate) fn notify_idle_aps_if_ready(&self) {
        if ap_preempt::is_ap_preempt_session_active() {
            let idle = ap_preempt::idle_other_cpu_count();
            if idle > 0 {
                let ready = self.ready_runnable_count_capped(idle);
                if ready > 0 {
                    ap_preempt::queue_deferred_ap_wake_on_current_cpu(ready);
                }
            }
        }
    }

    pub(crate) fn activate_selected_task_for_switch(
        &mut self,
        next_idx: usize,
    ) -> Option<SavedRing3Context> {
        self.set_active_idx(next_idx);
        self.tasks[next_idx].state = SchedProcState::Running;
        self.smp_balancer.clear_ready_idx(next_idx);
        self.context_switches += 1;
        let next_tid = self.tasks[next_idx].tid;
        proc_rusage::record_proc_ctx_switch(self.tasks[next_idx].proc.pid, false);
        let disp_opt = if crate::signal::has_any_pending_signal_globally() {
            let proc = Arc::clone(&self.tasks[next_idx].proc);
            let d = proc.signals.lock().take_next_disposition_for_thread(proc.pid, next_tid);
            d.map(|disp| (proc, disp))
        } else {
            None
        };
        if let Some((proc, disp)) = disp_opt {
            match disp {
                SignalDisposition::InvokeHandler { sig, action } => {
                    if self.tasks[next_idx].io_wait_deadline_ns.is_some()
                        && !self.tasks[next_idx].sleep_is_post_syscall
                    {
                        wait_sig::prepare_interrupted_restart_ctx_for_signal(
                            &mut self.tasks[next_idx],
                            action.sa_flags,
                        );
                    }
                    let saved = self.tasks[next_idx].ctx;
                    if let Some(mut sig_ctx) = wait_sig::build_ring3_signal_handler_context_for_thread(
                        &proc, next_tid, sig, &action, 0, 0, 0, 0, saved,
                    ) {
                        sig_ctx.rflags |= 0x200;
                        self.tasks[next_idx].ctx = sig_ctx;
                    }
                }
                SignalDisposition::TerminateDefault { sig } => {
                    self.record_task_exit_bookkeeping(next_idx, -(sig as i32), true);
                    self.clear_active_idx_on_current_cpu();
                    return None;
                }
            }
        }
        self.notify_idle_aps_if_ready();
        let cpu = current_cpu_slot();
        ap_preempt::set_cpu_active_exec_deferred(cpu, self.tasks[next_idx].ctx.cr3_phys, next_tid, self.tasks[next_idx].io_wait_deadline_ns.is_some(), &self.tasks[next_idx].proc);
        if !self.tasks[next_idx].proc.is_exiting() {
            record_cpu_syscall_exit_gen(cpu, task_exit_gen());
        }
        Some(self.tasks[next_idx].ctx)
    }

    pub(crate) fn switch_to_next_ready_or_park_cpu(&mut self, from_idx: usize) -> SyscallAction {
        let mut defer_fast_park: Option<(Arc<BsdProcess>, u64, usize)> = None;
        let from_info = self.tasks.get(from_idx).map(|t| {
            let state = t.state;
            let non_runnable = !matches!(state, SchedProcState::Running | SchedProcState::Ready);
            let mut need_pump = non_runnable
                && self
                    .workq_pending_plain
                    .get(&t.proc.pid)
                    .is_some_and(|q| !q.is_empty());
            if non_runnable && t.proc.workq_fast_active.load(Ordering::Acquire) {
                if state == SchedProcState::ParkedWorkq {
                    if t.proc.workq_fast.has_slots_lockfree()
                        && t.proc.workq_fast.read().slots.iter().any(|s| s.tid == t.tid)
                    {
                        // Defer publishing `FastWqSlotState::Parked` until AFTER this CPU detaches
                        // from `from_idx` so no remote CPU in `fast_wq` can concurrently claim and
                        // execute `from_idx` while this CPU is still switching away from it!
                        defer_fast_park = Some((Arc::clone(&t.proc), t.tid, from_idx));
                    }
                    if t.proc.workq_fast.has_pending_plain_lockfree() {
                        need_pump = true;
                    }
                } else {
                    let mut fq = t.proc.workq_fast.lock();
                    if let Some(s) = fq.slots.iter_mut().find(|s| s.tid == t.tid) {
                        s.state = crate::proc::FastWqSlotState::Blocked;
                    }
                    if !fq.pending_plain.is_empty() {
                        need_pump = true;
                    }
                }
            }
            let pump_proc = need_pump.then(|| Arc::clone(&t.proc));
            (state, pump_proc)
        });
        if let Some((state, pump_proc)) = from_info {
            self.note_blocked_state(state);
            if let Some(proc) = pump_proc {
                let _ = self.pump_process_plain_workqueues_fast(&proc);
            }
        }
        let publish_deferred_fast_park = |tasks: &[ScheduledProcess], slot_info: Option<(Arc<BsdProcess>, u64, usize)>| {
            if let Some((proc, tid, tidx)) = slot_info {
                if tasks.get(tidx).is_some_and(|t| t.tid == tid && t.state == SchedProcState::ParkedWorkq) && proc.workq_fast_active.load(Ordering::Acquire) {
                    if let Some(s) = proc.workq_fast.lock().slots.iter_mut().find(|s| s.tid == tid) {
                        s.task_idx = tidx;
                        s.state = crate::proc::FastWqSlotState::Parked;
                    }
                }
            }
        };
        let limit = self.tasks.len().saturating_add(1);
        if ap_preempt::is_ap_preempt_session_active() {
            // Fast path: dispatch an already-ready task immediately without scanning 488 sleepers
            // or 60 workqueues under `GLOBAL_PREEMPT_SCHED.lock()`.
            for _ in 0..limit {
                let Some(next_idx) = self.next_ready_after(from_idx) else { break };
                if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                    publish_deferred_fast_park(&self.tasks, defer_fast_park);
                    return SyscallAction::SwitchToRing3Context(ctx);
                }
            }
            let now_ns = monotonic_ns();
            let async_gen = SCHED_ASYNC_WAKE_GEN.load(Ordering::Acquire);
            let mut did_extra = false;
            if now_ns >= self.smp_balancer.min_sleep_deadline_ns
                || async_gen != self.smp_balancer.last_wake_async_gen
                || now_ns.saturating_sub(self.smp_balancer.last_full_wake_sweep_ns) >= 10_000_000
            {
                self.wake_expired_sleepers(now_ns);
                did_extra = true;
            }
            if async_gen != self.smp_balancer.last_workq_async_gen
                || now_ns >= self.smp_balancer.min_workq_timer_deadline_ns
                || now_ns.saturating_sub(self.smp_balancer.last_workq_pump_ns) >= 10_000_000
            {
                let _ = self.pump_all_workqueues();
                did_extra = true;
            }
            if did_extra {
                for _ in 0..limit {
                    let Some(next_idx) = self.next_ready_after(from_idx) else { break };
                    if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                        publish_deferred_fast_park(&self.tasks, defer_fast_park);
                        return SyscallAction::SwitchToRing3Context(ctx);
                    }
                }
            }
            self.clear_active_idx_on_current_cpu();
            publish_deferred_fast_park(&self.tasks, defer_fast_park);
            return SyscallAction::ExitRing3Session(0);
        }
        for _ in 0..limit {
            let Some(next_idx) = self.next_ready_or_wake_sleeper_after(from_idx) else { break };
            if let Some(ctx) = self.activate_selected_task_for_switch(next_idx) {
                publish_deferred_fast_park(&self.tasks, defer_fast_park);
                return SyscallAction::SwitchToRing3Context(ctx);
            }
        }
        publish_deferred_fast_park(&self.tasks, defer_fast_park);
        SyscallAction::ExitRing3Session(0)
    }

    pub(crate) fn next_ready_after(&mut self, from: usize) -> Option<usize> {
        if ap_preempt::is_ap_preempt_session_active() {
            self.smp_balancer.select_next_ready_task_for_cpu(current_cpu_slot(), &self.tasks, from).map(|(i, _, _)| i)
        } else {
            self.smp_balancer.select_next_ready_task(&self.tasks, from).map(|(i, _, _)| i)
        }
    }
}

pub struct CachedRootVfsWriteGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, Option<Arc<crate::vfs::RamFs>>>,
    is_set: &'a core::sync::atomic::AtomicBool,
}

impl core::ops::Deref for CachedRootVfsWriteGuard<'_> {
    type Target = Option<Arc<crate::vfs::RamFs>>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for CachedRootVfsWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for CachedRootVfsWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.is_set.store(self.guard.is_some(), Ordering::Release);
    }
}

/// `IrqRwLock`-backed cached preempt root VFS paired with an `AtomicBool` set mirror so unset
/// checks are 0-lock and concurrent timer/preempt ticks clone `Arc<RamFs>` under shared `.read()`.
pub struct SyncedCachedRootVfs {
    inner: rxnu_hal::sync::IrqRwLock<Option<Arc<crate::vfs::RamFs>>>,
    is_set: core::sync::atomic::AtomicBool,
}

impl SyncedCachedRootVfs {
    pub const fn new() -> Self {
        Self {
            inner: rxnu_hal::sync::IrqRwLock::new(None),
            is_set: core::sync::atomic::AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        self.is_set.load(Ordering::Acquire)
    }

    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Option<Arc<crate::vfs::RamFs>>> {
        self.inner.read()
    }

    #[inline]
    pub fn read_cloned(&self) -> Option<Arc<crate::vfs::RamFs>> {
        if !self.is_set() {
            return None;
        }
        self.inner.read().as_ref().cloned()
    }

    #[inline]
    pub fn write(&self) -> CachedRootVfsWriteGuard<'_> {
        CachedRootVfsWriteGuard {
            guard: self.inner.write(),
            is_set: &self.is_set,
        }
    }

    /// Legacy compatibility shim for untouched sibling callers using `.lock()`.
    #[inline]
    pub fn lock(&self) -> CachedRootVfsWriteGuard<'_> {
        self.write()
    }
}

pub(crate) static GLOBAL_PREEMPT_SCHED: IrqSpinLock<Option<SchedulerInner>> = IrqSpinLock::new(None);
pub(crate) static CACHED_PREEMPT_ROOT_VFS: SyncedCachedRootVfs = SyncedCachedRootVfs::new();

#[inline]
pub fn cached_preempt_root_vfs_is_set() -> bool {
    CACHED_PREEMPT_ROOT_VFS.is_set()
}

#[inline]
pub fn cached_preempt_root_vfs_cloned() -> Option<Arc<crate::vfs::RamFs>> {
    CACHED_PREEMPT_ROOT_VFS.read_cloned()
}

#[inline]
pub fn set_cached_preempt_root_vfs(vfs: Option<Arc<crate::vfs::RamFs>>) {
    *CACHED_PREEMPT_ROOT_VFS.write() = vfs;
}

pub(crate) fn is_multi_task_preempt_active() -> bool {
    GLOBAL_PREEMPT_SCHED
        .lock()
        .as_ref()
        .map(|s| s.tasks.iter().filter(|t| !matches!(t.state, SchedProcState::Exited(_))).count() > 1)
        .unwrap_or(false)
}

mod syscall_bridge;
use syscall_bridge::preempt_syscall_bridge;

mod smp_work;
pub use smp_work::*;
pub mod smp_ring3;
pub use smp_ring3::*;
