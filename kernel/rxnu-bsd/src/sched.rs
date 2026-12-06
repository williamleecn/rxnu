//! `rxnu-bsd::sched` — 100% `#![forbid(unsafe_code)]` Hardware-Preemptive Round-Robin Multi-Process Scheduler.
//!
//! Coordinates unlimited concurrent `BsdProcess` instances across independent `CR3` (`UserPmap`)
//! address spaces, handling `LAPIC` Periodic Timer preemptions (`IDT Vector 0x20`), live `Commpage`
//! preemption tick updates, and voluntary `SYS_exit` transitions.

use crate::commpage::update_global_commpage_preempt_ticks;
use crate::errno::Errno;
use crate::proc::{BsdProcess, ExecLaunchState};
use crate::syscall::{SyscallStats, XnuSyscallRouter, SYS_EXIT};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::arch::{
    decode_xnu_syscall, register_preempt_timer_handler, register_syscall_handler,
    run_mapped_ring3_process_with_cr3, PreemptDecision, SavedRing3Context, SyscallAction,
    SyscallFrame, XnuSyscall,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::HalError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedProcState {
    Ready,
    Running,
    Exited(i32),
}

pub struct ScheduledProcess {
    pub proc: Arc<BsdProcess>,
    pub ctx: SavedRing3Context,
    pub state: SchedProcState,
    pub preemptions_taken: u64,
    pub syscalls_made: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PreemptSchedulerReport {
    pub total_processes: usize,
    pub context_switches: u64,
    pub timer_ticks: u64,
    pub total_syscalls: u64,
}

struct SchedulerInner {
    router: Arc<XnuSyscallRouter>,
    tasks: Vec<ScheduledProcess>,
    current_idx: usize,
    context_switches: u64,
    timer_ticks: u64,
    stats: SyscallStats,
}

impl SchedulerInner {
    fn next_ready_after(&self, from: usize) -> Option<usize> {
        let n = self.tasks.len();
        if n == 0 {
            return None;
        }
        for step in 1..=n {
            let cand = (from + step) % n;
            if self.tasks[cand].state == SchedProcState::Ready {
                return Some(cand);
            }
        }
        None
    }

    /// Invoked on every hardware `LAPIC` timer IRQ (`Vector 0x20`) from Ring 3!
    pub fn on_timer_tick(&mut self, interrupted_ctx: &SavedRing3Context) -> PreemptDecision {
        self.timer_ticks += 1;
        update_global_commpage_preempt_ticks(self.timer_ticks);

        if self.tasks.is_empty() {
            return PreemptDecision::FinishSchedulerLoop(0);
        }

        let cur = self.current_idx;
        if self.tasks[cur].state == SchedProcState::Running {
            self.tasks[cur].ctx = *interrupted_ctx;
            self.tasks[cur].preemptions_taken += 1;
            self.tasks[cur].state = SchedProcState::Ready;
        }

        if let Some(next_idx) = self.next_ready_after(cur) {
            self.tasks[next_idx].state = SchedProcState::Running;
            if next_idx != cur {
                self.context_switches += 1;
                return PreemptDecision::SwitchTo(self.tasks[next_idx].ctx);
            } else {
                return PreemptDecision::ContinueCurrent;
            }
        }

        PreemptDecision::FinishSchedulerLoop(0)
    }

    /// Invoked on `SYSCALL` from any preemptively scheduled Ring 3 process!
    pub fn on_syscall(&mut self, frame: &SyscallFrame) -> SyscallAction {
        if self.tasks.is_empty() {
            return SyscallAction::ExitRing3Session(0);
        }
        let cur = self.current_idx;
        self.tasks[cur].syscalls_made += 1;

        if let XnuSyscall::UnixBsd(SYS_EXIT) = decode_xnu_syscall(frame.raw_rax) {
            let exit_code = frame.arg0_rdi as i32;
            self.stats.bsd_syscalls += 1;
            self.tasks[cur].state = SchedProcState::Exited(exit_code);
            let pid = self.tasks[cur].proc.pid;
            self.tasks[cur]
                .proc
                .vfs
                .record_child_exit(pid, (exit_code & 0xFF) << 8);

            if let Some(next_idx) = self.next_ready_after(cur) {
                self.current_idx = next_idx;
                self.tasks[next_idx].state = SchedProcState::Running;
                self.context_switches += 1;
                return SyscallAction::SwitchToRing3Context(self.tasks[next_idx].ctx);
            }
            return SyscallAction::ExitRing3Session(exit_code as i64);
        }

        let proc_arc = Arc::clone(&self.tasks[cur].proc);
        let router = Arc::clone(&self.router);
        let mut local = SyscallStats::default();
        let act = router.dispatch(&proc_arc, frame, &mut local);
        self.stats.mach_traps += local.mach_traps;
        self.stats.bsd_syscalls += local.bsd_syscalls;
        self.stats.mdep_traps += local.mdep_traps;
        self.stats.spawned_children += local.spawned_children;
        act
    }
}

static GLOBAL_PREEMPT_SCHED: IrqSpinLock<Option<SchedulerInner>> = IrqSpinLock::new(None);

fn preempt_timer_bridge(ctx: &SavedRing3Context) -> PreemptDecision {
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return PreemptDecision::ContinueCurrent;
    };
    let prev_idx = sched.current_idx;
    let dec = sched.on_timer_tick(ctx);
    if let PreemptDecision::SwitchTo(ref next_ctx) = dec {
        // Update `current_idx` to match the newly running task!
        if let Some(pos) = sched
            .tasks
            .iter()
            .position(|t| t.state == SchedProcState::Running && t.ctx.cr3_phys == next_ctx.cr3_phys)
        {
            sched.current_idx = pos;
        } else {
            let _ = prev_idx;
        }
    }
    dec
}

fn preempt_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    // Take only a brief lock if non-exit syscall could block, or execute fast non-nested syscalls cleanly.
    let decoded = decode_xnu_syscall(frame.raw_rax);
    if matches!(decoded, XnuSyscall::UnixBsd(SYS_EXIT)) {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ExitRing3Session(0);
        };
        return sched.on_syscall(frame);
    }

    let (router, proc) = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        let cur = sched.current_idx;
        sched.tasks[cur].syscalls_made += 1;
        (Arc::clone(&sched.router), Arc::clone(&sched.tasks[cur].proc))
    };

    let mut local = SyscallStats::default();
    let act = router.dispatch(&proc, frame, &mut local);
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_mut() {
        sched.stats.mach_traps += local.mach_traps;
        sched.stats.bsd_syscalls += local.bsd_syscalls;
        sched.stats.mdep_traps += local.mdep_traps;
        sched.stats.spawned_children += local.spawned_children;
    }
    act
}

/// Runs a batch of `N` concurrent isolated-`CR3` `BsdProcess` tasks under hardware `LAPIC`
/// periodic timer preemption (`lapic_initial_count`) until all `N` processes exit!
pub fn run_concurrent_preemptive_processes(
    router: Arc<XnuSyscallRouter>,
    ready_list: Vec<(Arc<BsdProcess>, ExecLaunchState)>,
    lapic_initial_count: u32,
) -> Result<(PreemptSchedulerReport, Vec<ScheduledProcess>), HalError> {
    if ready_list.is_empty() {
        return Err(HalError::InvalidArgument);
    }

    let mut tasks = Vec::with_capacity(ready_list.len());
    for (idx, (proc, launch)) in ready_list.into_iter().enumerate() {
        let cr3 = proc.cr3_phys();
        let ctx = SavedRing3Context::new_entry(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            cr3,
        );
        tasks.push(ScheduledProcess {
            proc,
            ctx,
            state: if idx == 0 {
                SchedProcState::Running
            } else {
                SchedProcState::Ready
            },
            preemptions_taken: 0,
            syscalls_made: 0,
        });
    }

    let first_ctx = tasks[0].ctx;
    update_global_commpage_preempt_ticks(0);

    *GLOBAL_PREEMPT_SCHED.lock() = Some(SchedulerInner {
        router,
        tasks,
        current_idx: 0,
        context_switches: 0,
        timer_ticks: 0,
        stats: SyscallStats::default(),
    });

    register_syscall_handler(preempt_syscall_bridge);
    register_preempt_timer_handler(Some(preempt_timer_bridge));
    rxnu_hal::apic::start_lapic_periodic_timer(lapic_initial_count);

    let run_res = run_mapped_ring3_process_with_cr3(
        first_ctx.rip,
        first_ctx.rsp,
        first_ctx.rdi,
        first_ctx.cr3_phys,
        true,
    );

    rxnu_hal::apic::stop_lapic_timer();
    register_preempt_timer_handler(None);

    let finished = GLOBAL_PREEMPT_SCHED
        .lock()
        .take()
        .ok_or(HalError::NotInitialized)?;
    let _ = run_res?;

    let report = PreemptSchedulerReport {
        total_processes: finished.tasks.len(),
        context_switches: finished.context_switches,
        timer_ticks: finished.timer_ticks,
        total_syscalls: finished.stats.mach_traps
            + finished.stats.bsd_syscalls
            + finished.stats.mdep_traps,
    };
    Ok((report, finished.tasks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::RamFs;
    use rxnu_hal::executor::KernelExecutor;
    use rio_kit::IoRegistry;
    use rxnu_mig_iokit::IokitMigServer;

    #[test]
    fn test_round_robin_preempt_state_machine() {
        let vfs = RamFs::new(false);
        let p1 = BsdProcess::spawn_new(201, 501, Arc::clone(&vfs), false);
        let p2 = BsdProcess::spawn_new(202, 501, Arc::clone(&vfs), false);
        let p3 = BsdProcess::spawn_new(203, 501, Arc::clone(&vfs), false);

        let reg = IoRegistry::new();
        let exec = Arc::new(KernelExecutor::new());
        let mig = IokitMigServer::new(reg, exec);
        let router = XnuSyscallRouter::new(mig);

        let mut sched = SchedulerInner {
            router,
            tasks: alloc::vec![
                ScheduledProcess {
                    proc: p1,
                    ctx: SavedRing3Context::new_entry(0x1000, 0x9000, 1, 0xA000),
                    state: SchedProcState::Running,
                    preemptions_taken: 0,
                    syscalls_made: 0,
                },
                ScheduledProcess {
                    proc: p2,
                    ctx: SavedRing3Context::new_entry(0x2000, 0x9000, 2, 0xB000),
                    state: SchedProcState::Ready,
                    preemptions_taken: 0,
                    syscalls_made: 0,
                },
                ScheduledProcess {
                    proc: p3,
                    ctx: SavedRing3Context::new_entry(0x3000, 0x9000, 3, 0xC000),
                    state: SchedProcState::Ready,
                    preemptions_taken: 0,
                    syscalls_made: 0,
                },
            ],
            current_idx: 0,
            context_switches: 0,
            timer_ticks: 0,
            stats: SyscallStats::default(),
        };

        let c0 = SavedRing3Context::new_entry(0x1055, 0x8FF0, 1, 0xA000);
        match sched.on_timer_tick(&c0) {
            PreemptDecision::SwitchTo(next) => {
                assert_eq!(next.cr3_phys, 0xB000);
                sched.current_idx = 1;
            }
            _ => panic!("expected SwitchTo task 1"),
        }
        assert_eq!(sched.tasks[0].ctx.rip, 0x1055);
        assert_eq!(sched.context_switches, 1);
    }
}
