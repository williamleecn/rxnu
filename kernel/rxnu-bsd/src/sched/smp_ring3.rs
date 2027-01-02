//! Stage M27 (`v4.1.0`) — 100% `#![forbid(unsafe_code)]` Symmetric Multi-Core (`SMP`) Ring 3
//! Work-Stealing Thread Scheduler (`xnu/osfmk/kern/sched_prim.c` Per-Processor RunQueues).
//!
//! Dispatches isolated-`CR3` and shared-`CR3` (`Task` + `BsdThread`) Ring 3 threads concurrently
//! across BSP (`CPU 0`) and all online Application Processors (`CPU 1..N-1`) via `Vector 0x44`,
//! while tracking per-CPU active `CR3` masks for live hardware `Vector 0x43` TLB Shootdowns.

use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::sched::{SYS_BSDTHREAD_TERMINATE, SYS_ULOCK_WAIT, SYS_ULOCK_WAKE};
use crate::syscall::{SyscallStats, XnuSyscallRouter, SYS_EXIT};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::arch::{
    current_cpu_slot, decode_xnu_syscall, register_page_fault_handler, register_syscall_handler,
    run_forked_ring3_context, SavedRing3Context, SyscallAction, SyscallFrame, XnuSyscall,
};
use rxnu_hal::smp_tlb::{
    arm_and_wake_aps_for_ring3, register_ap_ring3_worker, tlb_shootdown_ack_count,
    tlb_shootdown_ipi_count, MAX_SMP_CPUS,
};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::HalError;

/// Descriptor for a single Ring 3 `BsdThread` scheduled onto the SMP Multi-Core RunQueue.
#[derive(Clone)]
pub struct SmpThreadLaunch {
    pub proc: Arc<BsdProcess>,
    pub tid: u64,
    pub preferred_cpu: usize,
    pub ctx: SavedRing3Context,
}

/// Telemetry & verification report produced by a multi-core Ring 3 scheduling session.
#[derive(Debug, Clone, Copy)]
pub struct SmpRing3Report {
    pub online_cpus: u32,
    pub total_threads: usize,
    pub completed_threads: usize,
    pub work_steals: u64,
    pub per_cpu_threads_ran: [u64; MAX_SMP_CPUS],
    pub per_cpu_syscalls: [u64; MAX_SMP_CPUS],
    pub total_syscalls: u64,
    pub tlb_shootdown_ipis_delta: u64,
    pub tlb_shootdown_acks_delta: u64,
}

/// 64-byte cache-line-aligned per-CPU Ring 3 run-queue slot with atomic pending-count mirror.
#[repr(align(64))]
pub struct AlignedRing3QueueSlot {
    queue: IrqRwLock<VecDeque<SmpThreadLaunch>>,
    pending_count: AtomicUsize,
}

impl AlignedRing3QueueSlot {
    #[inline]
    pub const fn new() -> Self {
        Self {
            queue: IrqRwLock::new(VecDeque::new()),
            pending_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn push_back(&self, item: SmpThreadLaunch) {
        let mut q = self.queue.write();
        q.push_back(item);
        self.pending_count.store(q.len(), Ordering::Release);
    }

    #[inline]
    pub fn pop_front(&self) -> Option<SmpThreadLaunch> {
        if self.pending_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut q = self.queue.write();
        let item = q.pop_front();
        self.pending_count.store(q.len(), Ordering::Release);
        item
    }

    #[inline]
    pub fn pop_back(&self) -> Option<SmpThreadLaunch> {
        if self.pending_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut q = self.queue.write();
        let item = q.pop_back();
        self.pending_count.store(q.len(), Ordering::Release);
        item
    }

    #[inline]
    pub fn clear(&self) -> usize {
        let mut q = self.queue.write();
        let dropped = q.len();
        q.clear();
        self.pending_count.store(0, Ordering::Release);
        dropped
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn pending_count_relaxed(&self) -> usize {
        self.pending_count.load(Ordering::Relaxed)
    }
}

/// Returns the alignment (in bytes) of a per-CPU `AlignedRing3QueueSlot`.
#[inline]
pub const fn smp_ring3_slot_alignment() -> usize {
    core::mem::align_of::<AlignedRing3QueueSlot>()
}

/// Returns the stride/size (in bytes) of a per-CPU `AlignedRing3QueueSlot`.
#[inline]
pub const fn smp_ring3_slot_size() -> usize {
    core::mem::size_of::<AlignedRing3QueueSlot>()
}

/// Returns the pending Ring 3 thread count on `cpu` for the active global session, or `0` if idle.
#[inline]
pub fn smp_ring3_pending_count(cpu: usize) -> usize {
    if !HAS_SMP_RING3_SESSION.load(Ordering::Acquire) {
        return 0;
    }
    let g = GLOBAL_SMP_RING3_SESSION.read();
    g.as_ref().map(|sess| sess.rq.pending_count(cpu)).unwrap_or(0)
}

/// Multi-Core Per-Processor RunQueue + Work-Stealing Engine for `BsdThread`s (`0..MAX_SMP_CPUS`).
pub struct SmpRing3RunQueue {
    cpu_count: usize,
    queues: [AlignedRing3QueueSlot; MAX_SMP_CPUS],
    total_pending: AtomicUsize,
    work_steals: AtomicU64,
    completed_threads: AtomicUsize,
    per_cpu_threads_ran: [AtomicU64; MAX_SMP_CPUS],
    per_cpu_syscalls: [AtomicU64; MAX_SMP_CPUS],
    ulock_wakes: AtomicU64,
    all_done: AtomicBool,
}

impl SmpRing3RunQueue {
    pub fn new(cpu_count: usize) -> Arc<Self> {
        let clamped = cpu_count.clamp(1, MAX_SMP_CPUS);
        Arc::new(Self {
            cpu_count: clamped,
            queues: core::array::from_fn(|_| AlignedRing3QueueSlot::new()),
            total_pending: AtomicUsize::new(0),
            work_steals: AtomicU64::new(0),
            completed_threads: AtomicUsize::new(0),
            per_cpu_threads_ran: core::array::from_fn(|_| AtomicU64::new(0)),
            per_cpu_syscalls: core::array::from_fn(|_| AtomicU64::new(0)),
            ulock_wakes: AtomicU64::new(0),
            all_done: AtomicBool::new(false),
        })
    }

    pub fn enqueue(&self, item: SmpThreadLaunch) {
        let slot = item.preferred_cpu % self.cpu_count;
        item.proc.register_thread(item.tid, item.ctx.user_gs_base);
        self.queues[slot].push_back(item);
        self.total_pending.fetch_add(1, Ordering::Release);
    }

    /// Pops from `cpu_slot`'s local queue front, or steals from the tail of the busiest remote core!
    pub fn pop_local_or_steal(&self, cpu_slot: usize) -> Option<(SmpThreadLaunch, bool)> {
        let local_slot = cpu_slot % self.cpu_count;
        if let Some(t) = self.queues[local_slot].pop_front() {
            self.total_pending.fetch_sub(1, Ordering::AcqRel);
            return Some((t, false));
        }
        if self.total_pending.load(Ordering::Acquire) == 0 {
            return None;
        }
        for delta in 1..self.cpu_count {
            let victim = (local_slot + delta) % self.cpu_count;
            if self.queues[victim].pending_count_relaxed() == 0 {
                continue;
            }
            if let Some(stolen) = self.queues[victim].pop_back() {
                self.total_pending.fetch_sub(1, Ordering::AcqRel);
                self.work_steals.fetch_add(1, Ordering::AcqRel);
                return Some((stolen, true));
            }
        }
        None
    }

    #[inline]
    pub fn pending_count(&self, cpu_slot: usize) -> usize {
        self.queues[cpu_slot % self.cpu_count].pending_count()
    }

    #[inline]
    pub fn total_pending(&self) -> usize {
        self.total_pending.load(Ordering::Acquire)
    }

    #[inline]
    pub fn clear_cpu(&self, cpu_slot: usize) -> usize {
        let dropped = self.queues[cpu_slot % self.cpu_count].clear();
        if dropped > 0 {
            self.total_pending.fetch_sub(dropped, Ordering::AcqRel);
        }
        dropped
    }

    #[inline]
    pub fn queue_slot_addr(&self, cpu_slot: usize) -> usize {
        &self.queues[cpu_slot % self.cpu_count] as *const AlignedRing3QueueSlot as usize
    }

    #[inline]
    pub fn work_steals(&self) -> u64 {
        self.work_steals.load(Ordering::Acquire)
    }

    #[inline]
    pub fn completed_threads(&self) -> usize {
        self.completed_threads.load(Ordering::Acquire)
    }

    pub fn per_cpu_threads_snapshot(&self) -> [u64; MAX_SMP_CPUS] {
        core::array::from_fn(|i| self.per_cpu_threads_ran[i].load(Ordering::Acquire))
    }

    pub fn per_cpu_syscalls_snapshot(&self) -> [u64; MAX_SMP_CPUS] {
        core::array::from_fn(|i| self.per_cpu_syscalls[i].load(Ordering::Acquire))
    }
}

struct ActiveSmpSession {
    router: Arc<XnuSyscallRouter>,
    rq: Arc<SmpRing3RunQueue>,
}

static GLOBAL_SMP_RING3_SESSION: IrqRwLock<Option<ActiveSmpSession>> = IrqRwLock::new(None);
static HAS_SMP_RING3_SESSION: AtomicBool = AtomicBool::new(false);

fn smp_ring3_page_fault_bridge(cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
    if !HAS_SMP_RING3_SESSION.load(Ordering::Acquire) {
        return false;
    }
    let router = {
        let g = GLOBAL_SMP_RING3_SESSION.read();
        let Some(sess) = g.as_ref() else {
            return false;
        };
        Arc::clone(&sess.router)
    };
    router.resolve_page_fault(cr2, err_code, cr3_phys)
}

fn smp_ring3_syscall_bridge(frame: &SyscallFrame) -> SyscallAction {
    if !HAS_SMP_RING3_SESSION.load(Ordering::Acquire) {
        return SyscallAction::ReturnBsdError(Errno::Esrch.code());
    }
    let cpu = current_cpu_slot();
    let (router, rq) = {
        let g = GLOBAL_SMP_RING3_SESSION.read();
        let Some(sess) = g.as_ref() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        (Arc::clone(&sess.router), Arc::clone(&sess.rq))
    };

    rq.per_cpu_syscalls[cpu].fetch_add(1, Ordering::AcqRel);

    match decode_xnu_syscall(frame.raw_rax) {
        XnuSyscall::UnixBsd(SYS_EXIT | SYS_BSDTHREAD_TERMINATE) => {
            return SyscallAction::ExitRing3Session(frame.arg0_rdi as i64);
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAKE) => {
            rq.ulock_wakes.fetch_add(1, Ordering::AcqRel);
            return SyscallAction::ReturnToUser(0);
        }
        XnuSyscall::UnixBsd(SYS_ULOCK_WAIT | crate::syscall::consts::SYS_ULOCK_WAIT2_BSD) => {
            let Some(proc) = router.current_active_process() else {
                return SyscallAction::ReturnBsdError(Errno::Esrch.code());
            };
            let uaddr = frame.arg1_rsi;
            let expected = frame.arg2_rdx as u32;
            let cur_val = proc
                .task
                .vm
                .lock()
                .read_user_bytes(uaddr, 4)
                .ok()
                .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
                .map(u32::from_le_bytes);
            if cur_val == Some(expected) {
                for _ in 0..50_000 {
                    core::hint::spin_loop();
                    let now_val = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(uaddr, 4)
                        .ok()
                        .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
                        .map(u32::from_le_bytes);
                    if now_val != Some(expected) {
                        break;
                    }
                }
            }
            return SyscallAction::ReturnToUser(0);
        }
        _ => {}
    }

    let mut local_stats = SyscallStats::default();
    router.dispatch_active(frame, &mut local_stats)
}

fn drain_smp_ring3_on_cpu(cpu_slot: usize) {
    if !HAS_SMP_RING3_SESSION.load(Ordering::Acquire) {
        return;
    }
    let (router, rq) = {
        let g = GLOBAL_SMP_RING3_SESSION.read();
        let Some(sess) = g.as_ref() else {
            return;
        };
        (Arc::clone(&sess.router), Arc::clone(&sess.rq))
    };

    // Spin briefly if woken slightly ahead of sibling core's enqueue, draining until all threads complete!
    let mut idle_spins = 0u32;
    while !rq.all_done.load(Ordering::Acquire) {
        if let Some((item, _stole)) = rq.pop_local_or_steal(cpu_slot) {
            idle_spins = 0;
            item.proc.record_thread_cpu(item.tid, cpu_slot);
            router.push_active_thread_on_cpu(cpu_slot, Arc::clone(&item.proc), item.tid);
            let _ = run_forked_ring3_context(&item.ctx);
            let _ = router.pop_active_thread_on_cpu(cpu_slot);
            item.proc.terminate_thread(item.tid);
            rq.per_cpu_threads_ran[cpu_slot].fetch_add(1, Ordering::AcqRel);
            rq.completed_threads.fetch_add(1, Ordering::AcqRel);
        } else {
            idle_spins += 1;
            if idle_spins > 200_000 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

fn ap_ring3_worker_entry(cpu_slot: usize, _apic_id: u8) {
    drain_smp_ring3_on_cpu(cpu_slot);
}

/// Executes `threads` concurrently in hardware Ring 3 across BSP (`CPU 0`) and all online APs (`CPU 1..N-1`)!
pub fn run_smp_ring3_threads_across_cpus(
    router: Arc<XnuSyscallRouter>,
    threads: Vec<SmpThreadLaunch>,
) -> Result<SmpRing3Report, HalError> {
    if threads.is_empty() {
        return Err(HalError::InvalidArgument);
    }
    let online = online_cpu_count().clamp(1, MAX_SMP_CPUS as u32);
    let total_threads = threads.len();
    let rq = SmpRing3RunQueue::new(online as usize);
    for t in threads {
        rq.enqueue(t);
    }

    let ipis_before = tlb_shootdown_ipi_count();
    let acks_before = tlb_shootdown_ack_count();

    *GLOBAL_SMP_RING3_SESSION.write() = Some(ActiveSmpSession {
        router,
        rq: Arc::clone(&rq),
    });
    HAS_SMP_RING3_SESSION.store(true, Ordering::Release);
    register_page_fault_handler(Some(smp_ring3_page_fault_bridge));
    register_syscall_handler(smp_ring3_syscall_bridge);
    register_ap_ring3_worker(Some(ap_ring3_worker_entry));

    // Wake all online APs (`CPU 1..N-1`) via `Vector 0x44` to execute Ring 3 threads in parallel with BSP!
    let _woken = arm_and_wake_aps_for_ring3();

    // BSP (`CPU 0`) drains concurrently alongside APs until all threads finish!
    while rq.completed_threads() < total_threads {
        if let Some((item, _)) = rq.pop_local_or_steal(0) {
            let router_ref = {
                let g = GLOBAL_SMP_RING3_SESSION.read();
                Arc::clone(&g.as_ref().unwrap().router)
            };
            item.proc.record_thread_cpu(item.tid, 0);
            router_ref.push_active_thread_on_cpu(0, Arc::clone(&item.proc), item.tid);
            let _ = run_forked_ring3_context(&item.ctx);
            let _ = router_ref.pop_active_thread_on_cpu(0);
            item.proc.terminate_thread(item.tid);
            rq.per_cpu_threads_ran[0].fetch_add(1, Ordering::AcqRel);
            rq.completed_threads.fetch_add(1, Ordering::AcqRel);
        } else {
            core::hint::spin_loop();
        }
    }

    rq.all_done.store(true, Ordering::Release);
    register_ap_ring3_worker(None);
    register_page_fault_handler(None);
    HAS_SMP_RING3_SESSION.store(false, Ordering::Release);
    *GLOBAL_SMP_RING3_SESSION.write() = None;

    let per_cpu_threads_ran = rq.per_cpu_threads_snapshot();
    let per_cpu_syscalls = rq.per_cpu_syscalls_snapshot();
    let total_syscalls = per_cpu_syscalls.iter().sum();

    Ok(SmpRing3Report {
        online_cpus: online,
        total_threads,
        completed_threads: rq.completed_threads(),
        work_steals: rq.work_steals(),
        per_cpu_threads_ran,
        per_cpu_syscalls,
        total_syscalls,
        tlb_shootdown_ipis_delta: tlb_shootdown_ipi_count().saturating_sub(ipis_before),
        tlb_shootdown_acks_delta: tlb_shootdown_ack_count().saturating_sub(acks_before),
    })
}
