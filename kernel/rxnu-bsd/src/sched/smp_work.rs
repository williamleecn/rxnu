//! Multi-Core Lock-Free / Fine-Grained Work-Stealing Compute Engine (`SmpWorkStealingEngine`).

use super::*;

#[derive(Debug, Clone, Copy)]
pub struct SmpComputeJob {
    pub job_id: u32,
    pub seed: u64,
    pub rounds: u32,
}

impl SmpComputeJob {
    pub fn execute(&self, cpu_apic_id: u8) -> u64 {
        let mut x = self.seed ^ ((self.job_id as u64) << 32);
        for r in 0..self.rounds {
            x = x
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E_F767_814F ^ (r as u64));
            x ^= x >> 33;
        }
        let _ = cpu_apic_id;
        x
    }
}

use core::sync::atomic::AtomicUsize;
use rxnu_hal::sync::IrqRwLock;

/// 64-byte cache-line-aligned per-CPU compute work-queue slot with atomic pending-count mirror.
#[repr(align(64))]
pub struct AlignedWorkQueueSlot {
    queue: IrqRwLock<VecDeque<SmpComputeJob>>,
    pending_count: AtomicUsize,
}

impl AlignedWorkQueueSlot {
    #[inline]
    pub const fn new() -> Self {
        Self {
            queue: IrqRwLock::new(VecDeque::new()),
            pending_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn push_back(&self, job: SmpComputeJob) {
        let mut q = self.queue.write();
        q.push_back(job);
        self.pending_count.store(q.len(), Ordering::Release);
    }

    #[inline]
    pub fn pop_front(&self) -> Option<SmpComputeJob> {
        if self.pending_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut q = self.queue.write();
        let job = q.pop_front();
        self.pending_count.store(q.len(), Ordering::Release);
        job
    }

    #[inline]
    pub fn pop_back(&self) -> Option<SmpComputeJob> {
        if self.pending_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut q = self.queue.write();
        let job = q.pop_back();
        self.pending_count.store(q.len(), Ordering::Release);
        job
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

/// Returns the alignment (in bytes) of a per-CPU `AlignedWorkQueueSlot`.
#[inline]
pub const fn smp_work_slot_alignment() -> usize {
    core::mem::align_of::<AlignedWorkQueueSlot>()
}

/// Returns the stride/size (in bytes) of a per-CPU `AlignedWorkQueueSlot`.
#[inline]
pub const fn smp_work_slot_size() -> usize {
    core::mem::size_of::<AlignedWorkQueueSlot>()
}

/// Diagnostic helper returning `0` when no global `rxnu-bsd` work queue is bound;
/// use `SmpWorkStealingEngine::pending_count(cpu)` for engine instances.
#[inline]
pub fn smp_work_pending_count(_cpu: usize) -> usize {
    0
}

/// Symmetric Multi-Core Per-CPU RunQueue + Chase-Lev-style Back-Stealing Engine (`Stage M11`).
pub struct SmpWorkStealingEngine {
    queues: [AlignedWorkQueueSlot; 4],
    total_pending: AtomicUsize,
    num_cpus: usize,
    pub per_cpu_completed: [AtomicU64; 4],
    pub steals_performed: AtomicU64,
    pub combined_digest: AtomicU64,
}

impl SmpWorkStealingEngine {
    pub const fn new(num_cpus: usize) -> Self {
        Self {
            queues: [
                AlignedWorkQueueSlot::new(),
                AlignedWorkQueueSlot::new(),
                AlignedWorkQueueSlot::new(),
                AlignedWorkQueueSlot::new(),
            ],
            total_pending: AtomicUsize::new(0),
            num_cpus,
            per_cpu_completed: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            steals_performed: AtomicU64::new(0),
            combined_digest: AtomicU64::new(0),
        }
    }

    pub fn enqueue_on_cpu(&self, cpu_slot: usize, job: SmpComputeJob) {
        self.queues[cpu_slot % self.num_cpus].push_back(job);
        self.total_pending.fetch_add(1, Ordering::Release);
    }

    /// Pops from local front first; if empty, steals from the back of the busiest peer CPU queue!
    pub fn pop_local_or_steal(&self, cpu_slot: usize) -> Option<(SmpComputeJob, bool)> {
        let me = cpu_slot % self.num_cpus;
        if let Some(job) = self.queues[me].pop_front() {
            self.total_pending.fetch_sub(1, Ordering::AcqRel);
            return Some((job, false));
        }
        if self.total_pending.load(Ordering::Acquire) == 0 {
            return None;
        }

        let mut best_peer = None;
        let mut best_len = 0usize;
        for peer in 0..self.num_cpus {
            if peer == me {
                continue;
            }
            let len = self.queues[peer].pending_count_relaxed();
            if len > best_len {
                best_len = len;
                best_peer = Some(peer);
            }
        }
        let peer_idx = best_peer?;
        let stolen = self.queues[peer_idx].pop_back()?;
        self.total_pending.fetch_sub(1, Ordering::AcqRel);
        self.steals_performed.fetch_add(1, Ordering::AcqRel);
        Some((stolen, true))
    }

    #[inline]
    pub fn pending_count(&self, cpu_slot: usize) -> usize {
        self.queues[cpu_slot % self.num_cpus].pending_count()
    }

    #[inline]
    pub fn total_pending(&self) -> usize {
        self.total_pending.load(Ordering::Acquire)
    }

    #[inline]
    pub fn clear_cpu(&self, cpu_slot: usize) -> usize {
        let dropped = self.queues[cpu_slot % self.num_cpus].clear();
        if dropped > 0 {
            self.total_pending.fetch_sub(dropped, Ordering::AcqRel);
        }
        dropped
    }

    #[inline]
    pub fn queue_slot_addr(&self, cpu_slot: usize) -> usize {
        &self.queues[cpu_slot % self.num_cpus] as *const AlignedWorkQueueSlot as usize
    }

    pub fn drain_worker_loop(&self, cpu_slot: usize, apic_id: u8) -> u64 {
        let mut ran = 0u64;
        while let Some((job, _stole)) = self.pop_local_or_steal(cpu_slot) {
            let digest = job.execute(apic_id);
            self.combined_digest.fetch_xor(digest, Ordering::AcqRel);
            self.per_cpu_completed[cpu_slot % self.num_cpus].fetch_add(1, Ordering::AcqRel);
            ran += 1;
        }
        ran
    }
}
