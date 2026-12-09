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

/// Symmetric Multi-Core Per-CPU RunQueue + Chase-Lev-style Back-Stealing Engine (`Stage M11`).
pub struct SmpWorkStealingEngine {
    queues: [IrqSpinLock<VecDeque<SmpComputeJob>>; 4],
    num_cpus: usize,
    pub per_cpu_completed: [AtomicU64; 4],
    pub steals_performed: AtomicU64,
    pub combined_digest: AtomicU64,
}

impl SmpWorkStealingEngine {
    pub const fn new(num_cpus: usize) -> Self {
        Self {
            queues: [
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
                IrqSpinLock::new(VecDeque::new()),
            ],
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
        self.queues[cpu_slot % self.num_cpus].lock().push_back(job);
    }

    /// Pops from local front first; if empty, steals from the back of the busiest peer CPU queue!
    pub fn pop_local_or_steal(&self, cpu_slot: usize) -> Option<(SmpComputeJob, bool)> {
        let me = cpu_slot % self.num_cpus;
        if let Some(job) = self.queues[me].lock().pop_front() {
            return Some((job, false));
        }

        let mut best_peer = None;
        let mut best_len = 0usize;
        for peer in 0..self.num_cpus {
            if peer == me {
                continue;
            }
            let len = self.queues[peer].lock().len();
            if len > best_len {
                best_len = len;
                best_peer = Some(peer);
            }
        }
        let peer_idx = best_peer?;
        let stolen = self.queues[peer_idx].lock().pop_back()?;
        self.steals_performed.fetch_add(1, Ordering::AcqRel);
        Some((stolen, true))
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
