//! Application Processor (`AP`) Ring 3 RunQueue Wakeup (`Vector 0x44`) & Per-CPU Preemption Telemetry.

use super::{
    apic_id_for_cpu_slot, current_cpu_slot, online_cpu_mask, IRQ_VECTOR_SMP_RING3_WAKE,
    MAX_SMP_CPUS,
};
use crate::sync::IrqRwLock;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub type ApRing3WorkerFn = fn(usize, u8);

static AP_RING3_WORKER: IrqRwLock<Option<ApRing3WorkerFn>> = IrqRwLock::new(None);
static HAS_AP_RING3_WORKER: AtomicBool = AtomicBool::new(false);
static PER_CPU_RING3_WORK_ARMED: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static PER_CPU_IDLE_POLLING: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static PER_CPU_HALTED: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static PER_CPU_IPI_SENT: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

#[inline]
pub fn set_cpu_idle_polling(cpu_slot: usize, polling: bool) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_IDLE_POLLING[cpu_slot].store(polling, Ordering::SeqCst);
    }
}

#[inline]
pub fn is_cpu_idle_polling(cpu_slot: usize) -> bool {
    cpu_slot < MAX_SMP_CPUS && PER_CPU_IDLE_POLLING[cpu_slot].load(Ordering::Acquire)
}

#[inline]
pub fn set_cpu_halted(cpu_slot: usize, halted: bool) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_HALTED[cpu_slot].store(halted, Ordering::SeqCst);
    }
}

#[inline]
pub fn is_cpu_halted(cpu_slot: usize) -> bool {
    cpu_slot < MAX_SMP_CPUS && PER_CPU_HALTED[cpu_slot].load(Ordering::Acquire)
}

#[inline]
pub fn clear_cpu_ipi_sent(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_IPI_SENT[cpu_slot].store(false, Ordering::SeqCst);
    }
}

#[inline]
pub fn clear_cpu_ring3_work_armed(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_RING3_WORK_ARMED[cpu_slot].store(false, Ordering::SeqCst);
    }
}

#[inline]
pub fn is_cpu_ring3_work_armed(cpu_slot: usize) -> bool {
    cpu_slot < MAX_SMP_CPUS && PER_CPU_RING3_WORK_ARMED[cpu_slot].load(Ordering::SeqCst)
}
static PER_CPU_RING3_DISPATCHES: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_PREEMPT_SYSCALLS: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_PREEMPT_TICKS: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

pub fn register_ap_ring3_worker(worker: Option<ApRing3WorkerFn>) {
    let present = worker.is_some();
    *AP_RING3_WORKER.write() = worker;
    HAS_AP_RING3_WORKER.store(present, Ordering::Release);
}

/// Arms and wakes all online Application Processors (`CPU 1..N-1`) via `Vector 0x44` to enter
/// the registered `ApRing3WorkerFn` in clean Ring 0 thread context!
pub fn arm_and_wake_aps_for_ring3() -> u32 {
    let online = online_cpu_mask();
    let mut woken = 0u32;
    for slot in 1..MAX_SMP_CPUS {
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if let Some(apic_id) = apic_id_for_cpu_slot(slot) {
            PER_CPU_RING3_WORK_ARMED[slot].store(true, Ordering::Release);
            crate::apic::send_fixed_ipi(apic_id, IRQ_VECTOR_SMP_RING3_WAKE);
            woken += 1;
        }
    }
    woken
}

#[cfg_attr(feature = "rkext-guest", allow(dead_code))]
pub(crate) fn handle_smp_ring3_wake_ipi() {
    crate::apic::lapic_eoi();
}

#[inline]
pub fn record_cpu_ring3_dispatch(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_RING3_DISPATCHES[cpu_slot].fetch_add(1, Ordering::AcqRel);
    }
}

#[inline]
pub fn cpu_ring3_dispatch_count(cpu_slot: usize) -> u64 {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_RING3_DISPATCHES[cpu_slot].load(Ordering::Acquire)
    } else {
        0
    }
}

#[inline]
pub fn record_cpu_preempt_syscall(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_PREEMPT_SYSCALLS[cpu_slot].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn cpu_preempt_syscall_count(cpu_slot: usize) -> u64 {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_PREEMPT_SYSCALLS[cpu_slot].load(Ordering::Acquire)
    } else {
        0
    }
}

#[inline]
pub fn record_cpu_preempt_tick(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_PREEMPT_TICKS[cpu_slot].fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn cpu_preempt_tick_count(cpu_slot: usize) -> u64 {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_PREEMPT_TICKS[cpu_slot].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Arms and wakes the exact set of idle online CPU slots in `cpu_mask` via `Vector 0x44`,
/// skipping the LAPIC ICR MMIO IPI VMEXIT whenever a target core is awake in Ring 0
/// (`!PER_CPU_HALTED`) or already has an unconsumed IPI in flight (`PER_CPU_IPI_SENT`).
pub fn wake_aps_on_mask(cpu_mask: u64) -> u32 {
    let caller = current_cpu_slot();
    let mask = cpu_mask & online_cpu_mask() & !(1u64 << caller);
    if mask == 0 {
        return 0;
    }
    let mut woken = 0u32;
    for slot in 0..MAX_SMP_CPUS {
        if (mask & (1u64 << slot)) == 0 {
            continue;
        }
        PER_CPU_RING3_WORK_ARMED[slot].store(true, Ordering::SeqCst);
        if !PER_CPU_HALTED[slot].load(Ordering::SeqCst) {
            woken += 1;
            continue;
        }
        if !PER_CPU_IPI_SENT[slot].swap(true, Ordering::SeqCst) {
            if let Some(apic_id) = apic_id_for_cpu_slot(slot) {
                crate::apic::send_fixed_ipi(apic_id, IRQ_VECTOR_SMP_RING3_WAKE);
                woken += 1;
            }
        }
    }
    woken
}

/// Wakes up to `max_to_wake` online idle Application Processors (`CPU 1..N-1`) via `Vector 0x44`
/// without spamming APs that already have a pending `PER_CPU_RING3_WORK_ARMED` flag!
pub fn wake_idle_aps_up_to(max_to_wake: usize) -> u32 {
    if max_to_wake == 0 {
        return 0;
    }
    let online = online_cpu_mask();
    let mut woken = 0u32;
    for slot in 1..MAX_SMP_CPUS {
        if (woken as usize) >= max_to_wake {
            break;
        }
        if (online & (1u64 << slot)) == 0 {
            continue;
        }
        if !PER_CPU_RING3_WORK_ARMED[slot].swap(true, Ordering::AcqRel) {
            if let Some(apic_id) = apic_id_for_cpu_slot(slot) {
                crate::apic::send_fixed_ipi(apic_id, IRQ_VECTOR_SMP_RING3_WAKE);
                woken += 1;
            }
        }
    }
    woken
}

/// Polled inside `ap_entry_rust`'s main loop after waking from `hlt` (`IF = 1`, outside ISR!).
#[cfg_attr(feature = "rkext-guest", allow(dead_code))]
pub(crate) fn ap_poll_and_run_ring3_worker(cpu_slot: usize, apic_id: u8) -> bool {
    if cpu_slot >= MAX_SMP_CPUS {
        return false;
    }
    if PER_CPU_RING3_WORK_ARMED[cpu_slot].swap(false, Ordering::AcqRel) {
        if !HAS_AP_RING3_WORKER.load(Ordering::Acquire) {
            return false;
        }
        let cb_opt = *AP_RING3_WORKER.read();
        if let Some(cb) = cb_opt {
            cb(cpu_slot, apic_id);
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "none"))]
pub fn poll_ring3_worker_for_test(cpu_slot: usize, apic_id: u8) -> bool {
    ap_poll_and_run_ring3_worker(cpu_slot, apic_id)
}

#[cfg(not(target_os = "none"))]
pub fn arm_cpu_ring3_work_for_test(cpu_slot: usize) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_RING3_WORK_ARMED[cpu_slot].store(true, Ordering::Release);
    }
}
