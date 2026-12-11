#![cfg_attr(not(all(target_arch = "x86_64", target_os = "none")), allow(dead_code))]
//! Stage M27 (`v4.1.0`) — Per-CPU SMP Topology Registry, Cross-Core IPI TLB Shootdown
//! (`xnu/osfmk/i386/pmap_x86_common.c` `pmap_tlbi_range` protocol), and AP Ring 3 Worker Wakeup.

use crate::sync::IrqSpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Maximum logical `x86_64` processors supported simultaneously in Per-CPU GDT/TSS/GS/TLB tables.
pub const MAX_SMP_CPUS: usize = 8;

/// Hardware IDT Vector `0x43` (`67`): Cross-Core TLB Shootdown IPI (`invlpg` / `CR3` reload).
pub const IRQ_VECTOR_TLB_SHOOTDOWN: u8 = 0x43;

/// Hardware IDT Vector `0x44` (`68`): Application Processor (`AP`) Ring 3 RunQueue Wakeup IPI.
pub const IRQ_VECTOR_SMP_RING3_WAKE: u8 = 0x44;

/// Maximum 4 KiB pages invalidated via individual `invlpg` instructions before falling back to full `CR3` reload.
pub const TLB_SHOOTDOWN_INVLPG_MAX_PAGES: usize = 32;

const INVALID_APIC_ID: u32 = u32::MAX;

static ONLINE_CPU_MASK: AtomicU64 = AtomicU64::new(1); // Bit 0 (BSP) online at boot
static CPU_SLOT_APIC_IDS: [AtomicU32; MAX_SMP_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
    AtomicU32::new(INVALID_APIC_ID),
];

static PER_CPU_ACTIVE_CR3: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

static PER_CPU_TLB_CR3: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_TLB_START_VA: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_TLB_PAGES: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static PER_CPU_TLB_PENDING: [AtomicBool; MAX_SMP_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static PER_CPU_TLB_ACK_COUNT: [AtomicU64; MAX_SMP_CPUS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

static TOTAL_TLB_SHOOTDOWN_IPIS: AtomicU64 = AtomicU64::new(0);
static TOTAL_TLB_SHOOTDOWN_ACKS: AtomicU64 = AtomicU64::new(0);
static TLB_SHOOTDOWN_SEND_LOCK: AtomicBool = AtomicBool::new(false);

pub type ApRing3WorkerFn = fn(usize, u8);
static AP_RING3_WORKER: IrqSpinLock<Option<ApRing3WorkerFn>> = IrqSpinLock::new(None);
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

/// Returns the current logical CPU index (`0..MAX_SMP_CPUS - 1`) via XNU's lock-free `SIDT` convention
/// (`IDT.limit = 0x1000 | cpu_slot`), or `0` in host integration test environments.
#[inline]
pub fn current_cpu_slot() -> usize {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        #[repr(C, packed)]
        struct IdtrRaw {
            limit: u16,
            base: u64,
        }
        let mut idtr = IdtrRaw { limit: 0, base: 0 };
        core::arch::asm!("sidt [{}]", in(reg) &mut idtr, options(nostack, preserves_flags));
        let slot = (idtr.limit & 0x0FFF) as usize;
        if slot < MAX_SMP_CPUS {
            slot
        } else {
            0
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        0
    }
}

/// Registers logical `cpu_slot` (`0..MAX_SMP_CPUS`) with its hardware Local APIC ID.
pub fn register_online_cpu_slot(cpu_slot: usize, apic_id: u8) {
    if cpu_slot < MAX_SMP_CPUS {
        CPU_SLOT_APIC_IDS[cpu_slot].store(apic_id as u32, Ordering::Release);
        ONLINE_CPU_MASK.fetch_or(1u64 << cpu_slot, Ordering::AcqRel);
    }
}

#[inline]
pub fn online_cpu_mask() -> u64 {
    ONLINE_CPU_MASK.load(Ordering::Acquire)
}

#[inline]
pub fn apic_id_for_cpu_slot(cpu_slot: usize) -> Option<u8> {
    if cpu_slot >= MAX_SMP_CPUS {
        return None;
    }
    let raw = CPU_SLOT_APIC_IDS[cpu_slot].load(Ordering::Acquire);
    if raw == INVALID_APIC_ID {
        None
    } else {
        Some(raw as u8)
    }
}

/// Records the currently loaded `CR3` (`pml4_phys`) on `cpu_slot` so cross-core TLB shootdowns
/// target every core sharing that `TaskVmSpace` (`xnu/osfmk/i386/pmap_x86_common.c`).
#[inline]
pub fn record_cpu_active_cr3(cpu_slot: usize, pml4_phys: u64) {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_CR3[cpu_slot].store(pml4_phys, Ordering::SeqCst);
    }
}

#[inline]
pub fn cpu_active_cr3(cpu_slot: usize) -> u64 {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_ACTIVE_CR3[cpu_slot].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Returns bitmask of all online CPUs currently holding `target_cr3` in hardware `CR3`.
pub fn cpus_matching_cr3_mask(target_cr3: u64) -> u64 {
    if target_cr3 == 0 {
        return 0;
    }
    let online = online_cpu_mask();
    let mut mask = 0u64;
    for slot in 0..MAX_SMP_CPUS {
        if (online & (1u64 << slot)) != 0
            && PER_CPU_ACTIVE_CR3[slot].load(Ordering::Acquire) == target_cr3
        {
            mask |= 1u64 << slot;
        }
    }
    mask
}

#[inline]
fn flush_local_tlb_range(target_cr3: u64, start_va: u64, page_count: usize) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let cur_cr3 = crate::mm::active_cr3();
        if target_cr3 != 0 && cur_cr3 != target_cr3 {
            return;
        }
        if page_count == 0 || page_count > TLB_SHOOTDOWN_INVLPG_MAX_PAGES {
            core::arch::asm!("mov cr3, {}", in(reg) cur_cr3, options(nostack, preserves_flags));
        } else {
            for i in 0..page_count {
                let va = start_va.wrapping_add((i as u64) * 4096);
                core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = (target_cr3, start_va, page_count);
    }
}

/// Services any pending TLB shootdown mailbox request for `cpu_slot` (invoked both from `Vector 0x43`
/// ISR AND inside remote shootdown wait loops so simultaneous shootdowns can never deadlock!).
#[inline]
pub fn service_local_tlb_shootdown_if_pending(cpu_slot: usize) -> bool {
    if cpu_slot >= MAX_SMP_CPUS {
        return false;
    }
    if PER_CPU_TLB_PENDING[cpu_slot].load(Ordering::Acquire) {
        let cr3 = PER_CPU_TLB_CR3[cpu_slot].load(Ordering::Acquire);
        let start_va = PER_CPU_TLB_START_VA[cpu_slot].load(Ordering::Acquire);
        let pages = PER_CPU_TLB_PAGES[cpu_slot].load(Ordering::Acquire) as usize;
        flush_local_tlb_range(cr3, start_va, pages);
        PER_CPU_TLB_ACK_COUNT[cpu_slot].fetch_add(1, Ordering::AcqRel);
        TOTAL_TLB_SHOOTDOWN_ACKS.fetch_add(1, Ordering::AcqRel);
        PER_CPU_TLB_PENDING[cpu_slot].store(false, Ordering::Release);
        return true;
    }
    false
}

#[cfg_attr(feature = "rkext-guest", allow(dead_code))]
pub(crate) fn handle_tlb_shootdown_ipi() {
    let slot = current_cpu_slot();
    let _ = service_local_tlb_shootdown_if_pending(slot);
    crate::apic::lapic_eoi();
}

/// Sends a synchronous Cross-Core TLB Shootdown (`Vector 0x43`) to all remote online CPUs in `cpu_mask`,
/// returning the number of remote CPU acknowledgements collected.
pub fn shootdown_tlb_on_cpu_mask(
    cpu_mask: u64,
    target_cr3: u64,
    start_va: u64,
    page_count: usize,
) -> u64 {
    let caller = current_cpu_slot();
    flush_local_tlb_range(target_cr3, start_va, page_count);

    let remote_mask = cpu_mask & online_cpu_mask() & !(1u64 << caller);
    if remote_mask == 0 {
        return 0;
    }

    while TLB_SHOOTDOWN_SEND_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        let _ = service_local_tlb_shootdown_if_pending(caller);
        core::hint::spin_loop();
    }

    let mut sent_slots = [false; MAX_SMP_CPUS];
    let mut expected_acks = 0u64;

    for slot in 0..MAX_SMP_CPUS {
        if (remote_mask & (1u64 << slot)) == 0 {
            continue;
        }
        let Some(apic_id) = apic_id_for_cpu_slot(slot) else {
            continue;
        };
        // Wait briefly if a prior shootdown to `slot` is still completing while servicing our own mailbox.
        for _ in 0..1_000_000 {
            if !PER_CPU_TLB_PENDING[slot].load(Ordering::Acquire) {
                break;
            }
            let _ = service_local_tlb_shootdown_if_pending(caller);
            core::hint::spin_loop();
        }
        PER_CPU_TLB_CR3[slot].store(target_cr3, Ordering::Release);
        PER_CPU_TLB_START_VA[slot].store(start_va, Ordering::Release);
        PER_CPU_TLB_PAGES[slot].store(page_count as u64, Ordering::Release);
        PER_CPU_TLB_PENDING[slot].store(true, Ordering::SeqCst);
        TOTAL_TLB_SHOOTDOWN_IPIS.fetch_add(1, Ordering::Relaxed);

        crate::apic::send_fixed_ipi(apic_id, IRQ_VECTOR_TLB_SHOOTDOWN);
        sent_slots[slot] = true;
        expected_acks += 1;
    }

    let mut completed = 0u64;
    for (slot, was_sent) in sent_slots.iter().copied().enumerate() {
        if !was_sent {
            continue;
        }
        for _ in 0..5_000_000 {
            if !PER_CPU_TLB_PENDING[slot].load(Ordering::Acquire) {
                completed += 1;
                break;
            }
            let _ = service_local_tlb_shootdown_if_pending(caller);
            core::hint::spin_loop();
        }
    }
    let _ = expected_acks;
    TLB_SHOOTDOWN_SEND_LOCK.store(false, Ordering::Release);
    completed
}

/// Invalidates `[start_va .. start_va + page_count * 4096)` locally AND across every online remote core
/// currently executing with `target_cr3`.
pub fn shootdown_tlb_for_cr3(target_cr3: u64, start_va: u64, page_count: usize) -> u64 {
    let mask = cpus_matching_cr3_mask(target_cr3);
    shootdown_tlb_on_cpu_mask(mask, target_cr3, start_va, page_count)
}

#[inline]
pub fn tlb_shootdown_ipi_count() -> u64 {
    TOTAL_TLB_SHOOTDOWN_IPIS.load(Ordering::Acquire)
}

#[inline]
pub fn tlb_shootdown_ack_count() -> u64 {
    TOTAL_TLB_SHOOTDOWN_ACKS.load(Ordering::Acquire)
}

#[inline]
pub fn tlb_shootdown_cpu_acks(cpu_slot: usize) -> u64 {
    if cpu_slot < MAX_SMP_CPUS {
        PER_CPU_TLB_ACK_COUNT[cpu_slot].load(Ordering::Acquire)
    } else {
        0
    }
}

pub fn register_ap_ring3_worker(worker: Option<ApRing3WorkerFn>) {
    *AP_RING3_WORKER.lock() = worker;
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

/// Wakes up to `max_to_wake` online idle Application Processors (`CPU 1..N-1`) via `Vector 0x44`
/// without spamming APs that already have a pending `PER_CPU_RING3_WORK_ARMED` flag!
/// Arms and wakes the exact set of idle online AP slots in `ap_mask` (`CPU 1..N-1`) via `Vector 0x44`.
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
        if slot > 0 {
            PER_CPU_RING3_WORK_ARMED[slot].store(true, Ordering::Release);
        }
        if let Some(apic_id) = apic_id_for_cpu_slot(slot) {
            crate::apic::send_fixed_ipi(apic_id, IRQ_VECTOR_SMP_RING3_WAKE);
            woken += 1;
        }
    }
    woken
}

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
        let cb_opt = *AP_RING3_WORKER.lock();
        if let Some(cb) = cb_opt {
            cb(cpu_slot, apic_id);
            return true;
        }
    }
    false
}
