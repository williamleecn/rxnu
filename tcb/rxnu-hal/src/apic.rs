#![cfg_attr(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))), allow(dead_code, unused_imports, unused_variables))]
//! ACPI `MADT` (`"APIC"`) multi-core topology parser, Local APIC (`xAPIC`) timer & IPI driver,
//! 16-bit -> 64-bit Long Mode SMP Application Processor (`AP`) bootstrap (`INIT-SIPI-SIPI`),
//! and PCIe MSI vector callback registry (`0x30..0x3F`).

#[path = "apic_madt.rs"]
mod apic_madt;
pub use apic_madt::*;

#[path = "apic_smp_timer_p64.rs"]
mod apic_smp_timer_p64;
pub use self::apic_smp_timer_p64::*;

use crate::io::IoMem;
use crate::mm::{alloc_contiguous_phys, KERNEL_PMAP};
use crate::sync::{IrqRwLock, WaitQueue};
use crate::HalError;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};
use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

pub const IRQ_VECTOR_LAPIC_TIMER: u8 = 0x20;
pub const IRQ_VECTOR_PCIE_MSI_BASE: u8 = 0x30;
pub const IRQ_VECTOR_SMP_IPI: u8 = 0x41;
pub const IRQ_VECTOR_SMP_WORK_STEAL: u8 = 0x42;
pub const IRQ_VECTOR_LAPIC_SPURIOUS: u8 = 0xFF;

pub const DEFAULT_LAPIC_PHYS: u64 = 0xFEE0_0000;

const LAPIC_REG_ID: usize = 0x020;
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_ISR_VEC_32_63: usize = 0x110;
const LAPIC_REG_ISR_VEC_64_95: usize = 0x120;
const LAPIC_REG_ICR_LOW: usize = 0x300;
const LAPIC_REG_ICR_HIGH: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT_CNT: usize = 0x380;
const LAPIC_REG_TIMER_DIV_CFG: usize = 0x3E0;

const LVT_TIMER_MASKED: u32 = 1 << 16;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;

// ---- Darwin 25 `osfmk/i386/lapic.h` xAPIC MMIO Register Offsets ----
pub const LAPIC_DEFAULT_PHYS_BASE: u64 = 0xFEE0_0000;
pub const LAPIC_ID_REG: u32 = 0x020;
pub const LAPIC_VERSION_REG: u32 = 0x030;
pub const LAPIC_TPR_REG: u32 = 0x080;
pub const LAPIC_APR_REG: u32 = 0x090;
pub const LAPIC_PPR_REG: u32 = 0x0A0;
pub const LAPIC_EOI_REG: u32 = 0x0B0;
pub const LAPIC_LDR_REG: u32 = 0x0D0;
pub const LAPIC_DFR_REG: u32 = 0x0E0;
pub const LAPIC_SVR_REG: u32 = 0x0F0;
pub const LAPIC_ESR_REG: u32 = 0x280;
pub const LAPIC_ICR_LOW_REG: u32 = 0x300;
pub const LAPIC_ICR_HIGH_REG: u32 = 0x310;
pub const LAPIC_LVT_TIMER_REG: u32 = 0x320;
pub const LAPIC_LVT_THERMAL_REG: u32 = 0x330;
pub const LAPIC_LVT_PERFCNT_REG: u32 = 0x340;
pub const LAPIC_LVT_LINT0_REG: u32 = 0x350;
pub const LAPIC_LVT_LINT1_REG: u32 = 0x360;
pub const LAPIC_LVT_ERROR_REG: u32 = 0x370;
pub const LAPIC_TIMER_ICR_REG: u32 = 0x380;
pub const LAPIC_TIMER_CCR_REG: u32 = 0x390;
pub const LAPIC_TIMER_DCR_REG: u32 = 0x3E0;

// ---- Darwin 25 `osfmk/i386/lapic.h` x2APIC Architectural MSRs ----
pub const MSR_IA32_X2APIC_BASE: u32 = 0x800;
pub const MSR_IA32_X2APIC_ID: u32 = 0x802;
pub const MSR_IA32_X2APIC_EOI: u32 = 0x80B;
pub const MSR_IA32_X2APIC_SVR: u32 = 0x80F;
pub const MSR_IA32_X2APIC_ICR: u32 = 0x830;
pub const MSR_IA32_X2APIC_LVT_TIMER: u32 = 0x832;

// ---- Darwin 25 `osfmk/i386/lapic.h` SVR, LVT & ICR Flags ----
pub const LAPIC_SVR_ENABLE: u32 = 0x100;
pub const LAPIC_LVT_MASKED: u32 = 1 << 16;
pub const LAPIC_LVT_TIMER_ONE_SHOT: u32 = 0 << 17;
pub const LAPIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
pub const LAPIC_LVT_TIMER_TSC_DEADLINE: u32 = 2 << 17;

pub const LAPIC_ICR_DM_FIXED: u32 = 0 << 8;
pub const LAPIC_ICR_DM_LOWEST: u32 = 1 << 8;
pub const LAPIC_ICR_DM_SMI: u32 = 2 << 8;
pub const LAPIC_ICR_DM_NMI: u32 = 4 << 8;
pub const LAPIC_ICR_DM_INIT: u32 = 5 << 8;
pub const LAPIC_ICR_DM_STARTUP: u32 = 6 << 8;
pub const LAPIC_ICR_LEVEL_ASSERT: u32 = 1 << 14;
pub const LAPIC_ICR_TRIGGER_LEVEL: u32 = 1 << 15;
pub const LAPIC_ICR_DSH_NONE: u32 = 0 << 18;
pub const LAPIC_ICR_DSH_SELF: u32 = 1 << 18;
pub const LAPIC_ICR_DSH_ALL_INCL_SELF: u32 = 2 << 18;
pub const LAPIC_ICR_DSH_ALL_EXCL_SELF: u32 = 3 << 18;

/// Converts an xAPIC MMIO register offset (16-byte aligned) to its x2APIC MSR index.
#[inline]
pub const fn lapic_mmio_to_x2apic_msr(mmio_off: u32) -> u32 {
    MSR_IA32_X2APIC_BASE + (mmio_off >> 4)
}

/// Assembled 16-bit Real Mode -> 64-bit Long Mode SMP startup trampoline (`0x0000_8000`, SIPI Vector `0x08`).
#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
const AP_TRAMPOLINE_CODE: [u8; 143] = [
    0xfa, 0xfc, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0x66, 0x0f, 0x01, 0x16, 0x38, 0x81,
    0x0f, 0x20, 0xe0, 0x66, 0x83, 0xc8, 0x20, 0x0f, 0x22, 0xe0, 0x66, 0xa1, 0x00, 0x81, 0x0f, 0x22,
    0xd8, 0x66, 0xb9, 0x80, 0x00, 0x00, 0xc0, 0x0f, 0x32, 0x66, 0x0d, 0x01, 0x09, 0x00, 0x00, 0x0f,
    0x30, 0x0f, 0x20, 0xc0, 0x66, 0x0d, 0x01, 0x00, 0x00, 0x80, 0x0f, 0x22, 0xc0, 0x66, 0xea, 0x60,
    0x80, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x66, 0xb8, 0x10, 0x00, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0x66, 0x31, 0xc0, 0x8e, 0xe0, 0x8e,
    0xe8, 0x48, 0x8b, 0x24, 0x25, 0x08, 0x81, 0x00, 0x00, 0x48, 0x8b, 0x3c, 0x25, 0x18, 0x81, 0x00,
    0x00, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x81, 0x00, 0x00, 0xff, 0xd0, 0xfa, 0xf4, 0xeb, 0xfc,
];

static LAPIC_MMIO_VADDR: AtomicU64 = AtomicU64::new(0);
static LAPIC_WINDOW_KEEPALIVE: IrqRwLock<Option<IoMem>> = IrqRwLock::new(None);
static LAPIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static ONLINE_CPU_COUNT: AtomicU32 = AtomicU32::new(1);
static LAST_AP_APIC_ID: AtomicU32 = AtomicU32::new(0);
static LAST_AP_SIDT_CPU_NUM: AtomicU32 = AtomicU32::new(0);
static LAST_AP_SIMD_READY: AtomicBool = AtomicBool::new(false);
static AP_BOOT_ACK: AtomicBool = AtomicBool::new(false);
static SMP_IPI_ARG: AtomicU64 = AtomicU64::new(0);
static SMP_IPI_RESULT: AtomicU64 = AtomicU64::new(0);
static SMP_IPI_COUNT: AtomicU64 = AtomicU64::new(0);

pub type MsiIrqHandler = fn(u8);
static MSI_HANDLERS: IrqRwLock<[Option<MsiIrqHandler>; 16]> = IrqRwLock::new([None; 16]);
static MSI_REGISTERED_MASK: AtomicU16 = AtomicU16::new(0);
static MSI_DISPATCH_COUNT: AtomicU64 = AtomicU64::new(0);
static MSI_VECTOR_COUNTS: [AtomicU64; 16] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
static MSI_WAIT_QUEUES: [WaitQueue; 16] = [
    WaitQueue::new(), WaitQueue::new(), WaitQueue::new(), WaitQueue::new(),
    WaitQueue::new(), WaitQueue::new(), WaitQueue::new(), WaitQueue::new(),
    WaitQueue::new(), WaitQueue::new(), WaitQueue::new(), WaitQueue::new(),
    WaitQueue::new(), WaitQueue::new(), WaitQueue::new(), WaitQueue::new(),
];
pub type ApWorkCallback = fn(u8);
static AP_WORK_CALLBACK: IrqRwLock<Option<ApWorkCallback>> = IrqRwLock::new(None);
static HAS_AP_WORK_CALLBACK: AtomicBool = AtomicBool::new(false);

#[inline]
unsafe fn lapic_read(reg: usize) -> u32 {
    let base = LAPIC_MMIO_VADDR.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    core::ptr::read_volatile((base as usize + reg) as *const u32)
}

#[inline]
unsafe fn lapic_write(reg: usize, val: u32) {
    let base = LAPIC_MMIO_VADDR.load(Ordering::Acquire);
    if base != 0 {
        core::ptr::write_volatile((base as usize + reg) as *mut u32, val);
    }
}

/// Sends End-Of-Interrupt (`EOI`) to the current CPU's Local APIC.
#[inline]
pub fn lapic_eoi() {
    unsafe {
        lapic_write(LAPIC_REG_EOI, 0);
    }
}

/// Clears any stale Local APIC `ISR` bit (vectors `32..95`: LAPIC timer, PCIe MSIs, SMP IPIs)
/// left latched by a hypervisor (e.g. QEMU HVF `EXIT_REASON_HLT` race) when guaranteed to be
/// outside any ISR (`IF == 0`, top of supervisor / AP idle loop).
#[inline]
pub fn clear_stale_lapic_isr() -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        let mut cleared = 0u32;
        for _ in 0..8 {
            if lapic_read(LAPIC_REG_ISR_VEC_32_63) == 0
                && lapic_read(LAPIC_REG_ISR_VEC_64_95) == 0
            {
                break;
            }
            lapic_eoi();
            cleared += 1;
        }
        return cleared;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    0
}

#[inline]
pub fn lapic_timer_ticks() -> u64 {
    LAPIC_TIMER_TICKS.load(Ordering::Relaxed)
}

#[inline]
pub(crate) fn record_lapic_timer_tick() -> u64 {
    LAPIC_TIMER_TICKS.fetch_add(1, Ordering::Relaxed) + 1
}

#[inline]
pub fn online_cpu_count() -> u32 {
    ONLINE_CPU_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn last_ap_apic_id() -> u32 {
    LAST_AP_APIC_ID.load(Ordering::Acquire)
}

#[inline]
pub fn last_ap_sidt_cpu_number() -> u32 {
    LAST_AP_SIDT_CPU_NUM.load(Ordering::Acquire)
}

#[inline]
pub fn last_ap_simd_ready() -> bool {
    LAST_AP_SIMD_READY.load(Ordering::Acquire)
}

pub fn register_msi_handler(vector: u8, handler: MsiIrqHandler) -> Result<(), HalError> {
    if vector < IRQ_VECTOR_PCIE_MSI_BASE || vector >= IRQ_VECTOR_PCIE_MSI_BASE + 16 {
        return Err(HalError::InvalidArgument);
    }
    let idx = (vector - IRQ_VECTOR_PCIE_MSI_BASE) as usize;
    MSI_HANDLERS.write()[idx] = Some(handler);
    MSI_REGISTERED_MASK.fetch_or(1u16 << idx, Ordering::Release);
    Ok(())
}

pub fn msi_dispatch_count() -> u64 {
    MSI_DISPATCH_COUNT.load(Ordering::Acquire)
}

pub(crate) fn handle_msi_interrupt(vector: u8) {
    MSI_DISPATCH_COUNT.fetch_add(1, Ordering::Relaxed);
    if vector >= IRQ_VECTOR_PCIE_MSI_BASE && vector < IRQ_VECTOR_PCIE_MSI_BASE + 16 {
        let idx = (vector - IRQ_VECTOR_PCIE_MSI_BASE) as usize;
        MSI_VECTOR_COUNTS[idx].fetch_add(1, Ordering::AcqRel);
        if (MSI_REGISTERED_MASK.load(Ordering::Acquire) & (1u16 << idx)) == 0 {
            lapic_eoi();
            return;
        }
        let h_opt = MSI_HANDLERS.read()[idx];
        if let Some(h) = h_opt {
            h(vector);
        }
        let _ = MSI_WAIT_QUEUES[idx].wake_all();
    }
    lapic_eoi();
}

#[cfg(not(target_os = "none"))]
pub fn dispatch_msi_for_test(vector: u8) {
    handle_msi_interrupt(vector);
}

pub fn msi_vector_count(vector: u8) -> u64 {
    if vector >= IRQ_VECTOR_PCIE_MSI_BASE && vector < IRQ_VECTOR_PCIE_MSI_BASE + 16 {
        MSI_VECTOR_COUNTS[(vector - IRQ_VECTOR_PCIE_MSI_BASE) as usize].load(Ordering::Acquire)
    } else {
        0
    }
}

pub struct MsiIrqFuture {
    vector: u8,
    baseline_count: u64,
}

impl Future for MsiIrqFuture {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let idx = (self.vector - IRQ_VECTOR_PCIE_MSI_BASE) as usize;
        let now = MSI_VECTOR_COUNTS[idx].load(Ordering::Acquire);
        if now > self.baseline_count {
            return Poll::Ready(now);
        }
        MSI_WAIT_QUEUES[idx].register(cx.waker());
        let now2 = MSI_VECTOR_COUNTS[idx].load(Ordering::Acquire);
        if now2 > self.baseline_count {
            Poll::Ready(now2)
        } else {
            Poll::Pending
        }
    }
}

pub fn wait_for_msi_vector(vector: u8, baseline_count: u64) -> MsiIrqFuture {
    MsiIrqFuture {
        vector,
        baseline_count,
    }
}

#[inline]
pub fn current_apic_id() -> u8 {
    unsafe { (lapic_read(LAPIC_REG_ID) >> 24) as u8 }
}

pub fn register_ap_work_callback(cb: ApWorkCallback) {
    *AP_WORK_CALLBACK.write() = Some(cb);
    HAS_AP_WORK_CALLBACK.store(true, Ordering::Release);
}

pub fn trigger_ap_work_steal_ipi(target_apic_id: u8) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_ICR_HIGH, (target_apic_id as u32) << 24);
        lapic_write(
            LAPIC_REG_ICR_LOW,
            0x0000_4000 | (IRQ_VECTOR_SMP_WORK_STEAL as u32),
        );
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = target_apic_id;
}

pub(crate) fn handle_smp_work_steal_ipi() {
    let apic_id = current_apic_id();
    let cb_opt = if HAS_AP_WORK_CALLBACK.load(Ordering::Acquire) {
        *AP_WORK_CALLBACK.read()
    } else {
        None
    };
    lapic_eoi();
    if let Some(cb) = cb_opt {
        cb(apic_id);
    }
}

#[cfg(not(target_os = "none"))]
pub fn dispatch_work_steal_ipi_for_test() {
    handle_smp_work_steal_ipi();
}

pub(crate) fn handle_smp_ipi_on_ap() {
    let in_val = SMP_IPI_ARG.load(Ordering::Acquire);
    let apic_id = unsafe { lapic_read(LAPIC_REG_ID) >> 24 } as u64;
    // Compute deterministic verification hash on physical AP Core!
    let out = in_val.wrapping_mul(0x5851_F42D_4C95_7F2D) ^ (apic_id << 48) ^ 0xA9C0_DE06;
    SMP_IPI_RESULT.store(out, Ordering::Release);
    SMP_IPI_COUNT.fetch_add(1, Ordering::Release);
    lapic_eoi();
}
