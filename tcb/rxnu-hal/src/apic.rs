#![cfg_attr(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))), allow(dead_code, unused_imports, unused_variables))]
//! ACPI `MADT` (`"APIC"`) multi-core topology parser, Local APIC (`xAPIC`) timer & IPI driver,
//! 16-bit -> 64-bit Long Mode SMP Application Processor (`AP`) bootstrap (`INIT-SIPI-SIPI`),
//! and PCIe MSI vector callback registry (`0x30..0x3F`).

use crate::io::IoMem;
use crate::mm::{alloc_contiguous_phys, direct_map_limit, KERNEL_PMAP};
use crate::sync::{IrqSpinLock, WaitQueue};
use crate::HalError;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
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
const LAPIC_REG_ICR_LOW: usize = 0x300;
const LAPIC_REG_ICR_HIGH: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT_CNT: usize = 0x380;
const LAPIC_REG_TIMER_DIV_CFG: usize = 0x3E0;

const LVT_TIMER_MASKED: u32 = 1 << 16;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtCpuEntry {
    pub acpi_processor_id: u8,
    pub apic_id: u8,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtIoApicEntry {
    pub ioapic_id: u8,
    pub phys_addr: u32,
    pub gsi_base: u32,
}

#[derive(Debug, Clone)]
pub struct AcpiMadtInfo {
    pub local_apic_phys: u64,
    pub cpus: Vec<MadtCpuEntry>,
    pub ioapics: Vec<MadtIoApicEntry>,
}

/// Parses raw ACPI `MADT` (`"APIC"`) table bytes in 100% safe bounds-checked code (also unit-tested on host!).
pub fn parse_madt_bytes(table: &[u8]) -> Option<AcpiMadtInfo> {
    if table.len() < 44 || &table[0..4] != b"APIC" {
        return None;
    }
    let total_len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    let len = total_len.min(table.len());
    if len < 44 {
        return None;
    }
    let lapic_phys = u32::from_le_bytes([table[36], table[37], table[38], table[39]]) as u64;
    let mut cpus = Vec::new();
    let mut ioapics = Vec::new();

    let mut off = 44usize;
    while off + 2 <= len {
        let entry_type = table[off];
        let entry_len = table[off + 1] as usize;
        if entry_len < 2 || off + entry_len > len {
            break;
        }
        match entry_type {
            0 if entry_len >= 8 => {
                let proc_id = table[off + 2];
                let apic_id = table[off + 3];
                let flags = u32::from_le_bytes([
                    table[off + 4],
                    table[off + 5],
                    table[off + 6],
                    table[off + 7],
                ]);
                if (flags & 0x3) != 0 {
                    cpus.push(MadtCpuEntry {
                        acpi_processor_id: proc_id,
                        apic_id,
                        enabled: true,
                    });
                }
            }
            1 if entry_len >= 12 => {
                let ioapic_id = table[off + 2];
                let phys_addr = u32::from_le_bytes([
                    table[off + 4],
                    table[off + 5],
                    table[off + 6],
                    table[off + 7],
                ]);
                let gsi_base = u32::from_le_bytes([
                    table[off + 8],
                    table[off + 9],
                    table[off + 10],
                    table[off + 11],
                ]);
                ioapics.push(MadtIoApicEntry {
                    ioapic_id,
                    phys_addr,
                    gsi_base,
                });
            }
            _ => {}
        }
        off += entry_len;
    }

    Some(AcpiMadtInfo {
        local_apic_phys: if lapic_phys != 0 {
            lapic_phys
        } else {
            DEFAULT_LAPIC_PHYS
        },
        cpus,
        ioapics,
    })
}

/// Walks ACPI RSDP -> XSDT/RSDT in high-half direct map to locate and parse `"APIC"` (`MADT`).
pub fn probe_acpi_madt(rsdp_phys: u64) -> Option<AcpiMadtInfo> {
    if rsdp_phys == 0 || rsdp_phys + 36 > direct_map_limit() {
        return None;
    }
    let rsdp_slice =
        unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdp_phys) as *const u8, 36) };
    if &rsdp_slice[0..8] != b"RSD PTR " {
        return None;
    }
    let rev = rsdp_slice[15];
    let rsdt_pa = u32::from_le_bytes([
        rsdp_slice[16],
        rsdp_slice[17],
        rsdp_slice[18],
        rsdp_slice[19],
    ]) as u64;
    let xsdt_pa = u64::from_le_bytes([
        rsdp_slice[24],
        rsdp_slice[25],
        rsdp_slice[26],
        rsdp_slice[27],
        rsdp_slice[28],
        rsdp_slice[29],
        rsdp_slice[30],
        rsdp_slice[31],
    ]);

    let inspect_table = |pa: u64| -> Option<AcpiMadtInfo> {
        if pa == 0 || pa + 44 > direct_map_limit() {
            return None;
        }
        let hdr = unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, 8) };
        if &hdr[0..4] != b"APIC" {
            return None;
        }
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len < 44 || pa + (len as u64) > direct_map_limit() {
            return None;
        }
        let full =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, len) };
        parse_madt_bytes(full)
    };

    if rev >= 2 && xsdt_pa != 0 && xsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"XSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && xsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(8) {
                    let pa = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    if let Some(info) = inspect_table(pa) {
                        return Some(info);
                    }
                }
            }
        }
    }

    if rsdt_pa != 0 && rsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"RSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && rsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(4) {
                    let pa = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                    if let Some(info) = inspect_table(pa) {
                        return Some(info);
                    }
                }
            }
        }
    }

    None
}

static LAPIC_MMIO_VADDR: AtomicU64 = AtomicU64::new(0);
static LAPIC_WINDOW_KEEPALIVE: IrqSpinLock<Option<IoMem>> = IrqSpinLock::new(None);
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
static MSI_HANDLERS: IrqSpinLock<[Option<MsiIrqHandler>; 16]> = IrqSpinLock::new([None; 16]);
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
static AP_WORK_CALLBACK: IrqSpinLock<Option<ApWorkCallback>> = IrqSpinLock::new(None);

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
    MSI_HANDLERS.lock()[(vector - IRQ_VECTOR_PCIE_MSI_BASE) as usize] = Some(handler);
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
        let h_opt = MSI_HANDLERS.lock()[idx];
        if let Some(h) = h_opt {
            h(vector);
        }
        let _ = MSI_WAIT_QUEUES[idx].wake_all();
    }
    lapic_eoi();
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
    *AP_WORK_CALLBACK.lock() = Some(cb);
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
    let cb_opt = *AP_WORK_CALLBACK.lock();
    lapic_eoi();
    if let Some(cb) = cb_opt {
        cb(apic_id);
    }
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

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
extern "sysv64" fn ap_entry_rust(cpu_index: u64) -> ! {
    crate::arch::load_kernel_gdt_and_idt_on_ap(cpu_index as u16);
    let ap_caps = crate::arch::query_cpu_simd_capabilities();
    LAST_AP_SIDT_CPU_NUM.store(ap_caps.sidt_cpu_number as u32, Ordering::Release);
    LAST_AP_SIMD_READY.store(
        ap_caps.cr0_mp_enabled && ap_caps.cr4_osfxsr_enabled && ap_caps.cr4_osxmmexcpt_enabled,
        Ordering::Release,
    );
    unsafe {
        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(LAPIC_REG_SVR, 0x100 | (IRQ_VECTOR_LAPIC_SPURIOUS as u32));
        let hw_apic_id = lapic_read(LAPIC_REG_ID) >> 24;
        LAST_AP_APIC_ID.store(hw_apic_id, Ordering::Release);
    }
    ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
    AP_BOOT_ACK.store(true, Ordering::Release);

    unsafe {
        loop {
            core::arch::asm!("sti", "hlt", options(nomem, nostack));
        }
    }
}

fn delay_tsc_loops(iters: u64) {
    for _ in 0..iters {
        core::hint::spin_loop();
    }
}

/// Initializes BSP Local APIC and wakes all Secondary Application Processors (`AP`s) advertised in `MADT`.
pub fn init_bsp_lapic_and_smp(rsdp_phys: u64) -> Result<AcpiMadtInfo, HalError> {
    let madt = probe_acpi_madt(rsdp_phys).unwrap_or(AcpiMadtInfo {
        local_apic_phys: DEFAULT_LAPIC_PHYS,
        cpus: alloc::vec![MadtCpuEntry {
            acpi_processor_id: 0,
            apic_id: 0,
            enabled: true,
        }],
        ioapics: Vec::new(),
    });

    if LAPIC_MMIO_VADDR.load(Ordering::Acquire) == 0 {
        let io = IoMem::map_mmio(madt.local_apic_phys, 4096)?;
        let base_va = io.base_vaddr_raw() as u64;
        LAPIC_MMIO_VADDR.store(base_va, Ordering::Release);
        *LAPIC_WINDOW_KEEPALIVE.lock() = Some(io);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(LAPIC_REG_SVR, 0x100 | (IRQ_VECTOR_LAPIC_SPURIOUS as u32));
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_TIMER_MASKED | (IRQ_VECTOR_LAPIC_TIMER as u32));

        let bsp_apic_id = (lapic_read(LAPIC_REG_ID) >> 24) as u8;

        // Boot any enabled Application Processors via 0x8000 trampoline + INIT-SIPI-SIPI!
        let pml4_pa = KERNEL_PMAP.pml4_phys();
        if pml4_pa != 0 && pml4_pa < 0xFFFF_FFFF && madt.cpus.len() > 1 {
            let tramp_va = (PHYS_DIRECT_MAP_BASE + 0x8000) as *mut u8;
            let mut saved_low_page = [0u8; 512];
            core::ptr::copy_nonoverlapping(tramp_va as *const u8, saved_low_page.as_mut_ptr(), 512);

            core::ptr::write_bytes(tramp_va, 0, 512);
            core::ptr::copy_nonoverlapping(
                AP_TRAMPOLINE_CODE.as_ptr(),
                tramp_va,
                AP_TRAMPOLINE_CODE.len(),
            );

            // Temporary 64-bit GDT at 0x8120 & GDTR at 0x8138
            let gdt_dst = (PHYS_DIRECT_MAP_BASE + 0x8120) as *mut u64;
            gdt_dst.add(0).write_volatile(0);
            gdt_dst.add(1).write_volatile(0x00AF_9A00_0000_FFFF);
            gdt_dst.add(2).write_volatile(0x00CF_9200_0000_FFFF);
            let gdtr_lim = (PHYS_DIRECT_MAP_BASE + 0x8138) as *mut u16;
            let gdtr_base = (PHYS_DIRECT_MAP_BASE + 0x813A) as *mut u32;
            gdtr_lim.write_unaligned(23);
            gdtr_base.write_unaligned(0x0000_8120);

            ((PHYS_DIRECT_MAP_BASE + 0x8100) as *mut u32).write_volatile(pml4_pa as u32);
            ((PHYS_DIRECT_MAP_BASE + 0x8110) as *mut u64)
                .write_volatile(ap_entry_rust as *const () as usize as u64);

            for (idx, cpu) in madt.cpus.iter().enumerate() {
                if !cpu.enabled || cpu.apic_id == bsp_apic_id {
                    continue;
                }
                let stack_phys = alloc_contiguous_phys(4)?; // 16 KiB per-AP stack
                let stack_top = PHYS_DIRECT_MAP_BASE + stack_phys + 4 * 4096 - 16;
                ((PHYS_DIRECT_MAP_BASE + 0x8108) as *mut u64).write_volatile(stack_top);
                ((PHYS_DIRECT_MAP_BASE + 0x8118) as *mut u64).write_volatile(idx as u64);
                AP_BOOT_ACK.store(false, Ordering::Release);

                // 1. Send INIT IPI (`0x0000_4500`)
                lapic_write(LAPIC_REG_ICR_HIGH, (cpu.apic_id as u32) << 24);
                lapic_write(LAPIC_REG_ICR_LOW, 0x0000_4500);
                delay_tsc_loops(200_000);

                // 2. Send Startup IPI (`0x0000_4608` -> physical page `0x08` = `0x8000`)
                lapic_write(LAPIC_REG_ICR_HIGH, (cpu.apic_id as u32) << 24);
                lapic_write(LAPIC_REG_ICR_LOW, 0x0000_4608);

                for _ in 0..2_000_000 {
                    if AP_BOOT_ACK.load(Ordering::Acquire) {
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !AP_BOOT_ACK.load(Ordering::Acquire) {
                    // Second SIPI per Intel MP spec if first didn't latch immediately
                    lapic_write(LAPIC_REG_ICR_HIGH, (cpu.apic_id as u32) << 24);
                    lapic_write(LAPIC_REG_ICR_LOW, 0x0000_4608);
                    for _ in 0..2_000_000 {
                        if AP_BOOT_ACK.load(Ordering::Acquire) {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
            }

            // Restore original bytes at 0x8000 cleanly!
            core::ptr::copy_nonoverlapping(saved_low_page.as_ptr(), tramp_va, 512);
        }
    }

    Ok(madt)
}

/// Dispatches an Inter-Processor Interrupt (`Vector 0x41`) to physical AP `target_apic_id`
/// and waits for the remote core to compute and publish its verification word!
pub fn send_ipi_and_run_on_ap(target_apic_id: u8, payload: u64) -> Result<u64, HalError> {
    let before = SMP_IPI_COUNT.load(Ordering::Acquire);
    SMP_IPI_ARG.store(payload, Ordering::Release);

    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_ICR_HIGH, (target_apic_id as u32) << 24);
        lapic_write(LAPIC_REG_ICR_LOW, 0x0000_4000 | (IRQ_VECTOR_SMP_IPI as u32));
    }

    for _ in 0..5_000_000 {
        if SMP_IPI_COUNT.load(Ordering::Acquire) > before {
            return Ok(SMP_IPI_RESULT.load(Ordering::Acquire));
        }
        core::hint::spin_loop();
    }
    Err(HalError::NotInitialized)
}

/// Arms the BSP Local APIC periodic timer (`Vector 0x20`, divide-by-16).
pub fn start_lapic_periodic_timer(initial_count: u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_TIMER_DIV_CFG, 0x03); // Divide by 16
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LVT_TIMER_PERIODIC | (IRQ_VECTOR_LAPIC_TIMER as u32),
        );
        lapic_write(LAPIC_REG_TIMER_INIT_CNT, initial_count.max(4096));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = initial_count;
}

/// Masks and stops the BSP Local APIC periodic timer.
pub fn stop_lapic_timer() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LVT_TIMER_MASKED | (IRQ_VECTOR_LAPIC_TIMER as u32),
        );
        lapic_write(LAPIC_REG_TIMER_INIT_CNT, 0);
    }
}

/// Triggers a live hardware self-IPI / software MSI interrupt on `Vector 0x30` to verify end-to-end IDT + LAPIC EOI delivery!
pub fn trigger_msi_vector_30_live() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        core::arch::asm!("int 0x30", options(nostack));
    }
}

/// Briefly opens `RFLAGS.IF` in Ring 0 so any pending Local APIC MSI/MSI-X interrupt in `IRR`
/// dispatches immediately through the IDT and wakes its registered `WaitQueue`!
pub fn deliver_pending_irqs() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        core::arch::asm!("sti", "nop", "nop", "cli", options(nomem, nostack));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_acpi_madt_dual_core() {
        let mut raw = [0u8; 72];
        raw[0..4].copy_from_slice(b"APIC");
        raw[4..8].copy_from_slice(&72u32.to_le_bytes());
        raw[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        // Entry 0: CPU 0 (8B) at +44
        raw[44] = 0;
        raw[45] = 8;
        raw[46] = 0;
        raw[47] = 0;
        raw[48..52].copy_from_slice(&1u32.to_le_bytes());
        // Entry 1: CPU 1 (8B) at +52
        raw[52] = 0;
        raw[53] = 8;
        raw[54] = 1;
        raw[55] = 1;
        raw[56..60].copy_from_slice(&1u32.to_le_bytes());
        // Entry 2: IOAPIC (12B) at +60
        raw[60] = 1;
        raw[61] = 12;
        raw[62] = 2;
        raw[64..68].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());

        let parsed = parse_madt_bytes(&raw).expect("parse MADT");
        assert_eq!(parsed.local_apic_phys, 0xFEE0_0000);
        assert_eq!(parsed.cpus.len(), 2);
        assert_eq!(parsed.cpus[1].apic_id, 1);
        assert_eq!(parsed.ioapics.len(), 1);
        assert_eq!(parsed.ioapics[0].phys_addr, 0xFEC0_0000);
    }
}
