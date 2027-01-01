//! SMP Application Processor (`AP`) Bootstrap (`INIT-SIPI-SIPI`), IPIs, & Local APIC Periodic Timer.

use super::*;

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
    let hw_apic_u8 = unsafe { (lapic_read(LAPIC_REG_ID) >> 24) as u8 };
    crate::smp_tlb::register_online_cpu_slot(cpu_index as usize, hw_apic_u8);
    ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
    AP_BOOT_ACK.store(true, Ordering::Release);

    loop {
        let slot = cpu_index as usize;
        if crate::smp_tlb::ap_poll_and_run_ring3_worker(slot, hw_apic_u8) {
            continue;
        }
        deliver_pending_irqs();
        let _ = clear_stale_lapic_isr();
        crate::smp_tlb::clear_cpu_ipi_sent(slot);
        crate::smp_tlb::set_cpu_halted(slot, true);
        if crate::smp_tlb::is_cpu_ring3_work_armed(slot) {
            crate::smp_tlb::set_cpu_halted(slot, false);
            continue;
        }
        unsafe {
            core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
        }
        let _ = clear_stale_lapic_isr();
        crate::smp_tlb::set_cpu_halted(slot, false);
        crate::smp_tlb::clear_cpu_ipi_sent(slot);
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
        *LAPIC_WINDOW_KEEPALIVE.write() = Some(io);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(LAPIC_REG_SVR, 0x100 | (IRQ_VECTOR_LAPIC_SPURIOUS as u32));
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_TIMER_MASKED | (IRQ_VECTOR_LAPIC_TIMER as u32));

        let bsp_apic_id = (lapic_read(LAPIC_REG_ID) >> 24) as u8;
        crate::smp_tlb::register_online_cpu_slot(0, bsp_apic_id);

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
                let stack_phys = alloc_contiguous_phys(16)?; // 64 KiB per-AP stack
                let stack_top = PHYS_DIRECT_MAP_BASE + stack_phys + 16 * 4096 - 16;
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

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
static PER_CPU_LAPIC_TIMER_CNT: [AtomicU32; crate::smp_tlb::MAX_SMP_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

/// Returns the current CPU's last programmed Local APIC periodic timer count (`0` if stopped).
#[inline]
pub fn current_lapic_timer_cnt() -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let cpu = crate::smp_tlb::current_cpu_slot();
        if cpu < crate::smp_tlb::MAX_SMP_CPUS {
            return PER_CPU_LAPIC_TIMER_CNT[cpu].load(Ordering::Relaxed);
        }
    }
    0
}

/// Arms the current CPU's Local APIC periodic timer (`Vector 0x20`, divide-by-16), skipping
/// redundant LAPIC MMIO writes when already armed at the exact same `initial_count`.
pub fn start_lapic_periodic_timer(initial_count: u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let cnt = initial_count.max(4096);
        let cpu = crate::smp_tlb::current_cpu_slot();
        if cpu < crate::smp_tlb::MAX_SMP_CPUS
            && PER_CPU_LAPIC_TIMER_CNT[cpu].load(Ordering::Relaxed) == cnt
        {
            return;
        }
        unsafe {
            lapic_write(LAPIC_REG_TIMER_DIV_CFG, 0x03); // Divide by 16
            lapic_write(
                LAPIC_REG_LVT_TIMER,
                LVT_TIMER_PERIODIC | (IRQ_VECTOR_LAPIC_TIMER as u32),
            );
            lapic_write(LAPIC_REG_TIMER_INIT_CNT, cnt);
        }
        if cpu < crate::smp_tlb::MAX_SMP_CPUS {
            PER_CPU_LAPIC_TIMER_CNT[cpu].store(cnt, Ordering::Relaxed);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = initial_count;
}

/// Masks and stops the current CPU's Local APIC periodic timer, skipping redundant LAPIC MMIO
/// writes when already stopped.
pub fn stop_lapic_timer() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        let cpu = crate::smp_tlb::current_cpu_slot();
        if cpu < crate::smp_tlb::MAX_SMP_CPUS
            && PER_CPU_LAPIC_TIMER_CNT[cpu].swap(0, Ordering::Relaxed) == 0
        {
            return;
        }
        unsafe {
            lapic_write(
                LAPIC_REG_LVT_TIMER,
                LVT_TIMER_MASKED | (IRQ_VECTOR_LAPIC_TIMER as u32),
            );
            lapic_write(LAPIC_REG_TIMER_INIT_CNT, 0);
        }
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

/// Sends a fixed hardware IPI `vector` to `target_apic_id`.
#[inline]
pub fn send_fixed_ipi(target_apic_id: u8, vector: u8) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        lapic_write(LAPIC_REG_ICR_HIGH, (target_apic_id as u32) << 24);
        lapic_write(LAPIC_REG_ICR_LOW, 0x0000_4000 | (vector as u32));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = (target_apic_id, vector);
}
