//! Exact 64-bit XNU `Commpage` v14 builder & hardware `Pmap` mapper (`0x0000_7FFF_FFE0_0000`),
//! verified against all 19+ field offsets referenced by macOS 15.2 (`24C101`) `dyld` & `libsystem_*`.

use rxnu_hal::arch::{is_xsave_avx_active, query_cpu_simd_capabilities};
use rxnu_hal::boot_proto::COMM_PAGE64_BASE_ADDR;
use rxnu_hal::mm::{alloc_frame, PagePerms, PhysFrame, KERNEL_PMAP, PAGE_SIZE};
use rxnu_hal::time::{boot_unix_epoch_sec, snapshot_commpage_time};
use rxnu_hal::HalError;

pub const COMM_PAGE_SIGNATURE_OFFSET: usize = 0x000;
pub const COMM_PAGE_CPU_CAPABILITIES64_OFFSET: usize = 0x010;
pub const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub const COMM_PAGE_CPU_CAPABILITIES_OFFSET: usize = 0x020;
pub const COMM_PAGE_NCPUS_OFFSET: usize = 0x022;
pub const COMM_PAGE_CACHE_LINESIZE_OFFSET: usize = 0x026;
pub const COMM_PAGE_MEMORY_PRESSURE_OFFSET: usize = 0x02C;
pub const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub const COMM_PAGE_PHYSICAL_CPUS_OFFSET: usize = 0x035;
pub const COMM_PAGE_LOGICAL_CPUS_OFFSET: usize = 0x036;
pub const COMM_PAGE_CPU_CLUSTERS_OFFSET: usize = 0x037;
pub const COMM_PAGE_MEMORY_SIZE_OFFSET: usize = 0x038;
pub const COMM_PAGE_CPUFAMILY_OFFSET: usize = 0x040;
pub const COMM_PAGE_KDEBUG_ENABLE_OFFSET: usize = 0x044;
pub const COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET: usize = 0x048;
pub const COMM_PAGE_DTRACE_DOF_ENABLED_OFFSET: usize = 0x04C;
pub const COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET: usize = 0x04D;
pub const COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET: usize = 0x04E;
pub const COMM_PAGE_TIME_DATA_START_OFFSET: usize = 0x050;
pub const COMM_PAGE_NT_TSC_BASE_OFFSET: usize = 0x050;
pub const COMM_PAGE_NT_SCALE_OFFSET: usize = 0x058;
pub const COMM_PAGE_NT_SHIFT_OFFSET: usize = 0x05C;
pub const COMM_PAGE_NT_NS_BASE_OFFSET: usize = 0x060;
pub const COMM_PAGE_NT_GENERATION_OFFSET: usize = 0x068;
pub const COMM_PAGE_GTOD_GENERATION_OFFSET: usize = 0x06C;
pub const COMM_PAGE_GTOD_NS_BASE_OFFSET: usize = 0x070;
pub const COMM_PAGE_GTOD_SEC_BASE_OFFSET: usize = 0x078;
pub const COMM_PAGE_APPROX_TIME_OFFSET: usize = 0x080;
pub const COMM_PAGE_APPROX_TIME_SUPPORTED_OFFSET: usize = 0x088;
pub const COMM_PAGE_CONT_TIMEBASE_OFFSET: usize = 0x0C0;
pub const COMM_PAGE_BOOTTIME_USEC_OFFSET: usize = 0x0C8;
pub const COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET: usize = 0x0D0;
pub const COMM_PAGE_DYLD_FLAGS_OFFSET: usize = 0x100;
pub const COMM_PAGE_CPU_TO_CLUSTER_OFFSET: usize = 0x108;
pub const COMM_PAGE_PREEMPT_TICKS_OFFSET: usize = 0x280;

pub const COMM_PAGE_THIS_VERSION: u16 = 14;
pub const COMM_PAGE64_SIGNATURE_BYTES: &[u8; 16] = b"commpage 64-bit\0";

/// XNU `CPUFAMILY_INTEL_NEHALEM` (`0x6B5A4CD2`), fallback for 128-bit SSE..SSE4.2 CPUs.
pub const CPUFAMILY_INTEL_NEHALEM: u32 = 0x6B5A_4CD2;

/// XNU `CPUFAMILY_INTEL_HASWELL` (`0x10B282DC`), enabling 256-bit AVX2/FMA/ERMS fast paths in
/// `libsystem_platform.dylib` (`_platform_bzero$VARIANT$Haswell`, `_platform_memmove$VARIANT$Haswell`),
/// `QuartzCore` (`CA::OGL::SW`), `CoreGraphics`, `vImage`, and `CoreImage`.
pub const CPUFAMILY_INTEL_HASWELL: u32 = 0x10B2_82DC;

// XNU `osfmk/i386/cpu_capabilities.h` capability bit definitions:
pub const K_HAS_MMX: u64 = 1 << 0;
pub const K_HAS_SSE: u64 = 1 << 1;
pub const K_HAS_SSE2: u64 = 1 << 2;
pub const K_HAS_SSE3: u64 = 1 << 3;
pub const K_CACHE_64: u64 = 1 << 5;
pub const K_FAST_THREAD_LOCAL_STORAGE: u64 = 1 << 7;
pub const K_HAS_SUPPLEMENTAL_SSE3: u64 = 1 << 8;
pub const K_64_BIT: u64 = 1 << 9;
pub const K_HAS_SSE4_1: u64 = 1 << 10;
pub const K_HAS_SSE4_2: u64 = 1 << 11;
pub const K_HAS_AES: u64 = 1 << 12;
pub const K_SLOW: u64 = 1 << 14;
pub const K_UP: u64 = 1 << 15;
pub const K_NUM_CPUS_SHIFT: u32 = 16;
pub const K_HAS_AVX1_0: u64 = 1 << 24;
pub const K_HAS_RDRAND: u64 = 1 << 25;
pub const K_HAS_F16C: u64 = 1 << 26;
pub const K_HAS_ENFSTRG: u64 = 1 << 27;
pub const K_HAS_FMA: u64 = 1 << 28;
pub const K_HAS_AVX2_0: u64 = 1 << 29;
pub const K_HAS_BMI1: u64 = 1 << 30;
pub const K_HAS_BMI2: u64 = 1 << 31;
pub const K_HAS_RDSEED: u64 = 1 << 35;
pub const K_IS_TRANSLATED: u64 = 1 << 62;

/// Selects the XNU `cpufamily` matching live CPUID + `XSAVE`/`AVX` activation state.
pub fn compute_cpufamily() -> u32 {
    let hw = query_cpu_simd_capabilities();
    if is_xsave_avx_active() && hw.has_avx && hw.has_avx2 {
        CPUFAMILY_INTEL_HASWELL
    } else {
        CPUFAMILY_INTEL_NEHALEM
    }
}

/// Computes the 64-bit XNU `cpu_capabilities` bitmask from live CPUID + online logical CPU count.
pub fn compute_cpu_capabilities64(logical_cpus: u8) -> u64 {
    let cpus = logical_cpus.max(1);
    let hw = query_cpu_simd_capabilities();
    let avx_live = is_xsave_avx_active();

    let mut caps64: u64 = K_CACHE_64 | K_FAST_THREAD_LOCAL_STORAGE | K_64_BIT;
    if hw.has_mmx {
        caps64 |= K_HAS_MMX;
    }
    if hw.has_sse {
        caps64 |= K_HAS_SSE;
    }
    if hw.has_sse2 {
        caps64 |= K_HAS_SSE2;
    }
    if hw.has_sse3 {
        caps64 |= K_HAS_SSE3;
    }
    if hw.has_ssse3 {
        caps64 |= K_HAS_SUPPLEMENTAL_SSE3;
    }
    if hw.has_sse4_1 {
        caps64 |= K_HAS_SSE4_1;
    }
    if hw.has_sse4_2 {
        caps64 |= K_HAS_SSE4_2;
    }
    if hw.has_aes && hw.has_pclmulqdq {
        caps64 |= K_HAS_AES;
    }
    if avx_live && hw.has_avx {
        caps64 |= K_HAS_AVX1_0;
    }
    if hw.has_rdrand {
        caps64 |= K_HAS_RDRAND;
    }
    if avx_live && hw.has_f16c {
        caps64 |= K_HAS_F16C;
    }
    if hw.has_erms {
        caps64 |= K_HAS_ENFSTRG;
    }
    if avx_live && hw.has_fma {
        caps64 |= K_HAS_FMA;
    }
    if avx_live && hw.has_avx2 {
        caps64 |= K_HAS_AVX2_0;
    }
    if hw.has_bmi1 {
        caps64 |= K_HAS_BMI1;
    }
    if hw.has_bmi2 {
        caps64 |= K_HAS_BMI2;
    }
    if hw.has_rdseed {
        caps64 |= K_HAS_RDSEED;
    }
    if cpus == 1 {
        caps64 |= K_SLOW | K_UP;
    }
    caps64 |= (cpus as u64) << K_NUM_CPUS_SHIFT;
    // Ensure `K_IS_TRANSLATED` (bit 62, Rosetta 2) is strictly 0 on native x86_64.
    caps64 & !K_IS_TRANSLATED
}

/// Builds the 4096-byte 64-bit XNU `Commpage` v14 image in pure safe Rust.
pub fn build_commpage64_bytes(
    total_ram_bytes: u64,
    logical_cpus: u8,
    dyld_system_flags: u64,
) -> [u8; PAGE_SIZE] {
    let mut page = [0u8; PAGE_SIZE];
    let cpus = logical_cpus.max(1);
    let caps64 = compute_cpu_capabilities64(cpus);

    page[COMM_PAGE_SIGNATURE_OFFSET..COMM_PAGE_SIGNATURE_OFFSET + 16]
        .copy_from_slice(COMM_PAGE64_SIGNATURE_BYTES);

    page[COMM_PAGE_CPU_CAPABILITIES64_OFFSET..COMM_PAGE_CPU_CAPABILITIES64_OFFSET + 8]
        .copy_from_slice(&caps64.to_le_bytes());
    page[COMM_PAGE_VERSION_OFFSET..COMM_PAGE_VERSION_OFFSET + 2]
        .copy_from_slice(&COMM_PAGE_THIS_VERSION.to_le_bytes());
    page[COMM_PAGE_CPU_CAPABILITIES_OFFSET..COMM_PAGE_CPU_CAPABILITIES_OFFSET + 4]
        .copy_from_slice(&(caps64 as u32).to_le_bytes());

    page[COMM_PAGE_NCPUS_OFFSET] = cpus;
    page[COMM_PAGE_CACHE_LINESIZE_OFFSET..COMM_PAGE_CACHE_LINESIZE_OFFSET + 2]
        .copy_from_slice(&64u16.to_le_bytes());
    // `_COMM_PAGE_MEMORY_PRESSURE` (`+0x02C`): initialize to `NOTE_VM_PRESSURE_NORMAL` (`0`).
    page[COMM_PAGE_MEMORY_PRESSURE_OFFSET..COMM_PAGE_MEMORY_PRESSURE_OFFSET + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    page[COMM_PAGE_ACTIVE_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_PHYSICAL_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_LOGICAL_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_CPU_CLUSTERS_OFFSET] = 1;
    page[COMM_PAGE_MEMORY_SIZE_OFFSET..COMM_PAGE_MEMORY_SIZE_OFFSET + 8]
        .copy_from_slice(&total_ram_bytes.to_le_bytes());

    page[COMM_PAGE_CPUFAMILY_OFFSET..COMM_PAGE_CPUFAMILY_OFFSET + 4]
        .copy_from_slice(&compute_cpufamily().to_le_bytes());
    page[COMM_PAGE_KDEBUG_ENABLE_OFFSET..COMM_PAGE_KDEBUG_ENABLE_OFFSET + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    page[COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET..COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET + 4]
        .copy_from_slice(&rxnu_hal::mm::atm_diagnostic_config().to_le_bytes());
    page[COMM_PAGE_DTRACE_DOF_ENABLED_OFFSET] = 0;
    page[COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET] = 12;
    page[COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET] = 12;

    let snap = snapshot_commpage_time(2);
    page[COMM_PAGE_NT_TSC_BASE_OFFSET..COMM_PAGE_NT_TSC_BASE_OFFSET + 8]
        .copy_from_slice(&snap.nt_tsc_base.to_le_bytes());
    page[COMM_PAGE_NT_SCALE_OFFSET..COMM_PAGE_NT_SCALE_OFFSET + 4]
        .copy_from_slice(&snap.nt_scale.to_le_bytes());
    page[COMM_PAGE_NT_SHIFT_OFFSET..COMM_PAGE_NT_SHIFT_OFFSET + 4]
        .copy_from_slice(&snap.nt_shift.to_le_bytes());
    page[COMM_PAGE_NT_NS_BASE_OFFSET..COMM_PAGE_NT_NS_BASE_OFFSET + 8]
        .copy_from_slice(&snap.nt_ns_base.to_le_bytes());
    page[COMM_PAGE_NT_GENERATION_OFFSET..COMM_PAGE_NT_GENERATION_OFFSET + 4]
        .copy_from_slice(&snap.nt_generation.to_le_bytes());

    // Approximate time (`+0x080` initialized from monotonic `nt_ns_base`; `+0x088 = 1` supported).
    page[COMM_PAGE_APPROX_TIME_OFFSET..COMM_PAGE_APPROX_TIME_OFFSET + 8]
        .copy_from_slice(&snap.nt_ns_base.to_le_bytes());
    page[COMM_PAGE_APPROX_TIME_SUPPORTED_OFFSET] = 1;

    // Continuous timebase offset (`0` so `mach_continuous_time == mach_absolute_time`) & CMOS boot epoch in us.
    page[COMM_PAGE_CONT_TIMEBASE_OFFSET..COMM_PAGE_CONT_TIMEBASE_OFFSET + 8]
        .copy_from_slice(&0u64.to_le_bytes());
    let boottime_usec = boot_unix_epoch_sec()
        .max(1_733_700_000)
        .saturating_mul(1_000_000);
    page[COMM_PAGE_BOOTTIME_USEC_OFFSET..COMM_PAGE_BOOTTIME_USEC_OFFSET + 8]
        .copy_from_slice(&boottime_usec.to_le_bytes());

    // `+0x0D0` `TimeStamp_tick = 0` instructs `___commpage_gettimeofday_internal` to fall back cleanly to `SYS_gettimeofday`.
    page[COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET..COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET + 8]
        .copy_from_slice(&0u64.to_le_bytes());

    page[COMM_PAGE_DYLD_FLAGS_OFFSET..COMM_PAGE_DYLD_FLAGS_OFFSET + 8]
        .copy_from_slice(&dyld_system_flags.to_le_bytes());

    // `+0x108` `COMM_PAGE_CPU_TO_CLUSTER` table (`CPU 0..63 -> Cluster 0` for `libsystem_malloc`).
    for slot in 0..64usize {
        page[COMM_PAGE_CPU_TO_CLUSTER_OFFSET + slot] = 0;
    }

    page
}

/// Updates the global `Commpage` preemption epoch (`+0x280`) via direct-mapped physical memory
/// so every Ring 3 process across all `UserPmap` `CR3`s observes hardware preemption ticks live!
/// Minimum interval (`250 us`) between CommPage `approx_time` updates, matching XNU
/// `commpage_update_mach_approximate_time` tick granularity so syscalls avoid hot cache bounces.
const COMMPAGE_APPROX_TIME_QUANTUM_NS: u64 = 250_000;
static LAST_COMMPAGE_APPROX_NS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

pub fn update_global_commpage_approx_time(now_ns: u64) {
    use core::sync::atomic::Ordering;
    let prev = LAST_COMMPAGE_APPROX_NS.load(Ordering::Relaxed);
    if now_ns.saturating_sub(prev) < COMMPAGE_APPROX_TIME_QUANTUM_NS {
        return;
    }
    LAST_COMMPAGE_APPROX_NS.store(now_ns, Ordering::Relaxed);
    if !rxnu_hal::mm::write_global_commpage_u64(COMM_PAGE_APPROX_TIME_OFFSET, now_ns) {
        let _ = KERNEL_PMAP.write_u64_checked(
            COMM_PAGE64_BASE_ADDR + (COMM_PAGE_APPROX_TIME_OFFSET as u64),
            now_ns,
        );
    }
}

pub fn update_global_commpage_preempt_ticks(ticks: u64) {
    if !rxnu_hal::mm::write_global_commpage_u64(COMM_PAGE_PREEMPT_TICKS_OFFSET, ticks) {
        let _ = KERNEL_PMAP.write_u64_checked(
            COMM_PAGE64_BASE_ADDR + (COMM_PAGE_PREEMPT_TICKS_OFFSET as u64),
            ticks,
        );
    }
    update_global_commpage_approx_time(rxnu_hal::time::monotonic_ns());
}

/// Updates `_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG` (`+0x048`) live across all Ring 3 processes.
pub fn update_global_commpage_atm_diagnostic_config(flag: u32) {
    rxnu_hal::mm::set_atm_diagnostic_config(flag);
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET as u64),
        &flag.to_le_bytes(),
    );
}

/// Updates `_COMM_PAGE_MEMORY_PRESSURE` (`+0x02C`) live across all Ring 3 processes.
pub fn update_global_commpage_memory_pressure(level: u32) {
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_MEMORY_PRESSURE_OFFSET as u64),
        &level.to_le_bytes(),
    );
}

/// Updates the logical CPU count and `CPU_CAPABILITIES` (`kUP`/`kNumCPUs`) in the global `Commpage`
/// (`+0x010`, `+0x020`, `+0x022`, `+0x034..+0x036`) after SMP `AP` bringup.
pub fn update_global_commpage_cpus(logical_cpus: u8) {
    let c = logical_cpus.max(1);
    let caps64 = compute_cpu_capabilities64(c);
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_CPU_CAPABILITIES64_OFFSET as u64),
        &caps64.to_le_bytes(),
    );
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_CPU_CAPABILITIES_OFFSET as u64),
        &(caps64 as u32).to_le_bytes(),
    );
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_NCPUS_OFFSET as u64),
        &[c],
    );
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_ACTIVE_CPUS_OFFSET as u64),
        &[c, c, c],
    );
    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(
        COMM_PAGE64_BASE_ADDR + (COMM_PAGE_CPUFAMILY_OFFSET as u64),
        &compute_cpufamily().to_le_bytes(),
    );
}

/// Live hardware-mapped `Commpage` handle holding the backing physical frame for `0x0000_7FFF_FFE0_0000`.
pub struct MappedCommpage {
    frame: PhysFrame,
}

impl MappedCommpage {
    pub fn install_global(
        total_ram_bytes: u64,
        logical_cpus: u8,
        dyld_system_flags: u64,
    ) -> Result<Self, HalError> {
        let bytes = build_commpage64_bytes(total_ram_bytes, logical_cpus, dyld_system_flags);
        let frame = alloc_frame()?;
        KERNEL_PMAP.map_4k(
            COMM_PAGE64_BASE_ADDR,
            frame.phys_addr(),
            PagePerms::USER_RO_COMMPAGE,
        )?;
        KERNEL_PMAP.copy_to_mapped_vaddr(COMM_PAGE64_BASE_ADDR, &bytes)?;
        Ok(Self { frame })
    }

    #[inline]
    pub const fn base_vaddr(&self) -> u64 {
        COMM_PAGE64_BASE_ADDR
    }

    #[inline]
    pub const fn phys_addr(&self) -> u64 {
        self.frame.phys_addr()
    }
}
