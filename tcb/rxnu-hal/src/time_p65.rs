
/// Queries `CPUID` Leaf `0x15` (Time Stamp Counter and Nominal Core Crystal Clock) and Leaf `0x16`
/// (Processor Frequency Information MHz) on bare-metal Intel/AMD `x86_64` CPUs.
pub fn probe_cpuid_tsc_freq_hz() -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let max_leaf: u32;
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0u32 => max_leaf,
            out("ecx") _,
            out("edx") _,
            options(nostack, preserves_flags),
        );
        if max_leaf >= 0x15 {
            let (denom, numer, crystal_hz): (u32, u32, u32);
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "mov {num_out:e}, ebx",
                "pop rbx",
                inout("eax") 0x15u32 => denom,
                inout("ecx") 0u32 => crystal_hz,
                num_out = out(reg) numer,
                lateout("edx") _,
                options(nostack, preserves_flags),
            );
            if denom != 0 && numer != 0 && crystal_hz >= 1_000_000 {
                let hz = ((crystal_hz as u128) * (numer as u128) / (denom as u128)) as u64;
                if hz >= 100_000_000 {
                    return Some(hz);
                }
            }
        }
        if max_leaf >= 0x16 {
            let base_mhz: u32;
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0x16u32 => base_mhz,
                inout("ecx") 0u32 => _,
                lateout("edx") _,
                options(nostack, preserves_flags),
            );
            if (100..=10_000).contains(&base_mhz) {
                return Some((base_mhz as u64) * 1_000_000);
            }
        }
        None
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        None
    }
}
