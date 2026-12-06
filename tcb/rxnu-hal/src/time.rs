//! `x86_64` TSC calibration (CPUID 0x15/0x16 + PIT Channel 2 gate) and XNU `Commpage` time math.

use core::sync::atomic::{AtomicU64, Ordering};

static TSC_FREQ_HZ: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC_BASE: AtomicU64 = AtomicU64::new(0);
static NT_SCALE_Q32: AtomicU64 = AtomicU64::new(0);

/// Mirrors XNU `commpage_time_data` (`xnu/osfmk/i386/commpage/commpage.h`) mapped at `0x0000_7FFF_FFE0_0000`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommpageTimeSpec {
    pub nt_tsc_base: u64,
    pub nt_scale: u32,
    pub nt_shift: u32,
    pub nt_ns_base: u64,
    pub nt_generation: u32,
}

/// Computes `nt_scale` (`((10^9 << 32) / tsc_hz)`) used by macOS user-space `mach_absolute_time` & `gettimeofday`.
pub const fn compute_nt_scale(tsc_freq_hz: u64) -> u32 {
    if tsc_freq_hz == 0 {
        return 0;
    }
    let num: u128 = 1_000_000_000u128 << 32;
    let scale = num / (tsc_freq_hz as u128);
    if scale > (u32::MAX as u128) {
        u32::MAX
    } else {
        scale as u32
    }
}

#[inline]
pub fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

pub(crate) fn init_tsc_calibration() {
    let base = read_tsc();
    BOOT_TSC_BASE.store(base, Ordering::Relaxed);

    let freq_hz = detect_tsc_hz_cpuid().unwrap_or_else(calibrate_tsc_via_pit_10ms);
    let safe_freq = if freq_hz < 100_000_000 {
        2_000_000_000
    } else {
        freq_hz
    };

    let scale = compute_nt_scale(safe_freq);
    TSC_FREQ_HZ.store(safe_freq, Ordering::Release);
    NT_SCALE_Q32.store(scale as u64, Ordering::Release);
}

fn detect_tsc_hz_cpuid() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        if max_leaf >= 0x15 {
            let leaf15 = core::arch::x86_64::__cpuid(0x15);
            if leaf15.eax != 0 && leaf15.ebx != 0 && leaf15.ecx != 0 {
                return Some(((leaf15.ecx as u64) * (leaf15.ebx as u64)) / (leaf15.eax as u64));
            }
        }
        if max_leaf >= 0x16 {
            let leaf16 = core::arch::x86_64::__cpuid(0x16);
            let mhz = (leaf16.eax & 0xFFFF) as u64;
            if mhz >= 100 {
                return Some(mhz * 1_000_000);
            }
        }
    }
    None
}

fn calibrate_tsc_via_pit_10ms() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        use crate::console::{inb, outb};
        let pit_ticks: u16 = 11_932;
        let port61 = (inb(0x61) & !0x02) | 0x01;
        outb(0x61, port61);
        outb(0x43, 0xB0);
        outb(0x42, (pit_ticks & 0xFF) as u8);
        outb(0x42, (pit_ticks >> 8) as u8);

        let t0 = read_tsc();
        let mut guard_iters = 0u32;
        while (inb(0x61) & 0x20) == 0 && guard_iters < 50_000_000 {
            core::hint::spin_loop();
            guard_iters += 1;
        }
        let t1 = read_tsc();
        t1.saturating_sub(t0).saturating_mul(100)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        2_400_000_000
    }
}

#[inline]
pub fn tsc_freq_hz() -> u64 {
    TSC_FREQ_HZ.load(Ordering::Acquire)
}

#[inline]
pub fn monotonic_ns() -> u64 {
    let now = read_tsc();
    let base = BOOT_TSC_BASE.load(Ordering::Relaxed);
    let scale = NT_SCALE_Q32.load(Ordering::Relaxed) as u128;
    let delta = now.saturating_sub(base) as u128;
    ((delta * scale) >> 32) as u64
}

pub fn snapshot_commpage_time(generation: u32) -> CommpageTimeSpec {
    let tsc_now = read_tsc();
    let ns_now = monotonic_ns();
    CommpageTimeSpec {
        nt_tsc_base: tsc_now,
        nt_scale: NT_SCALE_Q32.load(Ordering::Relaxed) as u32,
        nt_shift: 32,
        nt_ns_base: ns_now,
        nt_generation: generation.max(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commpage_nt_scale_2ghz() {
        let scale = compute_nt_scale(2_000_000_000);
        assert_eq!(scale, 0x8000_0000);
        let ns = ((2_000_000_000u128 * (scale as u128)) >> 32) as u64;
        assert_eq!(ns, 1_000_000_000);
    }
}
