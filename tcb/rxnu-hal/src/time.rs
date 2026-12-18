//! `x86_64` TSC calibration, MC146818 CMOS RTC UTC wall-clock, ACPI FADT power/PM-timer discovery,
//! and XNU `Commpage` time math.

#[path = "time_acpi.rs"]
mod time_acpi;
pub use time_acpi::*;

use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
struct ClockCalibrationAnchor {
    boot_tsc_base: u64,
    nt_scale_q32: u64,
    boot_unix_epoch_sec: u64,
    tsc_freq_hz: u64,
}

static CLOCK_ANCHOR_SEQLOCK: crate::sync::SeqLock<ClockCalibrationAnchor> =
    crate::sync::SeqLock::new(ClockCalibrationAnchor {
        boot_tsc_base: 0,
        nt_scale_q32: 0,
        boot_unix_epoch_sec: 1_767_225_600,
        tsc_freq_hz: 0,
    });
static TSC_FREQ_HZ: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC_BASE: AtomicU64 = AtomicU64::new(0);
static NT_SCALE_Q32: AtomicU64 = AtomicU64::new(0);
static BOOT_UNIX_EPOCH_SEC: AtomicU64 = AtomicU64::new(1_767_225_600); // Fallback: 2026-01-01T00:00:00Z
static BOOT_ACPI_RSDP_PHYS: AtomicU64 = AtomicU64::new(0);

/// Records the UEFI-supplied ACPI RSDP physical address during early HAL bootstrap so
/// later `acpi_system_reset_or_poweroff(0, ...)` calls can locate FADT `RESET_REG` and `PM1a_CNT_BLK`.
#[inline]
pub fn register_boot_acpi_rsdp(rsdp_phys: u64) {
    if rsdp_phys != 0 {
        BOOT_ACPI_RSDP_PHYS.store(rsdp_phys, Ordering::Release);
    }
}

/// Returns the cached boot-time ACPI RSDP physical address (`0` if unavailable).
#[inline]
pub fn boot_acpi_rsdp_phys() -> u64 {
    BOOT_ACPI_RSDP_PHYS.load(Ordering::Acquire)
}

/// Decoded hardware MC146818 CMOS Real-Time Clock (`0x70`/`0x71`) UTC calendar timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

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

/// Converts a UTC `RtcDateTime` into Unix epoch seconds (`seconds since 1970-01-01T00:00:00Z`)
/// using Howard Hinnant's exact civil-to-days proleptic Gregorian algorithm.
pub const fn rtc_to_unix_epoch(dt: &RtcDateTime) -> i64 {
    let y = (dt.year as i64) - if dt.month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = dt.month as i64;
    let d = dt.day as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + (dt.hour as i64) * 3_600 + (dt.minute as i64) * 60 + (dt.second as i64)
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
#[inline]
const fn bcd_to_bin(val: u8) -> u8 {
    (val & 0x0F) + ((val >> 4) * 10)
}

/// Reads the hardware MC146818 CMOS RTC (`ports 0x70/0x71`) waiting for UIP (`Reg 0x0A bit 7 == 0`)
/// and requiring two identical consecutive reads to avoid rollover races.
pub fn read_cmos_rtc() -> RtcDateTime {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        use crate::console::{inb, outb};

        let cmos_reg = |reg: u8| -> u8 {
            outb(0x70, reg & 0x7F);
            inb(0x71)
        };
        let wait_not_updating = || {
            for _ in 0..100_000 {
                if (cmos_reg(0x0A) & 0x80) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        };

        let mut snap_a = [0u8; 7];
        for _ in 0..8 {
            wait_not_updating();
            snap_a = [
                cmos_reg(0x00),
                cmos_reg(0x02),
                cmos_reg(0x04),
                cmos_reg(0x07),
                cmos_reg(0x08),
                cmos_reg(0x09),
                cmos_reg(0x32),
            ];
            wait_not_updating();
            let snap_b = [
                cmos_reg(0x00),
                cmos_reg(0x02),
                cmos_reg(0x04),
                cmos_reg(0x07),
                cmos_reg(0x08),
                cmos_reg(0x09),
                cmos_reg(0x32),
            ];
            if snap_a == snap_b {
                break;
            }
        }

        let reg_b = cmos_reg(0x0B);
        let is_binary = (reg_b & 0x04) != 0;
        let is_24h = (reg_b & 0x02) != 0;

        let mut sec = snap_a[0];
        let mut min = snap_a[1];
        let raw_hr = snap_a[2];
        let mut day = snap_a[3];
        let mut month = snap_a[4];
        let mut yr = snap_a[5];
        let mut cent = snap_a[6];

        let pm = !is_24h && (raw_hr & 0x80) != 0;
        let mut hour = raw_hr & 0x7F;
        if !is_binary {
            sec = bcd_to_bin(sec);
            min = bcd_to_bin(min);
            hour = bcd_to_bin(hour);
            day = bcd_to_bin(day);
            month = bcd_to_bin(month);
            yr = bcd_to_bin(yr);
            if cent != 0 && cent != 0xFF {
                cent = bcd_to_bin(cent);
            }
        }
        if !is_24h {
            if pm && hour < 12 {
                hour += 12;
            } else if !pm && hour == 12 {
                hour = 0;
            }
        }
        let full_year = if (19..=29).contains(&cent) {
            (cent as u16) * 100 + (yr as u16)
        } else {
            2000u16 + (yr as u16)
        };

        RtcDateTime {
            year: full_year,
            month: month.clamp(1, 12),
            day: day.clamp(1, 31),
            hour: hour.min(23),
            minute: min.min(59),
            second: sec.min(59),
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        RtcDateTime {
            year: 2026,
            month: 12,
            day: 6,
            hour: 12,
            minute: 0,
            second: 0,
        }
    }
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

    let rtc_now = read_cmos_rtc();
    let epoch = rtc_to_unix_epoch(&rtc_now).max(1_700_000_000) as u64;
    BOOT_UNIX_EPOCH_SEC.store(epoch, Ordering::Release);
    CLOCK_ANCHOR_SEQLOCK.write(ClockCalibrationAnchor {
        boot_tsc_base: base,
        nt_scale_q32: scale as u64,
        boot_unix_epoch_sec: epoch,
        tsc_freq_hz: safe_freq,
    });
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
pub fn boot_unix_epoch_sec() -> u64 {
    BOOT_UNIX_EPOCH_SEC.load(Ordering::Acquire)
}

/// Returns hardware CMOS RTC-anchored `(tv_sec, tv_usec)` for BSD `#116 gettimeofday`.
#[inline]
pub fn wall_clock_unix_us() -> (i64, i32) {
    let (sec, nsec) = wall_clock_unix_ns();
    (sec, (nsec / 1_000) as i32)
}

/// Returns hardware CMOS RTC-anchored `(tv_sec, tv_nsec)` with nanosecond resolution.
#[inline]
pub fn wall_clock_unix_ns() -> (i64, i64) {
    let anchor = CLOCK_ANCHOR_SEQLOCK.read();
    let now = read_tsc();
    let ns = if anchor.tsc_freq_hz != 0 {
        let delta = now.saturating_sub(anchor.boot_tsc_base) as u128;
        ((delta * (anchor.nt_scale_q32 as u128)) >> 32) as u64
    } else {
        monotonic_ns()
    };
    let base = anchor.boot_unix_epoch_sec as i64;
    let sec = base + ((ns / 1_000_000_000) as i64);
    let nsec = (ns % 1_000_000_000) as i64;
    (sec, nsec)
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
