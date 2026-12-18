//! `x86_64` TSC calibration, MC146818 CMOS RTC UTC wall-clock, ACPI FADT power/PM-timer discovery,
//! and XNU `Commpage` time math.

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

/// Parsed ACPI `"FACP"` (Fixed ACPI Description Table / FADT) power & PM-timer block descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiFadtPowerInfo {
    pub revision: u8,
    pub sci_int: u16,
    pub pm1a_cnt_blk: u32,
    pub pm_tmr_blk: u32,
    pub century_reg: u8,
    pub reset_io_port: u16,
    pub reset_value: u8,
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

/// Parses raw ACPI `"FACP"` (FADT) bytes in 100% safe bounds-checked Rust.
pub fn parse_fadt_bytes(table: &[u8]) -> Option<AcpiFadtPowerInfo> {
    if table.len() < 112 || &table[0..4] != b"FACP" {
        return None;
    }
    let total_len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    let len = total_len.min(table.len());
    if len < 112 {
        return None;
    }
    let revision = table[8];
    let sci_int = u16::from_le_bytes([table[46], table[47]]);
    let pm1a_cnt_blk = u32::from_le_bytes([table[64], table[65], table[66], table[67]]);
    let pm_tmr_blk = u32::from_le_bytes([table[76], table[77], table[78], table[79]]);
    let century_reg = table[108];

    let (reset_io_port, reset_value) = if len >= 129 && table[116] == 1 {
        let port = u64::from_le_bytes([
            table[120], table[121], table[122], table[123], table[124], table[125], table[126],
            table[127],
        ]) as u16;
        (port, table[128])
    } else {
        (0x0CF9, 0x06)
    };

    Some(AcpiFadtPowerInfo {
        revision,
        sci_int,
        pm1a_cnt_blk,
        pm_tmr_blk,
        century_reg,
        reset_io_port,
        reset_value,
    })
}

/// Walks UEFI ACPI RSDP -> XSDT/RSDT to locate `"FACP"` (FADT).
pub fn probe_acpi_fadt(rsdp_phys: u64) -> Option<AcpiFadtPowerInfo> {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        use crate::mm::direct_map_limit;
        use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

        if rsdp_phys == 0 || rsdp_phys + 36 > direct_map_limit() {
            return None;
        }
        let rsdp = unsafe {
            core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdp_phys) as *const u8, 36)
        };
        if &rsdp[0..8] != b"RSD PTR " {
            return None;
        }
        let rev = rsdp[15];
        let rsdt_pa = u32::from_le_bytes([rsdp[16], rsdp[17], rsdp[18], rsdp[19]]) as u64;
        let xsdt_pa = u64::from_le_bytes([
            rsdp[24], rsdp[25], rsdp[26], rsdp[27], rsdp[28], rsdp[29], rsdp[30], rsdp[31],
        ]);

        let inspect = |pa: u64| -> Option<AcpiFadtPowerInfo> {
            if pa == 0 || pa + 112 > direct_map_limit() {
                return None;
            }
            let hdr = unsafe {
                core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, 8)
            };
            if &hdr[0..4] != b"FACP" {
                return None;
            }
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len < 112 || pa + (len as u64) > direct_map_limit() {
                return None;
            }
            let full = unsafe {
                core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, len)
            };
            parse_fadt_bytes(full)
        };

        if rev >= 2 && xsdt_pa != 0 && xsdt_pa + 36 <= direct_map_limit() {
            let hdr = unsafe {
                core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, 8)
            };
            if &hdr[0..4] == b"XSDT" {
                let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if len >= 36 && xsdt_pa + (len as u64) <= direct_map_limit() {
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            (PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8,
                            len,
                        )
                    };
                    for chunk in bytes[36..].chunks_exact(8) {
                        let entry = u64::from_le_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                            chunk[7],
                        ]);
                        if let Some(info) = inspect(entry) {
                            return Some(info);
                        }
                    }
                }
            }
        }

        if rsdt_pa != 0 && rsdt_pa + 36 <= direct_map_limit() {
            let hdr = unsafe {
                core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, 8)
            };
            if &hdr[0..4] == b"RSDT" {
                let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if len >= 36 && rsdt_pa + (len as u64) <= direct_map_limit() {
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            (PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8,
                            len,
                        )
                    };
                    for chunk in bytes[36..].chunks_exact(4) {
                        let entry =
                            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                        if let Some(info) = inspect(entry) {
                            return Some(info);
                        }
                    }
                }
            }
        }
        None
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        let _ = rsdp_phys;
        None
    }
}

/// Reads the 24-bit / 32-bit 3.579545 MHz ACPI Power Management Timer (`pm_tmr_blk`).
pub fn read_acpi_pm_timer(pm_tmr_blk: u32) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        if pm_tmr_blk > 0 && pm_tmr_blk <= 0xFFFF {
            crate::console::inl(pm_tmr_blk as u16) & 0x00FF_FFFF
        } else {
            0
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        let _ = pm_tmr_blk;
        0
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

/// Executes bare-metal ACPI `FADT` `RESET_REG` / PCI `0xCF9` hardware reset (`poweroff == false`)
/// or ACPI `PM1a_CNT_BLK` S5 soft poweroff (`poweroff == true`, falling back to QEMU exit / `hlt`).
pub fn acpi_system_reset_or_poweroff(rsdp_phys: u64, poweroff: bool) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
        crate::apic::stop_lapic_timer();
        let eff_rsdp = if rsdp_phys != 0 {
            rsdp_phys
        } else {
            BOOT_ACPI_RSDP_PHYS.load(Ordering::Acquire)
        };
        if let Some(fadt) = probe_acpi_fadt(eff_rsdp) {
            if poweroff && fadt.pm1a_cnt_blk != 0 && fadt.pm1a_cnt_blk <= 0xFFFF {
                let port = fadt.pm1a_cnt_blk as u16;
                // QEMU Q35 ICH9 S5 (`SLP_TYP=0 | SLP_EN`) then standard ACPI S5 (`SLP_TYP=5 | SLP_EN`)
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") 0x2000u16, options(nomem, nostack));
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") 0x3400u16, options(nomem, nostack));
            } else if !poweroff && fadt.reset_io_port != 0 {
                core::arch::asm!(
                    "out dx, al",
                    in("dx") fadt.reset_io_port,
                    in("al") fadt.reset_value,
                    options(nomem, nostack),
                );
            }
        }
        if poweroff {
            // Direct QEMU Q35 ICH9 (`0x0604`) and PIIX4 (`0xB004`) ACPI S5 fallbacks
            for &port in &[0x0604u16, 0xB004u16] {
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") 0x2000u16, options(nomem, nostack));
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") 0x3400u16, options(nomem, nostack));
            }
        } else {
            // Intel Q35 ICH9 PCI Reset Control Register `0xCF9`:
            // arm SYS_RST (`0x02`), trigger RST_CPU 0->1 hard reset (`0x06`), then FULL_RST (`0x0E`).
            core::arch::asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x02u8, options(nomem, nostack));
            core::arch::asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x06u8, options(nomem, nostack));
            core::arch::asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x0Eu8, options(nomem, nostack));
            // PS/2 Keyboard Controller `0x64` pulse CPU reset line (`0xFE`)
            core::arch::asm!("out dx, al", in("dx") 0x0064u16, in("al") 0xFEu8, options(nomem, nostack));
            // Last-resort x86_64 triple-fault reset (zero-length IDTR + software trap)
            let null_idtr = [0u8; 10];
            core::arch::asm!("lidt [{}]", "int3", in(reg) null_idtr.as_ptr(), options(nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    let _ = (rsdp_phys, poweroff);

    crate::console::halt_or_qemu_exit(crate::console::QemuExitCode::Success)
}
