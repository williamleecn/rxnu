//! ACPI `"FACP"` (`FADT`) table parser, PM-timer reader, and bare-metal ACPI S5 poweroff / `RESET_REG` hardware reset.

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
            crate::time::boot_acpi_rsdp_phys()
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
