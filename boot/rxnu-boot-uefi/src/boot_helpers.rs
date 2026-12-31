//! Early COM1 serial logger, UEFI Boot Services page/ESP file loaders, memory-map classifier,
//! ACPI/SMBIOS/GOP discovery helpers, and x86_64 paging MSR/CR setup for `rxnu-boot-uefi`.

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::{self, Write};

use crate::acpi;
use crate::uefi_raw::*;
use crate::{EFI_OS_MEM_KERNEL, EFI_OS_MEM_PAGETABLES};
use rxnu_boot_proto::{FramebufferInfo, PhysMemKind, PixelFormat, PlatformTables};

pub(crate) struct EarlySerial;

impl EarlySerial {
    pub(crate) unsafe fn init() {
        outb(0x3F8 + 1, 0x00);
        outb(0x3F8 + 3, 0x80);
        outb(0x3F8 + 0, 0x01); // 115200 baud
        outb(0x3F8 + 1, 0x00);
        outb(0x3F8 + 3, 0x03); // 8N1
        outb(0x3F8 + 2, 0xC7);
        outb(0x3F8 + 4, 0x0B);
    }

    unsafe fn putc(b: u8) {
        while (inb(0x3F8 + 5) & 0x20) == 0 {}
        outb(0x3F8, b);
    }
}

impl Write for EarlySerial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            unsafe {
                if b == b'\n' {
                    EarlySerial::putc(b'\r');
                }
                EarlySerial::putc(b);
            }
        }
        Ok(())
    }
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

pub(crate) unsafe fn alloc_pages_checked(
    bs: *mut EfiBootServices,
    mem_type: u32,
    pages: usize,
) -> Result<u64, &'static str> {
    let mut addr: EfiPhysicalAddress = 0xFFFF_FFFF; // keep boot structures below 4 GiB
    let status = ((*bs).allocate_pages)(
        EfiAllocateType::AllocateMaxAddress,
        mem_type,
        pages,
        &mut addr,
    );
    if status == EFI_SUCCESS {
        return Ok(addr);
    }
    // Fallback to standard EfiLoaderData if custom OS memory type is rejected by firmware
    let mut fallback_addr: EfiPhysicalAddress = 0xFFFF_FFFF;
    let status2 = ((*bs).allocate_pages)(
        EfiAllocateType::AllocateMaxAddress,
        EfiMemoryType::EfiLoaderData as u32,
        pages,
        &mut fallback_addr,
    );
    if status2 == EFI_SUCCESS {
        Ok(fallback_addr)
    } else {
        Err("UEFI AllocatePages failed")
    }
}

pub(crate) unsafe fn read_esp_file(
    bs: *mut EfiBootServices,
    root: *mut EfiFileProtocol,
    path_utf16: &[u16],
) -> Option<(*mut u8, usize)> {
    let mut file: *mut EfiFileProtocol = core::ptr::null_mut();
    let status = ((*root).open)(
        root,
        &mut file,
        path_utf16.as_ptr(),
        EFI_FILE_MODE_READ,
        0,
    );
    if status != EFI_SUCCESS || file.is_null() {
        return None;
    }

    let mut info_buf = [0u8; 256];
    let mut info_size = info_buf.len();
    let status = ((*file).get_info)(file, &FILE_INFO_GUID, &mut info_size, info_buf.as_mut_ptr());
    if status != EFI_SUCCESS {
        let _ = ((*file).close)(file);
        return None;
    }
    let file_info = core::ptr::read_unaligned(info_buf.as_ptr() as *const EfiFileInfoHeader);
    let file_len = file_info.file_size as usize;
    if file_len == 0 {
        let _ = ((*file).close)(file);
        return None;
    }

    let pages = (file_len + 4095) / 4096;
    let buf_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, pages).ok()?;
    let mut read_size = file_len;
    let status = ((*file).read)(file, &mut read_size, buf_phys as *mut u8);
    let _ = ((*file).close)(file);
    if status != EFI_SUCCESS {
        return None;
    }
    Some((buf_phys as *mut u8, read_size))
}

pub(crate) const fn classify_uefi_mem(ty: u32) -> PhysMemKind {
    match ty {
        7 => PhysMemKind::Usable,
        1..=4 => PhysMemKind::BootloaderReclaimable,
        9 => PhysMemKind::AcpiReclaimable,
        10 => PhysMemKind::AcpiNvs,
        11 | 12 => PhysMemKind::Mmio,
        EFI_OS_MEM_KERNEL => PhysMemKind::KernelAndModules,
        EFI_OS_MEM_PAGETABLES => PhysMemKind::PageTables,
        _ => PhysMemKind::Reserved,
    }
}

pub(crate) unsafe fn discover_platform_tables(st: *mut EfiSystemTable) -> PlatformTables {
    let mut tables = PlatformTables::EMPTY;
    tables.efi_system_table_phys = st as u64;

    let count = (*st).number_of_table_entries;
    let cfg_ptr = (*st).configuration_table;
    let mut acpi10 = 0u64;

    for i in 0..count {
        let entry = *cfg_ptr.add(i);
        if entry.vendor_guid == ACPI_20_TABLE_GUID {
            tables.acpi_rsdp_phys = entry.vendor_table as u64;
        } else if entry.vendor_guid == ACPI_10_TABLE_GUID {
            acpi10 = entry.vendor_table as u64;
        } else if entry.vendor_guid == SMBIOS3_TABLE_GUID || entry.vendor_guid == SMBIOS_TABLE_GUID {
            if tables.smbios_phys == 0 {
                tables.smbios_phys = entry.vendor_table as u64;
            }
        }
    }
    if tables.acpi_rsdp_phys == 0 {
        tables.acpi_rsdp_phys = acpi10;
    }

    if let Some(ecam) = acpi::probe_pcie_ecam_from_rsdp(tables.acpi_rsdp_phys) {
        tables.pcie_ecam_phys = ecam.base_phys;
        tables.pcie_ecam_start_bus = ecam.start_bus;
        tables.pcie_ecam_end_bus = ecam.end_bus;
    }
    tables
}

pub(crate) unsafe fn discover_gop_framebuffer(bs: *mut EfiBootServices) -> FramebufferInfo {
    let mut gop_ptr: *mut c_void = core::ptr::null_mut();
    let status = ((*bs).locate_protocol)(
        &GRAPHICS_OUTPUT_PROTOCOL_GUID,
        core::ptr::null_mut(),
        &mut gop_ptr,
    );
    if status != EFI_SUCCESS || gop_ptr.is_null() {
        return FramebufferInfo::NONE;
    }
    let gop = gop_ptr as *const EfiGraphicsOutputProtocol;
    if (*gop).mode.is_null() {
        return FramebufferInfo::NONE;
    }
    let mode = &*(*gop).mode;
    if mode.info.is_null() || mode.frame_buffer_base == 0 {
        return FramebufferInfo::NONE;
    }
    let info = &*mode.info;
    let format = match info.pixel_format {
        0 => PixelFormat::Rgbx8888,
        1 => PixelFormat::Bgrx8888,
        _ => PixelFormat::Bgrx8888,
    };
    FramebufferInfo {
        phys_addr: mode.frame_buffer_base,
        size_bytes: mode.frame_buffer_size as u64,
        width: info.horizontal_resolution,
        height: info.vertical_resolution,
        pixels_per_scanline: info.pixels_per_scan_line,
        format,
    }
}

/// Clears UEFI GOP VRAM to pure black (when `clear_screen == true`) and draws the centered
/// anti-aliased boot logo plus rounded progress bar directly into the linear framebuffer.
pub(crate) unsafe fn render_uefi_boot_splash(
    fb: &FramebufferInfo,
    progress_pct: u8,
    clear_screen: bool,
) {
    if !fb.is_present() || fb.size_bytes < 4 {
        return;
    }
    let base = fb.phys_addr as *mut u8;
    let total_bytes = fb.size_bytes as usize;
    if clear_screen {
        // Fast 64-bit zero fill across the linear framebuffer to wipe OVMF splash/text cleanly.
        let qwords = total_bytes / 8;
        let ptr64 = base as *mut u64;
        for i in 0..qwords {
            core::ptr::write_volatile(ptr64.add(i), 0);
        }
        for b in (qwords * 8)..total_bytes {
            core::ptr::write_volatile(base.add(b), 0);
        }
    }
    let stride_px = (fb.pixels_per_scanline.max(fb.width)) as usize;
    let mut put = |x: usize, y: usize, px: u32| {
        let byte_off = (y * stride_px + x) * 4;
        if byte_off + 4 <= total_bytes {
            core::ptr::write_volatile(base.add(byte_off) as *mut u32, px);
        }
    };
    if clear_screen {
        rxnu_boot_proto::draw_boot_logo(fb, &mut put);
    }
    rxnu_boot_proto::draw_boot_progress_bar(fb, progress_pct, &mut put);
}

pub(crate) unsafe fn enable_cpu_paging_features() {
    // IA32_EFER MSR = 0xC000_0080, NXE = bit 11, SCE = bit 0
    let ecx = 0xC000_0080u32;
    let (low, high): (u32, u32);
    asm!("rdmsr", in("ecx") ecx, out("eax") low, out("edx") high, options(nomem, nostack));
    let new_low = low | (1 << 11) | (1 << 0);
    asm!("wrmsr", in("ecx") ecx, in("eax") new_low, in("edx") high, options(nomem, nostack));

    // CR0.WP (bit 16)
    let mut cr0: u64;
    asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
    cr0 |= 1 << 16;
    asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));

    // CR4.PGE (bit 7)
    let mut cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    cr4 |= 1 << 7;
    asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
}
