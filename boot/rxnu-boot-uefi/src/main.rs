#![no_std]
#![no_main]

mod acpi;
mod elf;
mod nvram_boot;
mod paging;
mod uefi_raw;

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::panic::PanicInfo;

use elf::{read_phdr, validate_elf64, LoadedSegment, MAX_KERNEL_SEGMENTS, PT_LOAD};
use paging::{build_initial_pml4, BootPtPool};
use rxnu_boot_proto::{
    BootArchiveSlice, BootSource, FramebufferInfo, KernelEntryFn, PhysMemKind, PhysMemRegion,
    PixelFormat, PlatformTables, RustBootInfo, PHYS_DIRECT_MAP_BASE,
};
use uefi_raw::*;

const KERNEL_STACK_PAGES: usize = 16; // 64 KiB initial BSP high-half stack
const PT_POOL_FRAMES: usize = 512; // 2 MiB pre-allocated page table pool

pub(crate) const EFI_OS_MEM_KERNEL: u32 = 0x8000_0001;
const EFI_OS_MEM_PAGETABLES: u32 = 0x8000_0002;

struct EarlySerial;

impl EarlySerial {
    unsafe fn init() {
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

macro_rules! boot_log {
    ($($arg:tt)*) => {{
        let _ = writeln!(EarlySerial, $($arg)*);
    }};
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

const fn classify_uefi_mem(ty: u32) -> PhysMemKind {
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

unsafe fn discover_platform_tables(st: *mut EfiSystemTable) -> PlatformTables {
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

unsafe fn discover_gop_framebuffer(bs: *mut EfiBootServices) -> FramebufferInfo {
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

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: EfiHandle,
    system_table: *mut EfiSystemTable,
) -> EfiStatus {
    EarlySerial::init();
    boot_log!("[rxnu-boot] UEFI x86_64 Pure-Rust Bootloader starting...");

    let bs = (*system_table).boot_services;
    let _ = ((*bs).set_watchdog_timer)(0, 0, 0, core::ptr::null());

    // 1. Discover ACPI RSDP, PCIe ECAM (MCFG), SMBIOS, and GOP Framebuffer.
    let mut platform_tables = discover_platform_tables(system_table);
    let framebuffer = discover_gop_framebuffer(bs);
    boot_log!(
        "[rxnu-boot] ACPI RSDP=0x{:x}, PCIe ECAM=0x{:x} (bus {}..={}), GOP={}x{}",
        platform_tables.acpi_rsdp_phys,
        platform_tables.pcie_ecam_phys,
        platform_tables.pcie_ecam_start_bus,
        platform_tables.pcie_ecam_end_bus,
        framebuffer.width,
        framebuffer.height
    );

    // 2. Open ESP root directory via LoadedImage -> SimpleFileSystem.
    let mut loaded_img_ptr: *mut c_void = core::ptr::null_mut();
    let st = ((*bs).handle_protocol)(
        image_handle,
        &LOADED_IMAGE_PROTOCOL_GUID,
        &mut loaded_img_ptr,
    );
    if st != EFI_SUCCESS || loaded_img_ptr.is_null() {
        boot_log!("[rxnu-boot] FATAL: LoadedImageProtocol unavailable");
        loop {
            asm!("hlt");
        }
    }
    let loaded_img = &*(loaded_img_ptr as *const EfiLoadedImageProtocol);

    let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
    let st = ((*bs).handle_protocol)(
        loaded_img.device_handle,
        &SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
        &mut sfs_ptr,
    );
    if st != EFI_SUCCESS || sfs_ptr.is_null() {
        boot_log!("[rxnu-boot] FATAL: SimpleFileSystemProtocol unavailable");
        loop {
            asm!("hlt");
        }
    }
    let sfs = sfs_ptr as *mut EfiSimpleFileSystemProtocol;
    let mut esp_root: *mut EfiFileProtocol = core::ptr::null_mut();
    if ((*sfs).open_volume)(sfs, &mut esp_root) != EFI_SUCCESS || esp_root.is_null() {
        boot_log!("[rxnu-boot] FATAL: open_volume failed");
        loop {
            asm!("hlt");
        }
    }

    // UTF-16LE path `\EFI\RXNU\KERNEL.ELF\0`
    let kernel_path: [u16; 21] = [
        b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16,
        b'\\' as u16, b'R' as u16, b'X' as u16, b'N' as u16, b'U' as u16,
        b'\\' as u16, b'K' as u16, b'E' as u16, b'R' as u16, b'N' as u16,
        b'E' as u16, b'L' as u16, b'.' as u16, b'E' as u16, b'L' as u16, b'F' as u16, 0,
    ];
    let (kernel_raw_ptr, kernel_raw_len) = match read_esp_file(bs, esp_root, &kernel_path) {
        Some(v) => v,
        None => {
            boot_log!("[rxnu-boot] FATAL: \\EFI\\RXNU\\KERNEL.ELF not found on ESP");
            loop {
                asm!("hlt");
            }
        }
    };
    let kernel_image = core::slice::from_raw_parts(kernel_raw_ptr, kernel_raw_len);
    boot_log!(
        "[rxnu-boot] Loaded \\EFI\\RXNU\\KERNEL.ELF ({} bytes)",
        kernel_raw_len
    );

    // Optional `\EFI\RXNU\INITRD.RKX\0` (.rkext boot archive)
    let initrd_path: [u16; 21] = [
        b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16,
        b'\\' as u16, b'R' as u16, b'X' as u16, b'N' as u16, b'U' as u16,
        b'\\' as u16, b'I' as u16, b'N' as u16, b'I' as u16, b'T' as u16,
        b'R' as u16, b'D' as u16, b'.' as u16, b'R' as u16, b'K' as u16, b'X' as u16, 0,
    ];
    let boot_archive = match read_esp_file(bs, esp_root, &initrd_path) {
        Some((ptr, len)) => {
            boot_log!("[rxnu-boot] Loaded \\EFI\\RXNU\\INITRD.RKX ({} bytes)", len);
            BootArchiveSlice {
                phys_addr: ptr as u64,
                size_bytes: len as u64,
            }
        }
        None => BootArchiveSlice::EMPTY,
    };

    // Harvest UEFI Runtime Services NVRAM variables & optional `\EFI\RXNU\NVRAM.BIN` into `RXNV` blob
    if let Some((nvram_phys, nvram_len)) =
        nvram_boot::harvest_uefi_nvram(bs, system_table, esp_root, EFI_OS_MEM_KERNEL)
    {
        platform_tables.apple_device_tree_phys = nvram_phys;
        platform_tables.apple_device_tree_size = nvram_len;
        boot_log!(
            "[rxnu-boot] Harvested UEFI NVRAM handoff table RXNV ({} bytes @ 0x{:x})",
            nvram_len,
            nvram_phys
        );
    }
    let _ = ((*esp_root).close)(esp_root);

    // 3. Parse ELF64 and allocate page-aligned physical memory per PT_LOAD segment.
    let parsed_elf = match validate_elf64(kernel_image) {
        Ok(p) => p,
        Err(e) => {
            boot_log!("[rxnu-boot] FATAL ELF error: {}", e);
            loop {
                asm!("hlt");
            }
        }
    };

    let mut segments = [LoadedSegment {
        vaddr_start: 0,
        phys_start: 0,
        num_pages: 0,
        flags: 0,
    }; MAX_KERNEL_SEGMENTS];
    let mut seg_count = 0usize;
    let mut lowest_seg_phys = u64::MAX;

    for i in 0..parsed_elf.phnum {
        let ph = read_phdr(kernel_image, &parsed_elf, i);
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let vaddr_page = ph.p_vaddr & !0xFFFu64;
        let page_offset = (ph.p_vaddr - vaddr_page) as usize;
        let total_bytes = page_offset + (ph.p_memsz as usize);
        let num_pages = (total_bytes + 4095) / 4096;

        let seg_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, num_pages).unwrap();
        core::ptr::write_bytes(seg_phys as *mut u8, 0, num_pages * 4096);
        core::ptr::copy_nonoverlapping(
            kernel_image.as_ptr().add(ph.p_offset as usize),
            (seg_phys as *mut u8).add(page_offset),
            ph.p_filesz as usize,
        );

        if seg_phys < lowest_seg_phys {
            lowest_seg_phys = seg_phys;
        }
        segments[seg_count] = LoadedSegment {
            vaddr_start: vaddr_page,
            phys_start: seg_phys,
            num_pages,
            flags: ph.p_flags,
        };
        seg_count += 1;
    }

    // 4. Pre-allocate kernel stack, page-table pool, RustBootInfo page, and memory map scratch buffer.
    let stack_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, KERNEL_STACK_PAGES).unwrap();
    core::ptr::write_bytes(stack_phys as *mut u8, 0, KERNEL_STACK_PAGES * 4096);

    let pt_pool_phys = alloc_pages_checked(bs, EFI_OS_MEM_PAGETABLES, PT_POOL_FRAMES).unwrap();

    let boot_info_pages = (core::mem::size_of::<RustBootInfo>() + 4095) / 4096;
    let boot_info_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, boot_info_pages).unwrap();
    let boot_info_ptr = boot_info_phys as *mut RustBootInfo;
    boot_info_ptr.write(RustBootInfo::empty(BootSource::NativeUefi));

    let mmap_buf_pages = 8usize;
    let mmap_buf_phys = alloc_pages_checked(bs, EfiMemoryType::EfiLoaderData as u32, mmap_buf_pages).unwrap();

    // 5. GetMemoryMap + ExitBootServices loop.
    let mut mmap_size: usize;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;

    loop {
        mmap_size = mmap_buf_pages * 4096;
        let st = ((*bs).get_memory_map)(
            &mut mmap_size,
            mmap_buf_phys as *mut u8,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        );
        if st != EFI_SUCCESS {
            boot_log!("[rxnu-boot] FATAL: GetMemoryMap failed (0x{:x})", st);
            loop {
                asm!("hlt");
            }
        }
        let exit_st = ((*bs).exit_boot_services)(image_handle, map_key);
        if exit_st == EFI_SUCCESS {
            break;
        }
    }

    // 6. BootServices exited! Disable interrupts, populate RustBootInfo, and build 4-level PML4.
    asm!("cli", options(nomem, nostack));

    let boot_info = &mut *boot_info_ptr;
    boot_info.kernel_phys_base = lowest_seg_phys;
    boot_info.kernel_virt_base = parsed_elf.min_vaddr;
    boot_info.kernel_size_bytes = parsed_elf.max_vaddr.saturating_sub(parsed_elf.min_vaddr);
    boot_info.framebuffer = framebuffer;
    boot_info.platform = platform_tables;
    boot_info.boot_archive = boot_archive;

    let cmd = b"serial=com1 rxnu.selftest=1";
    boot_info.cmdline[..cmd.len()].copy_from_slice(cmd);
    boot_info.cmdline_len = cmd.len() as u32;

    let mut highest_ram_end = 4u64 * 1024 * 1024 * 1024;
    let mut off = 0usize;
    while off + desc_size <= mmap_size {
        let d = core::ptr::read_unaligned((mmap_buf_phys as *const u8).add(off) as *const EfiMemoryDescriptor);
        let bytes = d.number_of_pages.saturating_mul(4096);
        let end = d.physical_start.saturating_add(bytes);
        let kind = classify_uefi_mem(d.ty);
        if matches!(
            kind,
            PhysMemKind::Usable
                | PhysMemKind::BootloaderReclaimable
                | PhysMemKind::KernelAndModules
                | PhysMemKind::PageTables
                | PhysMemKind::AcpiReclaimable
        ) && end > highest_ram_end
        {
            highest_ram_end = end;
        }
        let _ = boot_info.push_mem_region(PhysMemRegion {
            phys_start: d.physical_start,
            size_bytes: bytes,
            kind,
            reserved: 0,
        });
        off += desc_size;
    }

    // Ensure framebuffer & PCIe ECAM above 4GiB (if any) are covered or mapped; cap direct map cleanly.
    let direct_map_limit = ((highest_ram_end + 0x3FFF_FFFF) & !0x3FFF_FFFFu64).min(64 * 1024 * 1024 * 1024);
    boot_info.phys_direct_map_limit = direct_map_limit;

    let mut pt_pool = BootPtPool::new(pt_pool_phys, PT_POOL_FRAMES);
    let pml4_phys = match build_initial_pml4(&mut pt_pool, direct_map_limit, &segments[..seg_count]) {
        Ok(p) => p,
        Err(e) => {
            boot_log!("[rxnu-boot] FATAL page table build error: {}", e);
            loop {
                asm!("hlt");
            }
        }
    };
    boot_info.pml4_phys_addr = pml4_phys;

    boot_log!(
        "[rxnu-boot] ExitBootServices OK! PML4=0x{:x}, Entry=0x{:x} -> Jumping to RXNU High-Half!",
        pml4_phys,
        parsed_elf.entry_vaddr
    );

    // 7. Enable IA32_EFER.NXE (bit 11), CR0.WP (bit 16), and CR4.PGE (bit 7) BEFORE loading CR3!
    enable_cpu_paging_features();

    let boot_info_high_vaddr = PHYS_DIRECT_MAP_BASE + boot_info_phys;
    let stack_top_high_vaddr = PHYS_DIRECT_MAP_BASE + stack_phys + (KERNEL_STACK_PAGES as u64) * 4096;
    let entry_fn: KernelEntryFn = core::mem::transmute(parsed_elf.entry_vaddr as usize);

    asm!(
        "mov cr3, {pml4}",
        "mov rsp, {stack}",
        "xor rbp, rbp",
        "mov rdi, {boot_info}",
        "call {entry}",
        pml4 = in(reg) pml4_phys,
        stack = in(reg) stack_top_high_vaddr,
        boot_info = in(reg) boot_info_high_vaddr,
        entry = in(reg) entry_fn,
        options(noreturn)
    );
}

unsafe fn enable_cpu_paging_features() {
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

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    boot_log!("[rxnu-boot] PANIC: {}", info);
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
