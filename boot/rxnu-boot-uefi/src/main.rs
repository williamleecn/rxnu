#![no_std]
#![no_main]

mod acpi;
mod boot_helpers;
mod elf;
mod nvram_boot;
mod paging;
mod uefi_raw;

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::Write;
use core::panic::PanicInfo;

pub(crate) use boot_helpers::{alloc_pages_checked, read_esp_file};
use boot_helpers::{
    classify_uefi_mem, discover_gop_framebuffer, discover_platform_tables,
    enable_cpu_paging_features, render_uefi_boot_splash, EarlySerial,
};
use elf::{read_phdr, validate_elf64, LoadedSegment, MAX_KERNEL_SEGMENTS, PT_LOAD};
use paging::{build_initial_pml4, BootPtPool};
use rxnu_boot_proto::{
    BootArchiveSlice, BootSource, KernelEntryFn, PhysMemKind, PhysMemRegion, RustBootInfo,
    PHYS_DIRECT_MAP_BASE,
};
use uefi_raw::*;

const KERNEL_STACK_PAGES: usize = 128; // 512 KiB initial BSP high-half stack (ample headroom for RamFs/VFS init)
const PT_POOL_FRAMES: usize = 512; // 2 MiB pre-allocated page table pool

pub(crate) const EFI_OS_MEM_KERNEL: u32 = 0x8000_0001;
pub(crate) const EFI_OS_MEM_PAGETABLES: u32 = 0x8000_0002;

macro_rules! boot_log {
    ($($arg:tt)*) => {{
        let _ = writeln!(EarlySerial, $($arg)*);
    }};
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
    // Immediately clear OVMF firmware text/splash to pure black and display the boot logo!
    render_uefi_boot_splash(&framebuffer, 15, true);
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

    // 4. Pre-allocate RustBootInfo, page-table pool, kernel stack, and memory map scratch buffer.
    // Allocate `boot_info_phys` BEFORE `stack_phys` (UEFI AllocateMaxAddress grows top-down) so
    // `RustBootInfo` sits strictly above `stack_top` and can never be touched by downward stack growth.
    let boot_info_pages = (core::mem::size_of::<RustBootInfo>() + 4095) / 4096;
    let boot_info_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, boot_info_pages).unwrap();
    let boot_info_ptr = boot_info_phys as *mut RustBootInfo;
    boot_info_ptr.write(RustBootInfo::empty(BootSource::NativeUefi));

    let pt_pool_phys = alloc_pages_checked(bs, EFI_OS_MEM_PAGETABLES, PT_POOL_FRAMES).unwrap();

    let stack_phys = alloc_pages_checked(bs, EFI_OS_MEM_KERNEL, KERNEL_STACK_PAGES).unwrap();
    core::ptr::write_bytes(stack_phys as *mut u8, 0, KERNEL_STACK_PAGES * 4096);

    let mut mmap_buf_pages = 8usize;
    let mut mmap_buf_phys =
        alloc_pages_checked(bs, EfiMemoryType::EfiLoaderData as u32, mmap_buf_pages).unwrap();

    // Advance boot splash progress bar cleanly right before exiting UEFI Boot Services.
    render_uefi_boot_splash(&framebuffer, 30, false);

    // 5. GetMemoryMap + ExitBootServices loop (dynamically growing on EFI_BUFFER_TOO_SMALL = 5).
    let mut mmap_size: usize;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;
    let mut grow_tries = 0usize;

    loop {
        mmap_size = mmap_buf_pages * 4096;
        let st = ((*bs).get_memory_map)(
            &mut mmap_size,
            mmap_buf_phys as *mut u8,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        );
        if st == (0x8000_0000_0000_0005usize) && grow_tries < 8 {
            grow_tries += 1;
            let _ = ((*bs).free_pages)(mmap_buf_phys, mmap_buf_pages);
            mmap_buf_pages = (mmap_size / 4096).saturating_add(3);
            mmap_buf_phys = alloc_pages_checked(bs, EfiMemoryType::EfiLoaderData as u32, mmap_buf_pages).unwrap();
            continue;
        }
        if st != EFI_SUCCESS || desc_size < core::mem::size_of::<EfiMemoryDescriptor>() {
            boot_log!("[rxnu-boot] FATAL: GetMemoryMap failed (0x{:x}, desc={})", st, desc_size);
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
        let d = core::ptr::read_unaligned(
            (mmap_buf_phys as *const u8).add(off) as *const EfiMemoryDescriptor,
        );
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
    let direct_map_limit =
        ((highest_ram_end + 0x3FFF_FFFF) & !0x3FFF_FFFFu64).min(64 * 1024 * 1024 * 1024);
    boot_info.phys_direct_map_limit = direct_map_limit;

    let mut pt_pool = BootPtPool::new(pt_pool_phys, PT_POOL_FRAMES);
    let pml4_phys = match build_initial_pml4(&mut pt_pool, direct_map_limit, &segments[..seg_count])
    {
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
    let stack_top_high_vaddr =
        PHYS_DIRECT_MAP_BASE + stack_phys + (KERNEL_STACK_PAGES as u64) * 4096;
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

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    boot_log!("[rxnu-boot] PANIC: {}", info);
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
