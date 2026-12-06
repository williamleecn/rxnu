#![no_std]

//! OpenCore / Apple `boot.efi` compatibility translator.
//!
//! Matches `struct boot_args` from `xnu/pexpert/pexpert/i386/boot.h` (Version 2, Revision 0/1)
//! so RXNU can also boot behind OpenCore while presenting the exact same `RustBootInfo`
//! to `rxnu-hal`.

use rxnu_boot_proto::{
    BootSource, FramebufferInfo, PhysMemKind, PhysMemRegion, PixelFormat, PlatformTables,
    RustBootInfo, KERNEL_LINK_VADDR, MAX_CMDLINE_BYTES,
};

pub const XNU_BOOT_LINE_LENGTH: usize = 1024;
pub const K_BOOT_ARGS_VERSION2: u16 = 2;

/// Mirrors `Boot_VideoV1` in `xnu/pexpert/pexpert/i386/boot.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XnuBootVideoV1 {
    pub v_base_addr: u32,
    pub v_display: u32,
    pub v_row_bytes: u32,
    pub v_width: u32,
    pub v_height: u32,
    pub v_depth: u32,
}

/// Mirrors `Boot_Video` (64-bit framebuffer extension at tail of `boot_args`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XnuBootVideo64 {
    pub v_display: u32,
    pub v_row_bytes: u32,
    pub v_width: u32,
    pub v_height: u32,
    pub v_depth: u32,
    pub v_resv: [u32; 7],
    pub v_base_addr: u64,
}

/// Mirrors `EfiMemoryRange` passed by `boot.efi` / OpenCore.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EfiMemoryDescriptor {
    pub ty: u32,
    pub pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

/// Exact `x86_64` `boot_args` header prefix from `xnu/pexpert/pexpert/i386/boot.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct XnuBootArgs {
    pub revision: u16,
    pub version: u16,
    pub efi_mode: u8,
    pub debug_mode: u8,
    pub flags: u16,
    pub command_line: [u8; XNU_BOOT_LINE_LENGTH],
    pub memory_map: u32,
    pub memory_map_size: u32,
    pub memory_map_descriptor_size: u32,
    pub memory_map_descriptor_version: u32,
    pub video_v1: XnuBootVideoV1,
    pub device_tree_p: u32,
    pub device_tree_length: u32,
    pub kaddr: u32,
    pub ksize: u32,
    pub efi_runtime_services_page_start: u32,
    pub efi_runtime_services_page_count: u32,
    pub efi_runtime_services_virtual_page_start: u64,
    pub efi_system_table: u32,
    pub kslide: u32,
    pub performance_data_start: u32,
    pub performance_data_size: u32,
    pub key_store_data_start: u32,
    pub key_store_data_size: u32,
    pub boot_mem_start: u64,
    pub boot_mem_size: u64,
    pub physical_memory_size: u64,
    pub fsb_frequency: u64,
    pub pci_config_space_base_address: u64,
    pub pci_config_space_start_bus_number: u32,
    pub pci_config_space_end_bus_number: u32,
    pub csr_active_config: u32,
    pub csr_capabilities: u32,
    pub boot_smc_plimit: u32,
    pub boot_progress_meter_start: u16,
    pub boot_progress_meter_end: u16,
    pub video: XnuBootVideo64,
}

/// Classifies standard UEFI memory types into RXNU `PhysMemKind`.
pub const fn classify_efi_memory_type(efi_type: u32) -> PhysMemKind {
    match efi_type {
        // EfiConventionalMemory
        7 => PhysMemKind::Usable,
        // EfiLoaderCode (1), EfiLoaderData (2), EfiBootServicesCode (3), EfiBootServicesData (4)
        1..=4 => PhysMemKind::BootloaderReclaimable,
        // EfiACPIReclaimMemory
        9 => PhysMemKind::AcpiReclaimable,
        // EfiACPIMemoryNVS
        10 => PhysMemKind::AcpiNvs,
        // EfiMemoryMappedIO (11), EfiMemoryMappedIOPortSpace (12)
        11 | 12 => PhysMemKind::Mmio,
        _ => PhysMemKind::Reserved,
    }
}

/// Translates an in-memory `XnuBootArgs` + optional slice of raw EFI memory map bytes into `RustBootInfo`.
pub fn translate_xnu_boot_args(args: &XnuBootArgs, mmap_bytes: &[u8], out: &mut RustBootInfo) -> Result<(), &'static str> {
    if args.version != K_BOOT_ARGS_VERSION2 {
        return Err("unsupported XNU boot_args version");
    }

    *out = RustBootInfo::empty(BootSource::OpenCoreBootArgs);
    out.kernel_phys_base = args.kaddr as u64;
    out.kernel_size_bytes = args.ksize as u64;
    out.kaslr_slide = args.kslide as u64;
    out.kernel_virt_base = KERNEL_LINK_VADDR.wrapping_add(args.kslide as u64);
    out.csr_active_config = args.csr_active_config;

    // Copy NUL-terminated command line.
    let nul_pos = args
        .command_line
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(XNU_BOOT_LINE_LENGTH)
        .min(MAX_CMDLINE_BYTES);
    out.cmdline[..nul_pos].copy_from_slice(&args.command_line[..nul_pos]);
    out.cmdline_len = nul_pos as u32;

    // Populate platform discovery tables.
    out.platform = PlatformTables {
        acpi_rsdp_phys: 0,
        smbios_phys: 0,
        efi_system_table_phys: args.efi_system_table as u64,
        apple_device_tree_phys: args.device_tree_p as u64,
        apple_device_tree_size: args.device_tree_length,
        pcie_ecam_start_bus: (args.pci_config_space_start_bus_number & 0xFF) as u8,
        pcie_ecam_end_bus: (args.pci_config_space_end_bus_number & 0xFF) as u8,
        reserved: 0,
        pcie_ecam_phys: args.pci_config_space_base_address,
    };

    // Prefer 64-bit `video.v_base_addr` if populated, otherwise fall back to `video_v1`.
    let fb_phys = if args.video.v_base_addr != 0 {
        args.video.v_base_addr
    } else {
        args.video_v1.v_base_addr as u64
    };
    let width = if args.video.v_width != 0 { args.video.v_width } else { args.video_v1.v_width };
    let height = if args.video.v_height != 0 { args.video.v_height } else { args.video_v1.v_height };
    let row_bytes = if args.video.v_row_bytes != 0 { args.video.v_row_bytes } else { args.video_v1.v_row_bytes };
    if fb_phys != 0 && width > 0 && height > 0 {
        out.framebuffer = FramebufferInfo {
            phys_addr: fb_phys,
            size_bytes: (row_bytes as u64).saturating_mul(height as u64),
            width,
            height,
            pixels_per_scanline: row_bytes / 4,
            format: PixelFormat::Bgrx8888,
        };
    }

    // Parse EFI memory descriptors using descriptor_size stride.
    let desc_size = args.memory_map_descriptor_size as usize;
    if desc_size >= core::mem::size_of::<EfiMemoryDescriptor>() && !mmap_bytes.is_empty() {
        let mut offset = 0usize;
        while offset + desc_size <= mmap_bytes.len() {
            // SAFETY: `offset + sizeof(EfiMemoryDescriptor) <= mmap_bytes.len()`, read_unaligned avoids alignment UB.
            let desc = unsafe {
                core::ptr::read_unaligned(mmap_bytes.as_ptr().add(offset) as *const EfiMemoryDescriptor)
            };
            let size_bytes = desc.number_of_pages.saturating_mul(4096);
            let mut kind = classify_efi_memory_type(desc.ty);
            // Carve kernel image range as KernelAndModules if overlapping.
            if desc.physical_start >= out.kernel_phys_base
                && desc.physical_start < out.kernel_phys_base.saturating_add(out.kernel_size_bytes)
            {
                kind = PhysMemKind::KernelAndModules;
            }
            let _ = out.push_mem_region(PhysMemRegion {
                phys_start: desc.physical_start,
                size_bytes,
                kind,
                reserved: 0,
            });
            offset += desc_size;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_opencore_boot_args() {
        let mut args: XnuBootArgs = unsafe { core::mem::zeroed() };
        args.version = K_BOOT_ARGS_VERSION2;
        args.efi_mode = 64;
        args.kaddr = 0x0100_0000;
        args.ksize = 0x0040_0000;
        args.kslide = 0x0020_0000;
        args.pci_config_space_base_address = 0xE000_0000;
        args.pci_config_space_start_bus_number = 0;
        args.pci_config_space_end_bus_number = 255;
        args.command_line[..7].copy_from_slice(b"-vkeepsyms"[..7].as_ref());
        args.memory_map_descriptor_size = core::mem::size_of::<EfiMemoryDescriptor>() as u32;
        args.video.v_base_addr = 0xFE00_0000;
        args.video.v_width = 1280;
        args.video.v_height = 800;
        args.video.v_row_bytes = 1280 * 4;

        let descs = [
            EfiMemoryDescriptor {
                ty: 7,
                pad: 0,
                physical_start: 0x0010_0000,
                virtual_start: 0,
                number_of_pages: 256,
                attribute: 0xF,
            },
            EfiMemoryDescriptor {
                ty: 7,
                pad: 0,
                physical_start: 0x0020_0000,
                virtual_start: 0,
                number_of_pages: 512,
                attribute: 0xF,
            },
        ];
        let raw_bytes = unsafe {
            core::slice::from_raw_parts(
                descs.as_ptr() as *const u8,
                core::mem::size_of_val(&descs),
            )
        };

        let mut info = RustBootInfo::empty(BootSource::NativeUefi);
        translate_xnu_boot_args(&args, raw_bytes, &mut info).unwrap();

        assert!(info.is_valid());
        assert_eq!(info.source, BootSource::OpenCoreBootArgs);
        assert_eq!(info.platform.pcie_ecam_phys, 0xE000_0000);
        assert_eq!(info.framebuffer.width, 1280);
        // Coalesced adjacent Usable descriptors (256 + 512 = 768 pages = 3 MiB)
        assert_eq!(info.mem_region_count, 1);
        assert_eq!(info.total_usable_ram_bytes(), 768 * 4096);
    }
}
