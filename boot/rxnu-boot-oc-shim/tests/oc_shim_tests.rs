use rxnu_boot_oc_shim::*;
use rxnu_boot_proto::{BootSource, RustBootInfo};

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
