#![forbid(unsafe_code)]

use rxnu_boot_proto::*;

#[test]
fn boot_line_and_revision_version_constants_match_xnu_boot_h() {
    assert_eq!(BOOT_LINE_LENGTH, 1024);
    assert_eq!(BOOT_LINE_LENGTH, MAX_CMDLINE_BYTES);
    assert_eq!(K_BOOT_ARGS_REVISION, 0);
    assert_eq!(K_BOOT_ARGS_REVISION0, 0);
    assert_eq!(K_BOOT_ARGS_REVISION1, 1);
    assert_eq!(K_BOOT_ARGS_REVISION2_0, 0);
    assert_eq!(K_BOOT_ARGS_VERSION, 2);
    assert_eq!(K_BOOT_ARGS_VERSION1, 1);
    assert_eq!(K_BOOT_ARGS_VERSION2, 2);
    assert_eq!(K_BOOT_ARGS_EFI_MODE32, 32);
    assert_eq!(K_BOOT_ARGS_EFI_MODE64, 64);
}

#[test]
fn boot_args_flag_bits_are_distinct_and_match_xnu_boot_h() {
    let flags = [
        (K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC, 1u16 << 0),
        (K_BOOT_ARGS_FLAG_HI_DPI, 1u16 << 1),
        (K_BOOT_ARGS_FLAG_BLACK, 1u16 << 2),
        (K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG, 1u16 << 3),
        (K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE, 1u16 << 4),
        (K_BOOT_ARGS_FLAG_CSR_BOOT, 1u16 << 5),
        (K_BOOT_ARGS_FLAG_BLACK_BG, 1u16 << 6),
        (K_BOOT_ARGS_FLAG_LOGIN_UI, 1u16 << 7),
        (K_BOOT_ARGS_FLAG_INSTALL_UI, 1u16 << 8),
        (K_BOOT_ARGS_FLAG_RECOVERY_BOOT, 1u16 << 10),
    ];
    let mut combined = 0u16;
    for (actual, expected) in flags {
        assert_eq!(actual, expected);
        assert_eq!(actual.count_ones(), 1);
        assert_eq!(combined & actual, 0, "duplicate flag bit detected");
        combined |= actual;
    }
    assert_eq!(combined, 0x05FF);
}

#[test]
fn boot_video_display_mode_constants_match_xnu_boot_h() {
    assert_eq!(GRAPHICS_MODE, 1);
    assert_eq!(FB_TEXT_MODE, 2);
    assert_ne!(GRAPHICS_MODE, FB_TEXT_MODE);
}

#[test]
fn efi_memory_type_constants_cover_zero_through_fourteen() {
    assert_eq!(K_EFI_RESERVED_MEMORY_TYPE, 0);
    assert_eq!(K_EFI_LOADER_CODE, 1);
    assert_eq!(K_EFI_LOADER_DATA, 2);
    assert_eq!(K_EFI_BOOT_SERVICES_CODE, 3);
    assert_eq!(K_EFI_BOOT_SERVICES_DATA, 4);
    assert_eq!(K_EFI_RUNTIME_SERVICES_CODE, 5);
    assert_eq!(K_EFI_RUNTIME_SERVICES_DATA, 6);
    assert_eq!(K_EFI_CONVENTIONAL_MEMORY, 7);
    assert_eq!(K_EFI_UNUSABLE_MEMORY, 8);
    assert_eq!(K_EFI_ACPI_RECLAIM_MEMORY, 9);
    assert_eq!(K_EFI_ACPI_MEMORY_NVS, 10);
    assert_eq!(K_EFI_MEMORY_MAPPED_IO, 11);
    assert_eq!(K_EFI_MEMORY_MAPPED_IO_PORT_SPACE, 12);
    assert_eq!(K_EFI_PAL_CODE, 13);
    assert_eq!(K_EFI_PERSISTENT_MEMORY, 14);
    assert_eq!(K_EFI_MAX_MEMORY_TYPE, 14);
    assert_eq!(EFI_MEMORY_RUNTIME, 0x8000_0000_0000_0000);
}

#[test]
fn efi_conventional_usable_memory_type_classification() {
    for ty in 0u32..=20 {
        let expected = matches!(
            ty,
            K_EFI_LOADER_CODE
                | K_EFI_LOADER_DATA
                | K_EFI_BOOT_SERVICES_CODE
                | K_EFI_BOOT_SERVICES_DATA
                | K_EFI_CONVENTIONAL_MEMORY
        );
        assert_eq!(
            is_efi_conventional_usable_memory_type(ty),
            expected,
            "unexpected usability for EFI memory type {ty}"
        );
    }
    assert!(!is_efi_conventional_usable_memory_type(u32::MAX));
}

#[test]
fn existing_rust_boot_info_contract_preserved() {
    let mut info = RustBootInfo::empty(BootSource::OpenCoreBootArgs);
    assert!(info.is_valid());
    assert_eq!(info.source, BootSource::OpenCoreBootArgs);
    assert_eq!(info.phys_direct_map_offset, PHYS_DIRECT_MAP_BASE);
    assert_eq!(info.kernel_virt_base, KERNEL_LINK_VADDR);
    assert!(info.push_mem_region(PhysMemRegion {
        phys_start: 0x10_0000,
        size_bytes: 0x20_0000,
        kind: PhysMemKind::Usable,
        reserved: 0,
    }));
    assert_eq!(info.total_usable_ram_bytes(), 0x20_0000);
}
