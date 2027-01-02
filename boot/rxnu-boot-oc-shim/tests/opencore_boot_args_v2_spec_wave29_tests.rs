#![forbid(unsafe_code)]

use rxnu_boot_oc_shim::{
    boot_args_flags_known_only, boot_args_has_flag, boot_args_has_kc_hdrs,
    boot_args_is_valid_efi_mode, boot_args_is_valid_v2, classify_efi_memory_type,
    efi_memory_type_name, BOOT_ARGS_STRUCT_SIZE, BOOT_LINE_LENGTH, BOOT_STRING_LEN, FB_TEXT_MODE,
    GRAPHICS_MODE, K_BOOT_ARGS_EFI_MODE32, K_BOOT_ARGS_EFI_MODE64, K_BOOT_ARGS_FLAG_BLACK,
    K_BOOT_ARGS_FLAG_BLACK_BG, K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG, K_BOOT_ARGS_FLAG_CSR_BOOT,
    K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE, K_BOOT_ARGS_FLAG_HI_DPI, K_BOOT_ARGS_FLAG_INSTALL_UI,
    K_BOOT_ARGS_FLAG_LOGIN_UI, K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC, K_BOOT_ARGS_FLAG_RECOVERY_BOOT,
    K_BOOT_ARGS_KNOWN_FLAGS_MASK, K_BOOT_ARGS_REVISION0, K_BOOT_ARGS_REVISION1,
    K_BOOT_ARGS_VERSION, K_BOOT_ARGS_VERSION1, K_BOOT_ARGS_VERSION2, K_BOOT_DRIVER_TYPE_INVALID,
    K_BOOT_DRIVER_TYPE_KEXT, K_BOOT_DRIVER_TYPE_MKEXT, K_EFI_ACPI_MEMORY_NVS,
    K_EFI_ACPI_RECLAIM_MEMORY, K_EFI_BOOT_SERVICES_CODE, K_EFI_BOOT_SERVICES_DATA,
    K_EFI_CONVENTIONAL_MEMORY, K_EFI_LOADER_CODE, K_EFI_LOADER_DATA, K_EFI_MAX_MEMORY_TYPE,
    K_EFI_MEMORY_MAPPED_IO, K_EFI_MEMORY_MAPPED_IO_PORT_SPACE, K_EFI_PAL_CODE,
    K_EFI_RESERVED_MEMORY_TYPE, K_EFI_RUNTIME_SERVICES_CODE, K_EFI_RUNTIME_SERVICES_DATA,
    K_EFI_UNUSABLE_MEMORY,
};
use rxnu_boot_proto::PhysMemKind;

#[test]
fn boot_args_versions_revisions_and_efi_modes() {
    assert_eq!(BOOT_ARGS_STRUCT_SIZE, 4096);
    assert_eq!(BOOT_LINE_LENGTH, 1024);
    assert_eq!(BOOT_STRING_LEN, 1024);
    assert_eq!(K_BOOT_ARGS_REVISION0, 0);
    assert_eq!(K_BOOT_ARGS_REVISION1, 1);
    assert_eq!(K_BOOT_ARGS_VERSION1, 1);
    assert_eq!(K_BOOT_ARGS_VERSION2, 2);
    assert_eq!(K_BOOT_ARGS_VERSION, 2);
    assert_eq!(K_BOOT_ARGS_EFI_MODE32, 32);
    assert_eq!(K_BOOT_ARGS_EFI_MODE64, 64);
    assert_eq!(GRAPHICS_MODE, 1);
    assert_eq!(FB_TEXT_MODE, 2);
}

#[test]
fn boot_args_flags_bitmasks_match_header() {
    assert_eq!(K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC, 1 << 0);
    assert_eq!(K_BOOT_ARGS_FLAG_HI_DPI, 1 << 1);
    assert_eq!(K_BOOT_ARGS_FLAG_BLACK, 1 << 2);
    assert_eq!(K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG, 1 << 3);
    assert_eq!(K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE, 1 << 4);
    assert_eq!(K_BOOT_ARGS_FLAG_CSR_BOOT, 1 << 5);
    assert_eq!(K_BOOT_ARGS_FLAG_BLACK_BG, 1 << 6);
    assert_eq!(K_BOOT_ARGS_FLAG_LOGIN_UI, 1 << 7);
    assert_eq!(K_BOOT_ARGS_FLAG_INSTALL_UI, 1 << 8);
    assert_eq!(K_BOOT_ARGS_FLAG_RECOVERY_BOOT, 1 << 10);
    assert_eq!(K_BOOT_ARGS_KNOWN_FLAGS_MASK, 0x05FF);

    let flags = K_BOOT_ARGS_FLAG_HI_DPI | K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG;
    assert!(boot_args_has_flag(flags, K_BOOT_ARGS_FLAG_HI_DPI));
    assert!(!boot_args_has_flag(flags, K_BOOT_ARGS_FLAG_RECOVERY_BOOT));
    assert!(boot_args_flags_known_only(flags));
    assert!(!boot_args_flags_known_only(flags | (1 << 9)));
}

#[test]
fn boot_args_v2_and_v2_1_predicates() {
    assert!(boot_args_is_valid_efi_mode(K_BOOT_ARGS_EFI_MODE32));
    assert!(boot_args_is_valid_efi_mode(K_BOOT_ARGS_EFI_MODE64));
    assert!(!boot_args_is_valid_efi_mode(16));

    assert!(boot_args_is_valid_v2(K_BOOT_ARGS_VERSION2, K_BOOT_ARGS_EFI_MODE64));
    assert!(!boot_args_is_valid_v2(K_BOOT_ARGS_VERSION1, K_BOOT_ARGS_EFI_MODE64));
    assert!(!boot_args_is_valid_v2(K_BOOT_ARGS_VERSION2, 0));

    assert!(!boot_args_has_kc_hdrs(K_BOOT_ARGS_VERSION2, K_BOOT_ARGS_REVISION0));
    assert!(boot_args_has_kc_hdrs(K_BOOT_ARGS_VERSION2, K_BOOT_ARGS_REVISION1));
}

#[test]
fn efi_memory_types_and_driver_types_match_header() {
    assert_eq!(K_BOOT_DRIVER_TYPE_INVALID, 0);
    assert_eq!(K_BOOT_DRIVER_TYPE_KEXT, 1);
    assert_eq!(K_BOOT_DRIVER_TYPE_MKEXT, 2);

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
    assert_eq!(K_EFI_MAX_MEMORY_TYPE, 14);
}

#[test]
fn efi_memory_classification_and_names() {
    assert_eq!(classify_efi_memory_type(K_EFI_CONVENTIONAL_MEMORY), PhysMemKind::Usable);
    assert_eq!(
        classify_efi_memory_type(K_EFI_LOADER_CODE),
        PhysMemKind::BootloaderReclaimable
    );
    assert_eq!(
        classify_efi_memory_type(K_EFI_ACPI_RECLAIM_MEMORY),
        PhysMemKind::AcpiReclaimable
    );
    assert_eq!(classify_efi_memory_type(K_EFI_ACPI_MEMORY_NVS), PhysMemKind::AcpiNvs);
    assert_eq!(classify_efi_memory_type(K_EFI_MEMORY_MAPPED_IO), PhysMemKind::Mmio);
    assert_eq!(classify_efi_memory_type(K_EFI_UNUSABLE_MEMORY), PhysMemKind::Reserved);

    assert_eq!(efi_memory_type_name(K_EFI_CONVENTIONAL_MEMORY), "kEfiConventionalMemory");
    assert_eq!(efi_memory_type_name(K_EFI_MAX_MEMORY_TYPE), "Unknown");
}
