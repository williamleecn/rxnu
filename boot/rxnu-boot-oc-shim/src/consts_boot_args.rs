#![forbid(unsafe_code)]
//! Authoritative Apple/OpenCore `pexpert/pexpert/i386/boot.h` (`xnu-12377.121.6`) constants
//! and pure `boot_args` v2.0/v2.1 helper predicates.

/// Exact byte size asserted by `extern char assert_boot_args_size_is_4096[sizeof(boot_args) == 4096]`.
pub const BOOT_ARGS_STRUCT_SIZE: usize = 4096;

/// `BOOT_LINE_LENGTH` / `BOOT_STRING_LEN` from `pexpert/i386/boot.h`.
pub const BOOT_LINE_LENGTH: usize = 1024;
pub const BOOT_STRING_LEN: usize = BOOT_LINE_LENGTH;

/// `kBootDriverType*` constants.
pub const K_BOOT_DRIVER_TYPE_INVALID: u32 = 0;
pub const K_BOOT_DRIVER_TYPE_KEXT: u32 = 1;
pub const K_BOOT_DRIVER_TYPE_MKEXT: u32 = 2;

/// `kEfi*` memory types from `pexpert/i386/boot.h`.
pub const K_EFI_RESERVED_MEMORY_TYPE: u32 = 0;
pub const K_EFI_LOADER_CODE: u32 = 1;
pub const K_EFI_LOADER_DATA: u32 = 2;
pub const K_EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const K_EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const K_EFI_RUNTIME_SERVICES_CODE: u32 = 5;
pub const K_EFI_RUNTIME_SERVICES_DATA: u32 = 6;
pub const K_EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub const K_EFI_UNUSABLE_MEMORY: u32 = 8;
pub const K_EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
pub const K_EFI_ACPI_MEMORY_NVS: u32 = 10;
pub const K_EFI_MEMORY_MAPPED_IO: u32 = 11;
pub const K_EFI_MEMORY_MAPPED_IO_PORT_SPACE: u32 = 12;
pub const K_EFI_PAL_CODE: u32 = 13;
pub const K_EFI_MAX_MEMORY_TYPE: u32 = 14;

/// `Boot_Video.v_display` mode constants.
pub const GRAPHICS_MODE: u32 = 1;
pub const FB_TEXT_MODE: u32 = 2;

/// `boot_args` revision/version constants (`kBootArgsVersion2` is re-exported by `lib.rs`).
pub const K_BOOT_ARGS_REVISION: u16 = 0;
pub const K_BOOT_ARGS_REVISION0: u16 = K_BOOT_ARGS_REVISION;
pub const K_BOOT_ARGS_REVISION1: u16 = 1;
pub const K_BOOT_ARGS_VERSION: u16 = 2;
pub const K_BOOT_ARGS_VERSION1: u16 = 1;
pub const K_BOOT_ARGS_REVISION2_0: u16 = 0;

/// `boot_args->efiMode` constants.
pub const K_BOOT_ARGS_EFI_MODE32: u8 = 32;
pub const K_BOOT_ARGS_EFI_MODE64: u8 = 64;

/// `boot_args->flags` bitmasks verbatim from `pexpert/i386/boot.h:139-148`.
pub const K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC: u16 = 1 << 0;
pub const K_BOOT_ARGS_FLAG_HI_DPI: u16 = 1 << 1;
pub const K_BOOT_ARGS_FLAG_BLACK: u16 = 1 << 2;
pub const K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG: u16 = 1 << 3;
pub const K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE: u16 = 1 << 4;
pub const K_BOOT_ARGS_FLAG_CSR_BOOT: u16 = 1 << 5;
pub const K_BOOT_ARGS_FLAG_BLACK_BG: u16 = 1 << 6;
pub const K_BOOT_ARGS_FLAG_LOGIN_UI: u16 = 1 << 7;
pub const K_BOOT_ARGS_FLAG_INSTALL_UI: u16 = 1 << 8;
pub const K_BOOT_ARGS_FLAG_RECOVERY_BOOT: u16 = 1 << 10;

/// Union of all defined `kBootArgsFlag*` bits in `xnu-12377.121.6/pexpert/pexpert/i386/boot.h`.
pub const K_BOOT_ARGS_KNOWN_FLAGS_MASK: u16 = K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC
    | K_BOOT_ARGS_FLAG_HI_DPI
    | K_BOOT_ARGS_FLAG_BLACK
    | K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG
    | K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE
    | K_BOOT_ARGS_FLAG_CSR_BOOT
    | K_BOOT_ARGS_FLAG_BLACK_BG
    | K_BOOT_ARGS_FLAG_LOGIN_UI
    | K_BOOT_ARGS_FLAG_INSTALL_UI
    | K_BOOT_ARGS_FLAG_RECOVERY_BOOT;

/// Returns `true` if `efi_mode` is either 32-bit or 64-bit EFI mode.
#[inline]
pub const fn boot_args_is_valid_efi_mode(efi_mode: u8) -> bool {
    efi_mode == K_BOOT_ARGS_EFI_MODE32 || efi_mode == K_BOOT_ARGS_EFI_MODE64
}

/// Returns `true` if `boot_args` represents a valid v2.0+ header with a valid EFI mode.
#[inline]
pub const fn boot_args_is_valid_v2(version: u16, efi_mode: u8) -> bool {
    version == super::K_BOOT_ARGS_VERSION2 && boot_args_is_valid_efi_mode(efi_mode)
}

/// Returns `true` if the `boot_args` header includes v2.1 fields (`KC_hdrs_vaddr`, ARV hashes).
#[inline]
pub const fn boot_args_has_kc_hdrs(version: u16, revision: u16) -> bool {
    version >= super::K_BOOT_ARGS_VERSION2 && revision >= K_BOOT_ARGS_REVISION1
}

/// Returns `true` if all bits in `mask` are set in `flags`.
#[inline]
pub const fn boot_args_has_flag(flags: u16, mask: u16) -> bool {
    (flags & mask) == mask
}

/// Returns `true` if `flags` contains only bits defined in `pexpert/i386/boot.h`.
#[inline]
pub const fn boot_args_flags_known_only(flags: u16) -> bool {
    (flags & !K_BOOT_ARGS_KNOWN_FLAGS_MASK) == 0
}

/// Returns the canonical XNU enum name for an EFI memory type from `pexpert/i386/boot.h`.
#[inline]
pub const fn efi_memory_type_name(efi_type: u32) -> &'static str {
    match efi_type {
        K_EFI_RESERVED_MEMORY_TYPE => "kEfiReservedMemoryType",
        K_EFI_LOADER_CODE => "kEfiLoaderCode",
        K_EFI_LOADER_DATA => "kEfiLoaderData",
        K_EFI_BOOT_SERVICES_CODE => "kEfiBootServicesCode",
        K_EFI_BOOT_SERVICES_DATA => "kEfiBootServicesData",
        K_EFI_RUNTIME_SERVICES_CODE => "kEfiRuntimeServicesCode",
        K_EFI_RUNTIME_SERVICES_DATA => "kEfiRuntimeServicesData",
        K_EFI_CONVENTIONAL_MEMORY => "kEfiConventionalMemory",
        K_EFI_UNUSABLE_MEMORY => "kEfiUnusableMemory",
        K_EFI_ACPI_RECLAIM_MEMORY => "kEfiACPIReclaimMemory",
        K_EFI_ACPI_MEMORY_NVS => "kEfiACPIMemoryNVS",
        K_EFI_MEMORY_MAPPED_IO => "kEfiMemoryMappedIO",
        K_EFI_MEMORY_MAPPED_IO_PORT_SPACE => "kEfiMemoryMappedIOPortSpace",
        K_EFI_PAL_CODE => "kEfiPalCode",
        _ => "Unknown",
    }
}
