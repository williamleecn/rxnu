#![forbid(unsafe_code)]

//! Stage M61 (`v11.1.0`) & Wave 13 (`Phase XLIX`, `M242`) — Apple `IODTNVRAM` (`IODeviceTree:/options`),
//! Apple EFI Firmware/SecureBoot/TRB Variable Namespaces, & `RXNV` Binary Persistence Constants
//! (`xnu/iokit/Kernel/IONVRAM.cpp`, `xnu/iokit/IOKit/IOKitKeys.h`).

pub const RXNV_MAGIC: [u8; 4] = *b"RXNV";
pub const RXNV_VERSION: u32 = 1;
pub const RXNV_HEADER_SIZE: usize = 20;

/// Persistent cold-disk NVRAM slot on `VirtIO-Blk` (`disk2`, LBA `32704..32719` = `8 KiB`,
/// located in the unallocated gap after `disk2s1` `64..=32703` and before secondary GPT `32735..=32767`).
pub const RXNV_DISK_LBA: u64 = 32_704;
pub const RXNV_DISK_SECTORS: usize = 16;
pub const RXNV_DISK_BYTES: usize = RXNV_DISK_SECTORS * 512;

pub const RXNV_TYPE_DATA: u8 = 0;
pub const RXNV_TYPE_STRING: u8 = 1;
pub const RXNV_TYPE_BOOL: u8 = 2;
pub const RXNV_TYPE_NUM64: u8 = 3;

/// Apple Common NVRAM GUID (`gAppleNVRAMGuid`, `7C436110-AB2A-4BBB-A880-FE41995C9F82`).
/// Variables under this GUID are stored and serialized unprefixed in `IODeviceTree:/options`.
pub const APPLE_NVRAM_COMMON_GUID: &str = "7C436110-AB2A-4BBB-A880-FE41995C9F82";
pub const APPLE_NVRAM_SYSTEM_GUID: &str = "40A0DDD2-77F8-4392-B4A3-1E7304206516";
pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";

/// Apple Firmware / Secure Boot / Startup Manager / TRB Firmware Password EFI Variable GUIDs.
pub const APPLE_FIRMWARE_VARIABLE_GUID: &str = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14";
pub const APPLE_SECURE_BOOT_VARIABLE_GUID: &str = "94B73556-2197-4702-82A8-3E1337DAFBFB";
pub const APPLE_STARTUP_MANAGER_VARIABLE_GUID: &str = "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8";
pub const APPLE_TRB_FPW_VARIABLE_GUID: &str = "F68DA75E-1B55-4E70-B41B-A7B7A5B758EA";

/// Canonical `<GUID>:<Name>` `IODeviceTree:/options` keys queried by `Startup Security Utility.app`.
pub const NVRAM_FIRMWARE_FEATURES_KEY: &str =
    "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:FirmwareFeatures";
pub const NVRAM_FIRMWARE_FEATURES_MASK_KEY: &str =
    "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:FirmwareFeaturesMask";
pub const NVRAM_EXT_FIRMWARE_FEATURES_KEY: &str =
    "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ExtendedFirmwareFeatures";
pub const NVRAM_EXT_FIRMWARE_FEATURES_MASK_KEY: &str =
    "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ExtendedFirmwareFeaturesMask";
pub const NVRAM_APPLE_SECURE_BOOT_POLICY_KEY: &str =
    "94B73556-2197-4702-82A8-3E1337DAFBFB:AppleSecureBootPolicy";
pub const NVRAM_SECURE_VAR_RECOVERY_TEST_KEY: &str =
    "94B73556-2197-4702-82A8-3E1337DAFBFB:AppleSecureVariableWriteInRecoveryTest";
pub const NVRAM_STARTUP_MANAGER_POLICY_KEY: &str =
    "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8:StartupManagerPolicy";
pub const NVRAM_TRB_FPW_STATUS_KEY: &str = "F68DA75E-1B55-4E70-B41B-A7B7A5B758EA:BC9772C5";

/// Default Apple Intel FirmwareFeatures (`0xFDDF_F576`: includes bit 16 `0x0001_0000` Firmware Password
/// support, bits 18..20, and bit 22 `0x0040_0000` for `_secureBootType == 2` Intel Firmware Password UI).
pub const DEFAULT_APPLE_FIRMWARE_FEATURES: u32 = 0xFDDF_F576;
pub const DEFAULT_APPLE_FIRMWARE_FEATURES_MASK: u32 = 0xFFFF_FFF3;
pub const DEFAULT_APPLE_EXT_FIRMWARE_FEATURES: u64 = 0x0000_0000_FDDF_F576;
pub const DEFAULT_APPLE_EXT_FIRMWARE_FEATURES_MASK: u64 = 0x0000_0000_FFFF_FFF3;
pub const DEFAULT_APPLE_SECURE_BOOT_POLICY: u8 = 0x02;
pub const DEFAULT_STARTUP_MANAGER_POLICY: u8 = 0x00;

/// Special `IODTNVRAM::setProperties` control keys (`xnu/iokit/IOKit/IOKitKeys.h`).
pub const IONVRAM_DELETE_PROPERTY_KEY: &str = "IONVRAM-DELETE-PROPERTY";
pub const IONVRAM_DELETEWRET_PROPERTY_KEY: &str = "IONVRAM-DELETEWRET-PROPERTY";
pub const IONVRAM_SYNCNOW_PROPERTY_KEY: &str = "IONVRAM-SYNCNOW-PROPERTY";
pub const IONVRAM_FORCESYNCNOW_PROPERTY_KEY: &str = "IONVRAM-FORCESYNCNOW-PROPERTY";

/// Kernel-only variable prefix (`xnu/iokit/Kernel/IONVRAM.cpp`: `"krn."` rejects user writes/deletes).
pub const NVRAM_KERNEL_ONLY_PREFIX: &str = "krn.";

pub const NVRAM_MAX_VARIABLES: usize = 128;
pub const NVRAM_MAX_KEY_LEN: usize = 255;
pub const NVRAM_MAX_VALUE_LEN: usize = 2048;
/// XNU `BOOT_LINE_LENGTH` (`1024` including NUL terminator => max `1023` payload bytes).
pub const NVRAM_BOOT_ARGS_MAX_LEN: usize = 1023;
