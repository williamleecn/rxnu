#![forbid(unsafe_code)]

//! Stage M61 (`v11.1.0`), Wave 13 (`Phase XLIX`, `M242`), Wave 15 (`Phase LI`, `M252`) &
//! Phase LVII (`M282b`, `v56.0.0` GA) — Apple `IODTNVRAM` (`IODeviceTree:/options`),
//! `efi-boot-device` / `efi-boot-device-data` & UEFI `BootOrder` / `Boot0080` (`EFI_LOAD_OPTION`)
//! Seeds for `/usr/sbin/bless` & `Startup Disk.app`, Apple EFI Firmware/SecureBoot/TRB Variable
//! Namespaces, & `RXNV` Binary Persistence Constants (`xnu/iokit/Kernel/IONVRAM.cpp`).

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

/// Wave 15 (`Phase LI`, `M252`) & Phase LVII (`M282b`) — `/usr/sbin/bless` & `Startup Disk.app` NVRAM keys.
pub const NVRAM_EFI_BOOT_DEVICE_KEY: &str = "efi-boot-device";
pub const NVRAM_EFI_BOOT_DEVICE_DATA_KEY: &str = "efi-boot-device-data";
pub const NVRAM_EFI_BOOT_ORDER_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder";
pub const NVRAM_EFI_BOOT0080_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080";

/// Default 2-byte UEFI `BootOrder` array selecting `Boot0080` (`0x0080u16` little-endian).
pub const DEFAULT_EFI_BOOT_ORDER: [u8; 2] = [0x80, 0x00];

/// RXNU primary `disk0s2` (`macOS Base System@2`) BSD name & GPT partition UUID (`disk_dev.rs`).
pub const RXNU_BOOT_DISK0S2_BSD_NAME: &str = "disk0s2";
pub const RXNU_BOOT_DISK0S2_GPT_UUID: &str = "52584E55-D150-4000-8000-000000000002";

/// Mixed-endian UEFI `EFI_GUID` bytes for `52584E55-D150-4000-8000-000000000002`.
pub const RXNU_BOOT_DISK0S2_GPT_GUID_MIXED_ENDIAN: [u8; 16] = [
    0x55, 0x4e, 0x58, 0x52, 0x50, 0xd1, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Default Apple `IOCFSerialize` `IOMatch` XML array for `efi-boot-device` targeting `disk0s2`.
pub const DEFAULT_EFI_BOOT_DEVICE_XML: &str = "<array><dict><key>IOMatch</key><dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key><dict><key>UUID</key><string>52584E55-D150-4000-8000-000000000002</string></dict></dict><key>BLLastBSDName</key><string>disk0s2</string></dict></array>";

/// Default 46-byte UEFI HardDrive Media Device Path (`0x04, 0x01, 0x2a, 0x00, ...`) + End-Entire
/// (`0x7f, 0xff, 0x04, 0x00`) for `efi-boot-device-data` targeting GPT partition 2 (`disk0s2`,
/// start LBA `64`, size `4,194,304` sectors, GUID `52584E55-D150-4000-8000-000000000002` mixed-endian).
pub const DEFAULT_EFI_BOOT_DEVICE_DATA: [u8; 46] = [
    0x04, 0x01, 0x2a, 0x00, // Type = Media (0x04), SubType = HardDrive (0x01), Length = 42 (0x002a LE)
    0x02, 0x00, 0x00, 0x00, // PartitionNumber = 2 (u32 LE)
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // PartitionStart = LBA 64 (u64 LE)
    0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // PartitionSize = 0x0040_0000 LBAs (u64 LE)
    0x55, 0x4e, 0x58, 0x52, 0x50, 0xd1, 0x00, 0x40, // Signature GUID Data1..Data3 (mixed-endian)
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // Signature GUID Data4 (big-endian)
    0x02, 0x02, // MBRType = 0x02 (GPT), SignatureType = 0x02 (GUID)
    0x7f, 0xff, 0x04, 0x00, // End-Entire Device Path (Type 0x7f, SubType 0xff, Length 4)
];

/// Default 70-byte UEFI `EFI_LOAD_OPTION` for `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080`:
/// - `Attributes = 0x0000_0001u32` LE (`LOAD_OPTION_ACTIVE`, `4` B)
/// - `FilePathListLength = 0x002eu16` LE (`46` B, `2` B)
/// - `Description = "Mac OS X\0"` UTF-16LE (`18` B)
/// - `FilePathList = DEFAULT_EFI_BOOT_DEVICE_DATA` (`46` B)
pub const DEFAULT_EFI_BOOT0080_LOAD_OPTION: [u8; 70] = [
    0x01, 0x00, 0x00, 0x00, // Attributes = LOAD_OPTION_ACTIVE (0x00000001 LE)
    0x2e, 0x00, // FilePathListLength = 46 (0x002e LE)
    b'M', 0x00, b'a', 0x00, b'c', 0x00, b' ', 0x00, b'O', 0x00, b'S', 0x00, b' ', 0x00, b'X',
    0x00, 0x00, 0x00, // UTF-16LE "Mac OS X\0" (18 B)
    0x04, 0x01, 0x2a, 0x00, // Media HardDrive Device Path (Length = 42)
    0x02, 0x00, 0x00, 0x00, // PartitionNumber = 2
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // PartitionStart = LBA 64
    0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // PartitionSize = 0x0040_0000 LBAs
    0x55, 0x4e, 0x58, 0x52, 0x50, 0xd1, 0x00, 0x40, // Signature GUID Data1..Data3
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // Signature GUID Data4
    0x02, 0x02, // MBRType = GPT (2), SignatureType = GUID (2)
    0x7f, 0xff, 0x04, 0x00, // End-Entire Device Path
];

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
