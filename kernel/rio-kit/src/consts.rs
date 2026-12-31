#![forbid(unsafe_code)]

//! Constants, built-in Darwin IOKit class inheritance metadata, and default `IODeviceTree:/options`
//! (`efi-boot-device` & `efi-boot-device-data`) NVRAM seed definitions for `rio-kit`.

/// Stage M3 ABI & API contract fingerprint verified by `rxnu-rkext-loader`.
pub const RIO_KIT_ABI_FINGERPRINT: u64 = 0x5258_4E55_4D44_3000;

/// Initial monotonic `IORegistryEntryID` seed matching Darwin x86_64 conventions.
pub(crate) const INITIAL_REGISTRY_ENTRY_ID: u64 = 0x0000_0001_0000_0100;

/// Standard 4 KiB hardware page size used for default `SharedMemDescriptor` spans.
pub(crate) const PAGE_SIZE_BYTES: usize = 4096;

/// Unit-addressed initial `IODeviceTree` `/options` node name seeded on `IoRegistry::new()`
/// before `rxnu-bsd` attaches the full `IODTNVRAM` (`"options"`) driver service.
pub const SEEDED_DT_OPTIONS_NODE_NAME: &str = "options@0";
pub const DT_OPTIONS_CANONICAL_NAME: &str = "options";
pub const DT_OPTIONS_BUNDLE_ID: &str = "com.apple.driver.AppleEFINVRAM";

/// Apple Common NVRAM GUID (`gAppleNVRAMGuid`, `7C436110-AB2A-4BBB-A880-FE41995C9F82`).
pub const APPLE_NVRAM_COMMON_GUID: &str = "7C436110-AB2A-4BBB-A880-FE41995C9F82";

/// Special `IONVRAMController` / `IODTNVRAM::setProperties` control keys (`IOKitKeys.h`).
pub const IONVRAM_DELETE_PROPERTY_KEY: &str = "IONVRAM-DELETE-PROPERTY";
pub const IONVRAM_DELETEWRET_PROPERTY_KEY: &str = "IONVRAM-DELETEWRET-PROPERTY";
pub const IONVRAM_SYNCNOW_PROPERTY_KEY: &str = "IONVRAM-SYNCNOW-PROPERTY";
pub const IONVRAM_FORCESYNCNOW_PROPERTY_KEY: &str = "IONVRAM-FORCESYNCNOW-PROPERTY";
pub const NVRAM_KERNEL_ONLY_PREFIX: &str = "krn.";

/// Standard `IODeviceTree:/options` NVRAM variable names and platform seed defaults.
pub const NVRAM_AUTO_BOOT_KEY: &str = "auto-boot?";
pub const NVRAM_AUTO_BOOT_DEFAULT: &str = "true";
pub const NVRAM_BOOT_ARGS_KEY: &str = "boot-args";
pub const NVRAM_BOOT_ARGS_DEFAULT: &str = "dyld_flags=0x00000008";
pub const NVRAM_CSR_ACTIVE_CONFIG_KEY: &str = "csr-active-config";
pub const NVRAM_CSR_DEFAULT_BASESYSTEM_CONFIG: u32 = 0x0000_066F;
pub const NVRAM_ROS_SLEEP_ON_FAILURE_KEY: &str = "ROS_SLEEP_ON_FAILURE";
pub const NVRAM_ROS_SLEEP_ON_FAILURE_DEFAULT: &[u8] = b"1";
pub const NVRAM_SYSTEM_AUDIO_VOLUME_KEY: &str = "SystemAudioVolume";
pub const NVRAM_SYSTEM_AUDIO_VOLUME_DEFAULT: u8 = 0x30;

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
pub const NVRAM_STARTUP_MANAGER_POLICY_KEY: &str =
    "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8:StartupManagerPolicy";
pub const NVRAM_TRB_FPW_STATUS_KEY: &str = "F68DA75E-1B55-4E70-B41B-A7B7A5B758EA:BC9772C5";

pub const DEFAULT_APPLE_FIRMWARE_FEATURES: u32 = 0xFDDF_F576;
pub const DEFAULT_APPLE_FIRMWARE_FEATURES_MASK: u32 = 0xFFFF_FFF3;
pub const DEFAULT_APPLE_EXT_FIRMWARE_FEATURES: u64 = 0x0000_0000_FDDF_F576;
pub const DEFAULT_APPLE_EXT_FIRMWARE_FEATURES_MASK: u64 = 0x0000_0000_FFFF_FFF3;
pub const DEFAULT_APPLE_SECURE_BOOT_POLICY: u8 = 0x02;
pub const DEFAULT_STARTUP_MANAGER_POLICY: u8 = 0x00;

/// Wave 15 (`Phase LI`, `M252`) — `/usr/sbin/bless` & `Startup Disk.app` NVRAM boot-device keys.
pub const NVRAM_EFI_BOOT_DEVICE_KEY: &str = "efi-boot-device";
pub const NVRAM_EFI_BOOT_DEVICE_DATA_KEY: &str = "efi-boot-device-data";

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

/// Built-in Darwin IOKit class inheritance chains (ordered from immediate superclass to `OSObject`).
pub(crate) const BUILTIN_CLASS_SUPERCLASSES: &[(&str, &[&str])] = &[
    // Power Management & Platform Expert (`IOPMrootDomain` / `IORegisterForSystemPower`)
    ("IOPMrootDomain", &["IOService", "IORegistryEntry", "OSObject"]),
    (
        "RootDomainUserClient",
        &["IOUserClient", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOPMrootDomainUserClient",
        &["RootDomainUserClient", "IOUserClient", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleACPIPlatformExpert",
        &[
            "IOACPIPlatformExpert",
            "IOPlatformExpert",
            "IOPlatformExpertDevice",
            "IOService",
            "IORegistryEntry",
            "OSObject",
        ],
    ),
    (
        "IOACPIPlatformExpert",
        &["IOPlatformExpert", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOPlatformExpert", &["IOService", "IORegistryEntry", "OSObject"]),
    (
        "IOPlatformExpertDevice",
        &["IOPlatformExpert", "IOService", "IORegistryEntry", "OSObject"],
    ),
    // Graphics / Display / Framebuffer hierarchy (`IOGraphicsFamily` / `AppleIntelGraphics`)
    (
        "AppleIntelFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleIntelSKLFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleIntelKBLFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleIntelCFLFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleIntelICLFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleGOPFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleVirtIOFramebuffer",
        &["IOFramebuffer", "IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOFramebuffer",
        &["IOGraphicsDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOGraphicsDevice", &["IOService", "IORegistryEntry", "OSObject"]),
    ("AppleDisplay", &["IODisplay", "IOService", "IORegistryEntry", "OSObject"]),
    ("AppleBacklightDisplay", &["IODisplay", "IOService", "IORegistryEntry", "OSObject"]),
    ("IODisplay", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IODisplayConnect", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IODisplayWrangler", &["IOService", "IORegistryEntry", "OSObject"]),
    // GPU Accelerator hierarchy (`IOAcceleratorFamily2` / `Metal`)
    (
        "IntelAccelerator",
        &[
            "IOGraphicsAccelerator2",
            "IOAccelerator2",
            "IOAccelerator",
            "IOService",
            "IORegistryEntry",
            "OSObject",
        ],
    ),
    (
        "RXNUVirtIOAccelerator",
        &[
            "IOGraphicsAccelerator2",
            "IOAccelerator2",
            "IOAccelerator",
            "IOService",
            "IORegistryEntry",
            "OSObject",
        ],
    ),
    (
        "IOGraphicsAccelerator2",
        &["IOAccelerator2", "IOAccelerator", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOAccelerator2", &["IOAccelerator", "IOService", "IORegistryEntry", "OSObject"]),
    ("IOAccelerator", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOCoreSurfaceRoot", &["IOSurfaceRoot", "IOService", "IORegistryEntry", "OSObject"]),
    ("IOSurfaceRoot", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOResources", &["IOService", "IORegistryEntry", "OSObject"]),
    ("AppleKeyStore", &["IOService", "IORegistryEntry", "OSObject"]),
    (
        "AppleKeyStoreUserClient",
        &["IOUserClient", "IOService", "IORegistryEntry", "OSObject"],
    ),
    // HID hierarchy (`IOHIDFamily`)
    ("IOHIDSystem", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOHIDEventDriver", &["IOHIDEventService", "IOService", "IORegistryEntry", "OSObject"]),
    ("IOHIDEventService", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOHIDDevice", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOHIDInterface", &["IOService", "IORegistryEntry", "OSObject"]),
    // Storage hierarchy (`IOStorageFamily` & `apfs.kext`)
    (
        "AppleGUIDPartitionScheme",
        &["IOPartitionScheme", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOGUIDPartitionScheme",
        &["IOPartitionScheme", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOApplePartitionScheme",
        &["IOPartitionScheme", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOFDiskPartitionScheme",
        &["IOPartitionScheme", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOPartitionScheme",
        &["IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleAPFSMedia",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleAPFSVolume",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleAPFSSnapshot",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOCDMedia",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IODVDMedia",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOBDMedia",
        &["IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOMedia", &["IOStorage", "IOService", "IORegistryEntry", "OSObject"]),
    (
        "AppleAPFSContainerScheme",
        &["IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleAPFSContainer",
        &["IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "AppleVirtIOBlockStorage",
        &["IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOBlockStorageDriver",
        &["IOStorage", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IOAHCIBlockStorageDevice",
        &["IOBlockStorageDevice", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOBlockStorageDevice", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOStorage", &["IOService", "IORegistryEntry", "OSObject"]),
    // PCIe / NVRAM / Core IOKit base hierarchy
    ("IOPCIDevice", &["IOService", "IORegistryEntry", "OSObject"]),
    (
        "IODTNVRAM",
        &["IONVRAMController", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IONVRAMController", &["IOService", "IORegistryEntry", "OSObject"]),
    (
        "IONVRAMUserClient",
        &["IOUserClient", "IOService", "IORegistryEntry", "OSObject"],
    ),
    (
        "IODTNVRAMUserClient",
        &["IOUserClient", "IOService", "IORegistryEntry", "OSObject"],
    ),
    ("IOBusBridge", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOUserClient", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOService", &["IORegistryEntry", "OSObject"]),
    ("IORegistryEntry", &["OSObject"]),
    ("IORegistryIterator", &["IOIterator", "OSObject"]),
    ("IOIterator", &["OSObject"]),
    ("OSObject", &[]),
];
