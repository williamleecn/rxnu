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

// ============================================================================
// Wave 21 Track 3 (Phase 121): Darwin 25 `iokit/IOKit/IOKitKeys.h`
// ============================================================================

/// Registry plane names (`IOKitKeys.h`).
pub const K_IO_SERVICE_PLANE: &str = "IOService";
pub const K_IO_POWER_PLANE: &str = "IOPower";
pub const K_IO_DEVICE_TREE_PLANE: &str = "IODeviceTree";
pub const K_IO_AUDIO_PLANE: &str = "IOAudio";
pub const K_IO_FIRE_WIRE_PLANE: &str = "IOFireWire";
pub const K_IO_USB_PLANE: &str = "IOUSB";

/// Registry root, catalogue, and matching property keys (`IOKitKeys.h`).
pub const K_IO_KIT_BUILD_VERSION_KEY: &str = "IOKitBuildVersion";
pub const K_IO_KIT_DIAGNOSTICS_KEY: &str = "IOKitDiagnostics";
pub const K_IO_REGISTRY_PLANES_KEY: &str = "IORegistryPlanes";
pub const K_IO_CATALOGUE_KEY: &str = "IOCatalogue";
pub const K_IO_SERVICE_CLASS: &str = "IOService";
pub const K_IO_RESOURCES_CLASS: &str = "IOResources";
pub const K_IO_CLASS_KEY: &str = "IOClass";
pub const K_IO_PROBE_SCORE_KEY: &str = "IOProbeScore";
pub const K_IO_KIT_DEBUG_KEY: &str = "IOKitDebug";
pub const K_IO_PROVIDER_CLASS_KEY: &str = "IOProviderClass";
pub const K_IO_NAME_MATCH_KEY: &str = "IONameMatch";
pub const K_IO_PROPERTY_MATCH_KEY: &str = "IOPropertyMatch";
pub const K_IO_PROPERTY_EXISTS_MATCH_KEY: &str = "IOPropertyExistsMatch";
pub const K_IO_PATH_MATCH_KEY: &str = "IOPathMatch";
pub const K_IO_LOCATION_MATCH_KEY: &str = "IOLocationMatch";
pub const K_IO_PARENT_MATCH_KEY: &str = "IOParentMatch";
pub const K_IO_RESOURCE_MATCH_KEY: &str = "IOResourceMatch";
pub const K_IO_RESOURCE_MATCHED_KEY: &str = "IOResourceMatched";
pub const K_IO_MATCHED_SERVICE_COUNT_KEY: &str = "IOMatchedServiceCountMatch";
pub const K_IO_NAME_MATCHED_KEY: &str = "IONameMatched";
pub const K_IO_MATCH_CATEGORY_KEY: &str = "IOMatchCategory";
pub const K_IO_DEFAULT_MATCH_CATEGORY_KEY: &str = "IODefaultMatchCategory";
pub const K_IO_USER_CLIENT_CLASS_KEY: &str = "IOUserClientClass";
pub const K_IO_MAPPER_ID_KEY: &str = "IOMapperID";
pub const K_IO_USER_CLIENT_CROSS_ENDIAN_KEY: &str = "IOUserClientCrossEndian";
pub const K_IO_USER_CLIENT_CROSS_ENDIAN_COMPATIBLE_KEY: &str = "IOUserClientCrossEndianCompatible";
pub const K_IO_USER_CLIENT_SHARED_INSTANCE_KEY: &str = "IOUserClientSharedInstance";
pub const K_IO_BUNDLE_IDENTIFIER_KEY: &str = "CFBundleIdentifier";
pub const K_IO_BUNDLE_RESOURCE_FILE_KEY: &str = "IOBundleResourceFile";
pub const K_IO_ICON_KEY: &str = "IOIcon";
pub const K_IO_BUS_BADGE_KEY: &str = "IOBusBadge";
pub const K_IO_DEVICE_ICON_KEY: &str = "IODeviceIcon";
pub const K_IO_PLATFORM_UUID_KEY: &str = "IOPlatformUUID";
pub const K_IO_PLATFORM_SERIAL_NUMBER_KEY: &str = "IOPlatformSerialNumber";
pub const K_IO_REGISTRY_ENTRY_ID_KEY: &str = "IORegistryEntryID";
pub const K_IO_REGISTRY_ENTRY_PROPERTY_KEYS_KEY: &str = "IORegistryEntryPropertyKeys";
pub const K_IO_REGISTRY_ENTRY_ALLOWABLE_SET_PROPERTIES_KEY: &str =
    "IORegistryEntryAllowableSetProperties";
pub const K_IO_REGISTRY_ENTRY_DEFAULT_LOCKING_SET_PROPERTIES_KEY: &str =
    "IORegistryEntryDefaultLockingSetProperties";

/// `IOService` matching notification types (`IOKitKeys.h`).
pub const K_IO_PUBLISH_NOTIFICATION: &str = "IOServicePublish";
pub const K_IO_FIRST_PUBLISH_NOTIFICATION: &str = "IOServiceFirstPublish";
pub const K_IO_MATCHED_NOTIFICATION: &str = "IOServiceMatched";
pub const K_IO_FIRST_MATCH_NOTIFICATION: &str = "IOServiceFirstMatch";
pub const K_IO_TERMINATED_NOTIFICATION: &str = "IOServiceTerminate";
pub const K_IO_WILL_TERMINATE_NOTIFICATION: &str = "IOServiceWillTerminate";

/// `IOService` interest notification types (`IOKitKeys.h`).
pub const K_IO_GENERAL_INTEREST: &str = "IOGeneralInterest";
pub const K_IO_BUSY_INTEREST: &str = "IOBusyInterest";
pub const K_IO_APP_POWER_STATE_INTEREST: &str = "IOAppPowerStateInterest";
pub const K_IO_PRIORITY_POWER_STATE_INTEREST: &str = "IOPriorityPowerStateInterest";

// ============================================================================
// `IORegistryEntry.h` & `IOMapTypes.h` (included by `IOTypes.h`)
// ============================================================================

/// Registry iteration options (`IORegistryEntry.h`).
pub const K_IO_REGISTRY_ITERATE_RECURSIVELY: u32 = 0x0000_0001;
pub const K_IO_REGISTRY_ITERATE_PARENTS: u32 = 0x0000_0002;

/// `IOMemory` mapping options (`IOMapTypes.h` via `IOTypes.h`, `xnu-12377.121.6`).
pub const K_IO_MAP_ANYWHERE: u32 = 0x0000_0001;
/// Cache mode mask (`xnu-12377.121.6` widened this to `0x0f00` for posted/realtime modes).
pub const K_IO_MAP_CACHE_MASK: u32 = 0x0000_0f00;
pub const K_IO_MAP_CACHE_SHIFT: u32 = 8;
pub const K_IO_MAP_DEFAULT_CACHE: u32 = 0x0000_0000;
pub const K_IO_MAP_INHIBIT_CACHE: u32 = 0x0000_0100;
pub const K_IO_MAP_WRITE_THRU_CACHE: u32 = 0x0000_0200;
pub const K_IO_MAP_COPYBACK_CACHE: u32 = 0x0000_0300;
pub const K_IO_MAP_WRITE_COMBINE_CACHE: u32 = 0x0000_0400;
pub const K_IO_MAP_COPYBACK_INNER_CACHE: u32 = 0x0000_0500;
pub const K_IO_MAP_POSTED_WRITE: u32 = 0x0000_0600;
pub const K_IO_MAP_REAL_TIME_CACHE: u32 = 0x0000_0700;
pub const K_IO_MAP_POSTED_REORDERED: u32 = 0x0000_0800;
pub const K_IO_MAP_POSTED_COMBINED_REORDERED: u32 = 0x0000_0900;
pub const K_IO_MAP_USER_OPTIONS_MASK: u32 = 0x0000_0fff;
pub const K_IO_MAP_READ_ONLY: u32 = 0x0000_1000;
pub const K_IO_MAP_STATIC: u32 = 0x0100_0000;
pub const K_IO_MAP_REFERENCE: u32 = 0x0200_0000;
pub const K_IO_MAP_UNIQUE: u32 = 0x0400_0000;
pub const K_IO_MAP_64_BIT: u32 = 0x0800_0000;
pub const K_IO_MAP_PREFAULT: u32 = 0x1000_0000;
pub const K_IO_MAP_OVERWRITE: u32 = 0x2000_0000;
pub const K_IO_MAP_GUARDED_MASK: u32 = 0xC000_0000;
pub const K_IO_MAP_GUARDED_SMALL: u32 = 0x4000_0000;
pub const K_IO_MAP_GUARDED_LARGE: u32 = 0x8000_0000;

// ============================================================================
// `iokit/IOKit/IOMessage.h` (`sys_iokit | sub_iokit_common | message`)
// ============================================================================

/// `err_system(0x38)` (`IOReturn.h`).
pub const SYS_IOKIT: u32 = 0x38 << 26;
/// `err_sub(0)` (`IOReturn.h`).
pub const SUB_IOKIT_COMMON: u32 = 0;

/// Constructs a common IOKit message code matching XNU's `iokit_common_msg(message)`.
#[inline]
pub const fn iokit_common_msg(msg: u32) -> u32 {
    SYS_IOKIT | SUB_IOKIT_COMMON | (msg & 0x3fff)
}

pub const K_IO_MESSAGE_SERVICE_IS_TERMINATED: u32 = iokit_common_msg(0x010);
pub const K_IO_MESSAGE_SERVICE_IS_SUSPENDED: u32 = iokit_common_msg(0x020);
pub const K_IO_MESSAGE_SERVICE_IS_RESUMED: u32 = iokit_common_msg(0x030);
pub const K_IO_MESSAGE_SERVICE_IS_REQUESTING_CLOSE: u32 = iokit_common_msg(0x100);
pub const K_IO_MESSAGE_SERVICE_IS_ATTEMPTING_OPEN: u32 = iokit_common_msg(0x101);
pub const K_IO_MESSAGE_SERVICE_WAS_CLOSED: u32 = iokit_common_msg(0x110);
pub const K_IO_MESSAGE_SERVICE_BUSY_STATE_CHANGE: u32 = iokit_common_msg(0x120);
pub const K_IO_MESSAGE_CONSOLE_SECURITY_CHANGE: u32 = iokit_common_msg(0x128);
pub const K_IO_MESSAGE_SERVICE_PROPERTY_CHANGE: u32 = iokit_common_msg(0x130);
pub const K_IO_MESSAGE_CAN_DEVICE_POWER_OFF: u32 = iokit_common_msg(0x200);
pub const K_IO_MESSAGE_DEVICE_WILL_POWER_OFF: u32 = iokit_common_msg(0x210);
pub const K_IO_MESSAGE_DEVICE_WILL_POWER_ON: u32 = iokit_common_msg(0x215);
pub const K_IO_MESSAGE_DEVICE_WILL_NOT_POWER_OFF: u32 = iokit_common_msg(0x220);
pub const K_IO_MESSAGE_DEVICE_HAS_POWERED_OFF: u32 = iokit_common_msg(0x225);
pub const K_IO_MESSAGE_DEVICE_HAS_POWERED_ON: u32 = iokit_common_msg(0x230);
pub const K_IO_MESSAGE_CAN_SYSTEM_POWER_OFF: u32 = iokit_common_msg(0x240);
pub const K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF: u32 = iokit_common_msg(0x250);
pub const K_IO_MESSAGE_SYSTEM_PAGING_OFF: u32 = iokit_common_msg(0x255);
pub const K_IO_MESSAGE_SYSTEM_WILL_NOT_POWER_OFF: u32 = iokit_common_msg(0x260);
pub const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = iokit_common_msg(0x270);
pub const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = iokit_common_msg(0x280);
pub const K_IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP: u32 = iokit_common_msg(0x290);
pub const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = iokit_common_msg(0x300);
pub const K_IO_MESSAGE_SYSTEM_WILL_RESTART: u32 = iokit_common_msg(0x310);
pub const K_IO_MESSAGE_SYSTEM_WILL_POWER_ON: u32 = iokit_common_msg(0x320);
pub const K_IO_MESSAGE_COPY_CLIENT_ID: u32 = iokit_common_msg(0x330);
pub const K_IO_MESSAGE_SYSTEM_CAPABILITY_CHANGE: u32 = iokit_common_msg(0x340);
pub const K_IO_MESSAGE_DEVICE_SIGNALED_WAKEUP: u32 = iokit_common_msg(0x350);
pub const K_IO_MESSAGE_TASK_APP_SUSPENDED_CHANGE: u32 = iokit_common_msg(0x800);

/// Returns the canonical Darwin `kIOMessage*` symbol name for `msg`.
pub const fn iomessage_name(msg: u32) -> &'static str {
    match msg {
        K_IO_MESSAGE_SERVICE_IS_TERMINATED => "kIOMessageServiceIsTerminated",
        K_IO_MESSAGE_SERVICE_IS_SUSPENDED => "kIOMessageServiceIsSuspended",
        K_IO_MESSAGE_SERVICE_IS_RESUMED => "kIOMessageServiceIsResumed",
        K_IO_MESSAGE_SERVICE_IS_REQUESTING_CLOSE => "kIOMessageServiceIsRequestingClose",
        K_IO_MESSAGE_SERVICE_IS_ATTEMPTING_OPEN => "kIOMessageServiceIsAttemptingOpen",
        K_IO_MESSAGE_SERVICE_WAS_CLOSED => "kIOMessageServiceWasClosed",
        K_IO_MESSAGE_SERVICE_BUSY_STATE_CHANGE => "kIOMessageServiceBusyStateChange",
        K_IO_MESSAGE_CONSOLE_SECURITY_CHANGE => "kIOMessageConsoleSecurityChange",
        K_IO_MESSAGE_SERVICE_PROPERTY_CHANGE => "kIOMessageServicePropertyChange",
        K_IO_MESSAGE_CAN_DEVICE_POWER_OFF => "kIOMessageCanDevicePowerOff",
        K_IO_MESSAGE_DEVICE_WILL_POWER_OFF => "kIOMessageDeviceWillPowerOff",
        K_IO_MESSAGE_DEVICE_WILL_POWER_ON => "kIOMessageDeviceWillPowerOn",
        K_IO_MESSAGE_DEVICE_WILL_NOT_POWER_OFF => "kIOMessageDeviceWillNotPowerOff",
        K_IO_MESSAGE_DEVICE_HAS_POWERED_OFF => "kIOMessageDeviceHasPoweredOff",
        K_IO_MESSAGE_DEVICE_HAS_POWERED_ON => "kIOMessageDeviceHasPoweredOn",
        K_IO_MESSAGE_CAN_SYSTEM_POWER_OFF => "kIOMessageCanSystemPowerOff",
        K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF => "kIOMessageSystemWillPowerOff",
        K_IO_MESSAGE_SYSTEM_PAGING_OFF => "kIOMessageSystemPagingOff",
        K_IO_MESSAGE_SYSTEM_WILL_NOT_POWER_OFF => "kIOMessageSystemWillNotPowerOff",
        K_IO_MESSAGE_CAN_SYSTEM_SLEEP => "kIOMessageCanSystemSleep",
        K_IO_MESSAGE_SYSTEM_WILL_SLEEP => "kIOMessageSystemWillSleep",
        K_IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP => "kIOMessageSystemWillNotSleep",
        K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => "kIOMessageSystemHasPoweredOn",
        K_IO_MESSAGE_SYSTEM_WILL_RESTART => "kIOMessageSystemWillRestart",
        K_IO_MESSAGE_SYSTEM_WILL_POWER_ON => "kIOMessageSystemWillPowerOn",
        K_IO_MESSAGE_COPY_CLIENT_ID => "kIOMessageCopyClientID",
        K_IO_MESSAGE_SYSTEM_CAPABILITY_CHANGE => "kIOMessageSystemCapabilityChange",
        K_IO_MESSAGE_DEVICE_SIGNALED_WAKEUP => "kIOMessageDeviceSignaledWakeup",
        K_IO_MESSAGE_TASK_APP_SUSPENDED_CHANGE => "kIOMessageTaskAppSuspendedChange",
        _ => "kIOMessageUnknown",
    }
}

// ============================================================================
// `iokit/IOKit/pwr_mgt/IOPM.h` Power State Capabilities & Driver Assertions
// ============================================================================

/// Maximum power states per `IOPMPowerState` array (`IOPM.h`).
pub const K_IOPM_MAX_POWER_STATES: u32 = 10;

/// Core `IOPMPowerFlags` capability bits (`xnu-12377.121.6/iokit/IOKit/pwr_mgt/IOPM.h`).
pub const K_IOPM_SLEEP: u32 = 0x0000_0001;
pub const K_IOPM_POWER_ON: u32 = 0x0000_0002;
pub const K_IOPM_SLEEP_CAPABILITY: u32 = 0x0000_0004;
pub const K_IOPM_PREVENT_IDLE_SLEEP: u32 = 0x0000_0040;
pub const K_IOPM_RESTART_CAPABILITY: u32 = 0x0000_0080;
pub const K_IOPM_RESTART: u32 = 0x0000_0080;
pub const K_IOPM_INITIAL_DEVICE_STATE: u32 = 0x0000_0100;
pub const K_IOPM_ROOT_DOMAIN_STATE: u32 = 0x0000_0200;
pub const K_IOPM_DEVICE_USABLE: u32 = 0x0000_8000;
pub const K_IOPM_LOW_POWER: u32 = 0x0001_0000;
pub const K_IOPM_AOT_POWER: u32 = 0x0002_0000;
pub const K_IOPM_AOT_CAPABILITY: u32 = K_IOPM_AOT_POWER;

/// Driver PM assertion bitfield values (`IOPM.h`).
pub const K_IOPM_DRIVER_ASSERTION_CPU_BIT: u32 = 0x01;
pub const K_IOPM_DRIVER_ASSERTION_PREVENT_SYSTEM_IDLE_SLEEP_BIT: u32 = 0x02;
pub const K_IOPM_DRIVER_ASSERTION_USB_EXTERNAL_DEVICE_BIT: u32 = 0x04;
pub const K_IOPM_DRIVER_ASSERTION_BLUETOOTH_HID_DEVICE_PAIRED_BIT: u32 = 0x08;
pub const K_IOPM_DRIVER_ASSERTION_EXTERNAL_MEDIA_MOUNTED_BIT: u32 = 0x10;
pub const K_IOPM_DRIVER_ASSERTION_RESERVED_BIT5: u32 = 0x20;
pub const K_IOPM_DRIVER_ASSERTION_PREVENT_DISPLAY_SLEEP_BIT: u32 = 0x40;
pub const K_IOPM_DRIVER_ASSERTION_RESERVED_BIT7: u32 = 0x80;
pub const K_IOPM_DRIVER_ASSERTION_MAGIC_PACKET_WAKE_ENABLED_BIT: u32 = 0x100;
pub const K_IOPM_DRIVER_ASSERTION_NETWORK_KEEP_ALIVE_ACTIVE_BIT: u32 = 0x200;
pub const K_IOPM_DRIVER_ASSERTION_FORCE_WAKEUP_BIT: u32 = 0x400;
pub const K_IOPM_DRIVER_ASSERTION_FORCE_FULL_WAKEUP_BIT: u32 = 0x800;

/// `IOPMSystemCapabilityChangeFlags` and system capability bits (`IOPM.h`).
pub const K_IOPM_SYSTEM_CAPABILITY_WILL_CHANGE: u32 = 0x01;
pub const K_IOPM_SYSTEM_CAPABILITY_DID_CHANGE: u32 = 0x02;
pub const K_IOPM_SYSTEM_CAPABILITY_CPU: u32 = 0x01;
pub const K_IOPM_SYSTEM_CAPABILITY_GRAPHICS: u32 = 0x02;
pub const K_IOPM_SYSTEM_CAPABILITY_AUDIO: u32 = 0x04;
pub const K_IOPM_SYSTEM_CAPABILITY_NETWORK: u32 = 0x08;
pub const K_IOPM_SYSTEM_CAPABILITY_AOT: u32 = 0x10;

// ============================================================================
// Wave 23 Track 3 (Phase 135): Darwin 25 `iokit/IOKit/` Memory, DMA,
// DataQueue, UserClient, Report, BSD & NVRAM Constants (`xnu-12377.121.6`)
// ============================================================================

/// Scale factors (`IOTypes.h:236-240`; `K_IO_NULL_SCALE` sentinel = 0).
pub const K_IO_NULL_SCALE: u32 = 0;
pub const K_IO_NANOSECOND_SCALE: u32 = 1;
pub const K_IO_MICROSECOND_SCALE: u32 = 1_000;
pub const K_IO_MILLISECOND_SCALE: u32 = 1_000 * 1_000;
pub const K_IO_SECOND_SCALE: u32 = 1_000 * 1_000 * 1_000;
pub const K_IO_TICK_SCALE: u32 = K_IO_SECOND_SCALE / 100;

/// Transfer directions (`IOMemoryDescriptor.h:61-65`) and preparation flags (`:68-82`).
pub const K_IO_DIRECTION_NONE: u32 = 0x0;
pub const K_IO_DIRECTION_IN: u32 = 0x1;
pub const K_IO_DIRECTION_OUT: u32 = 0x2;
pub const K_IO_DIRECTION_OUT_IN: u32 = K_IO_DIRECTION_OUT | K_IO_DIRECTION_IN;
pub const K_IO_DIRECTION_IN_OUT: u32 = K_IO_DIRECTION_IN | K_IO_DIRECTION_OUT;
pub const K_IO_DIRECTION_PREPARE_TO_PHYS32: u32 = 0x0000_0004;
pub const K_IO_DIRECTION_PREPARE_NO_FAULT: u32 = 0x0000_0008;
pub const K_IO_DIRECTION_PREPARE_RESERVED1: u32 = 0x0000_0010;
pub const K_IO_DIRECTION_PREPARE_NON_COHERENT: u32 = 0x0000_0020;
pub const K_IO_DIRECTION_COMPLETE_WITH_ERROR: u32 = 0x0000_0040;
pub const K_IO_DIRECTION_COMPLETE_WITH_DATA_VALID: u32 = 0x0000_0080;
pub const K_IO_DIRECTION_PREPARE_AVOID_THROTTLING: u32 = 0x0000_0100;

/// `IOMemoryDescriptor` / `IOBufferMemoryDescriptor` option bits (`xnu-12377.121.6`).
pub const K_IO_MEMORY_PAGEABLE: u32 = 0x0000_0020;
pub const K_IO_MEMORY_PURGEABLE: u32 = 0x0000_0040;
pub const K_IO_MEMORY_MAPPER_NONE: u32 = 0x0000_0800;
pub const K_IO_MEMORY_HOST_ONLY: u32 = 0x0000_1000;
pub const K_IO_MEMORY_KERNEL_USER_SHARED: u32 = 0x0001_0000;
pub const K_IO_MEMORY_MAP_COPY_ON_WRITE: u32 = 0x0002_0000;
pub const K_IO_MEMORY_THREAD_SAFE: u32 = 0x0010_0000;
pub const K_IO_MEMORY_CLEAR_ENCRYPT: u32 = 0x0020_0000;

/// `IODMACommand` mapping options (`IODMACommand.h:38-47`).
/// Note: `kIODMAMapOptionReadOnly`/`WriteOnly` do not exist in `xnu-12377.121.6`.
pub const K_IODMA_MAP_OPTION_MAPPED: u32 = 0x0000_0000;
pub const K_IODMA_MAP_OPTION_BYPASSED: u32 = 0x0000_0001;
pub const K_IODMA_MAP_OPTION_NON_COHERENT: u32 = 0x0000_0002;
pub const K_IODMA_MAP_OPTION_UNMAPPED: u32 = 0x0000_0003;
pub const K_IODMA_MAP_OPTION_TYPE_MASK: u32 = 0x0000_000f;
pub const K_IODMA_MAP_OPTION_NO_CACHE_STORE: u32 = 0x0000_0010;
pub const K_IODMA_MAP_OPTION_ON_CHIP: u32 = 0x0000_0020;
pub const K_IODMA_MAP_OPTION_ITERATE_ONLY: u32 = 0x0000_0040;
pub const K_IODMA_MAP_OPTION_DEXT_OWNER: u32 = 0x0000_0080;

/// `IODataQueueShared.h` header & appendix sizes (bytes).
/// Note: In XNU, appendix is `sizeof(IODataQueueAppendix)` (`version` + `mach_msg_header_t`).
pub const DATA_QUEUE_ENTRY_HEADER_SIZE: usize = 4;
pub const DATA_QUEUE_MEMORY_HEADER_SIZE: usize = 12;
pub const DATA_QUEUE_MEMORY_APPENDIX_SIZE: usize = 12;

/// `IOUserClient.h` external method dispatch types & flags (`:49-63`).
pub const K_IOUC_TYPE_MASK: u32 = 0x0000_000f;
pub const K_IOUC_SCALAR_I_SCALAR_O: u32 = 0;
pub const K_IOUC_SCALAR_I_STRUCT_O: u32 = 2;
pub const K_IOUC_STRUCT_I_STRUCT_O: u32 = 3;
pub const K_IOUC_SCALAR_I_STRUCT_I: u32 = 4;
pub const K_IOUC_FOREGROUND_ONLY: u32 = 0x0000_0010;
pub const K_IOUC_VARIABLE_STRUCTURE_SIZE: u32 = 0xffff_ffff;

/// Additional `IOUserClient` property keys (`IOKitKeys.h:113,186,191`).
/// (`K_IO_USER_CLIENT_CROSS_ENDIAN_KEY` is defined above.)
pub const K_IO_USER_CLIENT_DEFAULT_LOCKING_KEY: &str = "IOUserClientDefaultLocking";
pub const K_IO_USER_CLIENT_ENTITLEMENTS_KEY: &str = "IOUserClientEntitlements";
pub const K_IO_USER_CLIENT_CREATOR_KEY: &str = "IOUserClientCreator";

/// `IOReportTypes.h` invalid sentinel, categories (`:49-73`) & formats (`:79-83`).
pub const K_IO_REPORT_INVALID_INT_VALUE: i64 = i64::MIN;
pub const K_IO_REPORT_INVALID_VALUE: u64 = K_IO_REPORT_INVALID_INT_VALUE as u64;
pub const K_IO_REPORT_CATEGORY_POWER: u32 = 1 << 1;
pub const K_IO_REPORT_CATEGORY_TRAFFIC: u32 = 1 << 2;
pub const K_IO_REPORT_CATEGORY_PERFORMANCE: u32 = 1 << 3;
pub const K_IO_REPORT_CATEGORY_PERIPHERAL: u32 = 1 << 4;
pub const K_IO_REPORT_CATEGORY_FIELD: u32 = 1 << 8;
pub const K_IO_REPORT_CATEGORY_DEBUG: u32 = 1 << 15;
pub const K_IO_REPORT_INVALID_CATEGORY: u16 = u16::MAX;
pub const K_IO_REPORT_INVALID_FORMAT: u8 = 0;
pub const K_IO_REPORT_FORMAT_SIMPLE: u8 = 1;
pub const K_IO_REPORT_FORMAT_STATE: u8 = 2;
pub const K_IO_REPORT_FORMAT_HISTOGRAM: u8 = 3;
pub const K_IO_REPORT_FORMAT_SIMPLE_ARRAY: u8 = 4;

/// `IOBSD.h` (`:35-40`) property keys.
pub const K_IO_BSD_KEY: &str = "IOBSD";
pub const K_IO_BSD_NAME_KEY: &str = "BSD Name";
pub const K_IO_BSD_NAMES_KEY: &str = "BSD Names";
pub const K_IO_BSD_MAJOR_KEY: &str = "BSD Major";
pub const K_IO_BSD_MINOR_KEY: &str = "BSD Minor";
pub const K_IO_BSD_UNIT_KEY: &str = "BSD Unit";

/// `IONVRAM.h` partition types (`:43-45`) & OpenFirmware variable permissions (`:66-69`).
/// (`IONVRAM_DELETE_PROPERTY_KEY`, `IONVRAM_SYNCNOW_PROPERTY_KEY`, and
/// `IONVRAM_FORCESYNCNOW_PROPERTY_KEY` are defined above.)
pub const K_IO_NVRAM_PARTITION_TYPE_UNKNOWN: u32 = 0;
pub const K_IO_NVRAM_PARTITION_SYSTEM: u32 = 1;
pub const K_IO_NVRAM_PARTITION_COMMON: u32 = 2;
pub const K_OF_VARIABLE_PERM_ROOT_ONLY: u32 = 0;
pub const K_OF_VARIABLE_PERM_USER_READ: u32 = 1;
pub const K_OF_VARIABLE_PERM_USER_WRITE: u32 = 2;
pub const K_OF_VARIABLE_PERM_KERNEL_ONLY: u32 = 3;

