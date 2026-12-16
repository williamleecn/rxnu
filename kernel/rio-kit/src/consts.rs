//! Constants and built-in Darwin IOKit class inheritance metadata for `rio-kit`.

/// Stage M3 ABI & API contract fingerprint verified by `rxnu-rkext-loader`.
pub const RIO_KIT_ABI_FINGERPRINT: u64 = 0x5258_4E55_4D44_3000;

/// Initial monotonic `IORegistryEntryID` seed matching Darwin x86_64 conventions.
pub(crate) const INITIAL_REGISTRY_ENTRY_ID: u64 = 0x0000_0001_0000_0100;

/// Standard 4 KiB hardware page size used for default `SharedMemDescriptor` spans.
pub(crate) const PAGE_SIZE_BYTES: usize = 4096;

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
    ("IOBusBridge", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOUserClient", &["IOService", "IORegistryEntry", "OSObject"]),
    ("IOService", &["IORegistryEntry", "OSObject"]),
    ("IORegistryEntry", &["OSObject"]),
    ("IORegistryIterator", &["IOIterator", "OSObject"]),
    ("IOIterator", &["OSObject"]),
    ("OSObject", &[]),
];
