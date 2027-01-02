//! Wave 21 Track 3 (Phase 121): Darwin 25 `IOKitKeys.h`, `IOMapTypes.h`/`IOTypes.h`,
//! `IOMessage.h`, and `pwr_mgt/IOPM.h` parity verification tests against `xnu-12377.121.6`.

use rio_kit::consts::*;

#[test]
fn iokit_registry_planes_match_xnu_12377() {
    assert_eq!(K_IO_SERVICE_PLANE, "IOService");
    assert_eq!(K_IO_POWER_PLANE, "IOPower");
    assert_eq!(K_IO_DEVICE_TREE_PLANE, "IODeviceTree");
    assert_eq!(K_IO_AUDIO_PLANE, "IOAudio");
    assert_eq!(K_IO_FIRE_WIRE_PLANE, "IOFireWire");
    assert_eq!(K_IO_USB_PLANE, "IOUSB");
}

#[test]
fn iokit_matching_and_entry_keys_match_xnu_12377() {
    assert_eq!(K_IO_KIT_BUILD_VERSION_KEY, "IOKitBuildVersion");
    assert_eq!(K_IO_KIT_DIAGNOSTICS_KEY, "IOKitDiagnostics");
    assert_eq!(K_IO_REGISTRY_PLANES_KEY, "IORegistryPlanes");
    assert_eq!(K_IO_CATALOGUE_KEY, "IOCatalogue");
    assert_eq!(K_IO_SERVICE_CLASS, "IOService");
    assert_eq!(K_IO_RESOURCES_CLASS, "IOResources");
    assert_eq!(K_IO_CLASS_KEY, "IOClass");
    assert_eq!(K_IO_PROBE_SCORE_KEY, "IOProbeScore");
    assert_eq!(K_IO_KIT_DEBUG_KEY, "IOKitDebug");
    assert_eq!(K_IO_PROVIDER_CLASS_KEY, "IOProviderClass");
    assert_eq!(K_IO_NAME_MATCH_KEY, "IONameMatch");
    assert_eq!(K_IO_PROPERTY_MATCH_KEY, "IOPropertyMatch");
    assert_eq!(K_IO_PROPERTY_EXISTS_MATCH_KEY, "IOPropertyExistsMatch");
    assert_eq!(K_IO_PATH_MATCH_KEY, "IOPathMatch");
    assert_eq!(K_IO_LOCATION_MATCH_KEY, "IOLocationMatch");
    assert_eq!(K_IO_PARENT_MATCH_KEY, "IOParentMatch");
    assert_eq!(K_IO_RESOURCE_MATCH_KEY, "IOResourceMatch");
    assert_eq!(K_IO_RESOURCE_MATCHED_KEY, "IOResourceMatched");
    assert_eq!(K_IO_MATCHED_SERVICE_COUNT_KEY, "IOMatchedServiceCountMatch");
    assert_eq!(K_IO_NAME_MATCHED_KEY, "IONameMatched");
    assert_eq!(K_IO_MATCH_CATEGORY_KEY, "IOMatchCategory");
    assert_eq!(K_IO_DEFAULT_MATCH_CATEGORY_KEY, "IODefaultMatchCategory");
    assert_eq!(K_IO_USER_CLIENT_CLASS_KEY, "IOUserClientClass");
    assert_eq!(K_IO_MAPPER_ID_KEY, "IOMapperID");
    assert_eq!(K_IO_USER_CLIENT_CROSS_ENDIAN_KEY, "IOUserClientCrossEndian");
    assert_eq!(
        K_IO_USER_CLIENT_CROSS_ENDIAN_COMPATIBLE_KEY,
        "IOUserClientCrossEndianCompatible"
    );
    assert_eq!(
        K_IO_USER_CLIENT_SHARED_INSTANCE_KEY,
        "IOUserClientSharedInstance"
    );
    assert_eq!(K_IO_BUNDLE_IDENTIFIER_KEY, "CFBundleIdentifier");
    assert_eq!(K_IO_BUNDLE_RESOURCE_FILE_KEY, "IOBundleResourceFile");
    assert_eq!(K_IO_ICON_KEY, "IOIcon");
    assert_eq!(K_IO_BUS_BADGE_KEY, "IOBusBadge");
    assert_eq!(K_IO_DEVICE_ICON_KEY, "IODeviceIcon");
    assert_eq!(K_IO_PLATFORM_UUID_KEY, "IOPlatformUUID");
    assert_eq!(K_IO_PLATFORM_SERIAL_NUMBER_KEY, "IOPlatformSerialNumber");
    assert_eq!(K_IO_REGISTRY_ENTRY_ID_KEY, "IORegistryEntryID");
    assert_eq!(
        K_IO_REGISTRY_ENTRY_PROPERTY_KEYS_KEY,
        "IORegistryEntryPropertyKeys"
    );
    assert_eq!(
        K_IO_REGISTRY_ENTRY_ALLOWABLE_SET_PROPERTIES_KEY,
        "IORegistryEntryAllowableSetProperties"
    );
    assert_eq!(
        K_IO_REGISTRY_ENTRY_DEFAULT_LOCKING_SET_PROPERTIES_KEY,
        "IORegistryEntryDefaultLockingSetProperties"
    );
}

#[test]
fn iokit_notification_and_interest_keys_match_xnu_12377() {
    assert_eq!(K_IO_PUBLISH_NOTIFICATION, "IOServicePublish");
    assert_eq!(K_IO_FIRST_PUBLISH_NOTIFICATION, "IOServiceFirstPublish");
    assert_eq!(K_IO_MATCHED_NOTIFICATION, "IOServiceMatched");
    assert_eq!(K_IO_FIRST_MATCH_NOTIFICATION, "IOServiceFirstMatch");
    assert_eq!(K_IO_TERMINATED_NOTIFICATION, "IOServiceTerminate");
    assert_eq!(K_IO_WILL_TERMINATE_NOTIFICATION, "IOServiceWillTerminate");
    assert_eq!(K_IO_GENERAL_INTEREST, "IOGeneralInterest");
    assert_eq!(K_IO_BUSY_INTEREST, "IOBusyInterest");
    assert_eq!(K_IO_APP_POWER_STATE_INTEREST, "IOAppPowerStateInterest");
    assert_eq!(
        K_IO_PRIORITY_POWER_STATE_INTEREST,
        "IOPriorityPowerStateInterest"
    );
}

#[test]
fn iotypes_and_iomaptypes_flags_match_xnu_12377() {
    assert_eq!(K_IO_REGISTRY_ITERATE_RECURSIVELY, 0x1);
    assert_eq!(K_IO_REGISTRY_ITERATE_PARENTS, 0x2);

    assert_eq!(K_IO_MAP_ANYWHERE, 0x1);
    assert_eq!(K_IO_MAP_CACHE_SHIFT, 8);
    assert_eq!(K_IO_MAP_CACHE_MASK, 0x0f00);
    assert_eq!(K_IO_MAP_DEFAULT_CACHE, 0x0000);
    assert_eq!(K_IO_MAP_INHIBIT_CACHE, 0x0100);
    assert_eq!(K_IO_MAP_WRITE_THRU_CACHE, 0x0200);
    assert_eq!(K_IO_MAP_COPYBACK_CACHE, 0x0300);
    assert_eq!(K_IO_MAP_WRITE_COMBINE_CACHE, 0x0400);
    assert_eq!(K_IO_MAP_COPYBACK_INNER_CACHE, 0x0500);
    assert_eq!(K_IO_MAP_POSTED_WRITE, 0x0600);
    assert_eq!(K_IO_MAP_REAL_TIME_CACHE, 0x0700);
    assert_eq!(K_IO_MAP_POSTED_REORDERED, 0x0800);
    assert_eq!(K_IO_MAP_POSTED_COMBINED_REORDERED, 0x0900);
    assert_eq!(K_IO_MAP_USER_OPTIONS_MASK, 0x0fff);
    assert_eq!(K_IO_MAP_READ_ONLY, 0x1000);
    assert_eq!(K_IO_MAP_STATIC, 0x0100_0000);
    assert_eq!(K_IO_MAP_REFERENCE, 0x0200_0000);
    assert_eq!(K_IO_MAP_UNIQUE, 0x0400_0000);
    assert_eq!(K_IO_MAP_64_BIT, 0x0800_0000);
    assert_eq!(K_IO_MAP_PREFAULT, 0x1000_0000);
    assert_eq!(K_IO_MAP_OVERWRITE, 0x2000_0000);
    assert_eq!(K_IO_MAP_GUARDED_MASK, 0xC000_0000);
    assert_eq!(K_IO_MAP_GUARDED_SMALL, 0x4000_0000);
    assert_eq!(K_IO_MAP_GUARDED_LARGE, 0x8000_0000);

    // Every cache mode fits cleanly within K_IO_MAP_CACHE_MASK and K_IO_MAP_USER_OPTIONS_MASK.
    for mode in [
        K_IO_MAP_DEFAULT_CACHE,
        K_IO_MAP_INHIBIT_CACHE,
        K_IO_MAP_WRITE_THRU_CACHE,
        K_IO_MAP_COPYBACK_CACHE,
        K_IO_MAP_WRITE_COMBINE_CACHE,
        K_IO_MAP_COPYBACK_INNER_CACHE,
        K_IO_MAP_POSTED_WRITE,
        K_IO_MAP_REAL_TIME_CACHE,
        K_IO_MAP_POSTED_REORDERED,
        K_IO_MAP_POSTED_COMBINED_REORDERED,
    ] {
        assert_eq!(mode & !K_IO_MAP_CACHE_MASK, 0);
        assert_eq!(mode & !K_IO_MAP_USER_OPTIONS_MASK, 0);
    }
}

#[test]
fn iomessage_codes_and_names_match_xnu_12377() {
    assert_eq!(SYS_IOKIT, 0xe000_0000);
    assert_eq!(SUB_IOKIT_COMMON, 0);
    assert_eq!(iokit_common_msg(0x010), 0xe000_0010);
    // Masked to 14-bit code field.
    assert_eq!(iokit_common_msg(0x1_0010), 0xe000_0010);

    let table: &[(u32, u32, &str)] = &[
        (K_IO_MESSAGE_SERVICE_IS_TERMINATED, 0x010, "kIOMessageServiceIsTerminated"),
        (K_IO_MESSAGE_SERVICE_IS_SUSPENDED, 0x020, "kIOMessageServiceIsSuspended"),
        (K_IO_MESSAGE_SERVICE_IS_RESUMED, 0x030, "kIOMessageServiceIsResumed"),
        (K_IO_MESSAGE_SERVICE_IS_REQUESTING_CLOSE, 0x100, "kIOMessageServiceIsRequestingClose"),
        (K_IO_MESSAGE_SERVICE_IS_ATTEMPTING_OPEN, 0x101, "kIOMessageServiceIsAttemptingOpen"),
        (K_IO_MESSAGE_SERVICE_WAS_CLOSED, 0x110, "kIOMessageServiceWasClosed"),
        (K_IO_MESSAGE_SERVICE_BUSY_STATE_CHANGE, 0x120, "kIOMessageServiceBusyStateChange"),
        (K_IO_MESSAGE_CONSOLE_SECURITY_CHANGE, 0x128, "kIOMessageConsoleSecurityChange"),
        (K_IO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0x130, "kIOMessageServicePropertyChange"),
        (K_IO_MESSAGE_CAN_DEVICE_POWER_OFF, 0x200, "kIOMessageCanDevicePowerOff"),
        (K_IO_MESSAGE_DEVICE_WILL_POWER_OFF, 0x210, "kIOMessageDeviceWillPowerOff"),
        (K_IO_MESSAGE_DEVICE_WILL_POWER_ON, 0x215, "kIOMessageDeviceWillPowerOn"),
        (K_IO_MESSAGE_DEVICE_WILL_NOT_POWER_OFF, 0x220, "kIOMessageDeviceWillNotPowerOff"),
        (K_IO_MESSAGE_DEVICE_HAS_POWERED_OFF, 0x225, "kIOMessageDeviceHasPoweredOff"),
        (K_IO_MESSAGE_DEVICE_HAS_POWERED_ON, 0x230, "kIOMessageDeviceHasPoweredOn"),
        (K_IO_MESSAGE_CAN_SYSTEM_POWER_OFF, 0x240, "kIOMessageCanSystemPowerOff"),
        (K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF, 0x250, "kIOMessageSystemWillPowerOff"),
        (K_IO_MESSAGE_SYSTEM_PAGING_OFF, 0x255, "kIOMessageSystemPagingOff"),
        (K_IO_MESSAGE_SYSTEM_WILL_NOT_POWER_OFF, 0x260, "kIOMessageSystemWillNotPowerOff"),
        (K_IO_MESSAGE_CAN_SYSTEM_SLEEP, 0x270, "kIOMessageCanSystemSleep"),
        (K_IO_MESSAGE_SYSTEM_WILL_SLEEP, 0x280, "kIOMessageSystemWillSleep"),
        (K_IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP, 0x290, "kIOMessageSystemWillNotSleep"),
        (K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON, 0x300, "kIOMessageSystemHasPoweredOn"),
        (K_IO_MESSAGE_SYSTEM_WILL_RESTART, 0x310, "kIOMessageSystemWillRestart"),
        (K_IO_MESSAGE_SYSTEM_WILL_POWER_ON, 0x320, "kIOMessageSystemWillPowerOn"),
        (K_IO_MESSAGE_COPY_CLIENT_ID, 0x330, "kIOMessageCopyClientID"),
        (K_IO_MESSAGE_SYSTEM_CAPABILITY_CHANGE, 0x340, "kIOMessageSystemCapabilityChange"),
        (K_IO_MESSAGE_DEVICE_SIGNALED_WAKEUP, 0x350, "kIOMessageDeviceSignaledWakeup"),
        (K_IO_MESSAGE_TASK_APP_SUSPENDED_CHANGE, 0x800, "kIOMessageTaskAppSuspendedChange"),
    ];

    assert_eq!(table.len(), 29);
    for &(msg, code, expected_name) in table {
        assert_eq!(msg, 0xe000_0000 | code);
        assert_eq!(iomessage_name(msg), expected_name);
    }
    assert_eq!(iomessage_name(0xe000_3fff), "kIOMessageUnknown");
}

#[test]
fn iopm_power_flags_and_driver_assertions_match_xnu_12377() {
    assert_eq!(K_IOPM_MAX_POWER_STATES, 10);
    assert_eq!(K_IOPM_SLEEP, 0x0000_0001);
    assert_eq!(K_IOPM_POWER_ON, 0x0000_0002);
    assert_eq!(K_IOPM_SLEEP_CAPABILITY, 0x0000_0004);
    assert_eq!(K_IOPM_PREVENT_IDLE_SLEEP, 0x0000_0040);
    assert_eq!(K_IOPM_RESTART_CAPABILITY, 0x0000_0080);
    assert_eq!(K_IOPM_RESTART, 0x0000_0080);
    assert_eq!(K_IOPM_INITIAL_DEVICE_STATE, 0x0000_0100);
    assert_eq!(K_IOPM_ROOT_DOMAIN_STATE, 0x0000_0200);
    assert_eq!(K_IOPM_DEVICE_USABLE, 0x0000_8000);
    assert_eq!(K_IOPM_LOW_POWER, 0x0001_0000);
    assert_eq!(K_IOPM_AOT_POWER, 0x0002_0000);
    assert_eq!(K_IOPM_AOT_CAPABILITY, K_IOPM_AOT_POWER);

    assert_eq!(K_IOPM_DRIVER_ASSERTION_CPU_BIT, 0x01);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_PREVENT_SYSTEM_IDLE_SLEEP_BIT, 0x02);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_USB_EXTERNAL_DEVICE_BIT, 0x04);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_BLUETOOTH_HID_DEVICE_PAIRED_BIT, 0x08);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_EXTERNAL_MEDIA_MOUNTED_BIT, 0x10);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_RESERVED_BIT5, 0x20);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_PREVENT_DISPLAY_SLEEP_BIT, 0x40);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_RESERVED_BIT7, 0x80);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_MAGIC_PACKET_WAKE_ENABLED_BIT, 0x100);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_NETWORK_KEEP_ALIVE_ACTIVE_BIT, 0x200);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_FORCE_WAKEUP_BIT, 0x400);
    assert_eq!(K_IOPM_DRIVER_ASSERTION_FORCE_FULL_WAKEUP_BIT, 0x800);

    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_WILL_CHANGE, 0x01);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_DID_CHANGE, 0x02);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_CPU, 0x01);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_GRAPHICS, 0x02);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_AUDIO, 0x04);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_NETWORK, 0x08);
    assert_eq!(K_IOPM_SYSTEM_CAPABILITY_AOT, 0x10);
}
