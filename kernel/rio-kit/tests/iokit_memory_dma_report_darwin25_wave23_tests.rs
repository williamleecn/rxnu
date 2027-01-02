#![forbid(unsafe_code)]

//! Wave 23 Track 3 (Phase 135) integration tests verifying Darwin 25 (`xnu-12377.121.6`)
//! `iokit/IOKit/{IOTypes.h, IOMapTypes.h, IOMemoryDescriptor.h, IODMACommand.h,
//! IODataQueueShared.h, IOReportTypes.h, IOUserClient.h, IOBSD.h, IONVRAM.h}` constants
//! and live `IORegistry` BSD/NVRAM property attachment & lookup.

use rio_kit::consts::*;
use rio_kit::RegistryEntry;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn iotypes_and_iomaptypes_constants_match_darwin25() {
    assert_eq!(K_IO_MAP_ANYWHERE, 0x0000_0001);
    assert_eq!(K_IO_MAP_CACHE_MASK, 0x0000_0f00);
    assert_eq!(K_IO_MAP_DEFAULT_CACHE, 0x0000_0000);
    assert_eq!(K_IO_MAP_INHIBIT_CACHE, 0x0000_0100);
    assert_eq!(K_IO_MAP_WRITE_THRU_CACHE, 0x0000_0200);
    assert_eq!(K_IO_MAP_COPYBACK_CACHE, 0x0000_0300);
    assert_eq!(K_IO_MAP_WRITE_COMBINE_CACHE, 0x0000_0400);
    assert_eq!(K_IO_MAP_COPYBACK_INNER_CACHE, 0x0000_0500);
    assert_eq!(K_IO_MAP_POSTED_WRITE, 0x0000_0600);
    assert_eq!(K_IO_MAP_REAL_TIME_CACHE, 0x0000_0700);
    assert_eq!(K_IO_MAP_USER_OPTIONS_MASK, 0x0000_0fff);
    assert_eq!(K_IO_MAP_READ_ONLY, 0x0000_1000);
    assert_eq!(K_IO_MAP_STATIC, 0x0100_0000);
    assert_eq!(K_IO_MAP_REFERENCE, 0x0200_0000);
    assert_eq!(K_IO_MAP_UNIQUE, 0x0400_0000);
    assert_eq!(K_IO_MAP_PREFAULT, 0x1000_0000);
    assert_eq!(K_IO_MAP_OVERWRITE, 0x2000_0000);
    assert_eq!(K_IO_MAP_CACHE_MASK & K_IO_MAP_USER_OPTIONS_MASK, K_IO_MAP_CACHE_MASK);

    assert_eq!(K_IO_NULL_SCALE, 0);
    assert_eq!(K_IO_NANOSECOND_SCALE, 1);
    assert_eq!(K_IO_MICROSECOND_SCALE, 1_000);
    assert_eq!(K_IO_MILLISECOND_SCALE, 1_000_000);
    assert_eq!(K_IO_SECOND_SCALE, 1_000_000_000);
    assert_eq!(K_IO_TICK_SCALE, 10_000_000);
}

#[test]
fn iomemory_descriptor_directions_and_options_match_darwin25() {
    assert_eq!(K_IO_DIRECTION_NONE, 0);
    assert_eq!(K_IO_DIRECTION_IN, 1);
    assert_eq!(K_IO_DIRECTION_OUT, 2);
    assert_eq!(K_IO_DIRECTION_OUT_IN, 3);
    assert_eq!(K_IO_DIRECTION_IN_OUT, 3);
    assert_eq!(K_IO_DIRECTION_IN | K_IO_DIRECTION_OUT, K_IO_DIRECTION_IN_OUT);

    assert_eq!(K_IO_DIRECTION_PREPARE_TO_PHYS32, 0x0000_0004);
    assert_eq!(K_IO_DIRECTION_PREPARE_NO_FAULT, 0x0000_0008);
    assert_eq!(K_IO_DIRECTION_PREPARE_NON_COHERENT, 0x0000_0020);
    assert_eq!(K_IO_DIRECTION_COMPLETE_WITH_ERROR, 0x0000_0040);
    assert_eq!(K_IO_DIRECTION_COMPLETE_WITH_DATA_VALID, 0x0000_0080);
    assert_eq!(K_IO_DIRECTION_PREPARE_AVOID_THROTTLING, 0x0000_0100);

    assert_eq!(K_IO_MEMORY_PAGEABLE, 0x0000_0020);
    assert_eq!(K_IO_MEMORY_PURGEABLE, 0x0000_0040);
    assert_eq!(K_IO_MEMORY_MAPPER_NONE, 0x0000_0800);
    assert_eq!(K_IO_MEMORY_HOST_ONLY, 0x0000_1000);
    assert_eq!(K_IO_MEMORY_KERNEL_USER_SHARED, 0x0001_0000);
    assert_eq!(K_IO_MEMORY_MAP_COPY_ON_WRITE, 0x0002_0000);
    assert_eq!(K_IO_MEMORY_THREAD_SAFE, 0x0010_0000);
    assert_eq!(K_IO_MEMORY_CLEAR_ENCRYPT, 0x0020_0000);
}

#[test]
fn iodma_command_map_options_match_darwin25() {
    assert_eq!(K_IODMA_MAP_OPTION_MAPPED, 0x0000_0000);
    assert_eq!(K_IODMA_MAP_OPTION_BYPASSED, 0x0000_0001);
    assert_eq!(K_IODMA_MAP_OPTION_NON_COHERENT, 0x0000_0002);
    assert_eq!(K_IODMA_MAP_OPTION_UNMAPPED, 0x0000_0003);
    assert_eq!(K_IODMA_MAP_OPTION_TYPE_MASK, 0x0000_000f);
    assert_eq!(K_IODMA_MAP_OPTION_NO_CACHE_STORE, 0x0000_0010);
    assert_eq!(K_IODMA_MAP_OPTION_ON_CHIP, 0x0000_0020);
    assert_eq!(K_IODMA_MAP_OPTION_ITERATE_ONLY, 0x0000_0040);
    assert_eq!(K_IODMA_MAP_OPTION_DEXT_OWNER, 0x0000_0080);

    // Every mapping mode fits inside K_IODMA_MAP_OPTION_TYPE_MASK.
    for mode in [
        K_IODMA_MAP_OPTION_MAPPED,
        K_IODMA_MAP_OPTION_BYPASSED,
        K_IODMA_MAP_OPTION_NON_COHERENT,
        K_IODMA_MAP_OPTION_UNMAPPED,
    ] {
        assert_eq!(mode & !K_IODMA_MAP_OPTION_TYPE_MASK, 0);
    }
    // Disjoint flag bits above the type mask.
    let flags = [
        K_IODMA_MAP_OPTION_NO_CACHE_STORE,
        K_IODMA_MAP_OPTION_ON_CHIP,
        K_IODMA_MAP_OPTION_ITERATE_ONLY,
        K_IODMA_MAP_OPTION_DEXT_OWNER,
    ];
    for f in flags {
        assert_eq!(f & K_IODMA_MAP_OPTION_TYPE_MASK, 0);
    }
}

#[test]
fn iodataqueue_and_iokit_userclient_constants_match_darwin25() {
    assert_eq!(DATA_QUEUE_ENTRY_HEADER_SIZE, 4);
    assert_eq!(DATA_QUEUE_MEMORY_HEADER_SIZE, 12);
    assert_eq!(DATA_QUEUE_MEMORY_APPENDIX_SIZE, 12);

    assert_eq!(K_IOUC_TYPE_MASK, 0x0000_000f);
    assert_eq!(K_IOUC_SCALAR_I_SCALAR_O, 0);
    assert_eq!(K_IOUC_SCALAR_I_STRUCT_O, 2);
    assert_eq!(K_IOUC_STRUCT_I_STRUCT_O, 3);
    assert_eq!(K_IOUC_SCALAR_I_STRUCT_I, 4);
    assert_eq!(K_IOUC_FOREGROUND_ONLY, 0x0000_0010);
    assert_eq!(K_IOUC_VARIABLE_STRUCTURE_SIZE, 0xffff_ffff);
    assert_eq!(K_IO_USER_CLIENT_CROSS_ENDIAN_KEY, "IOUserClientCrossEndian");
    assert_eq!(K_IO_USER_CLIENT_DEFAULT_LOCKING_KEY, "IOUserClientDefaultLocking");
    assert_eq!(K_IO_USER_CLIENT_ENTITLEMENTS_KEY, "IOUserClientEntitlements");
    assert_eq!(K_IO_USER_CLIENT_CREATOR_KEY, "IOUserClientCreator");
}

#[test]
fn ioreport_types_constants_match_darwin25() {
    assert_eq!(K_IO_REPORT_INVALID_INT_VALUE, i64::MIN);
    assert_eq!(K_IO_REPORT_INVALID_VALUE, 0x8000_0000_0000_0000);
    assert_eq!(K_IO_REPORT_INVALID_CATEGORY, u16::MAX);
    assert_eq!(K_IO_REPORT_INVALID_FORMAT, 0);
    assert_eq!(K_IO_REPORT_FORMAT_SIMPLE, 1);
    assert_eq!(K_IO_REPORT_FORMAT_STATE, 2);
    assert_eq!(K_IO_REPORT_FORMAT_HISTOGRAM, 3);
    assert_eq!(K_IO_REPORT_FORMAT_SIMPLE_ARRAY, 4);

    assert_eq!(K_IO_REPORT_CATEGORY_POWER, 1 << 1);
    assert_eq!(K_IO_REPORT_CATEGORY_TRAFFIC, 1 << 2);
    assert_eq!(K_IO_REPORT_CATEGORY_PERFORMANCE, 1 << 3);
    assert_eq!(K_IO_REPORT_CATEGORY_PERIPHERAL, 1 << 4);
    assert_eq!(K_IO_REPORT_CATEGORY_FIELD, 1 << 8);
    assert_eq!(K_IO_REPORT_CATEGORY_DEBUG, 1 << 15);
}

#[test]
fn iobsd_and_ionvram_constants_and_live_registry_lookup() {
    assert_eq!(K_IO_BSD_KEY, "IOBSD");
    assert_eq!(K_IO_BSD_NAME_KEY, "BSD Name");
    assert_eq!(K_IO_BSD_NAMES_KEY, "BSD Names");
    assert_eq!(K_IO_BSD_MAJOR_KEY, "BSD Major");
    assert_eq!(K_IO_BSD_MINOR_KEY, "BSD Minor");
    assert_eq!(K_IO_BSD_UNIT_KEY, "BSD Unit");

    assert_eq!(IONVRAM_DELETE_PROPERTY_KEY, "IONVRAM-DELETE-PROPERTY");
    assert_eq!(IONVRAM_SYNCNOW_PROPERTY_KEY, "IONVRAM-SYNCNOW-PROPERTY");
    assert_eq!(IONVRAM_FORCESYNCNOW_PROPERTY_KEY, "IONVRAM-FORCESYNCNOW-PROPERTY");
    assert_eq!(K_OF_VARIABLE_PERM_ROOT_ONLY, 0);
    assert_eq!(K_OF_VARIABLE_PERM_USER_READ, 1);
    assert_eq!(K_OF_VARIABLE_PERM_USER_WRITE, 2);
    assert_eq!(K_OF_VARIABLE_PERM_KERNEL_ONLY, 3);
    assert_eq!(K_IO_NVRAM_PARTITION_TYPE_UNKNOWN, 0);
    assert_eq!(K_IO_NVRAM_PARTITION_SYSTEM, 1);
    assert_eq!(K_IO_NVRAM_PARTITION_COMMON, 2);

    // Attach BSD & NVRAM properties to a live RegistryEntry and verify lookup.
    let mut props = PropMap::new();
    props.insert(K_IO_BSD_NAME_KEY, OsValue::string(RXNU_BOOT_DISK0S2_BSD_NAME));
    props.insert(K_IO_BSD_MAJOR_KEY, OsValue::u64(1));
    props.insert(K_IO_BSD_MINOR_KEY, OsValue::u64(2));
    props.insert(K_IO_BSD_UNIT_KEY, OsValue::u64(0));
    props.insert(K_IO_USER_CLIENT_DEFAULT_LOCKING_KEY, OsValue::Bool(true));
    props.insert(K_IO_USER_CLIENT_ENTITLEMENTS_KEY, OsValue::string(K_IO_BSD_KEY));
    props.insert(IONVRAM_SYNCNOW_PROPERTY_KEY, OsValue::string(NVRAM_AUTO_BOOT_KEY));
    let entry = RegistryEntry::new("macOS Base System@2", "IOMedia", props);

    assert_eq!(entry.get_property(K_IO_BSD_NAME_KEY), Some(OsValue::string("disk0s2")));
    assert_eq!(entry.get_property(K_IO_BSD_MAJOR_KEY), Some(OsValue::u64(1)));
    assert_eq!(entry.get_property(K_IO_BSD_MINOR_KEY), Some(OsValue::u64(2)));
    assert_eq!(entry.get_property(K_IO_BSD_UNIT_KEY), Some(OsValue::u64(0)));
    assert_eq!(entry.get_property(K_IO_USER_CLIENT_DEFAULT_LOCKING_KEY), Some(OsValue::Bool(true)));
    assert_eq!(entry.get_property(K_IO_USER_CLIENT_ENTITLEMENTS_KEY), Some(OsValue::string("IOBSD")));
    assert_eq!(entry.get_property(IONVRAM_SYNCNOW_PROPERTY_KEY), Some(OsValue::string("auto-boot?")));
    assert!(entry.conforms_to("IOStorage"));
}
