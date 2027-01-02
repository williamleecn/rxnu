#![forbid(unsafe_code)]

//! Wave 30 Track 3 (Phase 184) integration tests for `rio_kit::iokit_families_darwin25`.

use rio_kit::iokit_families_darwin25::*;
use rio_kit::matching::os_value_matches;
use rio_kit::RegistryEntry;
use rxnu_osserialize::{OsValue, PropMap};

fn sample_iomedia_props() -> IoMediaRegistryProps {
    IoMediaRegistryProps {
        bsd_name: String::from("disk0s2"),
        bsd_major: 1,
        bsd_minor: 2,
        bsd_unit: 0,
        content: String::from("Apple_APFS"),
        content_hint: String::from("7C3457EF-0000-11AA-AA11-00306543ECAC"),
        preferred_block_size: 4096,
        size_bytes: 4096 * 1024,
        uuid: Some(String::from("52584E55-D150-4000-8000-000000000002")),
        ejectable: false,
        removable: false,
        leaf: true,
        whole: false,
        writable: true,
        open: true,
    }
}

#[test]
fn iostorage_class_and_property_keys_match_darwin25() {
    assert_eq!(IO_STORAGE_CLASS, "IOStorage");
    assert_eq!(IO_MEDIA_CLASS, "IOMedia");
    assert_eq!(IO_BLOCK_STORAGE_DRIVER_CLASS, "IOBlockStorageDriver");
    assert_eq!(IO_BLOCK_STORAGE_DEVICE_CLASS, "IOBlockStorageDevice");
    assert_eq!(IO_PARTITION_SCHEME_CLASS, "IOPartitionScheme");
    assert_eq!(IO_GUID_PARTITION_SCHEME_CLASS, "IOGUIDPartitionScheme");
    assert_eq!(IO_FDISK_PARTITION_SCHEME_CLASS, "IOFDiskPartitionScheme");
    assert_eq!(IO_APPLE_PARTITION_SCHEME_CLASS, "IOApplePartitionScheme");

    assert_eq!(K_IO_MEDIA_CONTENT_KEY, "Content");
    assert_eq!(K_IO_MEDIA_CONTENT_HINT_KEY, "Content Hint");
    assert_eq!(K_IO_MEDIA_EJECTABLE_KEY, "Ejectable");
    assert_eq!(K_IO_MEDIA_LEAF_KEY, "Leaf");
    assert_eq!(K_IO_MEDIA_PREFERRED_BLOCK_SIZE_KEY, "Preferred Block Size");
    assert_eq!(K_IO_MEDIA_REMOVABLE_KEY, "Removable");
    assert_eq!(K_IO_MEDIA_SIZE_KEY, "Size");
    assert_eq!(K_IO_MEDIA_UUID_KEY, "UUID");
    assert_eq!(K_IO_MEDIA_WHOLE_KEY, "Whole");
    assert_eq!(K_IO_MEDIA_WRITABLE_KEY, "Writable");
    assert_eq!(K_IO_MEDIA_OPEN_KEY, "Open");
    assert_eq!(K_IO_MEDIA_BSD_UNIT_KEY, "BSD Unit");
    assert_eq!(K_IO_BSD_NAME_KEY, "BSD Name");
    assert_eq!(K_IO_BSD_MAJOR_KEY, "BSD Major");
    assert_eq!(K_IO_BSD_MINOR_KEY, "BSD Minor");
    assert_eq!(K_IO_BSD_UNIT_KEY, "BSD Unit");
}

#[test]
fn iostorage_protocol_and_device_characteristics_keys_match_darwin25() {
    assert_eq!(
        K_IO_PROPERTY_PROTOCOL_CHARACTERISTICS_KEY,
        "Protocol Characteristics"
    );
    assert_eq!(K_IO_PROPERTY_PHYSICAL_INTERCONNECT_KEY, "Physical Interconnect");
    assert_eq!(
        K_IO_PROPERTY_PHYSICAL_INTERCONNECT_LOCATION_KEY,
        "Physical Interconnect Location"
    );
    assert_eq!(K_IO_PROPERTY_DEVICE_CHARACTERISTICS_KEY, "Device Characteristics");
    assert_eq!(K_IO_PROPERTY_VENDOR_NAME_KEY, "Vendor Name");
    assert_eq!(K_IO_PROPERTY_PRODUCT_NAME_KEY, "Product Name");
    assert_eq!(
        K_IO_PROPERTY_PRODUCT_REVISION_LEVEL_KEY,
        "Product Revision Level"
    );
    assert_eq!(K_IO_PROPERTY_MEDIUM_TYPE_KEY, "Medium Type");
    assert_eq!(K_IO_MEDIUM_TYPE_SOLID_STATE, "Solid State");
    assert_eq!(K_IO_MEDIUM_TYPE_ROTATIONAL, "Rotational");
    assert_eq!(
        K_IO_PHYSICAL_INTERCONNECT_VIRTUAL_INTERFACE,
        "Virtual Interface"
    );
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_LOCATION_INTERNAL, "Internal");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_LOCATION_EXTERNAL, "External");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_PCI_EXPRESS, "PCI-Express");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_SATA, "SATA");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_USB, "USB");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_NVME, "NVMe");
    assert_eq!(K_IO_PHYSICAL_INTERCONNECT_APPLE_FABRIC, "Apple Fabric");
}

#[test]
fn ionetworking_keys_and_link_flags_match_darwin25() {
    assert_eq!(IO_NETWORK_CONTROLLER_CLASS, "IONetworkController");
    assert_eq!(IO_NETWORK_INTERFACE_CLASS, "IONetworkInterface");
    assert_eq!(IO_ETHERNET_CONTROLLER_CLASS, "IOEthernetController");
    assert_eq!(IO_ETHERNET_INTERFACE_CLASS, "IOEthernetInterface");

    assert_eq!(K_IO_MAC_ADDRESS_KEY, "IOMACAddress");
    assert_eq!(K_IO_BUILTIN_KEY, "IOBuiltin");
    assert_eq!(K_IO_INTERFACE_TYPE_KEY, "IOInterfaceType");
    assert_eq!(K_IO_INTERFACE_UNIT_KEY, "IOInterfaceUnit");
    assert_eq!(K_IO_INTERFACE_NAME_PREFIX_KEY, "IOInterfaceNamePrefix");
    assert_eq!(K_IO_PRIMARY_INTERFACE_KEY, "IOPrimaryInterface");
    assert_eq!(K_IO_MAX_TRANSFER_UNIT_KEY, "IOMaxTransferUnit");
    assert_eq!(K_IO_MEDIA_ADDRESS_LENGTH_KEY, "IOMediaAddressLength");
    assert_eq!(K_IO_MEDIA_HEADER_LENGTH_KEY, "IOMediaHeaderLength");
    assert_eq!(K_IO_LINK_SPEED_KEY, "IOLinkSpeed");
    assert_eq!(K_IO_LINK_STATUS_KEY, "IOLinkStatus");
    assert_eq!(K_IO_ACTIVE_PACKET_FILTERS_KEY, "IOActivePacketFilters");
    assert_eq!(K_IO_NETWORK_DATA_KEY, "IONetworkData");

    assert_eq!(K_IO_NETWORK_LINK_VALID, 0x1);
    assert_eq!(K_IO_NETWORK_LINK_ACTIVE, 0x2);
    assert_eq!(IFT_ETHER, 6);
    assert_eq!(IO_ETHERNET_MTU_DEFAULT, 1500);
    assert_eq!(IO_ETHERNET_ADDR_LEN, 6);
    assert_eq!(IO_ETHERNET_HDR_LEN, 14);
}

#[test]
fn iohid_ioaudio_and_userclient_connect_types_match_darwin25() {
    assert_eq!(IO_HID_SYSTEM_CLASS, "IOHIDSystem");
    assert_eq!(IO_HID_DEVICE_CLASS, "IOHIDDevice");
    assert_eq!(IO_HID_EVENT_SERVICE_CLASS, "IOHIDEventService");
    assert_eq!(IO_AUDIO_DEVICE_CLASS, "IOAudioDevice");
    assert_eq!(IO_AUDIO_ENGINE_CLASS, "IOAudioEngine");

    assert_eq!(K_IO_HID_TRANSPORT_KEY, "Transport");
    assert_eq!(K_IO_HID_VENDOR_ID_KEY, "VendorID");
    assert_eq!(K_IO_HID_VENDOR_ID_SOURCE_KEY, "VendorIDSource");
    assert_eq!(K_IO_HID_PRODUCT_ID_KEY, "ProductID");
    assert_eq!(K_IO_HID_VERSION_NUMBER_KEY, "VersionNumber");
    assert_eq!(K_IO_HID_MANUFACTURER_KEY, "Manufacturer");
    assert_eq!(K_IO_HID_PRODUCT_KEY, "Product");
    assert_eq!(K_IO_HID_SERIAL_NUMBER_KEY, "SerialNumber");
    assert_eq!(K_IO_HID_COUNTRY_CODE_KEY, "CountryCode");
    assert_eq!(K_IO_HID_LOCATION_ID_KEY, "LocationID");
    assert_eq!(K_IO_HID_DEVICE_USAGE_PAIRS_KEY, "DeviceUsagePairs");
    assert_eq!(K_IO_HID_PRIMARY_USAGE_PAGE_KEY, "PrimaryUsagePage");
    assert_eq!(K_IO_HID_PRIMARY_USAGE_KEY, "PrimaryUsage");
    assert_eq!(K_IO_HID_REPORT_INTERVAL_KEY, "ReportInterval");
    assert_eq!(K_IO_HID_REPORT_DESCRIPTOR_KEY, "ReportDescriptor");
    assert_eq!(K_IO_HID_BUILT_IN_KEY, "Built-In");
    assert_eq!(K_IO_HID_DEFAULT_BEHAVIOR_KEY, "HIDDefaultBehavior");

    assert_eq!(K_IO_AUDIO_ENGINE_STATE_KEY, "IOAudioEngineState");
    assert_eq!(K_IO_AUDIO_SAMPLE_RATE_KEY, "IOAudioSampleRate");
    assert_eq!(
        K_IO_AUDIO_ENGINE_NUM_SAMPLE_FRAMES_PER_BUFFER_KEY,
        "IOAudioEngineNumSampleFramesPerBuffer"
    );
    assert_eq!(IO_HID_PARAM_CONNECT_TYPE, 1);
    assert_eq!(IO_HID_EVENT_SYSTEM_CONNECT_TYPE, 3);
}

#[test]
fn iomedia_props_validation_accepts_valid_and_rejects_invalid() {
    let valid = sample_iomedia_props();
    assert!(valid.validate_iomedia_props());

    let mut bad_name = valid.clone();
    bad_name.bsd_name = String::from("en0");
    assert!(!bad_name.validate_iomedia_props());

    let mut bad_blk = valid.clone();
    bad_blk.preferred_block_size = 300;
    assert!(!bad_blk.validate_iomedia_props());

    let mut non_pow2 = valid.clone();
    non_pow2.preferred_block_size = 1536;
    assert!(!non_pow2.validate_iomedia_props());

    let mut unaligned = valid.clone();
    unaligned.size_bytes = 4097;
    assert!(!unaligned.validate_iomedia_props());

    let mut zero_size = valid.clone();
    zero_size.size_bytes = 0;
    assert!(!zero_size.validate_iomedia_props());

    let mut bad_uuid = valid;
    bad_uuid.uuid = Some(String::new());
    assert!(!bad_uuid.validate_iomedia_props());
}

#[test]
fn iomedia_osserialize_xml_and_mac_base64_formatting() {
    let mut props = sample_iomedia_props();
    props.content = String::from("Apple_APFS & <Test>");
    let xml = props.to_osserialize_xml();
    assert!(xml.starts_with("<dict>"));
    assert!(xml.ends_with("</dict>"));
    assert!(xml.contains("<key>BSD Name</key><string>disk0s2</string>"));
    assert!(xml.contains("<key>Content</key><string>Apple_APFS &amp; &lt;Test&gt;</string>"));
    assert!(xml.contains("<key>Preferred Block Size</key><integer size=\"64\">4096</integer>"));
    assert!(xml.contains("<key>Leaf</key><true/>"));
    assert!(xml.contains("<key>Whole</key><false/>"));
    assert!(xml.contains("<key>UUID</key><string>52584E55-D150-4000-8000-000000000002</string>"));

    // RFC 4648 base64: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] -> "ABEiM0RV"
    assert_eq!(
        format_iokit_mac_data_xml(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        "<data>ABEiM0RV</data>"
    );
    assert_eq!(
        format_iokit_mac_data_xml(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        "<data>////////</data>"
    );
    assert_eq!(
        format_iokit_mac_data_xml(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        "<data>AAAAAAAA</data>"
    );
}

#[test]
fn known_class_lookup_and_ioregistry_matching() {
    for cls in [
        IO_MEDIA_CLASS,
        IO_GUID_PARTITION_SCHEME_CLASS,
        IO_ETHERNET_INTERFACE_CLASS,
        IO_HID_EVENT_SERVICE_CLASS,
        IO_AUDIO_ENGINE_CLASS,
        IO_FRAMEBUFFER_CLASS,
    ] {
        assert!(is_known_iokit_family_class(cls), "missing {}", cls);
    }
    assert!(!is_known_iokit_family_class("UnknownCustomDriver"));

    let mut props = PropMap::new();
    props.insert(K_IO_BSD_NAME_KEY, OsValue::string("disk0s2"));
    props.insert(K_IO_MEDIA_LEAF_KEY, OsValue::Bool(true));
    props.insert(K_IO_MEDIA_PREFERRED_BLOCK_SIZE_KEY, OsValue::u64(4096));
    let entry = RegistryEntry::new("disk0s2", IO_MEDIA_CLASS, props);
    assert!(entry.conforms_to(IO_STORAGE_CLASS));
    assert!(os_value_matches(
        &entry.get_property(K_IO_BSD_NAME_KEY).unwrap(),
        &OsValue::string("disk0s2")
    ));
    assert!(os_value_matches(
        &entry.get_property(K_IO_MEDIA_PREFERRED_BLOCK_SIZE_KEY).unwrap(),
        &OsValue::u32(4096)
    ));
}
