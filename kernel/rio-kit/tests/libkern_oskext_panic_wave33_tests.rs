#![forbid(unsafe_code)]

//! Wave 33 Track 3 (Phase 211) integration tests for `rio_kit::libkern_oskext_panic_darwin25`.

use rio_kit::libkern_oskext_panic_darwin25::*;

#[test]
fn osreturn_metaclass_and_oskext_error_codes_match_xnu_12377() {
    assert_eq!(SYS_LIBKERN, (0x37u32 << 26) as i32);
    assert_eq!(SUB_LIBKERN_COMMON, 0);
    assert_eq!(SUB_LIBKERN_METACLASS, 1 << 14);
    assert_eq!(SUB_LIBKERN_KEXT, 2 << 14);

    assert_eq!(os_return_system(K_OS_KEXT_RETURN_NOT_FOUND), 0x37);
    assert_eq!(os_return_sub(K_OS_KEXT_RETURN_NOT_FOUND), 2);
    assert_eq!(os_return_code(K_OS_KEXT_RETURN_NOT_FOUND), 0x06);

    assert_eq!(K_OS_RETURN_SUCCESS, 0);
    assert_eq!(K_OS_RETURN_ERROR, SYS_LIBKERN | 1);
    assert_eq!(K_OS_META_CLASS_INTERNAL, SYS_LIBKERN | (1 << 14) | 1);
    assert_eq!(K_OS_META_CLASS_HAS_INSTANCES, SYS_LIBKERN | (1 << 14) | 2);
    assert_eq!(K_OS_META_CLASS_DUPLICATE_CLASS, SYS_LIBKERN | (1 << 14) | 10);
    assert_eq!(K_OS_META_CLASS_NO_KEXT, SYS_LIBKERN | (1 << 14) | 11);

    assert_eq!(K_OS_KEXT_RETURN_INTERNAL_ERROR, SYS_LIBKERN | (2 << 14) | 0x01);
    assert_eq!(K_OS_KEXT_RETURN_NO_MEMORY, SYS_LIBKERN | (2 << 14) | 0x02);
    assert_eq!(K_OS_KEXT_RETURN_DISABLED, SYS_LIBKERN | (2 << 14) | 0x0a);
    assert_eq!(K_OS_KEXT_RETURN_DEFERRED, SYS_LIBKERN | (2 << 14) | 0x11);
    assert_eq!(K_OS_KEXT_RETURN_IN_USE, SYS_LIBKERN | (2 << 14) | 0x18);
    assert_eq!(K_OS_KEXT_RETURN_SYSTEM_POLICY, SYS_LIBKERN | (2 << 14) | 0x1b);
    assert_eq!(K_OS_KEXT_RETURN_KC_LOAD_FAILURE, SYS_LIBKERN | (2 << 14) | 0x1c);
    assert_eq!(
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE_SYSTEM_KC | K_OS_KEXT_RETURN_KC_LOAD_FAILURE_AUX_KC,
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE_BOTH
    );

    assert_eq!(
        os_kext_return_name(K_OS_KEXT_RETURN_SYSTEM_POLICY),
        Some("kOSKextReturnSystemPolicy")
    );
    assert_eq!(os_kext_return_name(K_OS_META_CLASS_NO_SUPER), Some("kOSMetaClassNoSuper"));
    assert_eq!(os_kext_return_name(0x1234_5678), None);
}

#[test]
fn osmalloc_tag_table_accounting_and_leak_detection() {
    let mut table = OsMallocTagTable::new();
    assert_eq!(table.tag_alloc("", OSMT_DEFAULT), Err(OsMallocError::InvalidTagName));
    let long_name = "a".repeat(OSMT_MAX_NAME);
    assert_eq!(
        table.tag_alloc(&long_name, OSMT_DEFAULT),
        Err(OsMallocError::InvalidTagName)
    );

    let tag = table.tag_alloc("com.apple.driver.AppleVirtIO", OSMT_PAGEABLE).unwrap();
    table.record_alloc(tag, 4096).unwrap();
    table.record_alloc(tag, 512).unwrap();
    assert_eq!(table.get(tag).unwrap().active_bytes(), 4608);
    assert_eq!(table.leaked_tags().len(), 1);
    assert_eq!(table.tag_free(tag), Err(OsMallocError::TagInUse));

    table.record_free(tag, 4096).unwrap();
    table.record_free(tag, 512).unwrap();
    assert_eq!(table.get(tag).unwrap().active_bytes(), 0);
    assert!(table.leaked_tags().is_empty());
    assert_eq!(table.record_free(tag, 1), Err(OsMallocError::DoubleFree));

    table.tag_free(tag).unwrap();
    assert_eq!(table.record_alloc(tag, 16), Err(OsMallocError::TagReleased));
    assert_eq!(table.tag_free(tag), Err(OsMallocError::TagReleased));
}

#[test]
fn osmalloc_unknown_tag_errors() {
    let mut table = OsMallocTagTable::new();
    assert_eq!(table.record_alloc(99, 64), Err(OsMallocError::UnknownTag));
    assert_eq!(table.record_free(99, 64), Err(OsMallocError::UnknownTag));
    assert_eq!(table.tag_free(99), Err(OsMallocError::UnknownTag));
}

#[test]
fn kext_request_predicates_and_privilege_classification() {
    assert_eq!(KEXT_REQUEST_PREDICATE_KEY, "Kext Request Predicate");
    assert_eq!(KEXT_REQUEST_ARGUMENTS_KEY, "Kext Request Arguments");
    assert_eq!(KEXT_REQUEST_PREDICATE_GET_LOADED, "Get Loaded Kext Info");
    assert_eq!(
        KEXT_REQUEST_PREDICATE_GET_LOADED_BY_UUID,
        "Get Loaded Kext Info By UUID"
    );
    assert_eq!(KEXT_REQUEST_PREDICATE_LOAD, "Load");
    assert_eq!(KEXT_REQUEST_PREDICATE_UNLOAD, "Unload");
    assert_eq!(KEXT_REQUEST_PREDICATE_START, "Start");
    assert_eq!(KEXT_REQUEST_PREDICATE_STOP, "Stop");
    assert_eq!(KEXT_REQUEST_PREDICATE_GET_KERNEL_REQUESTS, "Get Kernel Requests");

    assert!(!is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_GET_LOADED));
    assert!(!is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_GET_LOADED_BY_UUID));
    assert!(is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_LOAD));
    assert!(is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_UNLOAD));
    assert!(is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_START));
    assert!(is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_STOP));
    assert!(is_privileged_kext_request_predicate(KEXT_REQUEST_PREDICATE_GET_KERNEL_REQUESTS));
}

#[test]
fn kext_panic_report_exact_prefix_and_substring_roundtrip() {
    let cases = [
        ("com.apple.driver.AppleUSBXHCI", ">!UXHCI"),
        ("com.apple.iokit.IOStorageFamily", "|IO!S!F"),
        ("com.apple.security.sandbox", "$sandbox"),
        ("com.apple.AppleBluetoothController", "@!A!B!C"),
        ("com.apple.driver.AppleIntelKBLGraphics", ">!A!IKBLGraphics"),
        ("org.rxnu.CustomDriver", "org.rxnu.CustomDriver"),
    ];
    for (full, expected_compact) in cases {
        let encoded = encode_kext_panic_summary(full);
        assert_eq!(encoded, expected_compact, "encode mismatch for {}", full);
        let decoded = decode_kext_panic_summary(&encoded);
        assert_eq!(decoded, full, "roundtrip mismatch for {}", full);
    }
}

#[test]
fn oskext_load_info_wire_record_fields() {
    let info = OsKextLoadInfoWire {
        load_tag: 1,
        bundle_id: String::from(OS_KEXT_KERNEL_IDENTIFIER),
        version: String::from("25.0.0"),
        load_address: 0xFFFF_FF80_0020_0000,
        load_size: 0x0040_0000,
        wired_size: 0x0040_0000,
        started: true,
    };
    assert_eq!(info.bundle_id, "__kernel__");
    assert_ne!(info.load_tag, OS_KEXT_INVALID_LOAD_TAG);
    assert!(info.started);
}
