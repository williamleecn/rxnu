#![forbid(unsafe_code)]

//! Wave 35 Track 6 (Phase 234): Zero-alloc UEFI `ESP` / Apple `Preboot` Bless &
//! `.disk_label` boot-picker discovery tests.

use rxnu_boot_proto::bless_esp_bootpicker_spec::*;

#[test]
fn canonical_preboot_and_esp_templates_are_defined() {
    assert_eq!(
        PREBOOT_UUID_BOOT_EFI_TEMPLATE,
        "\\<UUID>\\System\\Library\\CoreServices\\boot.efi"
    );
    assert!(CANONICAL_BOOT_PATHS.contains(&CORE_SERVICES_BOOT_EFI));
    assert!(CANONICAL_BOOT_PATHS.contains(&EFI_BOOT_BOOTX64));
    assert!(CANONICAL_BOOT_PATHS.contains(&EFI_OPENCORE_EFI));
    assert!(CANONICAL_BOOT_PATHS.contains(&EFI_RXNU_BOOTX64));
}

#[test]
fn parse_preboot_uuid_dir_and_canonical_format_roundtrip() {
    let upper = b"7C436110-AB2A-4BBB-A880-FE41995C9F82";
    let lower = b"7c436110-ab2a-4bbb-a880-fe41995c9f82";
    let u1 = parse_preboot_uuid_dir(upper).unwrap();
    let u2 = parse_preboot_uuid_dir(lower).unwrap();
    assert_eq!(u1, u2);

    let mut out = [0u8; 36];
    assert_eq!(
        format_uuid_canonical(&u1, true, &mut out),
        "7C436110-AB2A-4BBB-A880-FE41995C9F82"
    );
    assert_eq!(
        format_uuid_canonical(&u1, false, &mut out),
        "7c436110-ab2a-4bbb-a880-fe41995c9f82"
    );
}

#[test]
fn parse_preboot_uuid_dir_rejects_malformed_segments() {
    assert!(parse_preboot_uuid_dir(b"too-short").is_none());
    assert!(parse_preboot_uuid_dir(b"7C436110_AB2A-4BBB-A880-FE41995C9F82").is_none());
    assert!(parse_preboot_uuid_dir(b"7C436110-AB2A-4BBB-A880-FE41995C9F8Z").is_none());
}

#[test]
fn apple_disk_label_header_validates_version_and_bitmap_size() {
    let mut buf = [0u8; 5 + 12 * 4];
    buf[0] = APPLE_DISK_LABEL_VERSION;
    buf[1..3].copy_from_slice(&12u16.to_be_bytes());
    buf[3..5].copy_from_slice(&4u16.to_be_bytes());
    let hdr = parse_apple_disk_label_header(&buf).unwrap();
    assert_eq!(hdr.version, 1);
    assert_eq!(hdr.width, 12);
    assert_eq!(hdr.height, 4);
    assert_eq!(hdr.pixel_bytes, 48);

    // Truncated pixel payload rejected
    assert!(parse_apple_disk_label_header(&buf[..buf.len() - 1]).is_none());
    // Wrong version rejected
    buf[0] = 2;
    assert!(parse_apple_disk_label_header(&buf).is_none());
}

#[test]
fn extract_plist_string_value_reads_system_version_keys_without_alloc() {
    let xml = br#"<plist version="1.0"><dict>
        <key>ProductBuildVersion</key>
        <string>25A354</string>
        <key>ProductUserVisibleVersion</key>
        <string>26.0</string>
        <key>ProductVersion</key>
        <string>26.0.1</string>
    </dict></plist>"#;
    assert_eq!(
        extract_plist_string_value(xml, b"ProductBuildVersion"),
        Some("25A354")
    );
    assert_eq!(
        extract_plist_string_value(xml, b"ProductUserVisibleVersion"),
        Some("26.0")
    );
    assert_eq!(
        extract_plist_string_value(xml, b"ProductVersion"),
        Some("26.0.1")
    );
    assert_eq!(extract_plist_string_value(xml, b"MissingKey"), None);
}
