#![forbid(unsafe_code)]

//! Wave 33 Track 6 (Phase 214): DMTF `SMBIOS 3.0` (`_SM3_`) Entry Point and
//! Apple Mac hardware structure table tests.

use rxnu_boot_proto::smbios3_apple_mac_spec::*;

#[test]
fn smbios3_entry_point_encode_parse_and_checksum() {
    let ep = Smbios3EntryPoint::new(512, 0x0000_0000_7F80_0000, 3);
    let raw = ep.encode();
    assert_eq!(raw.len(), SMBIOS3_ENTRY_POINT_LEN);
    assert_eq!(&raw[0..5], b"_SM3_");
    assert!(Smbios3EntryPoint::checksum_valid(&raw));

    let parsed = Smbios3EntryPoint::parse(&raw).unwrap();
    assert_eq!(parsed.length, 24);
    assert_eq!(parsed.major_version, 3);
    assert_eq!(parsed.minor_version, 3);
    assert_eq!(parsed.entry_point_rev, 1);
    assert_eq!(parsed.table_max_size, 512);
    assert_eq!(parsed.table_address, 0x0000_0000_7F80_0000);
}

#[test]
fn smbios3_entry_point_rejects_corrupted_anchor_and_checksum() {
    let ep = Smbios3EntryPoint::new(256, 0x1000, 2);
    let mut bad_csum = ep.encode();
    bad_csum[8] ^= 0x01;
    assert_eq!(
        Smbios3EntryPoint::parse(&bad_csum),
        Err(SmbiosError::InvalidChecksum)
    );

    let mut bad_anchor = ep.encode();
    bad_anchor[3] = b'2';
    assert_eq!(
        Smbios3EntryPoint::parse(&bad_anchor),
        Err(SmbiosError::InvalidAnchor)
    );

    assert_eq!(
        Smbios3EntryPoint::parse(&bad_anchor[..12]),
        Err(SmbiosError::BufferTooSmall)
    );
}

#[test]
fn apple_mac_smbios3_bundle_decodes_all_types_cleanly() {
    let mut table = [0u8; 512];
    let uuid = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    let (ep, len) = build_apple_mac_smbios3_bundle(
        &mut table,
        0x0000_0000_8000_0000,
        "MacPro7,1",
        "F5K12345ABCD",
        uuid,
    )
    .unwrap();
    let ep_bytes = ep.encode();
    assert_eq!(Smbios3EntryPoint::parse(&ep_bytes).unwrap().table_max_size, len as u32);

    let mut cursor = SmbiosTableCursor::new(&table[..len]);
    let s0 = cursor.next_struct().unwrap().unwrap();
    let bios = decode_bios_info(&s0).unwrap();
    assert_eq!(bios.vendor, "Apple Inc.");
    assert_eq!(bios.version, "2020.41.1.0.0");

    let s1 = cursor.next_struct().unwrap().unwrap();
    let sys = decode_system_info(&s1).unwrap();
    assert_eq!(sys.manufacturer, "Apple Inc.");
    assert_eq!(sys.product_name, "MacPro7,1");
    assert_eq!(sys.serial_number, "F5K12345ABCD");
    assert_eq!(sys.uuid, uuid);
    assert_eq!(sys.family, "Mac");

    let s2 = cursor.next_struct().unwrap().unwrap();
    let bb = decode_baseboard_info(&s2).unwrap();
    assert_eq!(bb.manufacturer, "Apple Inc.");
    assert_eq!(bb.version, "MacPro7,1");

    let s4 = cursor.next_struct().unwrap().unwrap();
    let cpu = decode_processor_info(&s4).unwrap();
    assert_eq!(cpu.core_count, 8);
    assert_eq!(cpu.thread_count, 16);
    assert_eq!(cpu.max_speed_mhz, 3500);

    let s17 = cursor.next_struct().unwrap().unwrap();
    let mem = decode_memory_device(&s17).unwrap();
    assert_eq!(mem.size_mb, 16384);
    assert_eq!(mem.speed_mts, 2933);
    assert_eq!(mem.device_locator, "DIMM0");

    let s127 = cursor.next_struct().unwrap().unwrap();
    assert_eq!(s127.struct_type, SMBIOS_TYPE_END_OF_TABLE);
    assert!(cursor.next_struct().unwrap().is_none());
}

#[test]
fn smbios_cursor_rejects_unterminated_string_table() {
    let bad = [SMBIOS_TYPE_BIOS_INFO, 4, 0, 0, b'A', b'B', b'C'];
    let mut cursor = SmbiosTableCursor::new(&bad);
    assert_eq!(cursor.next_struct(), Err(SmbiosError::MalformedStructure));
}

#[test]
fn bundle_builder_returns_buffer_too_small_safely() {
    let mut tiny = [0u8; 32];
    assert_eq!(
        build_apple_mac_smbios3_bundle(&mut tiny, 0x1000, "iMacPro1,1", "C02X", [0; 16]),
        Err(SmbiosError::BufferTooSmall)
    );
}
