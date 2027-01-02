#![forbid(unsafe_code)]

use rxnu_storage::vhd_vhdx_spec::{
    encode_vhd_dynamic_header_1024, encode_vhd_footer_512, encode_vhdx_header_4k,
    parse_vhd_dynamic_header, parse_vhd_footer, parse_vhdx_header, resolve_vhd_dynamic_lba,
    vhdx_crc32c, VhdDynamicHeaderWire, VhdFooterWire, VhdSectorMapping, VhdxBatEntry,
    VhdxHeaderWire, VHDX_BAT_STATE_FULLY_PRESENT, VHDX_BAT_STATE_NOT_PRESENT,
    VHDX_BAT_STATE_PARTIALLY_PRESENT, VHDX_BAT_STATE_UNMAPPED, VHDX_BAT_STATE_ZERO,
    VHDX_FILE_ID_SIG, VHDX_HEADER_SIG, VHDX_REGION_BAT_GUID, VHDX_REGION_METADATA_GUID,
    VHDX_REGION_SIG, VHD_BAT_SPARSE, VHD_COOKIE, VHD_DISK_DYNAMIC, VHD_DISK_DIFFERENCING,
    VHD_DISK_FIXED, VHD_DYN_COOKIE,
};

fn sample_footer() -> VhdFooterWire {
    VhdFooterWire {
        cookie: VHD_COOKIE,
        features: 2,
        file_format_version: 0x0001_0000,
        data_offset: 512,
        timestamp: 0x2000_0000,
        original_size: 16 * 1024 * 1024,
        current_size: 16 * 1024 * 1024,
        disk_type: VHD_DISK_DYNAMIC,
        checksum: 0,
        unique_id: [0xAB; 16],
        saved_state: 0,
    }
}

#[test]
fn vhd_footer_roundtrip_and_checksum_tamper() {
    let f = sample_footer();
    let wire = encode_vhd_footer_512(&f);
    assert_eq!(&wire[0..8], b"conectix");
    let parsed = parse_vhd_footer(&wire).expect("valid VHD footer");
    assert_eq!(parsed.disk_type, VHD_DISK_DYNAMIC);
    assert_eq!(parsed.current_size, 16 * 1024 * 1024);
    assert_eq!(parsed.unique_id, [0xAB; 16]);
    assert_eq!([VHD_DISK_FIXED, VHD_DISK_DYNAMIC, VHD_DISK_DIFFERENCING], [2, 3, 4]);

    let mut bad = wire;
    bad[50] ^= 0x01;
    assert!(parse_vhd_footer(&bad).is_none());
}

#[test]
fn vhd_dynamic_header_roundtrip_and_tamper() {
    let dyn_hdr = VhdDynamicHeaderWire {
        cookie: VHD_DYN_COOKIE,
        data_offset: u64::MAX,
        table_offset: 1536,
        header_version: 0x0001_0000,
        max_table_entries: 8,
        block_size: 2 * 1024 * 1024,
        checksum: 0,
    };
    let wire = encode_vhd_dynamic_header_1024(&dyn_hdr);
    assert_eq!(&wire[0..8], b"cxsparse");
    let parsed = parse_vhd_dynamic_header(&wire).expect("valid VHD dynamic header");
    assert_eq!(parsed.block_size, 2 * 1024 * 1024);
    assert_eq!(parsed.max_table_entries, 8);

    let mut bad = wire;
    bad[20] ^= 0xFF;
    assert!(parse_vhd_dynamic_header(&bad).is_none());
}

#[test]
fn vhd_dynamic_bat_and_msb_bitmap_resolution() {
    let dyn_hdr = VhdDynamicHeaderWire {
        cookie: VHD_DYN_COOKIE,
        data_offset: u64::MAX,
        table_offset: 1536,
        header_version: 0x0001_0000,
        max_table_entries: 4,
        block_size: 2 * 1024 * 1024, // 4096 sectors/block, 1 bitmap sector
        checksum: 0,
    };
    let bat = [VHD_BAT_SPARSE, 100u32, VHD_BAT_SPARSE, VHD_BAT_SPARSE];

    // Block 0 is sparse.
    assert_eq!(
        resolve_vhd_dynamic_lba(&dyn_hdr, &bat, 5, |_, _| Some(0xFF)),
        Some(VhdSectorMapping::Sparse)
    );
    // Block 1, sector 0 has MSB bit 0x80 set -> present at LBA (100 + 1 + 0).
    assert_eq!(
        resolve_vhd_dynamic_lba(&dyn_hdr, &bat, 4096, |blk_off, bm_idx| {
            assert_eq!(blk_off, 100 * 512);
            assert_eq!(bm_idx, 0);
            Some(0x80)
        }),
        Some(VhdSectorMapping::Present {
            host_byte_offset: 101 * 512,
        })
    );
    // Block 1, sector 1 with only MSB bit 0x80 set -> sparse.
    assert_eq!(
        resolve_vhd_dynamic_lba(&dyn_hdr, &bat, 4097, |_, _| Some(0x80)),
        Some(VhdSectorMapping::Sparse)
    );
}

#[test]
fn vhdx_header_crc32c_roundtrip_and_tamper() {
    assert_eq!(&VHDX_FILE_ID_SIG, b"vhdxfile");
    assert_eq!(VHDX_HEADER_SIG, 0x6461_6568);
    assert_eq!(VHDX_REGION_SIG, 0x6967_6572);
    assert_eq!(vhdx_crc32c(b"123456789"), 0xE306_9283);

    let hdr = VhdxHeaderWire {
        signature: VHDX_HEADER_SIG,
        checksum: 0,
        sequence_number: 42,
        file_write_guid: VHDX_REGION_BAT_GUID,
        data_write_guid: VHDX_REGION_METADATA_GUID,
        log_guid: [0u8; 16],
        log_version: 0,
        version: 1,
        log_length: 1024 * 1024,
        log_offset: 1024 * 1024,
    };
    let wire = encode_vhdx_header_4k(&hdr);
    let parsed = parse_vhdx_header(&wire).expect("valid VHDX header");
    assert_eq!(parsed.sequence_number, 42);
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.log_length, 1024 * 1024);

    let mut bad = wire;
    bad[100] ^= 0x01;
    assert!(parse_vhdx_header(&bad).is_none());
}

#[test]
fn vhdx_bat_entry_encode_decode_states() {
    let states = [
        VHDX_BAT_STATE_NOT_PRESENT,
        VHDX_BAT_STATE_ZERO,
        VHDX_BAT_STATE_UNMAPPED,
        VHDX_BAT_STATE_FULLY_PRESENT,
        VHDX_BAT_STATE_PARTIALLY_PRESENT,
    ];
    for st in states {
        let entry = VhdxBatEntry {
            state: st,
            file_offset_mb: 16,
        };
        let raw = entry.encode();
        let decoded = VhdxBatEntry::decode(raw);
        assert_eq!(decoded, entry);
        assert_eq!(decoded.file_offset_bytes(), 16 * 1024 * 1024);
    }
}
