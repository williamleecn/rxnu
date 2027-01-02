#![forbid(unsafe_code)]

use rxnu_fat32::iso9660_eltorito_spec::{
    el_torito_word_sum, encode_boot_record_2048, encode_both_endian_u16, encode_both_endian_u32,
    encode_el_torito_boot_entry, encode_el_torito_section_header,
    encode_el_torito_validation_entry, encode_iso_dir_record, encode_pvd_2048,
    encode_vd_terminator_2048, is_vd_terminator, parse_boot_record, parse_both_endian_u16,
    parse_both_endian_u32, parse_el_torito_boot_entry, parse_el_torito_section_header,
    parse_el_torito_validation_entry, parse_iso_dir_record, parse_pvd, ElToritoBootEntry,
    ElToritoSectionHeader, IsoDirRecord, IsoPrimaryVolumeDescriptor, EL_TORITO_BOOTABLE,
    EL_TORITO_NON_BOOTABLE, EL_TORITO_PLATFORM_EFI, EL_TORITO_PLATFORM_X86,
    EL_TORITO_SECTION_FINAL, ISO9660_BLOCK_SIZE, ISO9660_VD_START_SECTOR, ISO_DIR_FLAG_DIRECTORY,
};

#[test]
fn both_endian_u16_and_u32_roundtrip_and_mismatch() {
    let e16 = encode_both_endian_u16(2048);
    assert_eq!(parse_both_endian_u16(&e16), Some(2048));
    let mut bad16 = e16;
    bad16[3] ^= 0xFF;
    assert_eq!(parse_both_endian_u16(&bad16), None);

    let e32 = encode_both_endian_u32(0x1234_5678);
    assert_eq!(parse_both_endian_u32(&e32), Some(0x1234_5678));
    let mut bad32 = e32;
    bad32[7] ^= 0x01;
    assert_eq!(parse_both_endian_u32(&bad32), None);
}

#[test]
fn pvd_boot_record_and_terminator_roundtrip() {
    let mut system_id = [b' '; 32];
    system_id[..4].copy_from_slice(b"RXNU");
    let mut volume_id = [b' '; 32];
    volume_id[..10].copy_from_slice(b"MACOS_BOOT");

    let pvd = IsoPrimaryVolumeDescriptor {
        system_id,
        volume_id,
        volume_space_size: 4096,
        volume_set_size: 1,
        volume_sequence_number: 1,
        logical_block_size: ISO9660_BLOCK_SIZE as u16,
        path_table_size: 10,
        root_dir_record: [0u8; 34],
    };
    let pvd_block = encode_pvd_2048(&pvd);
    assert_eq!(pvd_block[0], 1);
    assert_eq!(&pvd_block[1..6], b"CD001");
    let parsed_pvd = parse_pvd(&pvd_block).expect("valid PVD should parse");
    assert_eq!(parsed_pvd, pvd);
    assert_eq!(parsed_pvd.system_id_str(), "RXNU");
    assert_eq!(parsed_pvd.volume_id_str(), "MACOS_BOOT");

    let boot_block = encode_boot_record_2048(20);
    let br = parse_boot_record(&boot_block).expect("valid boot record should parse");
    assert!(br.is_el_torito());
    assert_eq!(br.boot_catalog_lba, 20);

    let term = encode_vd_terminator_2048();
    assert!(is_vd_terminator(&term));
    assert!(!is_vd_terminator(&pvd_block));
    assert_eq!(ISO9660_VD_START_SECTOR, 16);
}

#[test]
fn iso_dir_record_roundtrip_and_dir_flag() {
    let rec = IsoDirRecord {
        record_len: 0,
        ext_attr_len: 0,
        extent_lba: 22,
        data_len: 2048,
        file_flags: ISO_DIR_FLAG_DIRECTORY,
        file_unit_size: 0,
        interleave_gap_size: 0,
        vol_seq_number: 1,
        name_bytes: b"EFI".to_vec(),
    };
    let encoded = encode_iso_dir_record(&rec);
    assert_eq!(encoded.len() % 2, 0);
    let (parsed, consumed) = parse_iso_dir_record(&encoded).expect("dir record should parse");
    assert_eq!(consumed, encoded.len());
    assert_eq!(parsed.extent_lba, 22);
    assert_eq!(parsed.data_len, 2048);
    assert!(parsed.is_dir());
    assert_eq!(parsed.name_str(), "EFI");
    assert_eq!(parsed.vol_seq_number, 1);
}

#[test]
fn el_torito_validation_entry_checksum_roundtrip_and_tamper() {
    let raw = encode_el_torito_validation_entry(EL_TORITO_PLATFORM_X86, "RXNU BUILD");
    assert_eq!(el_torito_word_sum(&raw), 0);
    let parsed =
        parse_el_torito_validation_entry(&raw).expect("valid El Torito validation entry");
    assert_eq!(parsed.header_id, 0x01);
    assert_eq!(parsed.platform_id, EL_TORITO_PLATFORM_X86);
    assert_eq!(parsed.key_bytes, [0x55, 0xAA]);

    let mut tampered = raw;
    tampered[5] ^= 0x01;
    assert!(parse_el_torito_validation_entry(&tampered).is_none());
}

#[test]
fn el_torito_initial_and_efi_section_entries_roundtrip() {
    let bios = ElToritoBootEntry {
        boot_indicator: EL_TORITO_BOOTABLE,
        boot_media_type: 0,
        load_segment: 0,
        system_type: 0,
        sector_count: 4,
        load_rba: 30,
    };
    let bios_raw = encode_el_torito_boot_entry(&bios);
    let bios_parsed = parse_el_torito_boot_entry(&bios_raw).expect("BIOS boot entry");
    assert!(bios_parsed.is_bootable());
    assert_eq!(bios_parsed, bios);

    let sec = ElToritoSectionHeader {
        header_indicator: EL_TORITO_SECTION_FINAL,
        platform_id: EL_TORITO_PLATFORM_EFI,
        num_entries: 1,
        id_string: [0u8; 28],
    };
    let sec_raw = encode_el_torito_section_header(&sec);
    let sec_parsed = parse_el_torito_section_header(&sec_raw).expect("EFI section header");
    assert_eq!(sec_parsed.platform_id, EL_TORITO_PLATFORM_EFI);
    assert_eq!(sec_parsed.num_entries, 1);

    let efi_entry = ElToritoBootEntry {
        boot_indicator: EL_TORITO_NON_BOOTABLE,
        boot_media_type: 0,
        load_segment: 0,
        system_type: 0xEF,
        sector_count: 1,
        load_rba: 40,
    };
    let efi_parsed = parse_el_torito_boot_entry(&encode_el_torito_boot_entry(&efi_entry))
        .expect("EFI boot entry");
    assert!(!efi_parsed.is_bootable());
    assert_eq!(efi_parsed.system_type, 0xEF);
    assert_eq!(efi_parsed.load_rba, 40);
}
