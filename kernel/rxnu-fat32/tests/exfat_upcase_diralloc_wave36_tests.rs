#![forbid(unsafe_code)]

use rxnu_fat32::exfat_appledouble_darwin25::{
    compute_exfat_name_hash_utf16le, compute_exfat_upcase_checksum, EXFAT_DIR_ENTRY_SIZE,
    EXFAT_ENTRY_FILE, EXFAT_ENTRY_FILE_NAME, EXFAT_ENTRY_STREAM_EXT,
};
use rxnu_fat32::exfat_upcase_dir_mut_spec::{
    build_minimal_ascii_upcase_rle, compress_exfat_upcase_rle, decompress_exfat_upcase_rle,
    delete_exfat_entry_set, find_or_alloc_exfat_dir_slots, verify_upcase_table_checksum,
    EXFAT_UPCASE_ESCAPE,
};

#[test]
fn minimal_ascii_upcase_rle_roundtrip_and_checksum() {
    let raw = build_minimal_ascii_upcase_rle();
    let expected_csum = compute_exfat_upcase_checksum(&raw);
    assert!(verify_upcase_table_checksum(&raw, expected_csum));
    assert!(!verify_upcase_table_checksum(&raw, expected_csum ^ 1));

    let tbl = decompress_exfat_upcase_rle(&raw).expect("valid RLE upcase table");
    assert_eq!(tbl.override_count(), 26);
    assert_eq!(tbl.map_char(b'a' as u16), b'A' as u16);
    assert_eq!(tbl.map_char(b'z' as u16), b'Z' as u16);
    assert_eq!(tbl.map_char(b'A' as u16), b'A' as u16);
    assert_eq!(tbl.map_char(b'5' as u16), b'5' as u16);
}

#[test]
fn upcase_table_case_insensitive_compare_and_name_hash() {
    let raw = build_minimal_ascii_upcase_rle();
    let tbl = decompress_exfat_upcase_rle(&raw).unwrap();

    assert!(tbl.equals_ignore_case("MacOS_Installer.dmg", "macos_installer.DMG"));
    assert!(!tbl.equals_ignore_case("foo.txt", "bar.txt"));

    let upper: Vec<u16> = "MACOS.DMG".encode_utf16().collect();
    assert_eq!(
        tbl.name_hash_str("macos.dmg"),
        Some(compute_exfat_name_hash_utf16le(&upper))
    );
    assert_eq!(tbl.name_hash_str(""), None);
}

#[test]
fn upcase_rle_rejects_truncated_escape_zero_skip_and_odd_len() {
    assert!(decompress_exfat_upcase_rle(&[0x00]).is_none());
    assert!(decompress_exfat_upcase_rle(&EXFAT_UPCASE_ESCAPE.to_le_bytes()).is_none());

    let mut zero_skip = Vec::new();
    zero_skip.extend_from_slice(&EXFAT_UPCASE_ESCAPE.to_le_bytes());
    zero_skip.extend_from_slice(&0u16.to_le_bytes());
    assert!(decompress_exfat_upcase_rle(&zero_skip).is_none());

    let custom = compress_exfat_upcase_rle(&[(0x00E0, 0x00C0)]);
    let tbl = decompress_exfat_upcase_rle(&custom).expect("Latin-1 accent mapping");
    assert_eq!(tbl.map_char(0x00E0), 0x00C0);
}

#[test]
fn find_or_alloc_exfat_dir_slots_reuses_tombstones_and_eod() {
    let mut dir = vec![0u8; 8 * EXFAT_DIR_ENTRY_SIZE];
    // Mark slots 0..3 as active entry set.
    dir[0] = EXFAT_ENTRY_FILE;
    dir[EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_STREAM_EXT;
    dir[2 * EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_FILE_NAME;
    // Mark slots 3..5 as deleted tombstones (bit 7 clear).
    dir[3 * EXFAT_DIR_ENTRY_SIZE] = 0x05;
    dir[4 * EXFAT_DIR_ENTRY_SIZE] = 0x40;
    // Slot 5 active, slots 6..8 are 0x00 (end-of-directory).
    dir[5 * EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_FILE;

    assert_eq!(find_or_alloc_exfat_dir_slots(&dir, 2), Some(3));
    assert_eq!(find_or_alloc_exfat_dir_slots(&dir, 3), None);
    assert_eq!(find_or_alloc_exfat_dir_slots(&dir, 0), None);
}

#[test]
fn delete_exfat_entry_set_clears_high_bit_on_all_entries() {
    let mut dir = vec![0u8; 5 * EXFAT_DIR_ENTRY_SIZE];
    // Active 3-slot entry set at slot 1 (`0x85`, `0xC0`, `0xC1`).
    dir[EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_FILE;
    dir[EXFAT_DIR_ENTRY_SIZE + 1] = 2; // secondary_count
    dir[2 * EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_STREAM_EXT;
    dir[3 * EXFAT_DIR_ENTRY_SIZE] = EXFAT_ENTRY_FILE_NAME;

    assert_eq!(delete_exfat_entry_set(&mut dir, 0), None);
    assert_eq!(delete_exfat_entry_set(&mut dir, 1), Some(3));
    assert_eq!(dir[EXFAT_DIR_ENTRY_SIZE], 0x05);
    assert_eq!(dir[2 * EXFAT_DIR_ENTRY_SIZE], 0x40);
    assert_eq!(dir[3 * EXFAT_DIR_ENTRY_SIZE], 0x41);

    // Now slots 0..5 are all free.
    assert_eq!(find_or_alloc_exfat_dir_slots(&dir, 4), Some(0));
}
