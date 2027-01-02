#![forbid(unsafe_code)]

use rxnu_fat32::exfat_appledouble_darwin25::{
    compute_exfat_boot_checksum, compute_exfat_dirset_checksum, compute_exfat_name_hash_utf16le,
    compute_exfat_upcase_checksum, encode_appledouble_v2_finder_rsrc, extract_appledouble_entry,
    parse_appledouble_v2, parse_exfat_boot_sector, AD_ID_FINDER_INFO, AD_ID_RESOURCE_FORK,
    APPLEDOUBLE_FILLER_MACOSX, APPLEDOUBLE_HEADER_SIZE, APPLEDOUBLE_MAGIC, APPLEDOUBLE_VERSION_2,
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HDR_MAGIC, ATTR_HIDDEN, ATTR_READ_ONLY, ATTR_SYSTEM,
    EXFAT_BOOT_SIGNATURE, EXFAT_ENTRY_BITMAP, EXFAT_ENTRY_FILE, EXFAT_ENTRY_FILE_NAME,
    EXFAT_ENTRY_STREAM_EXT, EXFAT_ENTRY_UPCASE, EXFAT_ENTRY_VOLUME_LABEL,
    EXFAT_FLAG_ALLOC_POSSIBLE, EXFAT_FLAG_NO_FAT_CHAIN, EXFAT_OEM_NAME, EXFAT_VERSION_1_00,
};

fn build_valid_exfat_boot_sector() -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    s[3..11].copy_from_slice(&EXFAT_OEM_NAME);
    // [11..64] MustBeZero stays zeroed
    s[64..72].copy_from_slice(&2048u64.to_le_bytes()); // partition_offset
    s[72..80].copy_from_slice(&262_144u64.to_le_bytes()); // volume_length
    s[80..84].copy_from_slice(&24u32.to_le_bytes()); // fat_offset
    s[84..88].copy_from_slice(&256u32.to_le_bytes()); // fat_length
    s[88..92].copy_from_slice(&536u32.to_le_bytes()); // cluster_heap_offset
    s[92..96].copy_from_slice(&32_700u32.to_le_bytes()); // cluster_count
    s[96..100].copy_from_slice(&4u32.to_le_bytes()); // first_cluster_of_root_dir
    s[100..104].copy_from_slice(&0x1234_ABCDu32.to_le_bytes()); // volume_serial_number
    s[104..106].copy_from_slice(&EXFAT_VERSION_1_00.to_le_bytes());
    s[106..108].copy_from_slice(&0x0002u16.to_le_bytes()); // volume_flags
    s[108] = 9; // 512 B/sector
    s[109] = 3; // 8 sectors/cluster (4 KiB)
    s[110] = 2; // number_of_fats
    s[111] = 0x80; // drive_select
    s[112] = 17; // percent_in_use
    s[510..512].copy_from_slice(&EXFAT_BOOT_SIGNATURE.to_le_bytes());
    s
}

#[test]
fn exfat_constants_match_spec() {
    assert_eq!(EXFAT_ENTRY_BITMAP, 0x81);
    assert_eq!(EXFAT_ENTRY_UPCASE, 0x82);
    assert_eq!(EXFAT_ENTRY_VOLUME_LABEL, 0x83);
    assert_eq!(EXFAT_ENTRY_FILE, 0x85);
    assert_eq!(EXFAT_ENTRY_STREAM_EXT, 0xC0);
    assert_eq!(EXFAT_ENTRY_FILE_NAME, 0xC1);
    assert_eq!(EXFAT_FLAG_ALLOC_POSSIBLE, 0x01);
    assert_eq!(EXFAT_FLAG_NO_FAT_CHAIN, 0x02);
    assert_eq!(ATTR_READ_ONLY, 0x01);
    assert_eq!(ATTR_HIDDEN, 0x02);
    assert_eq!(ATTR_SYSTEM, 0x04);
    assert_eq!(ATTR_DIRECTORY, 0x10);
    assert_eq!(ATTR_ARCHIVE, 0x20);
    assert_eq!(ATTR_HDR_MAGIC, u32::from_be_bytes(*b"ATTR"));
}

#[test]
fn exfat_boot_sector_valid_parse() {
    let sec = build_valid_exfat_boot_sector();
    let info = parse_exfat_boot_sector(&sec).expect("valid exfat boot sector");
    assert_eq!(info.partition_offset, 2048);
    assert_eq!(info.volume_length, 262_144);
    assert_eq!(info.fat_offset, 24);
    assert_eq!(info.fat_length, 256);
    assert_eq!(info.cluster_heap_offset, 536);
    assert_eq!(info.cluster_count, 32_700);
    assert_eq!(info.first_cluster_of_root_dir, 4);
    assert_eq!(info.volume_serial_number, 0x1234_ABCD);
    assert_eq!(info.fs_revision, EXFAT_VERSION_1_00);
    assert_eq!(info.volume_flags, 0x0002);
    assert_eq!(info.bytes_per_sector(), 512);
    assert_eq!(info.sectors_per_cluster(), 8);
    assert_eq!(info.bytes_per_cluster(), 4096);
    assert_eq!(info.number_of_fats, 2);
    assert_eq!(info.percent_in_use, 17);
}

#[test]
fn exfat_boot_sector_rejects_malformed_fields() {
    // Too short
    assert!(parse_exfat_boot_sector(&[0u8; 511]).is_none());

    // Wrong OEM name
    let mut bad_oem = build_valid_exfat_boot_sector();
    bad_oem[3..11].copy_from_slice(b"FAT32   ");
    assert!(parse_exfat_boot_sector(&bad_oem).is_none());

    // Non-zero MustBeZero byte
    let mut bad_mbz = build_valid_exfat_boot_sector();
    bad_mbz[40] = 1;
    assert!(parse_exfat_boot_sector(&bad_mbz).is_none());

    // Bad bytes_per_sector_shift
    let mut bad_bps = build_valid_exfat_boot_sector();
    bad_bps[108] = 13;
    assert!(parse_exfat_boot_sector(&bad_bps).is_none());

    // Cluster shift exceeds 25 - bps_shift
    let mut bad_spc = build_valid_exfat_boot_sector();
    bad_spc[108] = 12;
    bad_spc[109] = 14;
    assert!(parse_exfat_boot_sector(&bad_spc).is_none());

    // Invalid number_of_fats
    let mut bad_fats = build_valid_exfat_boot_sector();
    bad_fats[110] = 3;
    assert!(parse_exfat_boot_sector(&bad_fats).is_none());

    // Overlapping cluster heap offset
    let mut bad_heap = build_valid_exfat_boot_sector();
    bad_heap[88..92].copy_from_slice(&200u32.to_le_bytes());
    assert!(parse_exfat_boot_sector(&bad_heap).is_none());

    // Invalid boot signature
    let mut bad_sig = build_valid_exfat_boot_sector();
    bad_sig[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
    assert!(parse_exfat_boot_sector(&bad_sig).is_none());
}

#[test]
fn exfat_boot_checksum_skips_volatile_fields() {
    let bps = 512usize;
    let mut region = vec![0x5Au8; bps * 11];
    region[0..512].copy_from_slice(&build_valid_exfat_boot_sector());

    let csum1 = compute_exfat_boot_checksum(&region, bps).expect("checksum");
    // Flip VolumeFlags (106, 107) and PercentInUse (112)
    region[106] ^= 0xFF;
    region[107] ^= 0xFF;
    region[112] ^= 0xFF;
    let csum2 = compute_exfat_boot_checksum(&region, bps).expect("checksum");
    assert_eq!(csum1, csum2);

    // Flipping any other byte must change checksum
    region[111] ^= 0x01;
    let csum3 = compute_exfat_boot_checksum(&region, bps).expect("checksum");
    assert_ne!(csum1, csum3);

    // Invalid sector size or truncated region
    assert!(compute_exfat_boot_checksum(&region, 256).is_none());
    assert!(compute_exfat_boot_checksum(&region[..bps * 10], bps).is_none());
}

#[test]
fn exfat_upcase_checksum_matches_reference() {
    let data = [0x01u8, 0x02, 0x80, 0xFF, 0x00, 0x41];
    let mut expected = 0u32;
    for &b in &data {
        expected = (if (expected & 1) != 0 {
            0x8000_0000u32
        } else {
            0u32
        })
        .wrapping_add(expected >> 1)
        .wrapping_add(b as u32);
    }
    assert_eq!(compute_exfat_upcase_checksum(&data), expected);
    assert_eq!(compute_exfat_upcase_checksum(&[]), 0);
}

#[test]
fn exfat_dirset_checksum_skips_bytes_2_and_3() {
    assert!(compute_exfat_dirset_checksum(&[]).is_none());
    assert!(compute_exfat_dirset_checksum(&[0u8; 31]).is_none());

    let mut set = vec![0u8; 96]; // 3 entries: File, StreamExt, FileName
    set[0] = EXFAT_ENTRY_FILE;
    set[1] = 2;
    set[2] = 0xAA;
    set[3] = 0xBB;
    set[32] = EXFAT_ENTRY_STREAM_EXT;
    set[64] = EXFAT_ENTRY_FILE_NAME;

    let c1 = compute_exfat_dirset_checksum(&set).expect("dirset checksum");
    set[2] = 0x11;
    set[3] = 0x22;
    let c2 = compute_exfat_dirset_checksum(&set).expect("dirset checksum");
    assert_eq!(c1, c2);

    set[64] ^= 0x01;
    let c3 = compute_exfat_dirset_checksum(&set).expect("dirset checksum");
    assert_ne!(c1, c3);
}

#[test]
fn exfat_name_hash_utf16le_matches_reference() {
    let name: Vec<u16> = "DARWIN25.TXT".encode_utf16().collect();
    let mut expected = 0u16;
    for &u in &name {
        for b in u.to_le_bytes() {
            expected = (if (expected & 1) != 0 { 0x8000u16 } else { 0u16 })
                .wrapping_add(expected >> 1)
                .wrapping_add(b as u16);
        }
    }
    assert_eq!(compute_exfat_name_hash_utf16le(&name), expected);
    assert_ne!(
        compute_exfat_name_hash_utf16le(&"DARWIN25.TXT".encode_utf16().collect::<Vec<_>>()),
        compute_exfat_name_hash_utf16le(&"darwin25.txt".encode_utf16().collect::<Vec<_>>())
    );
}

#[test]
fn appledouble_v2_roundtrip_finder_and_rsrc() {
    let mut finder = [0u8; 32];
    finder[0..4].copy_from_slice(b"TEXT");
    finder[4..8].copy_from_slice(b"ttxt");
    finder[31] = 0x42;
    let rsrc = b"darwin-resource-fork-payload";

    let encoded = encode_appledouble_v2_finder_rsrc(&finder, rsrc);
    let hdr = parse_appledouble_v2(&encoded).expect("valid appledouble v2");
    assert_eq!(hdr.magic, APPLEDOUBLE_MAGIC);
    assert_eq!(hdr.version, APPLEDOUBLE_VERSION_2);
    assert_eq!(hdr.filler, APPLEDOUBLE_FILLER_MACOSX);
    assert_eq!(hdr.entries.len(), 2);

    assert_eq!(
        extract_appledouble_entry(&encoded, &hdr, AD_ID_FINDER_INFO),
        Some(&finder[..])
    );
    assert_eq!(
        extract_appledouble_entry(&encoded, &hdr, AD_ID_RESOURCE_FORK),
        Some(&rsrc[..])
    );
    assert_eq!(extract_appledouble_entry(&encoded, &hdr, 99), None);
}

#[test]
fn appledouble_v2_rejects_malformed_and_overlapping_entries() {
    // Too short
    assert!(parse_appledouble_v2(&[0u8; APPLEDOUBLE_HEADER_SIZE - 1]).is_none());

    let mut valid = encode_appledouble_v2_finder_rsrc(&[0x11u8; 32], &[0x22u8; 16]);

    // Bad magic
    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0x01;
    assert!(parse_appledouble_v2(&bad_magic).is_none());

    // Bad version
    let mut bad_ver = valid.clone();
    bad_ver[7] = 1;
    assert!(parse_appledouble_v2(&bad_ver).is_none());

    // Truncated descriptor table
    let mut bad_cnt = valid.clone();
    bad_cnt[24..26].copy_from_slice(&50u16.to_be_bytes());
    assert!(parse_appledouble_v2(&bad_cnt).is_none());

    // Entry offset overlaps descriptor table (offset = 10 < 50)
    let mut overlap_hdr = valid.clone();
    overlap_hdr[APPLEDOUBLE_HEADER_SIZE + 4..APPLEDOUBLE_HEADER_SIZE + 8]
        .copy_from_slice(&10u32.to_be_bytes());
    assert!(parse_appledouble_v2(&overlap_hdr).is_none());

    // Entry overflows buffer length
    let mut oob = valid.clone();
    oob[APPLEDOUBLE_HEADER_SIZE + 12 + 8..APPLEDOUBLE_HEADER_SIZE + 12 + 12]
        .copy_from_slice(&999u32.to_be_bytes());
    assert!(parse_appledouble_v2(&oob).is_none());

    // Two entries overlap each other (entry 1 offset = 60, inside entry 0 [50..82])
    let mut overlap_entries = valid.clone();
    overlap_entries[APPLEDOUBLE_HEADER_SIZE + 12 + 4..APPLEDOUBLE_HEADER_SIZE + 12 + 8]
        .copy_from_slice(&60u32.to_be_bytes());
    assert!(parse_appledouble_v2(&overlap_entries).is_none());

    // Overflowing offset + length (u32::MAX)
    valid[APPLEDOUBLE_HEADER_SIZE + 4..APPLEDOUBLE_HEADER_SIZE + 8]
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(parse_appledouble_v2(&valid).is_none());
}
