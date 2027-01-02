#![forbid(unsafe_code)]

use rxnu_fat32::bpb_fsinfo_dirty_spec::{
    classify_fat_variant, decode_dos_date, decode_dos_time, decode_fat16_fat1_health,
    decode_fat32_fat1_health, encode_dos_date, encode_dos_time, encode_fat16_fat1_health,
    encode_fat32_fat1_health, encode_fat32_fsinfo_512, parse_fat32_fsinfo, parse_unified_fat_bpb,
    FatVariant, FatVolumeHealth, FAT16_CLN_SHUT_BIT, FAT16_HRD_ERR_BIT, FAT32_CLN_SHUT_BIT,
    FAT32_HRD_ERR_BIT, FSI_LEAD_SIG, FSI_STRUC_SIG, FSI_TRAIL_SIG, FSI_UNKNOWN,
};

fn build_bpb(
    spc: u8,
    res_sec: u16,
    num_fats: u8,
    root_ent: u16,
    tot16: u16,
    tot32: u32,
    fatsz16: u16,
    fatsz32: u32,
) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[11..13].copy_from_slice(&512u16.to_le_bytes());
    s[13] = spc;
    s[14..16].copy_from_slice(&res_sec.to_le_bytes());
    s[16] = num_fats;
    s[17..19].copy_from_slice(&root_ent.to_le_bytes());
    s[19..21].copy_from_slice(&tot16.to_le_bytes());
    s[22..24].copy_from_slice(&fatsz16.to_le_bytes());
    s[32..36].copy_from_slice(&tot32.to_le_bytes());
    s[36..40].copy_from_slice(&fatsz32.to_le_bytes());
    s[44..48].copy_from_slice(&2u32.to_le_bytes());
    s[48..50].copy_from_slice(&1u16.to_le_bytes());
    s[50..52].copy_from_slice(&6u16.to_le_bytes());
    s[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());
    s
}

#[test]
fn fat_variant_classification_boundaries() {
    assert_eq!(classify_fat_variant(0), FatVariant::Fat12);
    assert_eq!(classify_fat_variant(4084), FatVariant::Fat12);
    assert_eq!(classify_fat_variant(4085), FatVariant::Fat16);
    assert_eq!(classify_fat_variant(65_524), FatVariant::Fat16);
    assert_eq!(classify_fat_variant(65_525), FatVariant::Fat32);
}

#[test]
fn unified_bpb_parses_fat12_fat16_and_fat32() {
    let f12 = parse_unified_fat_bpb(&build_bpb(1, 1, 2, 224, 2880, 0, 9, 0))
        .expect("FAT12 floppy BPB should parse");
    assert_eq!(f12.variant, FatVariant::Fat12);
    assert_eq!(f12.root_cluster, 0);

    let f16 = parse_unified_fat_bpb(&build_bpb(4, 1, 2, 512, 32_768, 0, 32, 0))
        .expect("FAT16 BPB should parse");
    assert_eq!(f16.variant, FatVariant::Fat16);
    assert_eq!(f16.total_sectors, 32_768);

    let f32 = parse_unified_fat_bpb(&build_bpb(1, 32, 2, 0, 0, 100_000, 0, 800))
        .expect("FAT32 BPB should parse");
    assert_eq!(f32.variant, FatVariant::Fat32);
    assert_eq!(f32.root_cluster, 2);
    assert_eq!(f32.fs_info_sector, 1);
    assert_eq!(f32.backup_boot_sector, 6);
}

#[test]
fn fsinfo_roundtrip_unknown_and_signature_rejection() {
    let raw = encode_fat32_fsinfo_512(12_345, 7);
    let parsed = parse_fat32_fsinfo(&raw).expect("valid FSInfo");
    assert_eq!(parsed.lead_sig, FSI_LEAD_SIG);
    assert_eq!(parsed.struc_sig, FSI_STRUC_SIG);
    assert_eq!(parsed.trail_sig, FSI_TRAIL_SIG);
    assert_eq!(parsed.known_free_count(), Some(12_345));
    assert_eq!(parsed.known_next_free(), Some(7));

    let unk = parse_fat32_fsinfo(&encode_fat32_fsinfo_512(FSI_UNKNOWN, FSI_UNKNOWN)).unwrap();
    assert_eq!(unk.known_free_count(), None);
    assert_eq!(unk.known_next_free(), None);

    let mut bad = raw;
    bad[511] ^= 0xFF;
    assert!(parse_fat32_fsinfo(&bad).is_none());
}

#[test]
fn fat1_clean_shutdown_and_hard_error_bits() {
    let clean = FatVolumeHealth {
        clean_shutdown: true,
        hard_error: false,
    };
    let e32 = encode_fat32_fat1_health(0x0FFF_FFFF, clean);
    assert_eq!(e32 & (FAT32_CLN_SHUT_BIT | FAT32_HRD_ERR_BIT), FAT32_CLN_SHUT_BIT | FAT32_HRD_ERR_BIT);
    assert_eq!(decode_fat32_fat1_health(e32), clean);

    let dirty_err = FatVolumeHealth {
        clean_shutdown: false,
        hard_error: true,
    };
    let e32_bad = encode_fat32_fat1_health(0x0FFF_FFFF, dirty_err);
    assert_eq!(decode_fat32_fat1_health(e32_bad), dirty_err);

    let e16 = encode_fat16_fat1_health(0xFFFF, clean);
    assert_eq!(e16 & (FAT16_CLN_SHUT_BIT | FAT16_HRD_ERR_BIT), FAT16_CLN_SHUT_BIT | FAT16_HRD_ERR_BIT);
    assert_eq!(decode_fat16_fat1_health(e16), clean);
    assert_eq!(
        decode_fat16_fat1_health(encode_fat16_fat1_health(0xFFFF, dirty_err)),
        dirty_err
    );
}

#[test]
fn dos_date_time_and_tenth_sec_roundtrip() {
    let date = encode_dos_date(2027, 1, 2).expect("valid DOS date");
    assert_eq!(decode_dos_date(date), Some((2027, 1, 2)));
    assert!(encode_dos_date(1979, 12, 31).is_none());
    assert!(encode_dos_date(2027, 13, 1).is_none());

    let (t, tenth) = encode_dos_time(18, 39, 45).expect("valid odd-second DOS time");
    assert_eq!(tenth, 100);
    assert_eq!(decode_dos_time(t, tenth), Some((18, 39, 45, 0)));
    assert_eq!(decode_dos_time(t, 155), Some((18, 39, 45, 55)));
    assert!(decode_dos_time(t, 200).is_none());
    assert!(encode_dos_time(24, 0, 0).is_none());
}
