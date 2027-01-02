#![forbid(unsafe_code)]

use rxnu_fat32::exfat_appledouble_darwin25::{
    ATTR_ARCHIVE, EXFAT_FLAG_ALLOC_POSSIBLE, EXFAT_FLAG_NO_FAT_CHAIN,
};
use rxnu_fat32::exfat_fileset_stream_spec::{
    alloc_contiguous_clusters, count_free_clusters, decode_exfat_file_set,
    decode_exfat_utc_offset, encode_exfat_file_set, encode_exfat_utc_offset, free_cluster_run,
    resolve_exfat_stream_cluster, ExfatFileSet,
};

fn sample_fileset(name: &str) -> ExfatFileSet {
    ExfatFileSet {
        file_attributes: ATTR_ARCHIVE as u16,
        create_timestamp: 0x5A21_9800,
        last_modified_timestamp: 0x5A21_9801,
        last_accessed_timestamp: 0x5A21_9802,
        create_10ms_increment: 42,
        last_modified_10ms_increment: 99,
        create_utc_offset: encode_exfat_utc_offset(36).unwrap(), // UTC+09:00
        last_modified_utc_offset: encode_exfat_utc_offset(-20).unwrap(), // UTC-05:00
        last_accessed_utc_offset: encode_exfat_utc_offset(0).unwrap(),
        stream_flags: EXFAT_FLAG_ALLOC_POSSIBLE | EXFAT_FLAG_NO_FAT_CHAIN,
        name: String::from(name),
        valid_data_length: 8192,
        first_cluster: 5,
        data_length: 8192,
    }
}

#[test]
fn exfat_fileset_short_and_long_unicode_roundtrip() {
    let short_fs = sample_fileset("README.TXT");
    let raw_short = encode_exfat_file_set(&short_fs).expect("short entry set encodes");
    assert_eq!(raw_short.len(), 3 * 32);
    assert_eq!(raw_short[0], 0x85);
    assert_eq!(raw_short[32], 0xC0);
    assert_eq!(raw_short[64], 0xC1);
    let parsed_short = decode_exfat_file_set(&raw_short).expect("short entry set decodes");
    assert_eq!(parsed_short, short_fs);
    assert!(parsed_short.is_no_fat_chain());
    assert!(parsed_short.is_alloc_possible());

    let long_fs = sample_fileset("MacOS_Darwin25_Installer_Image_日本語_テスト.dmg");
    let raw_long = encode_exfat_file_set(&long_fs).expect("long unicode entry set encodes");
    assert!(raw_long.len() >= 5 * 32);
    let parsed_long = decode_exfat_file_set(&raw_long).expect("long unicode entry set decodes");
    assert_eq!(parsed_long, long_fs);
}

#[test]
fn exfat_fileset_rejects_corrupted_checksum_and_name_hash() {
    let fs = sample_fileset("kernel.bin");
    let mut raw = encode_exfat_file_set(&fs).unwrap();
    // Corrupt timestamp byte -> set_checksum mismatch.
    raw[8] ^= 0x01;
    assert!(decode_exfat_file_set(&raw).is_none());

    // Restore and corrupt name_hash.
    raw[8] ^= 0x01;
    raw[32 + 4] ^= 0x01;
    assert!(decode_exfat_file_set(&raw).is_none());
}

#[test]
fn exfat_utc_offset_codec_roundtrip() {
    assert_eq!(decode_exfat_utc_offset(encode_exfat_utc_offset(36).unwrap()), Some(36));
    assert_eq!(decode_exfat_utc_offset(encode_exfat_utc_offset(-32).unwrap()), Some(-32));
    assert_eq!(decode_exfat_utc_offset(encode_exfat_utc_offset(0).unwrap()), Some(0));
    assert_eq!(decode_exfat_utc_offset(0x00), None);
    assert_eq!(encode_exfat_utc_offset(-49), None);
    assert_eq!(encode_exfat_utc_offset(57), None);
}

#[test]
fn exfat_allocation_bitmap_alloc_free_and_count() {
    let mut bitmap = [0u8; 4]; // 32 clusters (2..=33)
    assert_eq!(count_free_clusters(&bitmap, 32), 32);

    let c1 = alloc_contiguous_clusters(&mut bitmap, 32, 4).expect("alloc 4");
    assert_eq!(c1, 2);
    assert_eq!(count_free_clusters(&bitmap, 32), 28);

    let c2 = alloc_contiguous_clusters(&mut bitmap, 32, 6).expect("alloc 6");
    assert_eq!(c2, 6);
    assert_eq!(count_free_clusters(&bitmap, 32), 22);

    assert!(free_cluster_run(&mut bitmap, 32, 2, 4));
    assert_eq!(count_free_clusters(&bitmap, 32), 26);

    // Fits into the freed hole at cluster 2.
    let c3 = alloc_contiguous_clusters(&mut bitmap, 32, 3).expect("reuse hole");
    assert_eq!(c3, 2);
    assert!(!free_cluster_run(&mut bitmap, 32, 1, 2)); // cluster < 2 invalid
}

#[test]
fn exfat_stream_cluster_resolver_contiguous_and_fat_chain() {
    let no_chain = EXFAT_FLAG_ALLOC_POSSIBLE | EXFAT_FLAG_NO_FAT_CHAIN;
    assert_eq!(
        resolve_exfat_stream_cluster(no_chain, 10, 4, |_| panic!("must not read FAT")),
        Some(14)
    );

    let fat_chain = EXFAT_FLAG_ALLOC_POSSIBLE;
    let next_map = |c: u32| match c {
        5 => Some(9),
        9 => Some(12),
        12 => Some(0xFFFF_FFFF),
        _ => None,
    };
    assert_eq!(resolve_exfat_stream_cluster(fat_chain, 5, 0, next_map), Some(5));
    assert_eq!(resolve_exfat_stream_cluster(fat_chain, 5, 1, next_map), Some(9));
    assert_eq!(resolve_exfat_stream_cluster(fat_chain, 5, 2, next_map), Some(12));
    assert_eq!(resolve_exfat_stream_cluster(fat_chain, 5, 3, next_map), None);
}
