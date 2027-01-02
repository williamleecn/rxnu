#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rxnu_fat32::exfat_appledouble_darwin25::{EXFAT_FLAG_ALLOC_POSSIBLE, EXFAT_FLAG_NO_FAT_CHAIN};
use rxnu_fat32::exfat_path_walker_spec::{
    encode_exfat_walk_entry, exfat_component_hash, list_exfat_directory, read_exfat_file_range,
    walk_exfat_path, ExFatWalkEntry, ExFatWalkError, MemoryExFatVolume,
    EXFAT_FILE_ATTR_DIRECTORY, EXFAT_WALK_EOC_MIN,
};

fn mk_entry(name: &str, is_dir: bool, first_cluster: u32, data_len: u64, no_fat_chain: bool) -> ExFatWalkEntry {
    let raw_utf16: Vec<u16> = name.encode_utf16().collect();
    let (_, hash) = exfat_component_hash(name);
    let mut flags = EXFAT_FLAG_ALLOC_POSSIBLE;
    if no_fat_chain {
        flags |= EXFAT_FLAG_NO_FAT_CHAIN;
    }
    ExFatWalkEntry {
        name: String::from(name),
        name_utf16: raw_utf16,
        name_hash: hash,
        file_attributes: if is_dir { EXFAT_FILE_ATTR_DIRECTORY } else { 0x0020 },
        general_secondary_flags: flags,
        first_cluster,
        valid_data_length: data_len,
        data_length: data_len,
    }
}

fn pad_cluster(mut data: Vec<u8>, cluster_size: usize) -> Vec<u8> {
    data.resize(cluster_size, 0);
    data
}

fn build_test_volume() -> MemoryExFatVolume {
    let csz = 512;
    let mut clusters = BTreeMap::new();
    let mut fat = BTreeMap::new();

    // Cluster 2: root dir -> "System" (cluster 3)
    clusters.insert(2, pad_cluster(encode_exfat_walk_entry(&mk_entry("System", true, 3, 512, true)), csz));
    fat.insert(2, EXFAT_WALK_EOC_MIN);

    // Cluster 3: /System -> "Library" (cluster 4)
    clusters.insert(3, pad_cluster(encode_exfat_walk_entry(&mk_entry("Library", true, 4, 512, true)), csz));
    fat.insert(3, EXFAT_WALK_EOC_MIN);

    // Cluster 4: /System/Library -> "CoreServices" (cluster 5)
    clusters.insert(4, pad_cluster(encode_exfat_walk_entry(&mk_entry("CoreServices", true, 5, 512, true)), csz));
    fat.insert(4, EXFAT_WALK_EOC_MIN);

    // Cluster 5: /System/Library/CoreServices ->
    //   1. "boot.efi" (NoFatChain=1 contiguous clusters 6,7, len 700)
    //   2. "chained_long_payload_name.bin" (NoFatChain=0 FAT-chained clusters 8 -> 10, len 700)
    let mut cs_dir = encode_exfat_walk_entry(&mk_entry("boot.efi", false, 6, 700, true));
    cs_dir.extend_from_slice(&encode_exfat_walk_entry(&mk_entry(
        "chained_long_payload_name.bin",
        false,
        8,
        700,
        false,
    )));
    clusters.insert(5, pad_cluster(cs_dir, csz));
    fat.insert(5, EXFAT_WALK_EOC_MIN);

    // Contiguous boot.efi in clusters 6,7
    let mut c6 = vec![b'A'; 512];
    c6[0..4].copy_from_slice(b"MZPE");
    clusters.insert(6, c6);
    clusters.insert(7, pad_cluster(vec![b'B'; 188], csz));

    // Fragmented FAT-chained file in clusters 8 -> 10
    clusters.insert(8, vec![b'X'; 512]);
    clusters.insert(10, pad_cluster(vec![b'Y'; 188], csz));
    fat.insert(8, 10);
    fat.insert(10, EXFAT_WALK_EOC_MIN);

    MemoryExFatVolume {
        cluster_size: csz,
        root_dir_cluster: 2,
        clusters,
        fat,
    }
}

#[test]
fn exfat_walk_case_insensitive_multilevel_path() {
    let fs = build_test_volume();
    let entry = walk_exfat_path(&fs, "/system/LIBRARY/coreservices/BOOT.EFI").unwrap();
    assert_eq!(entry.name, "boot.efi");
    assert_eq!(entry.first_cluster, 6);
    assert!(entry.no_fat_chain());
    assert_eq!(entry.data_length, 700);
}

#[test]
fn exfat_read_contiguous_nofatchain_range() {
    let fs = build_test_volume();
    let entry = walk_exfat_path(&fs, "/System/Library/CoreServices/boot.efi").unwrap();
    let head = read_exfat_file_range(&fs, &entry, 0, 4).unwrap();
    assert_eq!(&head, b"MZPE");
    let cross = read_exfat_file_range(&fs, &entry, 510, 6).unwrap();
    assert_eq!(&cross, b"AABBBB");
}

#[test]
fn exfat_read_fat_chained_multislot_name_range() {
    let fs = build_test_volume();
    let entry = walk_exfat_path(
        &fs,
        "/System/Library/CoreServices/CHAINED_LONG_PAYLOAD_NAME.BIN",
    )
    .unwrap();
    assert!(!entry.no_fat_chain());
    assert_eq!(entry.name.len(), 29); // spans 2x 0xC1 entries (15 + 14)
    let cross = read_exfat_file_range(&fs, &entry, 510, 6).unwrap();
    assert_eq!(&cross, b"XXYYYY");
}

#[test]
fn exfat_list_directory_returns_all_entries() {
    let fs = build_test_volume();
    let dir = walk_exfat_path(&fs, "/System/Library/CoreServices").unwrap();
    let items = list_exfat_directory(&fs, dir.first_cluster, dir.no_fat_chain(), dir.data_length).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].name, "boot.efi");
    assert_eq!(items[1].name, "chained_long_payload_name.bin");
}

#[test]
fn exfat_walk_rejects_traversal_and_missing_components() {
    let fs = build_test_volume();
    assert_eq!(
        walk_exfat_path(&fs, "/System/../Library"),
        Err(ExFatWalkError::InvalidPath)
    );
    assert_eq!(
        walk_exfat_path(&fs, "/System/Library/Missing/boot.efi"),
        Err(ExFatWalkError::NotFound)
    );
    assert_eq!(
        walk_exfat_path(&fs, "/System/Library/CoreServices/boot.efi/child"),
        Err(ExFatWalkError::NotADirectory)
    );
}
