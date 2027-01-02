#![forbid(unsafe_code)]

use std::cmp::Ordering;

use rxnu_hfsplus::btree::{HfsExtent, HfsForkData};
use rxnu_hfsplus::catalog_record_spec::{
    CatalogRecordSpecError, HfsFinderInfo16Wire, HfsPlusBsdInfoWire, HfsPlusCatalogFileWire,
    HfsPlusCatalogFolderWire, HfsPlusCatalogKeyWire, HfsPlusCatalogThreadWire, HFSX_BINARY_COMPARE,
    HFSX_CASE_FOLDING, HFS_FINDER_INFO_16_WIRE_SIZE, HFS_PLUS_BSD_INFO_WIRE_SIZE,
    HFS_PLUS_CATALOG_FILE_WIRE_SIZE, HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE,
    HFS_PLUS_FILE_THREAD_RECORD, HFS_PLUS_FOLDER_THREAD_RECORD,
};

#[test]
fn test_bsd_info_and_finder_info_wire_roundtrip() {
    let bsd = HfsPlusBsdInfoWire {
        owner_id: 501,
        group_id: 20,
        admin_flags: 0x01,
        owner_flags: 0x02,
        file_mode: 0o100644,
        special: 0x0001_0002,
    };
    let bw = bsd.encode_be();
    assert_eq!(bw.len(), HFS_PLUS_BSD_INFO_WIRE_SIZE);
    assert_eq!(bw.len(), 16);
    assert_eq!(HfsPlusBsdInfoWire::decode_be(&bw), Ok(bsd));

    let fndr = HfsFinderInfo16Wire {
        file_type: 0x5445_5854,    // "TEXT"
        file_creator: 0x7474_7874, // "ttxt"
        finder_flags: 0x0400,
        location_v: -12,
        location_h: 240,
        reserved: 0,
    };
    let fw = fndr.encode_be();
    assert_eq!(fw.len(), HFS_FINDER_INFO_16_WIRE_SIZE);
    assert_eq!(fw.len(), 16);
    assert_eq!(HfsFinderInfo16Wire::decode_be(&fw), Ok(fndr));
}

#[test]
fn test_catalog_folder_wire_roundtrip_and_type_check() {
    let folder = HfsPlusCatalogFolderWire {
        flags: 0x0010,
        valence: 12,
        folder_id: 100,
        create_date: 3_500_000_000,
        content_mod_date: 3_500_000_100,
        attribute_mod_date: 3_500_000_200,
        access_date: 3_500_000_300,
        backup_date: 0,
        permissions: HfsPlusBsdInfoWire {
            owner_id: 0,
            group_id: 80,
            admin_flags: 0,
            owner_flags: 0,
            file_mode: 0o040755,
            special: 0,
        },
        user_info: [1u8; 16],
        finder_info: [2u8; 16],
        text_encoding: 0,
        folder_count: 3,
    };
    let wire = folder.encode_be();
    assert_eq!(wire.len(), HFS_PLUS_CATALOG_FOLDER_WIRE_SIZE);
    assert_eq!(wire.len(), 88);
    assert_eq!(HfsPlusCatalogFolderWire::decode_be(&wire), Ok(folder));

    let mut bad = wire;
    bad[1] = 0x02;
    assert_eq!(
        HfsPlusCatalogFolderWire::decode_be(&bad),
        Err(CatalogRecordSpecError::InvalidRecordType)
    );
    assert_eq!(
        HfsPlusCatalogFolderWire::decode_be(&wire[..87]),
        Err(CatalogRecordSpecError::Truncated)
    );
}

#[test]
fn test_catalog_file_wire_roundtrip_with_both_forks() {
    let mut data_extents = [HfsExtent::default(); 8];
    data_extents[0] = HfsExtent {
        start_block: 10,
        block_count: 4,
    };
    let mut rsrc_extents = [HfsExtent::default(); 8];
    rsrc_extents[0] = HfsExtent {
        start_block: 50,
        block_count: 2,
    };
    let file = HfsPlusCatalogFileWire {
        flags: 0x0002,
        reserved1: 0,
        file_id: 256,
        create_date: 3_500_000_000,
        content_mod_date: 3_500_000_010,
        attribute_mod_date: 3_500_000_020,
        access_date: 3_500_000_030,
        backup_date: 0,
        permissions: HfsPlusBsdInfoWire {
            owner_id: 501,
            group_id: 20,
            admin_flags: 0,
            owner_flags: 0,
            file_mode: 0o100644,
            special: 0,
        },
        user_info: HfsFinderInfo16Wire {
            file_type: 0x5445_5854,
            file_creator: 0x7474_7874,
            finder_flags: 0,
            location_v: 0,
            location_h: 0,
            reserved: 0,
        },
        finder_info: [0u8; 16],
        text_encoding: 0,
        reserved2: 0,
        data_fork: HfsForkData {
            logical_size: 16_384,
            clump_size: 4096,
            total_blocks: 4,
            extents: data_extents,
        },
        resource_fork: HfsForkData {
            logical_size: 8192,
            clump_size: 4096,
            total_blocks: 2,
            extents: rsrc_extents,
        },
    };
    let wire = file.encode_be();
    assert_eq!(wire.len(), HFS_PLUS_CATALOG_FILE_WIRE_SIZE);
    assert_eq!(wire.len(), 248);
    assert_eq!(HfsPlusCatalogFileWire::decode_be(&wire), Ok(file));
}

#[test]
fn test_catalog_thread_wire_folder_and_file() {
    let name: Vec<u16> = "System".encode_utf16().collect();
    let fthread = HfsPlusCatalogThreadWire {
        record_type: HFS_PLUS_FOLDER_THREAD_RECORD,
        reserved: 0,
        parent_id: 2,
        node_name_utf16: name.clone(),
    };
    let fw = fthread.encode_be().expect("encode folder thread");
    assert_eq!(HfsPlusCatalogThreadWire::decode_be(&fw), Ok(fthread));

    let pthread = HfsPlusCatalogThreadWire {
        record_type: HFS_PLUS_FILE_THREAD_RECORD,
        reserved: 0,
        parent_id: 100,
        node_name_utf16: name,
    };
    let pw = pthread.encode_be().expect("encode file thread");
    assert_eq!(HfsPlusCatalogThreadWire::decode_be(&pw), Ok(pthread));
}

#[test]
fn test_catalog_key_wire_and_hfsx_vs_hfsplus_ordering() {
    let k_upper = HfsPlusCatalogKeyWire {
        parent_id: 2,
        name_utf16: "README".encode_utf16().collect(),
    };
    let k_lower = HfsPlusCatalogKeyWire {
        parent_id: 2,
        name_utf16: "readme".encode_utf16().collect(),
    };

    let wire = k_upper.encode_be().expect("encode key");
    assert_eq!(HfsPlusCatalogKeyWire::decode_be(&wire), Ok(k_upper.clone()));

    let mut bad = wire;
    bad[1] = 0xFF;
    assert_eq!(
        HfsPlusCatalogKeyWire::decode_be(&bad),
        Err(CatalogRecordSpecError::InvalidKeyLength)
    );

    // HFS+ case-folding (0xCF): "README" == "readme".
    assert_eq!(
        k_upper.cmp_with_mode(&k_lower, HFSX_CASE_FOLDING),
        Ordering::Equal
    );
    // HFSX binary compare (0xBC): 'R' (0x52) < 'r' (0x72).
    assert_eq!(
        k_upper.cmp_with_mode(&k_lower, HFSX_BINARY_COMPARE),
        Ordering::Less
    );
}
