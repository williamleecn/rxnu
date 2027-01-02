#![forbid(unsafe_code)]

use rxnu_storage::apm_hybrid_dmg_spec::{
    encode_apm_ddm_512, encode_apm_entry_512, encode_fixed_32, parse_apm_ddm, parse_apm_entry,
    scan_apm_partitions_from_device, ApmDriverDescMap, ApmPartitionEntry, APM_DDM_SIGNATURE_BE,
    APM_PART_OLD_SIG_BE, APM_PART_SIGNATURE_BE, APM_TYPE_APFS, APM_TYPE_BOOT,
    APM_TYPE_DRIVER_ATA, APM_TYPE_FREE, APM_TYPE_HFS, APM_TYPE_HFSX, APM_TYPE_PARTITION_MAP,
    PM_STAT_ALLOCATED, PM_STAT_BOOTABLE, PM_STAT_IN_USE, PM_STAT_READABLE, PM_STAT_VALID,
    PM_STAT_WRITABLE,
};
use rxnu_storage::{BlockDevice, RamBlockDevice, StorageError, SECTOR_SIZE};

fn make_entry(
    sig: u16,
    map_blk_cnt: u32,
    start: u32,
    count: u32,
    name: &str,
    ptype: &str,
    status: u32,
) -> ApmPartitionEntry {
    ApmPartitionEntry {
        signature: sig,
        map_blk_cnt,
        py_part_start: start,
        part_blk_cnt: count,
        part_name: encode_fixed_32(name),
        part_type: encode_fixed_32(ptype),
        lg_data_start: 0,
        data_cnt: count,
        part_status: status,
    }
}

#[test]
fn ddm_roundtrip_512_and_2048() {
    let ddm = ApmDriverDescMap {
        signature: APM_DDM_SIGNATURE_BE,
        blk_size: 2048,
        blk_count: 65_536,
        dev_type: 1,
        dev_id: 2,
        driver_count: 1,
    };
    let raw = encode_apm_ddm_512(&ddm);
    assert_eq!(&raw[0..2], b"ER");
    let parsed = parse_apm_ddm(&raw).expect("valid DDM should parse");
    assert_eq!(parsed, ddm);
}

#[test]
fn ddm_rejects_bad_sig_short_or_invalid_blk_size() {
    assert!(parse_apm_ddm(&[0x45, 0x52]).is_none());

    let mut bad_sig = [0u8; SECTOR_SIZE];
    bad_sig[0..2].copy_from_slice(&0x504Du16.to_be_bytes());
    bad_sig[2..4].copy_from_slice(&512u16.to_be_bytes());
    assert!(parse_apm_ddm(&bad_sig).is_none());

    let mut bad_blk = [0u8; SECTOR_SIZE];
    bad_blk[0..2].copy_from_slice(&APM_DDM_SIGNATURE_BE.to_be_bytes());
    bad_blk[2..4].copy_from_slice(&300u16.to_be_bytes());
    assert!(parse_apm_ddm(&bad_blk).is_none());

    let mut non_pow2 = [0u8; SECTOR_SIZE];
    non_pow2[0..2].copy_from_slice(&APM_DDM_SIGNATURE_BE.to_be_bytes());
    non_pow2[2..4].copy_from_slice(&1536u16.to_be_bytes());
    assert!(parse_apm_ddm(&non_pow2).is_none());
}

#[test]
fn entry_roundtrip_and_status_helpers() {
    let status = PM_STAT_VALID
        | PM_STAT_ALLOCATED
        | PM_STAT_IN_USE
        | PM_STAT_BOOTABLE
        | PM_STAT_READABLE
        | PM_STAT_WRITABLE;
    let entry = make_entry(
        APM_PART_SIGNATURE_BE,
        3,
        64,
        4096,
        "MacOSX_Installer",
        APM_TYPE_HFS,
        status,
    );
    let raw = encode_apm_entry_512(&entry);
    assert_eq!(&raw[0..2], b"PM");
    let parsed = parse_apm_entry(&raw).expect("valid PM entry should parse");
    assert_eq!(parsed, entry);
    assert_eq!(parsed.part_name_str(), "MacOSX_Installer");
    assert_eq!(parsed.part_type_str(), "Apple_HFS");
    assert!(parsed.is_valid());
    assert!(parsed.is_allocated());
    assert!(parsed.is_in_use());
    assert!(parsed.is_bootable());
    assert!(parsed.is_readable());
    assert!(parsed.is_writable());
}

#[test]
fn entry_accepts_legacy_ts_sig_and_rejects_bad_sig() {
    let entry = make_entry(
        APM_PART_OLD_SIG_BE,
        1,
        1,
        16,
        "LegacyDriver",
        APM_TYPE_DRIVER_ATA,
        PM_STAT_VALID | PM_STAT_READABLE,
    );
    let raw = encode_apm_entry_512(&entry);
    assert_eq!(&raw[0..2], b"TS");
    let parsed = parse_apm_entry(&raw).expect("legacy TS entry should parse");
    assert_eq!(parsed.signature, APM_PART_OLD_SIG_BE);
    assert_eq!(parsed.part_type_str(), APM_TYPE_DRIVER_ATA);
    assert!(parsed.is_valid());
    assert!(!parsed.is_bootable());
    assert!(!parsed.is_writable());

    assert!(parse_apm_entry(&[0u8; 64]).is_none());
    let mut bad = raw;
    bad[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    assert!(parse_apm_entry(&bad).is_none());
}

#[test]
fn scan_ram_block_device_with_ddm_and_hybrid_partitions() {
    let dev = RamBlockDevice::new_zeroed(16);
    let ddm = ApmDriverDescMap {
        signature: APM_DDM_SIGNATURE_BE,
        blk_size: 512,
        blk_count: 16,
        dev_type: 0,
        dev_id: 0,
        driver_count: 0,
    };
    let e1 = make_entry(
        APM_PART_SIGNATURE_BE,
        3,
        1,
        3,
        "Apple",
        APM_TYPE_PARTITION_MAP,
        PM_STAT_VALID | PM_STAT_ALLOCATED | PM_STAT_IN_USE | PM_STAT_READABLE | PM_STAT_WRITABLE,
    );
    let e2 = make_entry(
        APM_PART_SIGNATURE_BE,
        3,
        4,
        8,
        "disk image",
        APM_TYPE_HFS,
        PM_STAT_VALID | PM_STAT_ALLOCATED | PM_STAT_READABLE | PM_STAT_BOOTABLE,
    );
    let e3 = make_entry(
        APM_PART_SIGNATURE_BE,
        3,
        12,
        4,
        "Extra",
        APM_TYPE_FREE,
        PM_STAT_VALID,
    );

    dev.write_sectors(0, &encode_apm_ddm_512(&ddm)).unwrap();
    dev.write_sectors(1, &encode_apm_entry_512(&e1)).unwrap();
    dev.write_sectors(2, &encode_apm_entry_512(&e2)).unwrap();
    dev.write_sectors(3, &encode_apm_entry_512(&e3)).unwrap();

    let entries = scan_apm_partitions_from_device(dev.as_ref()).expect("APM scan should succeed");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].part_type_str(), APM_TYPE_PARTITION_MAP);
    assert_eq!(entries[1].part_type_str(), APM_TYPE_HFS);
    assert_eq!(entries[1].py_part_start, 4);
    assert_eq!(entries[1].part_blk_cnt, 8);
    assert!(entries[1].is_bootable());
    assert_eq!(entries[2].part_type_str(), APM_TYPE_FREE);
}

#[test]
fn scan_rejects_too_small_missing_ddm_and_oob_map_count() {
    let tiny = RamBlockDevice::new_zeroed(1);
    assert_eq!(
        scan_apm_partitions_from_device(tiny.as_ref()),
        Err(StorageError::OutOfBounds)
    );

    let blank = RamBlockDevice::new_zeroed(8);
    assert_eq!(
        scan_apm_partitions_from_device(blank.as_ref()),
        Err(StorageError::UnsupportedFormat)
    );

    let oob = RamBlockDevice::new_zeroed(4);
    let ddm = ApmDriverDescMap {
        signature: APM_DDM_SIGNATURE_BE,
        blk_size: 512,
        blk_count: 4,
        dev_type: 0,
        dev_id: 0,
        driver_count: 0,
    };
    let e1 = make_entry(
        APM_PART_SIGNATURE_BE,
        10,
        1,
        3,
        "Apple",
        APM_TYPE_PARTITION_MAP,
        PM_STAT_VALID,
    );
    oob.write_sectors(0, &encode_apm_ddm_512(&ddm)).unwrap();
    oob.write_sectors(1, &encode_apm_entry_512(&e1)).unwrap();
    assert_eq!(
        scan_apm_partitions_from_device(oob.as_ref()),
        Err(StorageError::OutOfBounds)
    );
}

#[test]
fn canonical_partition_type_constants_match_spec() {
    assert_eq!(APM_TYPE_PARTITION_MAP, "Apple_partition_map");
    assert_eq!(APM_TYPE_HFS, "Apple_HFS");
    assert_eq!(APM_TYPE_HFSX, "Apple_HFSX");
    assert_eq!(APM_TYPE_APFS, "Apple_APFS");
    assert_eq!(APM_TYPE_FREE, "Apple_Free");
    assert_eq!(APM_TYPE_BOOT, "Apple_Boot");
    assert_eq!(APM_TYPE_DRIVER_ATA, "Apple_Driver_ATA");
}
