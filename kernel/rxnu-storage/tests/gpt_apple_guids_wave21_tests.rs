#![forbid(unsafe_code)]

use rxnu_storage::{
    build_multi_partition_gpt_disk, gpt_partition_type_name, parse_gpt_from_device,
    GptPartitionBuildSpec, GptPartitionEntry, RamBlockDevice, APPLE_APFS_PART_TYPE_GUID,
    APPLE_HFS_PLUS_PART_TYPE_GUID, EFI_SYSTEM_PART_TYPE_GUID, GPT_ATTR_LEGACY_BIOS_BOOTABLE,
    GPT_ATTR_NO_BLOCK_IO_PROTOCOL, GPT_ATTR_REQUIRED_PARTITION, GPT_HEADER_REVISION_1_0,
    GPT_HEADER_SIGNATURE, GPT_TYPE_APPLE_APFS, GPT_TYPE_APPLE_APFS_ISC,
    GPT_TYPE_APPLE_APFS_RECOVERY, GPT_TYPE_APPLE_BOOT, GPT_TYPE_APPLE_CORE_STORAGE,
    GPT_TYPE_APPLE_HFS, GPT_TYPE_APPLE_LABEL, GPT_TYPE_APPLE_RAID, GPT_TYPE_APPLE_RAID_OFFLINE,
    GPT_TYPE_APPLE_TV_RECOVERY, GPT_TYPE_APPLE_UFS, GPT_TYPE_BIOS_BOOT, GPT_TYPE_EFI_SYSTEM,
    GPT_TYPE_LINUX_FILESYSTEM, GPT_TYPE_MICROSOFT_BASIC_DATA, GPT_TYPE_UNUSED,
    MBR_BOOT_SIGNATURE, MBR_PROTECTIVE_OSTYPE, MSFT_BASIC_DATA_PART_TYPE_GUID,
    RXNU_OVERLAY_PART_TYPE_GUID,
};

fn parse_guid_mixed_endian(s: &str) -> [u8; 16] {
    let parts: Vec<&str> = s.split('-').collect();
    assert_eq!(parts.len(), 5, "invalid guid format: {s}");
    let d1 = u32::from_str_radix(parts[0], 16).unwrap().to_le_bytes();
    let d2 = u16::from_str_radix(parts[1], 16).unwrap().to_le_bytes();
    let d3 = u16::from_str_radix(parts[2], 16).unwrap().to_le_bytes();
    let d4 = u16::from_str_radix(parts[3], 16).unwrap().to_be_bytes();
    let d5_val = u64::from_str_radix(parts[4], 16).unwrap().to_be_bytes();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1);
    out[4..6].copy_from_slice(&d2);
    out[6..8].copy_from_slice(&d3);
    out[8..10].copy_from_slice(&d4);
    out[10..16].copy_from_slice(&d5_val[2..8]);
    out
}

#[test]
fn uefi_and_apple_gpt_guid_mixed_endian_layouts() {
    assert_eq!(GPT_TYPE_UNUSED, [0u8; 16]);
    assert_eq!(
        GPT_TYPE_EFI_SYSTEM,
        parse_guid_mixed_endian("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
    );
    assert_eq!(
        GPT_TYPE_BIOS_BOOT,
        parse_guid_mixed_endian("21686148-6449-6E6F-744E-656564454649")
    );
    assert_eq!(
        GPT_TYPE_APPLE_APFS,
        parse_guid_mixed_endian("7C3457EF-0000-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_APFS_ISC,
        parse_guid_mixed_endian("69646961-6700-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_APFS_RECOVERY,
        parse_guid_mixed_endian("52637672-7900-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_HFS,
        parse_guid_mixed_endian("48465300-0000-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_BOOT,
        parse_guid_mixed_endian("426F6F74-0000-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_UFS,
        parse_guid_mixed_endian("55465300-0000-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_RAID,
        parse_guid_mixed_endian("52414944-0000-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_RAID_OFFLINE,
        parse_guid_mixed_endian("52414944-5F4F-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_LABEL,
        parse_guid_mixed_endian("4C616265-6C00-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_TV_RECOVERY,
        parse_guid_mixed_endian("5265636F-7665-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_APPLE_CORE_STORAGE,
        parse_guid_mixed_endian("53746F72-6167-11AA-AA11-00306543ECAC")
    );
    assert_eq!(
        GPT_TYPE_MICROSOFT_BASIC_DATA,
        parse_guid_mixed_endian("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
    );
    assert_eq!(
        GPT_TYPE_LINUX_FILESYSTEM,
        parse_guid_mixed_endian("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
    );
}

#[test]
fn legacy_guid_aliases_remain_exact_matches() {
    assert_eq!(GPT_TYPE_EFI_SYSTEM, EFI_SYSTEM_PART_TYPE_GUID);
    assert_eq!(GPT_TYPE_APPLE_APFS, APPLE_APFS_PART_TYPE_GUID);
    assert_eq!(GPT_TYPE_APPLE_HFS, APPLE_HFS_PLUS_PART_TYPE_GUID);
    assert_eq!(GPT_TYPE_MICROSOFT_BASIC_DATA, MSFT_BASIC_DATA_PART_TYPE_GUID);
}

#[test]
fn gpt_header_mbr_and_attribute_constants() {
    assert_eq!(GPT_HEADER_SIGNATURE, b"EFI PART");
    assert_eq!(GPT_HEADER_REVISION_1_0, 0x0001_0000);
    assert_eq!(MBR_PROTECTIVE_OSTYPE, 0xEE);
    assert_eq!(MBR_BOOT_SIGNATURE, 0xAA55);
    assert_eq!(GPT_ATTR_REQUIRED_PARTITION, 1 << 0);
    assert_eq!(GPT_ATTR_NO_BLOCK_IO_PROTOCOL, 1 << 1);
    assert_eq!(GPT_ATTR_LEGACY_BIOS_BOOTABLE, 1 << 2);
}

#[test]
fn gpt_partition_type_name_classifies_all_known_and_unknown_guids() {
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_UNUSED), "Unused");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_EFI_SYSTEM), "EFI System");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_BIOS_BOOT), "BIOS Boot");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_APFS), "Apple APFS");
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_APPLE_APFS_ISC),
        "Apple APFS iBoot System Container"
    );
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_APPLE_APFS_RECOVERY),
        "Apple APFS Recovery"
    );
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_HFS), "Apple HFS/HFS+");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_BOOT), "Apple Boot");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_UFS), "Apple UFS");
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_RAID), "Apple RAID");
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_APPLE_RAID_OFFLINE),
        "Apple RAID Offline"
    );
    assert_eq!(gpt_partition_type_name(&GPT_TYPE_APPLE_LABEL), "Apple Label");
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_APPLE_TV_RECOVERY),
        "Apple TV Recovery"
    );
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_APPLE_CORE_STORAGE),
        "Apple Core Storage"
    );
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_MICROSOFT_BASIC_DATA),
        "Microsoft Basic Data"
    );
    assert_eq!(
        gpt_partition_type_name(&GPT_TYPE_LINUX_FILESYSTEM),
        "Linux Filesystem"
    );
    assert_eq!(
        gpt_partition_type_name(&RXNU_OVERLAY_PART_TYPE_GUID),
        "RXNU Overlay"
    );
    assert_eq!(gpt_partition_type_name(&[0xAB; 16]), "Unknown");
}

#[test]
fn parse_multi_partition_gpt_with_esp_apfs_and_hfs() {
    let esp_data = [0x11u8; 4096];
    let apfs_data = [0x22u8; 4096];
    let hfs_data = [0x33u8; 4096];
    let disk_bytes = build_multi_partition_gpt_disk(&[
        GptPartitionBuildSpec {
            name: "EFI",
            type_guid: GPT_TYPE_EFI_SYSTEM,
            payload: &esp_data,
            extra_blocks_4k: 0,
        },
        GptPartitionBuildSpec {
            name: "Macintosh HD",
            type_guid: GPT_TYPE_APPLE_APFS,
            payload: &apfs_data,
            extra_blocks_4k: 0,
        },
        GptPartitionBuildSpec {
            name: "LegacyHFS",
            type_guid: GPT_TYPE_APPLE_HFS,
            payload: &hfs_data,
            extra_blocks_4k: 0,
        },
    ]);
    let dev = RamBlockDevice::from_bytes(disk_bytes);
    let layout = parse_gpt_from_device(dev.as_ref()).expect("valid multi-partition GPT");
    assert_eq!(layout.partitions.len(), 3);

    let esp: &GptPartitionEntry = &layout.partitions[0];
    assert!(esp.is_efi_system());
    assert!(!esp.is_apple_apfs());
    assert!(!esp.is_apple_hfs());
    assert_eq!(esp.partition_type_name(), "EFI System");

    let apfs: &GptPartitionEntry = &layout.partitions[1];
    assert!(apfs.is_apple_apfs());
    assert!(!apfs.is_efi_system());
    assert!(!apfs.is_apple_hfs());
    assert_eq!(apfs.partition_type_name(), "Apple APFS");

    let hfs: &GptPartitionEntry = &layout.partitions[2];
    assert!(hfs.is_apple_hfs());
    assert!(hfs.is_apple_hfsplus());
    assert!(!hfs.is_apple_apfs());
    assert_eq!(hfs.partition_type_name(), "Apple HFS/HFS+");
}
