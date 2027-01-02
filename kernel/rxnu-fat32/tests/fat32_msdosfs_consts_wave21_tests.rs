#![forbid(unsafe_code)]

use rxnu_fat32::{
    format_fat32_volume, Fat32Volume, ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_LONG_NAME,
    ATTR_LONG_NAME_MASK, ATTR_READ_ONLY, ATTR_SYSTEM, ATTR_VOLUME_ID, DIR_ENTRY_END,
    DIR_ENTRY_FREE, DIR_ENTRY_SIZE, FAT32_BOOT_SIG, FAT32_CLEAN_SHUTDOWN_BIT, FAT32_CLUSTER_BAD,
    FAT32_CLUSTER_EOC, FAT32_CLUSTER_EOC_MIN, FAT32_CLUSTER_FREE, FAT32_CLUSTER_MASK,
    FAT32_CLUSTER_RESERVED_MIN, FAT32_ENTRY_MASK, FAT32_EXT_BOOT_SIG, FAT32_FSINFO_LEAD_SIG,
    FAT32_FSINFO_STRUC_SIG, FAT32_FSINFO_TRAIL_SIG, FAT32_FSINFO_UNKNOWN, FAT32_HARD_ERROR_BIT,
    FAT32_SECTOR_SIZE, FAT_ATTR_ARCHIVE, FAT_ATTR_DIRECTORY, FAT_ATTR_HIDDEN, FAT_ATTR_LONG_NAME,
    FAT_ATTR_LONG_NAME_MASK, FAT_ATTR_READ_ONLY, FAT_ATTR_SYSTEM, FAT_ATTR_VOLUME_ID,
    FAT_BOOT_SECTOR_SIG, FAT_CASE_LOWER_BASE, FAT_CASE_LOWER_EXT, FAT_DIR_ENTRY_DELETED,
    FAT_DIR_ENTRY_END, FAT_DIR_ENTRY_KANJI_E5, FAT_DIR_ENTRY_SIZE, FAT_LFN_LAST_LONG_ENTRY,
    FAT_LFN_MAX_CHARS, FAT_LFN_SEQ_MASK, LFN_LAST_LONG_ENTRY,
};
use rxnu_storage::RamBlockDevice;

#[test]
fn fat32_boot_and_fsinfo_signatures_match_spec() {
    assert_eq!(FAT_BOOT_SECTOR_SIG, 0xAA55);
    assert_eq!(FAT_BOOT_SECTOR_SIG, FAT32_BOOT_SIG);
    assert_eq!(FAT32_EXT_BOOT_SIG, 0x29);
    assert_eq!(FAT32_FSINFO_LEAD_SIG, u32::from_le_bytes(*b"RRaA"));
    assert_eq!(FAT32_FSINFO_STRUC_SIG, u32::from_le_bytes(*b"rrAa"));
    assert_eq!(FAT32_FSINFO_TRAIL_SIG, 0xAA55_0000);
    assert_eq!(FAT32_FSINFO_UNKNOWN, 0xFFFF_FFFF);
}

#[test]
fn fat32_cluster_masks_and_status_bits_match_spec() {
    assert_eq!(FAT32_CLUSTER_MASK, 0x0FFF_FFFF);
    assert_eq!(FAT32_CLUSTER_MASK, FAT32_ENTRY_MASK);
    assert_eq!(FAT32_CLUSTER_FREE, 0x0000_0000);
    assert_eq!(FAT32_CLUSTER_RESERVED_MIN, 0x0FFF_FFF0);
    assert_eq!(FAT32_CLUSTER_BAD, 0x0FFF_FFF7);
    assert_eq!(FAT32_CLUSTER_EOC_MIN, 0x0FFF_FFF8);
    assert_eq!(FAT32_CLUSTER_EOC, 0x0FFF_FFFF);
    assert_eq!(FAT32_CLEAN_SHUTDOWN_BIT, 0x0800_0000);
    assert_eq!(FAT32_HARD_ERROR_BIT, 0x0400_0000);
}

#[test]
fn fat32_dir_entry_attr_and_lfn_constants_match_spec() {
    assert_eq!(FAT_DIR_ENTRY_SIZE, 32);
    assert_eq!(FAT_DIR_ENTRY_SIZE, DIR_ENTRY_SIZE);
    assert_eq!(FAT_DIR_ENTRY_DELETED, 0xE5);
    assert_eq!(FAT_DIR_ENTRY_DELETED, DIR_ENTRY_FREE);
    assert_eq!(FAT_DIR_ENTRY_END, 0x00);
    assert_eq!(FAT_DIR_ENTRY_END, DIR_ENTRY_END);
    assert_eq!(FAT_DIR_ENTRY_KANJI_E5, 0x05);

    assert_eq!(FAT_ATTR_READ_ONLY, ATTR_READ_ONLY);
    assert_eq!(FAT_ATTR_HIDDEN, ATTR_HIDDEN);
    assert_eq!(FAT_ATTR_SYSTEM, ATTR_SYSTEM);
    assert_eq!(FAT_ATTR_VOLUME_ID, ATTR_VOLUME_ID);
    assert_eq!(FAT_ATTR_DIRECTORY, ATTR_DIRECTORY);
    assert_eq!(FAT_ATTR_ARCHIVE, ATTR_ARCHIVE);
    assert_eq!(FAT_ATTR_LONG_NAME, ATTR_LONG_NAME);
    assert_eq!(FAT_ATTR_LONG_NAME_MASK, ATTR_LONG_NAME_MASK);

    assert_eq!(FAT_ATTR_LONG_NAME, 0x0F);
    assert_eq!(FAT_ATTR_LONG_NAME_MASK, 0x3F);
    assert_eq!(FAT_LFN_LAST_LONG_ENTRY, 0x40);
    assert_eq!(FAT_LFN_LAST_LONG_ENTRY, LFN_LAST_LONG_ENTRY);
    assert_eq!(FAT_LFN_SEQ_MASK, 0x1F);
    assert_eq!(FAT_LFN_MAX_CHARS, 255);
    assert_eq!(FAT_CASE_LOWER_BASE, 0x08);
    assert_eq!(FAT_CASE_LOWER_EXT, 0x10);
}

#[test]
fn fat32_volume_introspection_matches_formatted_geometry() {
    let dev = RamBlockDevice::new_zeroed(4096);
    format_fat32_volume(dev.as_ref(), "RXNUTEST").expect("format fat32");
    let vol = Fat32Volume::mount(dev).expect("mount fat32");

    assert_eq!(vol.volume_label(), "RXNUTEST");
    assert_eq!(vol.bytes_per_sector(), FAT32_SECTOR_SIZE as u16);
    assert_eq!(vol.sectors_per_cluster(), 1);
    assert_eq!(vol.bytes_per_cluster(), 512);
    assert_eq!(vol.root_dir_cluster(), 2);
    assert!(vol.total_clusters() > 3000);
    assert!(vol.total_clusters() < 4096);
}

#[test]
fn fat32_volume_introspection_is_consistent_with_file_io() {
    let dev = RamBlockDevice::new_zeroed(2048);
    format_fat32_volume(dev.as_ref(), "DATA").expect("format fat32");
    let vol = Fat32Volume::mount(dev).expect("mount fat32");

    let payload = b"Wave21 msdosfs check";
    vol.write_file("/hello.txt", payload).expect("write file");
    let read_back = vol.read_file("/hello.txt").expect("read file");
    assert_eq!(read_back, payload);

    assert_eq!(
        vol.bytes_per_cluster(),
        (vol.bytes_per_sector() as u32) * (vol.sectors_per_cluster() as u32)
    );
    assert_eq!(vol.root_dir_cluster(), 2);
}
