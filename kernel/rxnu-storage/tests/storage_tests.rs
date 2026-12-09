#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec;
use rxnu_storage::*;

#[test]
fn test_gpt_crc32_apfs_partition_and_slice_bounds() {
    let sample = vec![0xA5u8; 8192];
    let raw_disk = build_gpt_disk_with_apfs_partition("RXNU APFS Data", &sample, 8);
    let dev = RamBlockDevice::from_bytes(raw_disk);

    let gpt = parse_gpt_from_device(dev.as_ref()).expect("parse GPT");
    assert_eq!(gpt.partitions.len(), 1);
    let p0 = &gpt.partitions[0];
    assert!(p0.is_apple_apfs());
    assert_eq!(p0.name, "RXNU APFS Data");
    assert_eq!(p0.first_lba, 64);

    let slice = PartitionSlice::new(dev.clone(), p0.first_lba, p0.last_lba).unwrap();
    let mut read_back = [0u8; 512];
    slice.read_sectors(0, &mut read_back).unwrap();
    assert!(read_back.iter().all(|&b| b == 0xA5));
    assert_eq!(
        slice.read_sectors(slice.total_sectors(), &mut read_back),
        Err(StorageError::OutOfBounds)
    );
}
