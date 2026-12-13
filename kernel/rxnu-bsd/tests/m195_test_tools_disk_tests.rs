#![forbid(unsafe_code)]

//! Host integration tests for the `RXNUTD01` External Test-Tools Disk Image & Kernel Slimming
//! Layer (`kernel/rxnu-bsd/src/test_tools_disk_consts.rs`, Stage M195 `v38.0.0`).

use rxnu_bsd::amfi::{build_adhoc_signed_static_exit0_macho, verify_and_cache_macho_path};
use rxnu_bsd::test_tools_disk_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_storage::{BlockDevice, StorageError};

struct FailingBlockDev;

impl BlockDevice for FailingBlockDev {
    fn total_sectors(&self) -> u64 {
        0
    }
    fn read_sectors(&self, _lba: u64, _buf: &mut [u8]) -> Result<(), StorageError> {
        Err(StorageError::IoError)
    }
    fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[test]
fn test_rxtd_01_absent_or_blank_disk_is_noop() {
    let vfs = RamFs::new(true);
    assert_eq!(unpack_rxtd_from_block_device(&vfs, &FailingBlockDev), Ok((0, 0)));
    assert_eq!(unpack_rxtd_from_slice(&vfs, &[]), Ok((0, 0)));
    assert_eq!(unpack_rxtd_from_slice(&vfs, &[0u8; 4096]), Ok((0, 0)));
}

#[test]
fn test_rxtd_02_superblock_and_entry_wire_roundtrip() {
    let sb = RxtdSuperblockWire {
        version: RXTD_VERSION_V1,
        entry_count: 5,
        dir_start_lba: 1,
        dir_sectors: 1,
        total_sectors: 64,
        dir_fnv1a64: 0x1122_3344_5566_7788,
    };
    let enc = sb.encode();
    assert_eq!(&enc[0..8], &RXTD_MAGIC);
    assert_eq!(RxtdSuperblockWire::decode(&enc), Some(sb));

    let payload = b"macho_stub_payload";
    let ent = RxtdDirEntryWire::new("rxnu38ctl", 2, payload).expect("valid entry");
    assert_eq!(ent.name_str(), Some("rxnu38ctl"));
    let ebytes = ent.encode();
    let dec = RxtdDirEntryWire::decode(&ebytes).expect("decode entry");
    assert_eq!(dec, ent);
}

#[test]
fn test_rxtd_03_rejects_path_traversal_and_invalid_names() {
    assert!(RxtdDirEntryWire::new("", 2, b"abc").is_none());
    assert!(RxtdDirEntryWire::new(".", 2, b"abc").is_none());
    assert!(RxtdDirEntryWire::new("..", 2, b"abc").is_none());
    assert!(RxtdDirEntryWire::new("../bin/sh", 2, b"abc").is_none());
    assert!(RxtdDirEntryWire::new("sub/tool", 2, b"abc").is_none());
    assert!(RxtdDirEntryWire::new(&"a".repeat(RXTD_NAME_MAX_BYTES + 1), 2, b"abc").is_none());
}

#[test]
fn test_rxtd_04_end_to_end_macho_hydration_and_amfi_verification() {
    let vfs = RamFs::new(true);
    let m1 = build_adhoc_signed_static_exit0_macho("com.apple.machknotectl").expect("macho 1");
    let m2 = build_adhoc_signed_static_exit0_macho("com.apple.rxnu38ctl").expect("macho 2");
    let img = build_rxtd_image_bytes(&[("machknotectl", &m1), ("rxnu38ctl", &m2)])
        .expect("build rxtd image");

    let (count, total_bytes) = unpack_rxtd_from_slice(&vfs, &img).expect("unpack rxtd");
    assert_eq!(count, 2);
    assert_eq!(total_bytes, m1.len() + m2.len());
    assert!(vfs.lookup("/usr/bin/machknotectl").is_ok());
    assert!(vfs.lookup("/usr/bin/rxnu38ctl").is_ok());
    assert!(verify_and_cache_macho_path(&vfs, "/usr/bin/machknotectl").is_ok());
    assert!(verify_and_cache_macho_path(&vfs, "/usr/bin/rxnu38ctl").is_ok());
}

#[test]
fn test_rxtd_05_multi_chunk_over_64kib_dma_transfer() {
    let vfs = RamFs::new(true);
    let base = build_adhoc_signed_static_exit0_macho("com.apple.bigtoolctl").expect("macho");
    let mut big_macho = base;
    big_macho.resize(150_000, 0xA5);
    let img = build_rxtd_image_bytes(&[("bigtoolctl", &big_macho)]).expect("build big rxtd");
    let (count, total) = unpack_rxtd_from_slice(&vfs, &img).expect("unpack >64KiB tool");
    assert_eq!(count, 1);
    assert_eq!(total, 150_000);
    assert!(vfs.lookup("/usr/bin/bigtoolctl").is_ok());
}

#[test]
fn test_rxtd_06_detects_directory_and_payload_bit_corruption() {
    let vfs = RamFs::new(true);
    let m1 = build_adhoc_signed_static_exit0_macho("com.apple.bbrctl").expect("macho");
    let img = build_rxtd_image_bytes(&[("bbrctl", &m1)]).expect("build rxtd");

    let mut bad_dir = img.clone();
    bad_dir[RXTD_SECTOR_BYTES + 3] ^= 0xFF;
    assert_eq!(
        unpack_rxtd_from_slice(&vfs, &bad_dir),
        Err("rxtd_directory_checksum_mismatch")
    );

    let mut bad_payload = img;
    bad_payload[2 * RXTD_SECTOR_BYTES + 16] ^= 0x55;
    assert_eq!(
        unpack_rxtd_from_slice(&vfs, &bad_payload),
        Err("rxtd_payload_checksum_mismatch")
    );
}
