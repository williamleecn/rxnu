//! Native Apple APFS Integration Tests (Part 1: Full CoW Lifecycle, Cold Remount,
//! Checkpoint Ring Wraparound, and Multi-Level B-Tree Splitting).

use std::sync::Arc;

use rxnu_apfs::*;
use rxnu_storage::RamBlockDevice;

#[test]
fn test_native_apfs_full_cow_lifecycle_and_cold_remount() {
    let total_blocks: u64 = 2048; // 8 MiB container
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);

    let mut vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "RXNUData",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format native APFS");

    assert_eq!(vol.volume_name(), "RXNUData");
    assert_eq!(vol.volume_role(), APFS_VOL_ROLE_DATA);
    assert_eq!(vol.xid(), 1);
    assert!(NativeApfsContainer::probe(&(dev.clone() as Arc<dyn rxnu_storage::BlockDevice>), 0));

    // Nested dirs & UTF-8 filenames
    vol.mkdir_all_cow("/Users/william/docs", 0o755).unwrap();
    vol.write_file_cow("/Users/william/docs/中文笔记.txt", "你好 Apple APFS!".as_bytes(), 0o644)
        .unwrap();
    vol.write_file_cow("/hello.txt", b"hello-native-apfs", 0o644)
        .unwrap();

    // Symlink (Apple com.apple.fs.symlink xattr)
    vol.symlink_cow("/link_hello.txt", "hello.txt").unwrap();
    assert_eq!(vol.read_symlink("/link_hello.txt").unwrap(), "hello.txt");
    assert_eq!(vol.read_file("/link_hello.txt").unwrap(), b"hello-native-apfs");

    // Hardlink (DREC_EXT_TYPE_SIBLING_ID + SIBLING_LINK + SIBLING_MAP)
    let orig_oid = vol.link_cow("/hello.txt", "/hardlink_hello.txt").unwrap();
    let (hl_oid, hl_ino) = vol.stat_path("/hardlink_hello.txt").unwrap();
    assert_eq!(hl_oid, orig_oid);
    assert_eq!(hl_ino.nchildren_or_nlink, 2);
    assert_eq!(vol.list_hardlinks(orig_oid).unwrap().len(), 2);

    // Multi-block file (64 KiB) + zero-copy CoW clone
    let big_data: Vec<u8> = (0..65536).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    vol.write_file_cow("/big.bin", &big_data, 0o644).unwrap();
    let used_before_clone = vol.used_blocks();
    vol.clonefile_cow("/big.bin", "/cloned_big.bin").unwrap();
    let used_after_clone = vol.used_blocks();
    // Zero-copy clone must NOT allocate 16 new data blocks!
    assert_eq!(used_after_clone, used_before_clone);
    assert_eq!(vol.read_file("/cloned_big.bin").unwrap(), big_data);

    // Mutate cloned file via pwrite -> CoW divergence must leave /big.bin untouched!
    vol.pwrite_file_cow("/cloned_big.bin", 4096, b"CLONE_DIVERGED!", 0o644)
        .unwrap();
    assert_eq!(vol.read_file("/big.bin").unwrap(), big_data);
    let diverged = vol.read_file("/cloned_big.bin").unwrap();
    assert_eq!(&diverged[4096..4096 + 15], b"CLONE_DIVERGED!");
    assert_eq!(&diverged[0..4096], &big_data[0..4096]);

    // Sparse file via pwrite (hole in middle) + truncate
    vol.pwrite_file_cow("/sparse.bin", 0, b"HEAD", 0o644).unwrap();
    vol.pwrite_file_cow("/sparse.bin", 64 * 1024, b"TAIL", 0o644)
        .unwrap();
    let (_, sp_ino) = vol.stat_path("/sparse.bin").unwrap();
    assert_eq!(sp_ino.file_size(), 64 * 1024 + 4);
    assert!(sp_ino.sparse_bytes.unwrap_or(0) >= 60 * 1024);
    let sp_read = vol.read_file("/sparse.bin").unwrap();
    assert_eq!(&sp_read[0..4], b"HEAD");
    assert!(sp_read[4096..64 * 1024].iter().all(|&b| b == 0));
    assert_eq!(&sp_read[64 * 1024..64 * 1024 + 4], b"TAIL");

    // Inline xattr + 10 KiB external dstream xattr
    vol.set_xattr_cow("/hello.txt", "user.small", b"tiny-val").unwrap();
    let large_xa: Vec<u8> = (0..10240).map(|i| ((i * 13) & 0xFF) as u8).collect();
    vol.set_xattr_cow("/hello.txt", "user.large", &large_xa).unwrap();
    assert_eq!(vol.get_xattr("/hello.txt", "user.small").unwrap(), b"tiny-val");
    assert_eq!(vol.get_xattr("/hello.txt", "user.large").unwrap(), large_xa);

    // Rename & unlink hardlink (original must survive via remaining link!)
    vol.rename_cow("/Users/william/docs/中文笔记.txt", "/renamed_中文.txt")
        .unwrap();
    vol.unlink_cow("/hello.txt").unwrap();
    assert_eq!(
        vol.read_file("/hardlink_hello.txt").unwrap(),
        b"hello-native-apfs"
    );
    let (_, hl_ino2) = vol.stat_path("/hardlink_hello.txt").unwrap();
    assert_eq!(hl_ino2.nchildren_or_nlink, 1);

    // Remove large xattr and unlink big files -> verify Spaceman reclaims blocks
    let used_peak = vol.used_blocks();
    vol.remove_xattr_cow("/hardlink_hello.txt", "user.large").unwrap();
    vol.unlink_cow("/big.bin").unwrap();
    vol.unlink_cow("/cloned_big.bin").unwrap();
    assert!(vol.used_blocks() + 32 <= used_peak);

    let final_xid = vol.xid();
    drop(vol);

    // Cold remount from backing device (zero RAM state carried over!)
    let mut remounted = NativeApfsVolume::open(dev.clone(), 0, 0).expect("cold remount");
    assert_eq!(remounted.xid(), final_xid);
    assert_eq!(remounted.volume_role(), APFS_VOL_ROLE_DATA);
    assert_eq!(
        remounted.read_file("/renamed_中文.txt").unwrap(),
        "你好 Apple APFS!".as_bytes()
    );
    assert_eq!(
        remounted.read_file("/hardlink_hello.txt").unwrap(),
        b"hello-native-apfs"
    );
    assert_eq!(
        remounted.get_xattr("/hardlink_hello.txt", "user.small").unwrap(),
        b"tiny-val"
    );
    assert_eq!(remounted.read_symlink("/link_hello.txt").unwrap(), "hello.txt");
    assert_eq!(remounted.read_file("/sparse.bin").unwrap(), sp_read);
}

#[test]
fn test_native_apfs_checkpoint_ring_wraparound_and_multilevel_btree() {
    let total_blocks: u64 = 1024; // 4 MiB
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);
    let mut vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "RingStress",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .unwrap();

    // 1. Scale FS B-Tree past single 4 KiB root leaf (100 files => multi-level root + leaves!)
    vol.mkdir_cow("/many", 0o755).unwrap();
    for i in 0..100u32 {
        let path = format!("/many/file_{:04}.txt", i);
        let payload = format!("payload-{:04}", i);
        vol.write_file_cow(&path, payload.as_bytes(), 0o644).unwrap();
    }
    let used_after_100 = vol.used_blocks();
    assert!(vol.xid() >= 102);

    // 2. Overwrite the same file 40 more times -> wraps xp_desc, xp_data, AND ip_bm rings!
    for round in 0..40u32 {
        let payload = format!("round-overwrite-{}", round);
        vol.write_file_cow("/many/file_0000.txt", payload.as_bytes(), 0o644)
            .unwrap();
    }
    // Spaceman must reclaim superseded blocks: used_blocks must stay bounded!
    assert!(
        vol.used_blocks() <= used_after_100 + 2,
        "Space leak detected: before={}, after={}",
        used_after_100,
        vol.used_blocks()
    );
    drop(vol);

    // Cold remount and verify multi-level B-Tree streaming lookups
    let mut cold = NativeApfsVolume::open(dev, 0, 0).unwrap();
    assert_eq!(
        cold.read_file("/many/file_0000.txt").unwrap(),
        b"round-overwrite-39"
    );
    assert_eq!(
        cold.read_file("/many/file_0099.txt").unwrap(),
        b"payload-0099"
    );
    assert_eq!(cold.readdir("/many").unwrap().len(), 100);
}
