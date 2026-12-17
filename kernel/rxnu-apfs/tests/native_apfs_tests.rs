//! Native Apple APFS Integration & Bidirectional macOS Interoperability Tests.
//!
//! Covers:
//! 1. Native APFS formatting, multi-level B-Tree splitting, Spaceman bitmap accounting,
//!    checkpoint ring wrap-around (100+ CoW commits), cold remount, sparse files,
//!    symlinks (`com.apple.fs.symlink`), hardlinks (`SIBLING_LINK`/`SIBLING_MAP`),
//!    zero-copy CoW `clonefile`, inline & external dstream xattrs, rename, and unlink reclamation.
//! 2. Reading genuine macOS-created APFS images (GPT + APFS with UTF-8, sparse, clones,
//!    hardlinks, symlinks, inline & dstream xattrs).
//! 3. Verifying RXNU-formatted + CoW-mutated GPT+APFS disk images with Apple's native
//!    `/sbin/fsck_apfs -n` and `hdiutil attach` (on macOS hosts).

use std::sync::Arc;

use rxnu_apfs::*;
use rxnu_storage::RamBlockDevice;
#[cfg(target_os = "macos")]
use rxnu_storage::{parse_gpt_from_device, APPLE_APFS_PART_TYPE_GUID, SECTOR_SIZE};

/// Build a valid GPT disk image wrapping an APFS partition starting at LBA 40 (`20480` bytes).
#[cfg(target_os = "macos")]
fn wrap_apfs_in_gpt(apfs_bytes: &[u8]) -> Vec<u8> {
    let part_start_lba: u64 = 40;
    let part_sectors: u64 = (apfs_bytes.len() / SECTOR_SIZE) as u64;
    let total_sectors: u64 = part_start_lba + part_sectors + 34;
    let mut disk = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];

    // Protective MBR at LBA 0
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_secs = (total_sectors - 1).min(u32::MAX as u64) as u32;
    disk[446 + 12..446 + 16].copy_from_slice(&mbr_secs.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Partition Entry Array at LBA 2 (128 entries * 128 bytes = 16384 bytes = 32 sectors)
    let entries_off = 2 * SECTOR_SIZE;
    disk[entries_off..entries_off + 16].copy_from_slice(&APPLE_APFS_PART_TYPE_GUID);
    // Unique partition GUID
    let unique_guid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0x01,
    ];
    disk[entries_off + 16..entries_off + 32].copy_from_slice(&unique_guid);
    let first_lba = part_start_lba;
    let last_lba = part_start_lba + part_sectors - 1;
    disk[entries_off + 32..entries_off + 40].copy_from_slice(&first_lba.to_le_bytes());
    disk[entries_off + 40..entries_off + 48].copy_from_slice(&last_lba.to_le_bytes());
    // UTF-16LE partition name "RXNU-APFS"
    for (i, ch) in "RXNU-APFS".encode_utf16().enumerate() {
        disk[entries_off + 56 + i * 2..entries_off + 58 + i * 2]
            .copy_from_slice(&ch.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&disk[entries_off..entries_off + 128 * 128]);

    // Copy Backup Partition Entry Array before Backup GPT Header
    let backup_entries_lba = total_sectors - 33;
    let backup_entries_off = (backup_entries_lba as usize) * SECTOR_SIZE;
    let entries_copy = disk[entries_off..entries_off + 128 * 128].to_vec();
    disk[backup_entries_off..backup_entries_off + 128 * 128].copy_from_slice(&entries_copy);

    let disk_guid: [u8; 16] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x43, 0x33, 0x94, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
        0x00,
    ];

    // Primary GPT Header at LBA 1
    write_gpt_header(
        &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE],
        1,
        total_sectors - 1,
        34,
        total_sectors - 34,
        &disk_guid,
        2,
        entries_crc,
    );

    // Backup GPT Header at last LBA
    let backup_hdr_off = ((total_sectors - 1) as usize) * SECTOR_SIZE;
    write_gpt_header(
        &mut disk[backup_hdr_off..backup_hdr_off + SECTOR_SIZE],
        total_sectors - 1,
        1,
        34,
        total_sectors - 34,
        &disk_guid,
        backup_entries_lba,
        entries_crc,
    );

    // Copy APFS container payload into Partition 0
    let data_off = (part_start_lba as usize) * SECTOR_SIZE;
    disk[data_off..data_off + apfs_bytes.len()].copy_from_slice(apfs_bytes);
    disk
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn write_gpt_header(
    hdr: &mut [u8],
    my_lba: u64,
    alt_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) {
    hdr.fill(0);
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
}

#[cfg(target_os = "macos")]
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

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

#[cfg(target_os = "macos")]
#[test]
fn test_native_apfs_bidirectional_macos_interop_and_fsck() {
    use std::process::Command;

    // -----------------------------------------------------------------------
    // Part A: Read genuine macOS `hdiutil create -fs APFS` image (self-contained temp fixture)
    // -----------------------------------------------------------------------
    let gen_ref_base = std::env::temp_dir().join("rxnu_macos_ref_apfs");
    let gen_ref_dmg = std::env::temp_dir().join("rxnu_macos_ref_apfs.dmg");
    let gen_ref_mnt = std::env::temp_dir().join("rxnu_macos_ref_apfs_mnt");
    let _ = std::fs::remove_file(&gen_ref_dmg);
    let _ = std::fs::create_dir_all(&gen_ref_mnt);

    let created_ref = Command::new("hdiutil")
        .args([
            "create",
            "-size",
            "16m",
            "-fs",
            "APFS",
            "-volname",
            "APFSTestVol",
            "-type",
            "UDIF",
            "-layout",
            "GPTSPUD",
            "-ov",
        ])
        .arg(&gen_ref_base)
        .output()
        .expect("run hdiutil create");
    assert!(
        created_ref.status.success() && gen_ref_dmg.exists(),
        "hdiutil create failed: {} / {}",
        String::from_utf8_lossy(&created_ref.stdout),
        String::from_utf8_lossy(&created_ref.stderr)
    );
    {
        {
            let att_rw = Command::new("hdiutil")
                .args(["attach", "-nobrowse", "-mountpoint"])
                .arg(&gen_ref_mnt)
                .arg(&gen_ref_dmg)
                .output()
                .expect("attach macOS ref APFS RW");
            let att_rw_out = String::from_utf8_lossy(&att_rw.stdout).into_owned();
            let rw_whole = att_rw_out
                .lines()
                .find(|l| l.contains("GUID_partition_scheme"))
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("")
                .to_string();

            if att_rw.status.success() {
                std::fs::create_dir_all(gen_ref_mnt.join("subdir/deep")).unwrap();
                std::fs::write(
                    gen_ref_mnt.join("hello.txt"),
                    b"Hello from native macOS APFS on GPT!\n",
                )
                .unwrap();
                std::fs::write(
                    gen_ref_mnt.join("subdir/nested.txt"),
                    b"Nested file content line 1\nLine 2: APFS B-Tree & DStream\n",
                )
                .unwrap();
                std::fs::write(
                    gen_ref_mnt.join("subdir/deep/中文测试.txt"),
                    "你好，macOS APFS 互操作测试！\n".as_bytes(),
                )
                .unwrap();
                let big_src: Vec<u8> = (0..128 * 1024).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
                std::fs::write(gen_ref_mnt.join("big_random.bin"), &big_src).unwrap();
                let _ = Command::new("/bin/cp")
                    .arg("-c")
                    .arg(gen_ref_mnt.join("big_random.bin"))
                    .arg(gen_ref_mnt.join("cloned_big.bin"))
                    .output();
                // Create 256 KiB sparse file (4 KiB head + 248 KiB zero hole + 4 KiB tail)
                {
                    use std::io::{Seek, SeekFrom, Write};
                    let mut sf = std::fs::File::create(gen_ref_mnt.join("sparse.bin")).unwrap();
                    sf.write_all(&[b'H'; 4096]).unwrap();
                    sf.seek(SeekFrom::Start(252 * 1024)).unwrap();
                    sf.write_all(&[b'T'; 4096]).unwrap();
                }
                let _ = std::os::unix::fs::symlink("hello.txt", gen_ref_mnt.join("link_to_hello.txt"));
                let _ = std::fs::hard_link(
                    gen_ref_mnt.join("hello.txt"),
                    gen_ref_mnt.join("hardlink_hello.txt"),
                );
                let _ = Command::new("/usr/bin/xattr")
                    .args(["-w", "user.inline_attr", "inline-xattr-value-42"])
                    .arg(gen_ref_mnt.join("hello.txt"))
                    .output();
                let hex_8k: String = "58".repeat(8192);
                let _ = Command::new("/usr/bin/xattr")
                    .args(["-wx", "user.large_dstream_attr", &hex_8k])
                    .arg(gen_ref_mnt.join("hello.txt"))
                    .output();
            }
            if !rw_whole.is_empty() {
                let _ = Command::new("hdiutil")
                    .args(["detach", "-force", &rw_whole])
                    .output();
            }

            let img_bytes = std::fs::read(&gen_ref_dmg).expect("read generated macOS APFS dmg");
            let _ = std::fs::remove_file(&gen_ref_dmg);
            let _ = std::fs::remove_dir(&gen_ref_mnt);

            let dev = RamBlockDevice::from_bytes(img_bytes);
            let layout = parse_gpt_from_device(dev.as_ref()).expect("parse Apple GPT");
            let apfs_part = layout
                .partitions
                .iter()
                .find(|p| p.is_apple_apfs())
                .expect("find Apple APFS partition");

            let mut container =
                NativeApfsContainer::open(dev.clone(), apfs_part.first_lba).expect("open Apple APFS");
            let vols = container.list_volumes().expect("list Apple volumes");
            assert_eq!(vols.len(), 1);
            assert_eq!(vols[0].volname, "APFSTestVol");

            let mut vol = container.open_volume(0).expect("open APFSTestVol");
            let hello = vol.read_file("/hello.txt").expect("read /hello.txt");
            assert_eq!(hello, b"Hello from native macOS APFS on GPT!\n");
            assert_eq!(
                vol.read_file("/HELLO.TXT").expect("case-insensitive lookup"),
                hello
            );
            assert_eq!(
                vol.read_file("/subdir/nested.txt").expect("read nested.txt"),
                b"Nested file content line 1\nLine 2: APFS B-Tree & DStream\n"
            );
            assert_eq!(
                vol.read_file("/subdir/deep/中文测试.txt")
                    .expect("read UTF-8 Chinese filename"),
                "你好，macOS APFS 互操作测试！\n".as_bytes()
            );
            assert_eq!(
                vol.read_symlink("/link_to_hello.txt").expect("readlink"),
                "hello.txt"
            );
            assert_eq!(
                vol.read_file("/link_to_hello.txt").expect("follow symlink"),
                hello
            );
            assert_eq!(
                vol.read_file("/hardlink_hello.txt").expect("read hardlink"),
                hello
            );
            let big = vol.read_file("/big_random.bin").expect("read big_random.bin");
            assert_eq!(big.len(), 128 * 1024);
            assert_eq!(
                vol.read_file("/cloned_big.bin").expect("read cloned_big.bin"),
                big
            );
            let sparse = vol.read_file("/sparse.bin").expect("read sparse.bin");
            assert_eq!(sparse.len(), 256 * 1024);
            assert!(sparse[4096..252 * 1024].iter().all(|&b| b == 0));
            assert_eq!(
                vol.get_xattr("/hello.txt", "user.inline_attr")
                    .expect("inline xattr"),
                b"inline-xattr-value-42"
            );
            let big_xa = vol
                .get_xattr("/hello.txt", "user.large_dstream_attr")
                .expect("8 KiB dstream xattr");
            assert_eq!(big_xa.len(), 8192);
            assert!(big_xa.iter().all(|&b| b == b'X'));
            assert!(
                vol.cached_block_count() <= 32,
                "cache grew unexpectedly: {}",
                vol.cached_block_count()
            );
        }
    }

    // -----------------------------------------------------------------------
    // Part B: Format + CoW-write with `rxnu-apfs` -> Verify with macOS `/sbin/fsck_apfs -n`!
    // -----------------------------------------------------------------------
    let total_blocks: u64 = 4096; // 16 MiB container
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);
    let mut vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "RXNUNative",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format native APFS");

    vol.mkdir_all_cow("/Users/test/sub", 0o755).unwrap();
    vol.write_file_cow("/hello.txt", b"Created by RXNU Native APFS!\n", 0o644)
        .unwrap();
    vol.write_file_cow("/Users/test/sub/中文.txt", "RXNU原生APFS测试\n".as_bytes(), 0o644)
        .unwrap();
    let big_payload: Vec<u8> = (0..65536).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    vol.write_file_cow("/big.bin", &big_payload, 0o644).unwrap();
    vol.clonefile_cow("/big.bin", "/big_clone.bin").unwrap();
    vol.pwrite_file_cow("/sparse.bin", 0, b"START", 0o644).unwrap();
    vol.pwrite_file_cow("/sparse.bin", 65536, b"END", 0o644).unwrap();
    vol.symlink_cow("/sym_hello", "hello.txt").unwrap();
    vol.link_cow("/hello.txt", "/hard_hello.txt").unwrap();
    vol.set_xattr_cow("/hello.txt", "user.rxnu_inline", b"ok-42")
        .unwrap();
    vol.set_xattr_cow("/hello.txt", "user.rxnu_stream", &vec![b'Z'; 8192])
        .unwrap();
    drop(vol);

    // Dump raw partition bytes and wrap in a GPT image inside std::env::temp_dir()
    let mut raw_apfs = vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE];
    use rxnu_storage::BlockDevice;
    dev.read_sectors(0, &mut raw_apfs).unwrap();
    let gpt_img = wrap_apfs_in_gpt(&raw_apfs);
    let tmp_path = std::env::temp_dir().join("rxnu_native_apfs_fsck_test.dmg");
    std::fs::write(&tmp_path, &gpt_img).expect("write temp GPT+APFS image");

    // Attach disk image (nomount) so Apple `/sbin/fsck_apfs -n` can inspect the APFS container slice
    let attach = Command::new("hdiutil")
        .args(["attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount"])
        .arg(&tmp_path)
        .output()
        .expect("run hdiutil attach -nomount");
    let stdout = String::from_utf8_lossy(&attach.stdout).into_owned();
    assert!(
        attach.status.success(),
        "hdiutil attach failed: {} / {}",
        stdout,
        String::from_utf8_lossy(&attach.stderr)
    );

    eprintln!("hdiutil attach stdout:\n{}", stdout);
    // Extract whole disk device (e.g. /dev/diskN) and Apple_APFS slice (e.g. /dev/diskNs1)
    let whole_dev = stdout
        .lines()
        .find(|l| l.contains("GUID_partition_scheme"))
        .or_else(|| stdout.lines().next())
        .and_then(|l| l.split_whitespace().next())
        .expect("parse attached disk dev")
        .to_string();
    let part_dev = stdout
        .lines()
        .find(|l| l.contains("Apple_APFS") || l.contains("7C3457EF"))
        .and_then(|l| l.split_whitespace().next())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}s1", whole_dev));

    // Run Apple's strictest native `/sbin/fsck_apfs -n -s -W` (treats even warnings as errors)!
    let fsck = Command::new("/sbin/fsck_apfs")
        .args(["-n", "-s", "-W", &part_dev])
        .output()
        .expect("run /sbin/fsck_apfs");
    let fsck_out = format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
    let _ = Command::new("hdiutil")
        .args(["detach", "-force", &whole_dev])
        .output();

    assert!(
        fsck.status.success(),
        "Apple /sbin/fsck_apfs -n -s -W failed on RXNU-created APFS image!\n{}",
        fsck_out
    );

    // Now mount our RXNU-created APFS image directly with macOS's OWN `apfs.kext` kernel driver!
    let mnt_dir = std::env::temp_dir().join("rxnu_native_apfs_mnt");
    let _ = std::fs::create_dir_all(&mnt_dir);
    let mnt = Command::new("hdiutil")
        .args([
            "attach",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-readonly",
            "-nobrowse",
            "-mountpoint",
        ])
        .arg(&mnt_dir)
        .arg(&tmp_path)
        .output()
        .expect("hdiutil attach mount");
    let mnt_stdout = String::from_utf8_lossy(&mnt.stdout).into_owned();
    let mnt_whole = mnt_stdout
        .lines()
        .find(|l| l.contains("GUID_partition_scheme"))
        .or_else(|| mnt_stdout.lines().next())
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("")
        .to_string();

    let verify_result = (|| -> Result<(), String> {
        if !mnt.status.success() {
            return Err(format!(
                "hdiutil mount failed: {} / {}",
                mnt_stdout,
                String::from_utf8_lossy(&mnt.stderr)
            ));
        }
        let h = std::fs::read(mnt_dir.join("hello.txt")).map_err(|e| format!("hello.txt: {e}"))?;
        if h != b"Created by RXNU Native APFS!\n" {
            return Err(format!("hello.txt mismatch: {:?}", h));
        }
        let cn = std::fs::read(mnt_dir.join("Users/test/sub/中文.txt"))
            .map_err(|e| format!("中文.txt: {e}"))?;
        if cn != "RXNU原生APFS测试\n".as_bytes() {
            return Err("中文.txt mismatch".into());
        }
        let b1 = std::fs::read(mnt_dir.join("big.bin")).map_err(|e| format!("big.bin: {e}"))?;
        let b2 = std::fs::read(mnt_dir.join("big_clone.bin"))
            .map_err(|e| format!("big_clone.bin: {e}"))?;
        if b1 != big_payload || b2 != big_payload {
            return Err("big.bin / big_clone.bin mismatch".into());
        }
        let sp = std::fs::read(mnt_dir.join("sparse.bin"))
            .map_err(|e| format!("sparse.bin: {e}"))?;
        if sp.len() != 65539 || &sp[0..5] != b"START" || &sp[65536..65539] != b"END" {
            return Err(format!("sparse.bin mismatch len={}", sp.len()));
        }
        let sym_target = std::fs::read_link(mnt_dir.join("sym_hello"))
            .map_err(|e| format!("read_link: {e}"))?;
        if sym_target.to_string_lossy() != "hello.txt" {
            return Err(format!("symlink mismatch: {:?}", sym_target));
        }
        let hard = std::fs::read(mnt_dir.join("hard_hello.txt"))
            .map_err(|e| format!("hard_hello.txt: {e}"))?;
        if hard != h {
            return Err("hard_hello.txt mismatch".into());
        }
        // Verify inline & 8 KiB external dstream xattrs via macOS `/usr/bin/xattr`
        let xa_inline = Command::new("/usr/bin/xattr")
            .args(["-p", "user.rxnu_inline"])
            .arg(mnt_dir.join("hello.txt"))
            .output()
            .map_err(|e| format!("xattr inline: {e}"))?;
        if !xa_inline.status.success() || xa_inline.stdout.trim_ascii() != b"ok-42" {
            return Err(format!("xattr inline mismatch: {:?}", xa_inline));
        }
        let xa_stream = Command::new("/usr/bin/xattr")
            .args(["-px", "user.rxnu_stream"])
            .arg(mnt_dir.join("hello.txt"))
            .output()
            .map_err(|e| format!("xattr stream: {e}"))?;
        let hex_clean: String = String::from_utf8_lossy(&xa_stream.stdout)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !xa_stream.status.success() || hex_clean.len() != 8192 * 2 {
            return Err(format!("xattr stream len mismatch: {}", hex_clean.len()));
        }
        Ok(())
    })();

    if !mnt_whole.is_empty() {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force", &mnt_whole])
            .output();
    }
    let _ = std::fs::remove_dir(&mnt_dir);
    let _ = std::fs::remove_file(&tmp_path);

    if let Err(msg) = verify_result {
        panic!("macOS apfs.kext mount verification failed: {}", msg);
    }
}
