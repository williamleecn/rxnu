#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec;
use rxnu_apfs::*;

use rxnu_storage::{
    build_gpt_disk_with_apfs_partition, parse_gpt_from_device, PartitionSlice, RamBlockDevice,
};

#[test]
fn test_apfs_mount_fletcher64_and_nested_read() {
    let mut builder = ApfsImageBuilder::new("Macintosh HD", 42);
    builder.add_file("/sbin/launchd", b"LAUNCHD_MACHO_PAYLOAD".to_vec());
    builder.add_file(
        "/Library/LaunchDaemons/org.rxnu.gfx.plist",
        b"<plist><string>/sbin/gfx_compositor</string></plist>".to_vec(),
    );
    let mut raw = builder.build();

    let vol = ApfsVolume::mount_container_volume0(raw.clone()).expect("mount APFS volume");
    assert_eq!(vol.volume_name(), "Macintosh HD");
    assert_eq!(vol.transaction_xid(), 42);
    assert_eq!(
        vol.read_file("/sbin/launchd").unwrap(),
        b"LAUNCHD_MACHO_PAYLOAD"
    );
    assert_eq!(vol.export_all_files().unwrap().len(), 2);

    raw[3 * APFS_BLOCK_SIZE + 100] ^= 0x01;
    assert_eq!(
        ApfsVolume::mount_container_volume0(raw).err(),
        Some(ApfsError::ChecksumMismatch { block: 3 })
    );
}

#[test]
fn test_apfs_multilevel_btree_and_cow_write_persistence() {
    let mut b = ApfsImageBuilder::new_multilevel("DataHD", 200);
    b.add_file("/etc/motd", b"Welcome to RXNU APFS M7!\n".to_vec());
    let apfs_img = b.build();

    let gpt_img = build_gpt_disk_with_apfs_partition("DataHD", &apfs_img, 24);
    let ram_disk = RamBlockDevice::from_bytes(gpt_img);
    let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
    let part = PartitionSlice::new(
        ram_disk.clone(),
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();

    let mut vol = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
    assert_eq!(vol.btree_height(), 2);
    assert_eq!(vol.transaction_xid(), 200);
    assert_eq!(
        vol.read_file("/etc/motd").unwrap(),
        b"Welcome to RXNU APFS M7!\n"
    );

    let new_xid = vol
        .commit_write_file_cow(
            "/var/db/rxnu_commit.log",
            b"COW_TX_COMMITTED_XID_201".to_vec(),
            Some(part.as_ref()),
        )
        .unwrap();
    assert_eq!(new_xid, 201);

    let remounted = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
    assert_eq!(remounted.transaction_xid(), 201);
    assert_eq!(remounted.btree_height(), 2);
    assert_eq!(
        remounted.read_file("/var/db/rxnu_commit.log").unwrap(),
        b"COW_TX_COMMITTED_XID_201"
    );
    assert_eq!(
        remounted.read_file("/etc/motd").unwrap(),
        b"Welcome to RXNU APFS M7!\n"
    );
}

#[test]
fn test_apfs_space_manager_unlink_and_block_reuse() {
    let mut b = ApfsImageBuilder::new_multilevel("NvmeWorkHD", 400);
    b.add_file("/etc/nvme.conf", b"NVME_QUEUE_DEPTH=16\n".to_vec());
    let apfs_img = b.build();

    let gpt_img = build_gpt_disk_with_apfs_partition("RXNU NvmeWorkHD", &apfs_img, 64);
    let ram_disk = RamBlockDevice::from_bytes(gpt_img);
    let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
    let part = PartitionSlice::new(
        ram_disk.clone(),
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();

    let mut vol = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
    vol.commit_write_file_cow("/tmp/scratch.bin", vec![0xAB; 6000], Some(part.as_ref()))
        .unwrap();
    assert_eq!(vol.list_directory("/tmp").unwrap().len(), 1);

    vol.commit_unlink_file_cow("/tmp/scratch.bin", Some(part.as_ref()))
        .unwrap();
    assert_eq!(vol.read_file("/tmp/scratch.bin").err(), Some(ApfsError::NotFound));
    let (pool_len, reclaimed, reused_before) = vol.space_manager_stats();
    assert_eq!(pool_len, 2);
    assert_eq!(reclaimed, 2);
    assert_eq!(reused_before, 0);

    vol.commit_write_file_cow(
        "/var/log/nvme_audit.log",
        b"NVME_COW_REUSED_BLOCKS_OK".to_vec(),
        Some(part.as_ref()),
    )
    .unwrap();
    let (pool_after, _, reused_after) = vol.space_manager_stats();
    assert_eq!(pool_after, 0);
    assert_eq!(reused_after, 2);

    let cold = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
    assert_eq!(cold.transaction_xid(), 403);
    assert_eq!(
        cold.read_file("/var/log/nvme_audit.log").unwrap(),
        b"NVME_COW_REUSED_BLOCKS_OK"
    );
    assert_eq!(
        cold.read_file("/etc/nvme.conf").unwrap(),
        b"NVME_QUEUE_DEPTH=16\n"
    );
}

#[test]
fn test_generate_m7_qemu_sata_disk_image() {
    let mut b = ApfsImageBuilder::new_multilevel("DataHD", 200);
    b.add_file(
        "/etc/storage.conf",
        b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n".to_vec(),
    );
    let apfs_img = b.build();
    let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU DataHD", &apfs_img, 48);
    if gpt_disk.len() < 4096 * 512 {
        gpt_disk.resize(4096 * 512, 0);
    }
    if let Ok(out_path) = std::env::var("RXNU_WRITE_M7_DISK") {
        std::fs::write(out_path, &gpt_disk).expect("write M7 SATA GPT disk image");
    }
}

#[test]
fn test_generate_m12_qemu_nvme_disk_image() {
    let mut b = ApfsImageBuilder::new_multilevel("NvmeWorkHD", 400);
    b.add_file(
        "/etc/nvme.conf",
        b"STORAGE_BACKEND=PCIE_NVME_VTD_DID3_MSIX32_M12\n".to_vec(),
    );
    let apfs_img = b.build();
    let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU NvmeWorkHD", &apfs_img, 96);
    if gpt_disk.len() < 8192 * 512 {
        gpt_disk.resize(8192 * 512, 0);
    }
    if let Ok(out_path) = std::env::var("RXNU_WRITE_M12_NVME_DISK") {
        std::fs::write(out_path, &gpt_disk).expect("write M12 NVMe GPT disk image");
    }
}

#[test]
fn test_apfs_streaming_volume_zero_full_ram_copy() {
    let mut b = ApfsImageBuilder::new_multilevel("StreamHD", 500);
    let mut big = vec![0u8; 40_960];
    for (i, byte) in big.iter_mut().enumerate() {
        *byte = ((i * 7 + 3) & 0xFF) as u8;
    }
    b.add_file("/var/big_stream.bin", big.clone());
    let apfs_img = b.build();
    let gpt_img = build_gpt_disk_with_apfs_partition("StreamHD", &apfs_img, 128);
    let ram_disk = RamBlockDevice::from_bytes(gpt_img);
    let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
    let part = PartitionSlice::new(
        ram_disk,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();

    let mut sv = ApfsStreamingVolume::open_streaming(part).unwrap();
    assert_eq!(sv.volume_name(), "StreamHD");
    assert!(sv.cached_block_count() <= 9);
    let mut win = [0u8; 512];
    let n = sv.stream_read_range("/var/big_stream.bin", 12_000, &mut win).unwrap();
    assert_eq!(n, 512);
    assert_eq!(&win[..], &big[12_000..12_512]);
    let _ = sv.stream_read_range("/var/big_stream.bin", 12_000, &mut win).unwrap();
    assert!(sv.cache_hits >= 1);
}

#[test]
fn test_apfs_symlinks_and_multi_leaf_btree_scaling() {
    let mut b = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2200);
    b.add_symlink("/etc", "private/etc");
    b.add_symlink("/tmp", "private/tmp");
    b.add_symlink("/var", "private/var");
    for idx in 0..240u32 {
        let p = alloc::format!("/usr/lib/system/libtest_{:03}.dylib", idx);
        let payload = alloc::format!("MACHO_DYLIB_PAYLOAD_{:03}", idx).into_bytes();
        b.add_file_with_mode(&p, 0o755, payload);
    }
    for idx in 0..95u32 {
        let lp = alloc::format!("/usr/lib/libalias_{:03}.dylib", idx);
        let lt = alloc::format!("system/libtest_{:03}.dylib", idx);
        b.add_symlink(&lp, &lt);
    }

    let apfs_img = b.build();
    let vol = ApfsVolume::mount_container_volume0(apfs_img.clone()).unwrap();
    assert_eq!(vol.volume_name(), "macOSBaseHD");
    assert_eq!(vol.btree_height(), 2);
    assert_eq!(vol.read_symlink("/etc").unwrap(), "private/etc");
    assert_eq!(
        vol.read_symlink("/usr/lib/libalias_094.dylib").unwrap(),
        "system/libtest_094.dylib"
    );
    assert_eq!(
        vol.read_file("/usr/lib/system/libtest_239.dylib").unwrap(),
        b"MACHO_DYLIB_PAYLOAD_239"
    );

    let gpt_img = build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 128);
    let ram_disk = RamBlockDevice::from_bytes(gpt_img);
    let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
    let part = PartitionSlice::new(
        ram_disk,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();

    let mut sv = ApfsStreamingVolume::open_streaming(part).unwrap();
    assert_eq!(sv.symlink_count(), 98);
    let catalog = sv.export_catalog_entries().unwrap();
    let reg_cnt = catalog
        .iter()
        .filter(|e| matches!(e, ApfsCatalogEntry::RegularFile { .. }))
        .count();
    let sym_cnt = catalog
        .iter()
        .filter(|e| matches!(e, ApfsCatalogEntry::Symlink { .. }))
        .count();
    assert_eq!(reg_cnt, 240);
    assert_eq!(sym_cnt, 98);

    let entry239 = catalog
        .iter()
        .find_map(|e| match e {
            ApfsCatalogEntry::RegularFile { path, oid, .. }
                if path == "/usr/lib/system/libtest_239.dylib" =>
            {
                Some(*oid)
            }
            _ => None,
        })
        .unwrap();
    let mut buf = [0u8; 23];
    let n = sv.stream_read_oid_range(entry239, 0, &mut buf).unwrap();
    assert_eq!(n, 23);
    assert_eq!(&buf, b"MACHO_DYLIB_PAYLOAD_239");
}
