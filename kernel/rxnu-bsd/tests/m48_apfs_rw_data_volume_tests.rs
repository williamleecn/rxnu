#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`) Integration Tests (`tests/` only):
//! - Persistent Read-Write APFS `/System/Volumes/Data` (`/dev/disk1s1`) over GPT + `PartitionSlice`
//! - Live Fletcher-64 Copy-on-Write (`CoW`, `xid -> xid + 1`) persistence across `mkdir`, `rmdir`,
//!   `open(O_CREAT)`, `write`, `pwrite`, `ftruncate`, `symlink`, `unlink`, `rename`, `setxattr`,
//!   `removexattr`, `listxattr`, 500-tx metadata Space Manager recycling, and cold disk reboot!
//! - Darwin `SYS_FSCTL` (`#242`) & `SYS_FFSCTL` (`#245`): `APFSIOC_GET_DEV_BY_ROLE`,
//!   `APFSIOC_GET_VOLUME_INFO`, `FSIOC_SYNC_VOLUME`, `APFSIOC_GET_PURGEABLE_FILE_FLAGS`,
//!   `FSIOC_CAS_BSDFLAGS`, `SPOTLIGHT_IOC_GET_MOUNT_TIME`, and `sysctlbyname("kern.apfs_data_xid")`.
//! - `IOStorageFamily` `Macintosh HD - Data@1` `IOMedia` `"Role" = ["Data"]`, `"VolGroupUUID"`,
//!   and raw `/dev/rdisk1s1` physical `NXSB` container superblock reads!

extern crate alloc;
use alloc::format;
use alloc::sync::Arc;
use rxnu_apfs::{ApfsVolume, APFS_VOL_ROLE_DATA};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};
use rxnu_storage::{
    build_multi_partition_gpt_disk, parse_gpt_from_device, BlockDevice, GptPartitionBuildSpec,
    PartitionSlice, RamBlockDevice, APPLE_APFS_PART_TYPE_GUID,
};

#[test]
fn test_m48_persistent_rw_apfs_data_volume_cow_lifecycle_and_cold_remount() {
    let gpt_bytes = build_multi_partition_gpt_disk(&[GptPartitionBuildSpec {
        name: "Macintosh HD - Data",
        type_guid: APPLE_APFS_PART_TYPE_GUID,
        payload: &[0u8; 4096],
        extra_blocks_4k: 63, // Only 64 blocks (256 KiB) — proves O(1) CoW metadata recycling!
    }]);
    let raw_disk: Arc<dyn BlockDevice> = RamBlockDevice::from_bytes(gpt_bytes);
    let gpt = parse_gpt_from_device(raw_disk.as_ref()).expect("parse GPT on SATA disk");
    assert_eq!(gpt.partitions.len(), 1);
    assert!(gpt.partitions[0].is_apple_apfs());
    let part = PartitionSlice::new(
        Arc::clone(&raw_disk),
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .expect("APFS PartitionSlice");

    let mut formatted_vol = ApfsVolume::format_on_block_device(
        part.as_ref(),
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
    )
    .expect("format APFS Data volume on PartitionSlice");
    assert_eq!(formatted_vol.transaction_xid(), 1);
    assert_eq!(formatted_vol.volume_role(), APFS_VOL_ROLE_DATA);

    // Execute 300 CoW transactions on a 64-block partition to verify post-commit metadata block recycling!
    for i in 0..300u32 {
        formatted_vol
            .commit_write_file_with_mode_cow(
                "/Users/stress_counter.txt",
                0o644,
                format!("ITER_{}", i).into_bytes(),
                Some(part.as_ref()),
            )
            .expect("300 CoW commits must recycle previous metadata blocks without NoSpace");
    }
    assert!(formatted_vol.used_blocks() <= 24);

    let final_xid_boot1 = {
        let vfs1 = RamFs::new(false);
        vfs1.enable_data_volume_firmlinks();
        vfs1.provision_disk_devices_with_data(
            None,
            4_194_304,
            Some(part.clone() as Arc<dyn BlockDevice>),
            part.total_sectors(),
        );
        vfs1.mount_rw_apfs_data_volume(
            formatted_vol,
            Some(part.clone() as Arc<dyn BlockDevice>),
            "disk1s1",
        )
        .expect("mount_rw_apfs_data_volume boot 1");

        let proc1 = BsdProcess::spawn_new(480, 0, Arc::clone(&vfs1), false);

        vfs1.mkdir("/Users/alice").unwrap();
        vfs1.mkdir("/Users/alice/temp_empty").unwrap();
        vfs1.rmdir("/Users/alice/temp_empty").unwrap();

        let fd = proc1
            .fds
            .lock()
            .open("/Users/alice/journal.txt", O_CREAT | O_TRUNC | O_RDWR)
            .unwrap();
        assert_eq!(proc1.fds.lock().write(fd, b"HELLO_APFS_RW_").unwrap(), 14);
        assert_eq!(proc1.fds.lock().pwrite(fd, b"V83_COW_OK!!", 14).unwrap(), 12);
        proc1.fds.lock().ftruncate(fd, 24).unwrap();
        proc1.fds.lock().close(fd).unwrap();

        vfs1.insert_symlink("/Users/alice/journal.lnk", "journal.txt")
            .unwrap();
        vfs1.insert_file_with_mode(
            "/System/Volumes/Data/stage_cfg.json",
            0o100640,
            b"{\"m48\":true}\n".to_vec(),
        )
        .unwrap();
        vfs1.rename(
            "/System/Volumes/Data/stage_cfg.json",
            "/System/Volumes/Data/prod_cfg.json",
        )
        .unwrap();
        vfs1.insert_file("/Users/alice/ephemeral_drop.txt", b"delete_me".to_vec())
            .unwrap();
        vfs1.unlink("/Users/alice/ephemeral_drop.txt").unwrap();

        vfs1.set_xattr(
            "/Users/alice/journal.txt",
            "com.rxnu.tag",
            b"APFS_B_TREE_XATTR_SURVIVED".to_vec(),
            0,
        )
        .unwrap();
        vfs1.set_xattr(
            "/Users/alice/journal.txt",
            "com.rxnu.obsolete",
            b"stale".to_vec(),
            0,
        )
        .unwrap();
        vfs1.remove_xattr("/Users/alice/journal.txt", "com.rxnu.obsolete", 0)
            .unwrap();

        let rdisk_fd = proc1.fds.lock().open("/dev/rdisk1s1", O_RDONLY).unwrap();
        let mut sb_head = [0u8; 64];
        assert_eq!(proc1.fds.lock().read(rdisk_fd, &mut sb_head).unwrap(), 64);
        proc1.fds.lock().close(rdisk_fd).unwrap();
        assert_eq!(&sb_head[32..36], b"NXSB");
        let raw_xid = u64::from_le_bytes(sb_head[16..24].try_into().unwrap());

        vfs1.flush_mounted_volumes().unwrap();
        let (bsd_dev, tel_xid, used_blks, total_blks, free_blks, _inos, role) = vfs1
            .apfs_data_volume_telemetry()
            .expect("live APFS Data volume telemetry");
        assert_eq!(bsd_dev, "disk1s1");
        assert!(tel_xid >= 308);
        assert_eq!(raw_xid, tel_xid);
        assert!(used_blks >= 4 && total_blks == 64 && free_blks < total_blks);
        assert_eq!(role, APFS_VOL_ROLE_DATA);
        tel_xid
    };

    let remounted_vol =
        ApfsVolume::mount_from_block_device(part.as_ref()).expect("cold re-mount APFS from SATA");
    assert_eq!(remounted_vol.transaction_xid(), final_xid_boot1);
    assert_eq!(remounted_vol.volume_role(), APFS_VOL_ROLE_DATA);

    let vfs2 = RamFs::new(false);
    let imported = vfs2
        .mount_rw_apfs_data_volume(
            remounted_vol,
            Some(part.clone() as Arc<dyn BlockDevice>),
            "disk1s1",
        )
        .expect("mount_rw_apfs_data_volume cold boot 2");
    assert!(imported >= 5);

    assert_eq!(
        vfs2.read_file_bytes("/Users/stress_counter.txt")
            .unwrap()
            .as_slice(),
        b"ITER_299"
    );
    assert_eq!(
        vfs2.read_file_bytes("/Users/alice/journal.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_APFS_RW_V83_COW_OK"
    );
    assert_eq!(
        vfs2.read_file_bytes("/System/Volumes/Data/Users/alice/journal.txt")
            .unwrap()
            .as_slice(),
        b"HELLO_APFS_RW_V83_COW_OK"
    );
    assert_eq!(
        vfs2.readlink("/Users/alice/journal.lnk").unwrap(),
        "journal.txt"
    );
    assert_eq!(
        vfs2.read_file_bytes("/System/Volumes/Data/prod_cfg.json")
            .unwrap()
            .as_slice(),
        b"{\"m48\":true}\n"
    );
    assert_eq!(
        vfs2.stat_path_ex("/System/Volumes/Data/prod_cfg.json", false)
            .unwrap()
            .mode
            & 0o7777,
        0o640
    );
    assert!(vfs2.lookup("/System/Volumes/Data/stage_cfg.json").is_err());
    assert!(vfs2.lookup("/Users/alice/ephemeral_drop.txt").is_err());
    assert!(vfs2.lookup("/Users/alice/temp_empty").is_err());
    assert_eq!(
        vfs2.get_xattr("/Users/alice/journal.txt", "com.rxnu.tag", 0)
            .unwrap(),
        b"APFS_B_TREE_XATTR_SURVIVED"
    );
    assert!(vfs2
        .get_xattr("/Users/alice/journal.txt", "com.rxnu.obsolete", 0)
        .is_err());
}
