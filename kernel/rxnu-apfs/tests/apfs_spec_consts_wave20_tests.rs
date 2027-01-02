//! Wave 20 Track 3 (Phase 114): Apple APFS Extended On-Disk Specification Parity
//! Integration Tests.
//!
//! Verifies container `NX_*` features/incompat/flags/counters, volume `APFS_FS_*`/
//! crypto/feature/incompat flags, extended volume roles & `apfs_volume_role_name`,
//! extended inode/snapshot/extent/hash/protection-class constants, and all pure
//! lock-free introspection helpers on `NativeApfsVolume`.

use std::sync::Arc;

use rxnu_apfs::*;
use rxnu_storage::RamBlockDevice;

#[test]
fn test_nx_container_spec_constants() {
    assert_eq!(NX_FEATURE_DEFRAG, 0x0000_0000_0000_0001);
    assert_eq!(NX_FEATURE_LCFD, 0x0000_0000_0000_0002);
    assert_eq!(NX_SUPPORTED_FEATURES_MASK, NX_FEATURE_DEFRAG | NX_FEATURE_LCFD);
    assert_eq!(NX_ROCOMPAT_MASK, 0);

    assert_eq!(NX_INCOMPAT_VERSION1, 0x0000_0000_0000_0001);
    assert_eq!(NX_INCOMPAT_VERSION2, 0x0000_0000_0000_0002);
    assert_eq!(NX_INCOMPAT_FUSION, 0x0000_0000_0000_0100);
    assert_eq!(
        NX_SUPPORTED_INCOMPAT_MASK,
        NX_INCOMPAT_VERSION2 | NX_INCOMPAT_FUSION
    );

    assert_eq!(NX_RESERVED_1, 0x0000_0000_0000_0001);
    assert_eq!(NX_RESERVED_2, 0x0000_0000_0000_0002);
    assert_eq!(NX_CRYPTO_SW, 0x0000_0000_0000_0004);
    assert_eq!(NX_CNTR_OBJ_CKSUM_SET, 0);
    assert_eq!(NX_CNTR_OBJ_CKSUM_FAIL, 1);
    assert_eq!(NX_NUM_COUNTERS, 32);
    assert_eq!(NX_EPH_MIN_BLOCK_COUNT, 4);
}

#[test]
fn test_apfs_volume_flags_and_masks() {
    assert_eq!(APFS_MODIFIED_NAMELEN, 32);
    assert_eq!(APFS_MAX_HIST, 8);
    assert_eq!(APFS_VOLNAME_LEN, 256);
    assert_eq!(APFS_ROCOMPAT_MASK, 0);

    assert_eq!(
        APFS_SUPPORTED_FEATURES_MASK,
        APFS_FEATURE_DEFRAG_PRERELEASE
            | APFS_FEATURE_HARDLINK_MAP_RECORDS
            | APFS_FEATURE_DEFRAG
            | APFS_FEATURE_STRICTATIME
            | APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE
    );
    assert_eq!(
        APFS_SUPPORTED_INCOMPAT_MASK,
        APFS_INCOMPAT_CASE_INSENSITIVE
            | APFS_INCOMPAT_DATALESS_SNAPS
            | APFS_INCOMPAT_ENC_ROLLED
            | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
            | APFS_INCOMPAT_INCOMPLETE_RESTORE
            | APFS_INCOMPAT_SEALED_VOLUME
    );

    assert_eq!(APFS_FS_UNENCRYPTED, 0x0000_0001);
    assert_eq!(APFS_FS_RESERVED_2, 0x0000_0002);
    assert_eq!(APFS_FS_RESERVED_4, 0x0000_0004);
    assert_eq!(APFS_FS_ONEKEY, 0x0000_0008);
    assert_eq!(APFS_FS_SPILLEDOVER, 0x0000_0010);
    assert_eq!(APFS_FS_RUN_SPILLOVER_CLEANER, 0x0000_0020);
    assert_eq!(APFS_FS_ALWAYS_CHECK_EXTENTREF, 0x0000_0040);
    assert_eq!(APFS_FS_SECONDARY_CRYPTO, 0x0000_0080);
    assert_eq!(APFS_FS_CRYPTOFLAGS, APFS_FS_UNENCRYPTED | APFS_FS_ONEKEY);
}

#[test]
fn test_volume_roles_valid_mask_and_names() {
    assert_eq!(APFS_VOLUME_ENUM_SHIFT, 6);
    assert_eq!(APFS_VOL_ROLE_PRELOGIN, 11 << APFS_VOLUME_ENUM_SHIFT);
    assert_eq!(APFS_VOL_ROLE_PRELOGIN, 0x02C0);
    assert_eq!(APFS_VOL_ROLE_RESERVED_200, 0x0200);

    let all_roles = [
        (APFS_VOL_ROLE_NONE, "None"),
        (APFS_VOL_ROLE_SYSTEM, "System"),
        (APFS_VOL_ROLE_USER, "User"),
        (APFS_VOL_ROLE_RECOVERY, "Recovery"),
        (APFS_VOL_ROLE_VM, "VM"),
        (APFS_VOL_ROLE_PREBOOT, "Preboot"),
        (APFS_VOL_ROLE_INSTALLER, "Installer"),
        (APFS_VOL_ROLE_DATA, "Data"),
        (APFS_VOL_ROLE_BASEBAND, "Baseband"),
        (APFS_VOL_ROLE_UPDATE, "Update"),
        (APFS_VOL_ROLE_XART, "xART"),
        (APFS_VOL_ROLE_HARDWARE, "Hardware"),
        (APFS_VOL_ROLE_BACKUP, "Backup"),
        (APFS_VOL_ROLE_ENTERPRISE, "Enterprise"),
        (APFS_VOL_ROLE_PRELOGIN, "Prelogin"),
    ];

    for (role, expected_name) in all_roles {
        assert_eq!(apfs_volume_role_name(role), expected_name);
        assert_eq!(role & !APFS_VOL_ROLES_VALID_MASK, 0);
    }
    assert_eq!(apfs_volume_role_name(0x7FC0), "Unknown");
}

#[test]
fn test_extended_inode_snapshot_extent_hash_and_protection_constants() {
    assert_eq!(INODE_FAST_PROMOTE, 0x0002_0000);
    assert_eq!(INODE_HAS_UNCOMPRESSED_SIZE, 0x0004_0000);
    assert_eq!(INODE_IS_PURGEABLE, 0x0008_0000);
    assert_eq!(INODE_WANTS_TO_BE_PURGEABLE, 0x0010_0000);
    assert_eq!(INODE_IS_SYNC_ROOT, 0x0020_0000);
    assert_eq!(INODE_SNAPSHOT_COW_EXEMPTION, 0x0040_0000);
    assert_eq!(INODE_HAS_ATTRIBUTION_TAG, 0x1000_0000);

    assert_eq!(
        INODE_INHERITED_INTERNAL_FLAGS,
        INODE_MAINTAIN_DIR_STATS | INODE_SNAPSHOT_COW_EXEMPTION
    );
    assert_eq!(
        INODE_CLONED_INTERNAL_FLAGS,
        INODE_HAS_RSRC_FORK
            | INODE_NO_RSRC_FORK
            | INODE_HAS_FINDER_INFO
            | INODE_SNAPSHOT_COW_EXEMPTION
    );

    assert_eq!(SNAP_META_PENDING_DATALESS, 0x0000_0001);
    assert_eq!(SNAP_META_MERGE_IN_PROGRESS, 0x0000_0002);
    assert_eq!(FEXT_CRYPTO_ID_IS_TWEAK, 0x01);

    assert_eq!(APFS_FILE_INFO_DATA_HASH, 1);
    assert_eq!(APFS_HASH_INVALID, 0);
    assert_eq!(APFS_HASH_SHA256, 0x1);
    assert_eq!(APFS_HASH_SHA512_256, 0x2);
    assert_eq!(APFS_HASH_SHA384, 0x3);
    assert_eq!(APFS_HASH_SHA512, 0x4);

    assert_eq!(PROTECTION_CLASS_DIR_NONE, 0);
    assert_eq!(PROTECTION_CLASS_A, 1);
    assert_eq!(PROTECTION_CLASS_B, 2);
    assert_eq!(PROTECTION_CLASS_C, 3);
    assert_eq!(PROTECTION_CLASS_D, 4);
    assert_eq!(PROTECTION_CLASS_F, 6);
    assert_eq!(PROTECTION_CLASS_M, 14);
}

#[test]
fn test_native_volume_introspection_system_case_sensitive() {
    let total_blocks: u64 = 512;
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);

    let vol = NativeApfsVolume::format_on_device(
        dev,
        0,
        total_blocks,
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format system volume");

    assert_eq!(vol.volume_role(), APFS_VOL_ROLE_SYSTEM);
    assert_eq!(vol.volume_role_name(), "System");
    assert!(vol.is_system_role());
    assert!(!vol.is_data_role());
    assert!(!vol.is_sealed_volume());
    assert!(!vol.is_case_insensitive());
    assert!(vol.is_normalization_insensitive());
    assert_eq!(vol.is_unencrypted(), (vol.apsb().fs_flags & APFS_FS_UNENCRYPTED) != 0);
    assert!(!vol.supports_volgroup_system_ino_space());
}

#[test]
fn test_native_volume_introspection_data_case_insensitive_and_container_listing() {
    let total_blocks: u64 = 512;
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);

    let vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "Data",
        APFS_VOL_ROLE_DATA,
        true,
    )
    .expect("format data volume");

    assert_eq!(vol.volume_role(), APFS_VOL_ROLE_DATA);
    assert_eq!(vol.volume_role_name(), "Data");
    assert!(vol.is_data_role());
    assert!(!vol.is_system_role());
    assert!(!vol.is_sealed_volume());
    assert!(vol.is_case_insensitive());
    assert!(!vol.is_normalization_insensitive());
    assert!(!vol.supports_volgroup_system_ino_space());

    let mut container = NativeApfsContainer::open(dev as Arc<dyn rxnu_storage::BlockDevice>, 0)
        .expect("reopen container");
    let vols = container.list_volumes().expect("list volumes");
    assert_eq!(vols.len(), 1);
    assert_eq!(vols[0].role, APFS_VOL_ROLE_DATA);
    assert_eq!(apfs_volume_role_name(vols[0].role), vol.volume_role_name());
    assert_eq!(vols[0].sealed, vol.is_sealed_volume());
}
