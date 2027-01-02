//! Wave 24 Track 3 (Phase 142): Apple APFS Reference On-Disk Specification Parity Tests
//! (Snapshots, Reaper, Fusion, EFI Jumpstart, Integrity Meta, Extent Bitfields, Spaceman).

use rxnu_apfs::*;

#[test]
fn test_wave24_object_types_0x11_through_0x20() {
    assert_eq!(OBJ_TYPE_NX_REAPER, 0x0011);
    assert_eq!(OBJ_TYPE_NX_REAP_LIST, 0x0012);
    assert_eq!(OBJ_TYPE_OMAP_SNAPSHOT, 0x0013);
    assert_eq!(OBJ_TYPE_EFI_JUMPSTART, 0x0014);
    assert_eq!(OBJ_TYPE_FUSION_MIDDLE_TREE, 0x0015);
    assert_eq!(OBJ_TYPE_NX_FUSION_WBC, 0x0016);
    assert_eq!(OBJ_TYPE_NX_FUSION_WBC_LIST, 0x0017);
    assert_eq!(OBJ_TYPE_ER_STATE, 0x0018);
    assert_eq!(OBJ_TYPE_GBITMAP, 0x0019);
    assert_eq!(OBJ_TYPE_GBITMAP_TREE, 0x001A);
    assert_eq!(OBJ_TYPE_GBITMAP_BLOCK, 0x001B);
    assert_eq!(OBJ_TYPE_ER_RECOVERY_BLOCK, 0x001C);
    assert_eq!(OBJ_TYPE_SNAP_META_EXT, 0x001D);
    assert_eq!(OBJ_TYPE_INTEGRITY_META, 0x001E);
    assert_eq!(OBJ_TYPE_FEXT_TREE, 0x001F);
    assert_eq!(OBJ_TYPE_RESERVED_20, 0x0020);

    let combined = [
        (OBJECT_TYPE_NX_REAPER, OBJ_TYPE_NX_REAPER),
        (OBJECT_TYPE_NX_REAP_LIST, OBJ_TYPE_NX_REAP_LIST),
        (OBJECT_TYPE_OMAP_SNAPSHOT, OBJ_TYPE_OMAP_SNAPSHOT),
        (OBJECT_TYPE_EFI_JUMPSTART, OBJ_TYPE_EFI_JUMPSTART),
        (OBJECT_TYPE_FUSION_MIDDLE_TREE, OBJ_TYPE_FUSION_MIDDLE_TREE),
        (OBJECT_TYPE_NX_FUSION_WBC, OBJ_TYPE_NX_FUSION_WBC),
        (OBJECT_TYPE_NX_FUSION_WBC_LIST, OBJ_TYPE_NX_FUSION_WBC_LIST),
        (OBJECT_TYPE_ER_STATE, OBJ_TYPE_ER_STATE),
        (OBJECT_TYPE_GBITMAP, OBJ_TYPE_GBITMAP),
        (OBJECT_TYPE_GBITMAP_TREE, OBJ_TYPE_GBITMAP_TREE),
        (OBJECT_TYPE_GBITMAP_BLOCK, OBJ_TYPE_GBITMAP_BLOCK),
        (OBJECT_TYPE_ER_RECOVERY_BLOCK, OBJ_TYPE_ER_RECOVERY_BLOCK),
        (OBJECT_TYPE_SNAP_META_EXT, OBJ_TYPE_SNAP_META_EXT),
        (OBJECT_TYPE_INTEGRITY_META, OBJ_TYPE_INTEGRITY_META),
        (OBJECT_TYPE_FEXT_TREE, OBJ_TYPE_FEXT_TREE),
        (OBJECT_TYPE_RESERVED_20, OBJ_TYPE_RESERVED_20),
    ];
    for (full_ty, raw_ty) in combined {
        assert_eq!(full_ty & OBJECT_TYPE_MASK, raw_ty);
    }
}

#[test]
fn test_wave24_efi_jumpstart_and_snapshot_flags() {
    assert_eq!(NX_EFI_JUMPSTART_MAGIC, 0x5244_534A);
    assert_eq!(&NX_EFI_JUMPSTART_MAGIC.to_le_bytes(), b"JSDR");
    assert_eq!(NX_EFI_JUMPSTART_VERSION, 1);

    assert_eq!(OMAP_SNAPSHOT_DELETED, 0x0000_0001);
    assert_eq!(OMAP_SNAPSHOT_REVERTED, 0x0000_0002);
    assert_eq!(SNAP_META_PENDING_DATALESS, 0x0000_0001);
    assert_eq!(SNAP_META_MERGED, 0x0000_0002);
    assert_eq!(SNAP_META_MERGED, SNAP_META_MERGE_IN_PROGRESS);
}

#[test]
fn test_wave24_unpack_file_extent_len_flags() {
    assert_eq!(J_FILE_EXTENT_LEN_MASK, 0x00FF_FFFF_FFFF_FFFF);
    assert_eq!(J_FILE_EXTENT_CRYPTO_FLAG, 0x0100_0000_0000_0000);
    assert_eq!(J_FILE_EXTENT_FLAGS_SHIFT, 56);

    let len = 4096u64 * 128;
    let packed = len | J_FILE_EXTENT_CRYPTO_FLAG;
    assert_eq!(apfs_unpack_file_extent_len_flags(packed), (len, 0x01));

    let max_len = J_FILE_EXTENT_LEN_MASK;
    let packed_max = max_len | (0xA5u64 << J_FILE_EXTENT_FLAGS_SHIFT);
    assert_eq!(apfs_unpack_file_extent_len_flags(packed_max), (max_len, 0xA5));
    assert_eq!(apfs_unpack_file_extent_len_flags(0), (0, 0));
}

#[test]
fn test_wave24_unpack_pext_len_kind() {
    assert_eq!(PEXT_LEN_MASK, 0x0FFF_FFFF_FFFF_FFFF);
    assert_eq!(PEXT_KIND_MASK, 0xF000_0000_0000_0000);
    assert_eq!(PEXT_KIND_SHIFT, 60);
    assert_eq!(APFS_KIND_ANY, 0);
    assert_eq!(APFS_KIND_NEW, 1);
    assert_eq!(APFS_KIND_UPDATE, 2);
    assert_eq!(APFS_KIND_DEAD, 3);
    assert_eq!(APFS_KIND_UPDATE_REFCNT, 4);

    for kind in [
        APFS_KIND_ANY,
        APFS_KIND_NEW,
        APFS_KIND_UPDATE,
        APFS_KIND_DEAD,
        APFS_KIND_UPDATE_REFCNT,
    ] {
        let blocks = 0x0001_2345u64;
        let packed = blocks | (kind << PEXT_KIND_SHIFT);
        assert_eq!(apfs_unpack_pext_len_kind(packed), (blocks, kind as u8));
    }
    assert_eq!(
        apfs_unpack_pext_len_kind(PEXT_LEN_MASK | PEXT_KIND_MASK),
        (PEXT_LEN_MASK, 0x0F)
    );
}

#[test]
fn test_wave24_reaper_and_integrity_meta_constants() {
    assert_eq!(NR_BHM_FLAG, 0x0000_0001);
    assert_eq!(NR_CONTINUE, 0x0000_0002);
    assert_eq!(NRL_INDEX_INVALID, 0xFFFF_FFFF);

    assert_eq!(INTEGRITY_META_VERSION_1, 1);
    assert_eq!(INTEGRITY_META_VERSION_2, 2);
    assert_eq!(APFS_SEAL_BROKEN, 0x0000_0001);

    assert_eq!(APFS_HASH_INVALID, 0);
    assert_eq!(APFS_HASH_SHA256, 0x1);
    assert_eq!(APFS_HASH_SHA512_256, 0x2);
    assert_eq!(APFS_HASH_SHA384, 0x3);
    assert_eq!(APFS_HASH_SHA512, 0x4);
}

#[test]
fn test_wave24_spaceman_cib_cab_masks_partition_u32() {
    assert_eq!(CI_COUNT_MASK, 0x000F_FFFF);
    assert_eq!(CI_COUNT_RESERVED_MASK, 0xFFF0_0000);
    assert_eq!(CI_COUNT_MASK & CI_COUNT_RESERVED_MASK, 0);
    assert_eq!(CI_COUNT_MASK | CI_COUNT_RESERVED_MASK, u32::MAX);
}
