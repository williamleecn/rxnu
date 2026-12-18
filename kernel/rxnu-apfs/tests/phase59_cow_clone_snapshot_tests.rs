#![forbid(unsafe_code)]

//! Phase LIX (`v58.0.0` GA — `M291`) Integration Tests:
//! APFS Copy-on-Write Extent Cloning (`clonefileat` / `fclonefileat`) &
//! Darwin 25 `fs_snapshot` (`SYS_fs_snapshot = 518`) Point-in-Time Snapshot Engine.

use rxnu_apfs::consts::{
    APFS_BLOCK_SIZE, APFS_UF_COMPRESSED, INODE_WAS_CLONED, INODE_WAS_EVER_CLONED, S_IFLNK, S_IFMT,
};
use rxnu_apfs::cow_clone_snapshot::{
    ApfsSnapshotRegistry, CowExtentTable, APFS_SNAPSHOT_MAX_NAME_LEN, CLONE_ACL, CLONE_NOFOLLOW,
    CLONE_NOFOLLOW_ANY, CLONE_NOOWNERCOPY, EBUSY, EEXIST, EINVAL, ELOOP, ENAMETOOLONG, ENOENT,
    ENOSPC, EXTENT_FLAG_SHARED_COW, MNT_RDONLY, SNAPSHOT_OP_CREATE, SNAPSHOT_OP_DELETE,
    SNAPSHOT_OP_MOUNT, SNAPSHOT_OP_RENAME, SNAPSHOT_OP_REVERT, SYS_CLONEFILEAT, SYS_FCLONEFILEAT,
    SYS_FS_SNAPSHOT,
};

#[test]
fn test_o_e_extent_cloning_metadata_xattr_mtime_bsd_flags() {
    let mut tbl = CowExtentTable::new(1_000_000);
    tbl.create_regular_inode(10, 2, 0o644, 501, 20, 1_700_000_123_456, APFS_UF_COMPRESSED)
        .unwrap();
    let e0 = tbl.allocate_extent(10, 0, 2, 0).unwrap();
    let e1 = tbl.allocate_extent(10, 8192, 50_000, 0).unwrap();
    tbl.cow_write_range(10, 0, b"Tahoe-CoW-Header").unwrap();
    tbl.set_xattr(10, "com.apple.FinderInfo", vec![0xAA; 32]).unwrap();
    tbl.set_xattr(10, "user.rxnu.tag", b"phase59".to_vec()).unwrap();

    let used_before = tbl.allocated_blocks;
    tbl.clone_inode(10, 11, 2, 0, 0, 0).unwrap();
    assert_eq!(tbl.allocated_blocks, used_before, "clone must be zero-copy");
    assert_eq!(tbl.refcounts().get(&e0.phys_block), Some(&2));
    assert_eq!(tbl.refcounts().get(&e1.phys_block), Some(&2));

    let src = tbl.get_inode(10).unwrap();
    let dst = tbl.get_inode(11).unwrap();
    assert_ne!(src.internal_flags & INODE_WAS_EVER_CLONED, 0);
    assert_ne!(dst.internal_flags & INODE_WAS_CLONED, 0);
    assert_eq!(dst.mtime_ns, 1_700_000_123_456);
    assert_eq!(dst.bsd_flags, APFS_UF_COMPRESSED);
    assert_eq!(dst.uid, 501);
    assert_eq!(dst.gid, 20);
    assert_eq!(dst.xattrs.get("user.rxnu.tag").unwrap(), b"phase59");
    assert_eq!(dst.xattrs.get("com.apple.FinderInfo").unwrap().len(), 32);
    assert_ne!(dst.extents[0].flags & EXTENT_FLAG_SHARED_COW, 0);
    assert_eq!(tbl.read_inode_range(11, 0, 16).unwrap(), b"Tahoe-CoW-Header");
}

#[test]
fn test_clone_owner_and_acl_flags_darwin25_semantics() {
    let mut tbl = CowExtentTable::new(128);
    tbl.create_regular_inode(20, 2, 0o600, 501, 20, 999, 0).unwrap();
    tbl.cow_write_range(20, 0, b"secret-payload").unwrap();
    tbl.set_acl(20, vec![0x01, 0x02, 0x03, 0x04]).unwrap();
    tbl.set_xattr(20, "user.keep", b"kept".to_vec()).unwrap();

    // Default clone: copies owner (501:20), strips ACL
    tbl.clone_inode(20, 21, 2, 0, 999, 999).unwrap();
    let c1 = tbl.get_inode(21).unwrap();
    assert_eq!((c1.uid, c1.gid), (501, 20));
    assert!(c1.acl.is_none());
    assert!(!c1.xattrs.contains_key("com.apple.system.Security"));
    assert_eq!(c1.xattrs.get("user.keep").unwrap(), b"kept");

    // CLONE_NOOWNERCOPY | CLONE_ACL: adopts caller (888:80) and preserves ACL
    tbl.clone_inode(20, 22, 2, CLONE_NOOWNERCOPY | CLONE_ACL, 888, 80).unwrap();
    let c2 = tbl.get_inode(22).unwrap();
    assert_eq!((c2.uid, c2.gid), (888, 80));
    assert_eq!(c2.acl.as_deref(), Some(&[0x01, 0x02, 0x03, 0x04][..]));
    assert!(c2.xattrs.contains_key("com.apple.system.Security"));
}

#[test]
fn test_clonefileat_and_fclonefileat_errnos_eexist_enoent_einval() {
    assert_eq!(SYS_CLONEFILEAT, 462);
    assert_eq!(SYS_FCLONEFILEAT, 517);
    assert_eq!(SYS_FS_SNAPSHOT, 518);

    let mut tbl = CowExtentTable::new(128);
    tbl.create_regular_inode(30, 2, 0o644, 0, 0, 100, 0).unwrap();
    tbl.cow_write_range(30, 0, b"darwin25").unwrap();
    tbl.bind_path("/System/src.bin", 30).unwrap();

    assert_eq!(tbl.clonefileat("/System/missing.bin", "/System/out.bin", 31, 0, 0, 0), Err(ENOENT));
    assert_eq!(tbl.clone_inode(9999, 31, 2, 0, 0, 0), Err(ENOENT));
    assert_eq!(tbl.clonefileat("/System/src.bin", "/System/out.bin", 31, 0x8000, 0, 0), Err(EINVAL));

    assert_eq!(tbl.clonefileat("/System/src.bin", "/System/out.bin", 31, 0, 0, 0), Ok(31));
    assert_eq!(tbl.clonefileat("/System/src.bin", "/System/out.bin", 32, 0, 0, 0), Err(EEXIST));
    assert_eq!(tbl.fclonefileat(30, "/System/other.bin", 31, 0, 0, 0), Err(EEXIST));
    assert_eq!(tbl.fclonefileat(30, "/System/fd_clone.bin", 32, 0, 0, 0), Ok(32));
    assert_eq!(tbl.read_inode(32).unwrap(), b"darwin25");
}

#[test]
fn test_clone_symlink_nofollow_and_nofollow_any_eloop() {
    let mut tbl = CowExtentTable::new(128);
    tbl.create_regular_inode(40, 2, 0o644, 501, 20, 50, 0).unwrap();
    tbl.cow_write_range(40, 0, b"real-target-bytes").unwrap();
    tbl.bind_path("/real/file.txt", 40).unwrap();

    tbl.create_symlink_inode(41, 2, "/real/file.txt", 501, 20, 60).unwrap();
    tbl.bind_path("/real/link.txt", 41).unwrap();

    // Intermediate directory symlink hop
    tbl.create_symlink_inode(42, 2, "/real", 501, 20, 60).unwrap();
    tbl.bind_path("/symdir", 42).unwrap();
    tbl.bind_path("/symdir/file.txt", 40).unwrap();

    // CLONE_NOFOLLOW_ANY rejects direct symlink AND intermediate symlink path hop with ELOOP (62)
    assert_eq!(tbl.clone_inode(41, 43, 2, CLONE_NOFOLLOW_ANY, 501, 20), Err(ELOOP));
    assert_eq!(
        tbl.clonefileat("/symdir/file.txt", "/real/rejected.txt", 43, CLONE_NOFOLLOW_ANY, 501, 20),
        Err(ELOOP)
    );

    // CLONE_NOFOLLOW clones the symlink inode itself
    tbl.clone_inode(41, 44, 2, CLONE_NOFOLLOW, 501, 20).unwrap();
    let sym_clone = tbl.get_inode(44).unwrap();
    assert_eq!(sym_clone.mode & S_IFMT, S_IFLNK);
    assert_eq!(sym_clone.symlink_target.as_deref(), Some("/real/file.txt"));

    // Default flags (0) follow the symlink and clone the target regular file extents
    tbl.clone_inode(41, 45, 2, 0, 501, 20).unwrap();
    assert_eq!(tbl.read_inode(45).unwrap(), b"real-target-bytes");
}

#[test]
fn test_cow_partial_overwrite_prefix_suffix_split_and_sibling_isolation() {
    let mut tbl = CowExtentTable::new(128);
    tbl.create_regular_inode(50, 2, 0o644, 0, 0, 1, 0).unwrap();
    let orig_ext = tbl.allocate_extent(50, 0, 4, 0).unwrap();
    let orig_payload = vec![b'A'; 4 * APFS_BLOCK_SIZE];
    tbl.cow_write_range(50, 0, &orig_payload).unwrap();

    tbl.clone_inode(50, 51, 2, 0, 0, 0).unwrap();
    assert_eq!(tbl.block_refcount(orig_ext.phys_block), 2);
    assert_eq!(tbl.block_refcount(orig_ext.phys_block + 3), 2);

    // Partial unaligned write across blocks 1 and 2 (bytes 5000..9000), leaving blocks 0 and 3 shared
    let patch = vec![b'B'; 4000];
    tbl.cow_write_range(51, 5000, &patch).unwrap();

    // Original sibling inode must remain 100% intact
    assert_eq!(tbl.read_inode(50).unwrap(), orig_payload);

    // Cloned inode has prefix (blk 0, rc=2), new CoW middle (2 blks, rc=1), suffix (blk 3, rc=2)
    let cloned = tbl.get_inode(51).unwrap();
    assert_eq!(cloned.extents.len(), 3);
    assert_eq!(tbl.block_refcount(orig_ext.phys_block), 2);
    assert_eq!(tbl.block_refcount(orig_ext.phys_block + 1), 1);
    assert_eq!(tbl.block_refcount(orig_ext.phys_block + 2), 1);
    assert_eq!(tbl.block_refcount(orig_ext.phys_block + 3), 2);

    let mutated = tbl.read_inode(51).unwrap();
    assert!(mutated[..5000].iter().all(|&b| b == b'A'));
    assert!(mutated[5000..9000].iter().all(|&b| b == b'B'));
    assert!(mutated[9000..].iter().all(|&b| b == b'A'));

    // Second write inside already-private CoW block must update in-place (0 new blocks allocated)
    let alloc_after_cow = tbl.allocated_blocks;
    tbl.cow_write_range(51, 5500, b"INPLACE").unwrap();
    assert_eq!(tbl.allocated_blocks, alloc_after_cow);
    assert_eq!(&tbl.read_inode(51).unwrap()[5500..5507], b"INPLACE");
}

#[test]
fn test_multi_generation_clone_chain_and_independent_divergent_mutations() {
    let mut tbl = CowExtentTable::new(128);
    tbl.create_regular_inode(60, 2, 0o644, 0, 0, 1, 0).unwrap();
    let base_ext = tbl.allocate_extent(60, 0, 3, 0).unwrap();
    tbl.cow_write_range(60, 0, &vec![b'X'; 3 * APFS_BLOCK_SIZE]).unwrap();

    tbl.clone_inode(60, 61, 2, 0, 0, 0).unwrap();
    tbl.clone_inode(61, 62, 2, 0, 0, 0).unwrap();
    assert_eq!(tbl.block_refcount(base_ext.phys_block + 1), 3);

    tbl.cow_write_range(61, 0, b"HEAD-61").unwrap();
    tbl.cow_write_range(62, 2 * APFS_BLOCK_SIZE as u64 + 10, b"TAIL-62").unwrap();

    // Middle block remains shared across all 3 clones at refcount == 3
    assert_eq!(tbl.block_refcount(base_ext.phys_block + 1), 3);
    assert_eq!(&tbl.read_inode(60).unwrap()[..7], b"XXXXXXX");
    assert_eq!(&tbl.read_inode(61).unwrap()[..7], b"HEAD-61");
    assert_eq!(
        &tbl.read_inode_range(62, 2 * APFS_BLOCK_SIZE as u64 + 10, 7).unwrap(),
        b"TAIL-62"
    );
}

#[test]
fn test_unlink_and_truncate_refcount_reclamation_and_block_reuse() {
    let mut tbl = CowExtentTable::new(64);
    tbl.create_regular_inode(70, 2, 0o644, 0, 0, 1, 0).unwrap();
    let payload = vec![0x5Au8; 3 * APFS_BLOCK_SIZE];
    tbl.cow_write_range(70, 0, &payload).unwrap();
    tbl.clone_inode(70, 71, 2, 0, 0, 0).unwrap();
    assert_eq!(tbl.allocated_blocks, 3);

    // Mid-block truncate on clone 71 must CoW-zero tail of block 0 and drop blocks 1..3 (rc 2->1)
    let freed_on_shared_trunc = tbl.truncate_inode(71, 1000).unwrap();
    assert_eq!(freed_on_shared_trunc, 0, "blocks 1..3 still held by inode 70");
    assert_eq!(tbl.read_inode(70).unwrap(), payload, "inode 70 must stay intact");
    tbl.truncate_inode(71, 2000).unwrap();
    let extended = tbl.read_inode(71).unwrap();
    assert!(extended[..1000].iter().all(|&b| b == 0x5A));
    assert!(extended[1000..2000].iter().all(|&b| b == 0));

    // Unlink inode 70: blocks 0, 1, 2 all drop from rc=1 to rc=0 and are freed!
    let freed_70 = tbl.unlink_inode(70).unwrap();
    assert_eq!(freed_70, 3);
    assert_eq!(tbl.allocated_blocks, 1);

    // Unlink inode 71: frees its private CoW block -> 0 allocated blocks remain
    let freed_71 = tbl.unlink_inode(71).unwrap();
    assert_eq!(freed_71, 1);
    assert_eq!(tbl.allocated_blocks, 0);
    assert!(tbl.refcounts().is_empty());

    // Subsequent allocation reuses reclaimed blocks cleanly
    tbl.create_regular_inode(72, 2, 0o644, 0, 0, 1, 0).unwrap();
    let reused_ext = tbl.allocate_extent(72, 0, 2, 0).unwrap();
    assert_eq!(reused_ext.phys_block, 1);
}

#[test]
fn test_enospc_atomicity_on_cow_write_and_extent_alloc() {
    let mut tbl = CowExtentTable::new(4);
    tbl.create_regular_inode(80, 2, 0o644, 0, 0, 1, 0).unwrap();
    tbl.cow_write_range(80, 0, &vec![b'Q'; 3 * APFS_BLOCK_SIZE]).unwrap();
    tbl.clone_inode(80, 81, 2, 0, 0, 0).unwrap();
    assert_eq!(tbl.free_blocks(), 1);

    // Overwriting 2 shared blocks needs 2 free blocks, only 1 available -> ENOSPC (28)
    assert_eq!(tbl.cow_write_range(81, 0, &vec![b'Z'; 2 * APFS_BLOCK_SIZE]), Err(ENOSPC));
    assert_eq!(tbl.free_blocks(), 1);
    assert!(tbl.read_inode(81).unwrap().iter().all(|&b| b == b'Q'));
}

#[test]
fn test_fs_snapshot_create_list_and_live_mutation_immutability() {
    let mut tbl = CowExtentTable::new(128);
    let mut snaps = ApfsSnapshotRegistry::new();

    tbl.create_regular_inode(90, 2, 0o644, 0, 0, 10, 0).unwrap();
    tbl.cow_write_range(90, 0, b"Tahoe-Golden-Base-v1").unwrap();
    tbl.create_regular_inode(91, 2, 0o644, 0, 0, 10, 0).unwrap();
    tbl.cow_write_range(91, 0, b"Ephemeral-Config-v1").unwrap();

    let xid1 = snaps
        .fs_snapshot(SNAPSHOT_OP_CREATE, &mut tbl, "com.apple.os.update-25G342", None, 0, 1_760_000_000)
        .unwrap();
    assert!(xid1 >= 1);

    // Mutate inode 90 and completely unlink inode 91 on the live volume
    tbl.cow_write_range(90, 0, b"Tahoe-Mutated-Live!!").unwrap();
    assert_eq!(tbl.unlink_inode(91).unwrap(), 0, "pinned by snapshot");

    // Snapshot data remains 100% immutable
    assert_eq!(
        snaps.read_snapshot_inode(&tbl, "com.apple.os.update-25G342", 90).unwrap(),
        b"Tahoe-Golden-Base-v1"
    );
    assert_eq!(
        snaps.read_snapshot_inode(&tbl, "com.apple.os.update-25G342", 91).unwrap(),
        b"Ephemeral-Config-v1"
    );
    assert_eq!(tbl.read_inode(90).unwrap(), b"Tahoe-Mutated-Live!!");
    assert_eq!(tbl.read_inode(91), Err(ENOENT));

    let list = snaps.list_snapshots();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].snap_xid, xid1);
    assert_eq!(list[0].pinned_inode_count, 2);
    assert_eq!(list[0].pinned_block_count, 2);
}

#[test]
fn test_fs_snapshot_delete_reclaims_unreferenced_cow_blocks() {
    let mut tbl = CowExtentTable::new(128);
    let mut snaps = ApfsSnapshotRegistry::new();

    tbl.create_regular_inode(100, 2, 0o644, 0, 0, 1, 0).unwrap();
    tbl.cow_write_range(100, 0, &vec![0x11; 2 * APFS_BLOCK_SIZE]).unwrap();
    snaps.create_snapshot(&mut tbl, "snap-temp", 100).unwrap();
    assert_eq!(tbl.allocated_blocks, 2);

    // Live overwrite allocates 2 new blocks; old 2 blocks stay pinned by snap-temp -> 4 blocks total
    tbl.cow_write_range(100, 0, &vec![0x22; 2 * APFS_BLOCK_SIZE]).unwrap();
    assert_eq!(tbl.allocated_blocks, 4);

    // Deleting snap-temp drops old blocks from rc=1 to rc=0, freeing them immediately!
    snaps.fs_snapshot(SNAPSHOT_OP_DELETE, &mut tbl, "snap-temp", None, 0, 200).unwrap();
    assert_eq!(tbl.allocated_blocks, 2);
    assert!(tbl.read_inode(100).unwrap().iter().all(|&b| b == 0x22));
    assert!(snaps.list_snapshots().is_empty());
}

#[test]
fn test_fs_snapshot_mount_ebusy_guard_and_unmount_delete() {
    let mut tbl = CowExtentTable::new(64);
    let mut snaps = ApfsSnapshotRegistry::new();
    tbl.create_regular_inode(110, 2, 0o644, 0, 0, 1, 0).unwrap();
    tbl.cow_write_range(110, 0, b"mounted-snap-data").unwrap();
    snaps.create_snapshot(&mut tbl, "tm-2026-12-18", 500).unwrap();

    snaps
        .fs_snapshot(SNAPSHOT_OP_MOUNT, &mut tbl, "tm-2026-12-18", Some("/Volumes/tm"), 0, 501)
        .unwrap();
    let info = snaps.get_snapshot("tm-2026-12-18").unwrap();
    assert!(info.mounted);
    assert_ne!(info.flags & MNT_RDONLY, 0);

    // Double mount and deleting while mounted MUST return EBUSY (16)
    assert_eq!(snaps.mount_snapshot("tm-2026-12-18", "/Volumes/tm2", 0), Err(EBUSY));
    assert_eq!(
        snaps.fs_snapshot(SNAPSHOT_OP_DELETE, &mut tbl, "tm-2026-12-18", None, 0, 502),
        Err(EBUSY)
    );

    snaps.unmount_snapshot("tm-2026-12-18").unwrap();
    assert_eq!(snaps.unmount_snapshot("tm-2026-12-18"), Err(EINVAL));
    assert_eq!(snaps.delete_snapshot(&mut tbl, "tm-2026-12-18"), Ok(()));
}

#[test]
fn test_fs_snapshot_rename_and_darwin25_name_validation_errnos() {
    let mut tbl = CowExtentTable::new(64);
    let mut snaps = ApfsSnapshotRegistry::new();

    let max_name = "s".repeat(APFS_SNAPSHOT_MAX_NAME_LEN);
    let too_long = "s".repeat(APFS_SNAPSHOT_MAX_NAME_LEN + 1);

    assert_eq!(snaps.create_snapshot(&mut tbl, "", 1), Err(EINVAL));
    assert_eq!(snaps.create_snapshot(&mut tbl, "bad/slash", 1), Err(EINVAL));
    assert_eq!(snaps.create_snapshot(&mut tbl, "..", 1), Err(EINVAL));
    assert_eq!(snaps.create_snapshot(&mut tbl, &too_long, 1), Err(ENAMETOOLONG));
    assert_eq!(snaps.fs_snapshot(0x99, &mut tbl, "x", None, 0, 1), Err(EINVAL));

    let xid = snaps.create_snapshot(&mut tbl, &max_name, 10).unwrap();
    assert_eq!(snaps.create_snapshot(&mut tbl, &max_name, 11), Err(EEXIST));
    assert_eq!(snaps.delete_snapshot(&mut tbl, "nonexistent"), Err(ENOENT));

    snaps.create_snapshot(&mut tbl, "other-snap", 12).unwrap();
    assert_eq!(snaps.rename_snapshot(&max_name, "other-snap"), Err(EEXIST));
    assert_eq!(snaps.rename_snapshot("missing", "renamed"), Err(ENOENT));
    assert_eq!(snaps.fs_snapshot(SNAPSHOT_OP_RENAME, &mut tbl, &max_name, None, 0, 13), Err(EINVAL));

    snaps
        .fs_snapshot(SNAPSHOT_OP_RENAME, &mut tbl, &max_name, Some("clean-255"), 0, 14)
        .unwrap();
    assert_eq!(snaps.get_snapshot("clean-255").unwrap().snap_xid, xid);
    assert!(snaps.get_snapshot(&max_name).is_none());
}

#[test]
fn test_fs_snapshot_revert_restores_point_in_time_state_and_frees_post_snap_blocks() {
    let mut tbl = CowExtentTable::new(128);
    let mut snaps = ApfsSnapshotRegistry::new();

    tbl.create_regular_inode(120, 2, 0o644, 0, 0, 1, 0).unwrap();
    tbl.cow_write_range(120, 0, b"kernel-v57-stable").unwrap();
    tbl.bind_path("/System/kernel", 120).unwrap();

    tbl.create_regular_inode(121, 2, 0o644, 0, 0, 1, 0).unwrap();
    tbl.cow_write_range(121, 0, b"boot-plist-v57").unwrap();
    tbl.bind_path("/System/boot.cfg", 121).unwrap();

    snaps.create_snapshot(&mut tbl, "pre-upgrade", 1000).unwrap();
    assert_eq!(tbl.allocated_blocks, 2);

    // Post-snapshot destructive changes: overwrite 120, delete 121, create 122
    tbl.cow_write_range(120, 0, b"corrupted-upgrade!").unwrap();
    tbl.unlink_inode(121).unwrap();
    tbl.create_regular_inode(122, 2, 0o644, 0, 0, 2, 0).unwrap();
    tbl.cow_write_range(122, 0, &vec![0xFF; 3 * APFS_BLOCK_SIZE]).unwrap();
    assert_eq!(tbl.allocated_blocks, 6);

    // Revert to "pre-upgrade": frees the 4 post-snapshot blocks and resurrects exact state
    assert_eq!(snaps.revert_to_snapshot(&mut tbl, "missing"), Err(ENOENT));
    snaps
        .fs_snapshot(SNAPSHOT_OP_REVERT, &mut tbl, "pre-upgrade", None, 0, 2000)
        .unwrap();

    assert_eq!(tbl.allocated_blocks, 2);
    assert_eq!(tbl.read_inode(120).unwrap(), b"kernel-v57-stable");
    assert_eq!(tbl.read_inode(121).unwrap(), b"boot-plist-v57");
    assert_eq!(tbl.get_inode(122), None);

    // Subsequent write after revert still triggers CoW without corrupting "pre-upgrade"
    tbl.cow_write_range(120, 0, b"post-revert-write").unwrap();
    assert_eq!(
        snaps.read_snapshot_inode(&tbl, "pre-upgrade", 120).unwrap(),
        b"kernel-v57-stable"
    );
}
