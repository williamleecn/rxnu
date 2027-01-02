#![forbid(unsafe_code)]

use rxnu_apfs::snap_visibility_ext_spec::*;

#[test]
fn test_snap_meta_ext_signed_roundtrip_and_tamper() {
    let uuid = [0x11u8; 16];
    let sme = SnapMetaExtWire::new(100, 50, 0x01, 49, uuid, 0xDEAD_BEEF_CAFE_BABEu64);
    let blk = sme.encode_signed_block(4096).expect("sign");
    let dec = SnapMetaExtWire::decode_verified_block(&blk).expect("verify");
    assert_eq!(dec, sme);

    let mut bad = blk.clone();
    bad[40] ^= 0xFF;
    assert!(matches!(
        SnapMetaExtWire::decode_verified_block(&bad),
        Err(SnapVisError::ChecksumMismatch { .. })
    ));
}

#[test]
fn test_omap_lookup_at_xid_resolves_snapshots_and_live_head() {
    let mut eng = SnapshotVisibilityEngine::new(10);
    eng.insert_version(OmapVersionEntry { oid: 42, xid: 10, flags: 0, size: 4096, paddr: 100 });
    eng.register_snapshot(10).unwrap();

    eng.insert_version(OmapVersionEntry { oid: 42, xid: 20, flags: 0, size: 4096, paddr: 200 });
    eng.register_snapshot(20).unwrap();

    eng.insert_version(OmapVersionEntry { oid: 42, xid: 30, flags: OMAP_VAL_DELETED, size: 4096, paddr: 0 });

    assert_eq!(eng.lookup_at_xid(42, 10).map(|e| e.paddr), Some(100));
    assert_eq!(eng.lookup_at_xid(42, 15).map(|e| e.paddr), Some(100));
    assert_eq!(eng.lookup_at_xid(42, 20).map(|e| e.paddr), Some(200));
    assert_eq!(eng.lookup_at_xid(42, 30), None); // Tombstone hides deleted OID at live head
}

#[test]
fn test_delete_snapshot_reclaims_only_unpinned_versions() {
    let mut eng = SnapshotVisibilityEngine::new(10);
    eng.insert_version(OmapVersionEntry { oid: 7, xid: 10, flags: 0, size: 4096, paddr: 1000 });
    eng.register_snapshot(10).unwrap();

    eng.insert_version(OmapVersionEntry { oid: 7, xid: 20, flags: 0, size: 4096, paddr: 2000 });
    eng.register_snapshot(20).unwrap();

    eng.insert_version(OmapVersionEntry { oid: 7, xid: 30, flags: 0, size: 4096, paddr: 3000 });

    // Deleting snapshot 10 leaves snapshot 20 (paddr 2000) and live 30 (paddr 3000) pinned.
    let freed = eng.delete_snapshot_and_reclaim(10).expect("delete 10");
    assert_eq!(freed.len(), 1);
    assert_eq!(freed[0].paddr, 1000);
    assert_eq!(eng.lookup_at_xid(7, 20).map(|e| e.paddr), Some(2000));
    assert_eq!(eng.lookup_at_xid(7, 30).map(|e| e.paddr), Some(3000));
}

#[test]
fn test_delete_all_snapshots_reclaims_history_keeping_live() {
    let mut eng = SnapshotVisibilityEngine::new(1);
    eng.insert_version(OmapVersionEntry { oid: 9, xid: 1, flags: 0, size: 4096, paddr: 10 });
    eng.register_snapshot(1).unwrap();
    eng.insert_version(OmapVersionEntry { oid: 9, xid: 5, flags: 0, size: 4096, paddr: 50 });

    let freed = eng.delete_snapshot_and_reclaim(1).expect("delete 1");
    assert_eq!(freed.len(), 1);
    assert_eq!(freed[0].paddr, 10);
    assert_eq!(eng.version_count(), 1);
    assert_eq!(eng.lookup_at_xid(9, 5).map(|e| e.paddr), Some(50));
}

#[test]
fn test_duplicate_and_missing_snapshot_errors() {
    let mut eng = SnapshotVisibilityEngine::new(1);
    eng.register_snapshot(1).unwrap();
    assert_eq!(eng.register_snapshot(1), Err(SnapVisError::DuplicateSnapshot(1)));
    assert_eq!(eng.delete_snapshot_and_reclaim(99), Err(SnapVisError::SnapshotNotFound(99)));
}
