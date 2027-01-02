#![forbid(unsafe_code)]

use rxnu_apfs::keyroll_clonefile_cow_tx_spec::{
    decode_phys_ext_ref_le, encode_phys_ext_ref_le, ClonefileCowTxEngine, KeyRollCursor,
    KeyRollEngine, KeyRollPhase, WrappedFileKey, APFS_KIND_NEW, INODE_WAS_CLONED,
    INODE_WAS_EVER_CLONED, PROTECTION_CLASS_A, PROTECTION_CLASS_C,
};

#[test]
fn test_keyroll_dual_epoch_checkpoint_restart() {
    let mut eng = KeyRollEngine::new(100);
    let old_a = WrappedFileKey::new(7, 1, PROTECTION_CLASS_A, vec![0xAA; 32]).unwrap();
    let new_a = WrappedFileKey::new(7, 2, PROTECTION_CLASS_A, vec![0xBB; 32]).unwrap();
    let old_c = WrappedFileKey::new(8, 1, PROTECTION_CLASS_C, vec![0xCC; 32]).unwrap();
    let new_c = WrappedFileKey::new(8, 2, PROTECTION_CLASS_C, vec![0xDD; 32]).unwrap();
    eng.register_dual_key(old_a, new_a).unwrap();
    eng.register_dual_key(old_c, new_c).unwrap();
    eng.register_extent(20, 0, 4, 7).unwrap();
    eng.register_extent(20, 4, 4, 7).unwrap();
    eng.register_extent(21, 0, 8, 8).unwrap();

    eng.start_roll().unwrap();
    assert_eq!(eng.advance_batch(1).unwrap(), 1);
    assert_eq!(eng.resolve_key_for_extent(20, 0).unwrap().epoch, 2);
    assert_eq!(eng.resolve_key_for_extent(20, 4).unwrap().epoch, 1);

    let wire = eng.pause_for_checkpoint().unwrap();
    assert_eq!(eng.cursor.phase, KeyRollPhase::PausedCheckpoint);
    let decoded = KeyRollCursor::decode_le(&wire).unwrap();
    assert_eq!(decoded.rolled_extents, 1);
    assert_eq!(decoded.next_file_oid, 20);
    assert_eq!(decoded.next_logical_block, 4);

    eng.resume_from_checkpoint_wire(&wire).unwrap();
    assert_eq!(eng.advance_batch(4).unwrap(), 2);
    assert_eq!(eng.cursor.phase, KeyRollPhase::Completed);
    assert_eq!(eng.resolve_key_for_extent(20, 4).unwrap().epoch, 2);
    assert_eq!(eng.resolve_key_for_extent(21, 2).unwrap().epoch, 2);
}

#[test]
fn test_keyroll_abort_and_rollback_reverts_epoch() {
    let mut eng = KeyRollEngine::new(10);
    eng.register_dual_key(
        WrappedFileKey::new(1, 1, PROTECTION_CLASS_A, vec![1; 16]).unwrap(),
        WrappedFileKey::new(1, 2, PROTECTION_CLASS_A, vec![2; 16]).unwrap(),
    )
    .unwrap();
    eng.register_extent(50, 0, 2, 1).unwrap();
    eng.register_extent(50, 2, 2, 1).unwrap();
    eng.start_roll().unwrap();
    eng.advance_batch(1).unwrap();
    eng.abort_and_rollback().unwrap();
    assert_eq!(eng.cursor.phase, KeyRollPhase::Aborted);
    assert_eq!(eng.resolve_key_for_extent(50, 0).unwrap().epoch, 1);
    assert_eq!(eng.resolve_key_for_extent(50, 2).unwrap().epoch, 1);
}

#[test]
fn test_clonefileat_file_and_dir_tree_refcounts() {
    let mut fs = ClonefileCowTxEngine::new(2, 1000);
    let dir_a = fs.create_dir(2, "src").unwrap();
    let f1 = fs.create_file_with_blocks(dir_a, "a.bin", 8).unwrap();
    let f2 = fs.create_file_with_blocks(dir_a, "b.bin", 4).unwrap();
    let before_next_block = fs.next_phys_block;

    let dir_b = fs.clonefileat(dir_a, 2, "dst").unwrap();
    // Zero data blocks copied on clonefileat!
    assert_eq!(fs.next_phys_block, before_next_block);
    assert!(fs.verify_refcount_invariants());
    assert_eq!(fs.phys_refs.len(), 2);
    assert_eq!(fs.phys_refs[&1000].refcnt, 2);
    assert_eq!(fs.phys_refs[&1008].refcnt, 2);

    let f1_clone = fs.inodes[&dir_b].children["a.bin"];
    assert_ne!(f1, f1_clone);
    assert_ne!(fs.inodes[&f1].internal_flags & INODE_WAS_EVER_CLONED, 0);
    assert_ne!(fs.inodes[&f1_clone].internal_flags & INODE_WAS_CLONED, 0);
    assert_ne!(f2, 0);
}

#[test]
fn test_cow_partial_subrange_overwrite_splits_extent() {
    let mut fs = ClonefileCowTxEngine::new(2, 200);
    let orig = fs.create_file_with_blocks(2, "orig", 8).unwrap();
    let clone = fs.clonefileat(orig, 2, "clone").unwrap();

    // Overwrite blocks [2..5) of `orig`
    let new_p = fs.overwrite_subrange(orig, 2, 3).unwrap();
    assert_eq!(new_p, 208);
    assert!(fs.verify_refcount_invariants());
    // Original extent [200..208) split into [200..202) ref=2, [202..205) ref=1, [205..208) ref=2
    assert_eq!(fs.phys_refs[&200].refcnt, 2);
    assert_eq!(fs.phys_refs[&202].refcnt, 1);
    assert_eq!(fs.phys_refs[&205].refcnt, 2);
    assert_eq!(fs.phys_refs[&208].refcnt, 1);

    // Unlink `orig`: only [208..211) is reclaimed; [200..208) stays alive for `clone`!
    assert_eq!(fs.unlink(orig).unwrap(), 3);
    assert!(fs.verify_refcount_invariants());
    assert_eq!(fs.phys_refs[&200].refcnt, 1);
    assert_eq!(fs.phys_refs[&202].refcnt, 1);
    assert_eq!(fs.phys_refs[&205].refcnt, 1);

    // Unlink `clone`: remaining 8 blocks freed!
    assert_eq!(fs.unlink(clone).unwrap(), 8);
    assert!(fs.phys_refs.is_empty());
    assert_eq!(fs.freed_blocks.len(), 11);
}

#[test]
fn test_cow_tx_rollback_and_phys_ext_wire_codec() {
    let wire = encode_phys_ext_ref_le(16, APFS_KIND_NEW as u8, 42, 3).unwrap();
    let (len, kind, oid, rc) = decode_phys_ext_ref_le(&wire).unwrap();
    assert_eq!((len, kind, oid, rc), (16, APFS_KIND_NEW as u8, 42, 3));

    let mut fs = ClonefileCowTxEngine::new(2, 500);
    let f = fs.create_file_with_blocks(2, "keep", 4).unwrap();
    fs.tx_begin().unwrap();
    let _c = fs.clonefileat(f, 2, "temp_clone").unwrap();
    assert_eq!(fs.phys_refs[&500].refcnt, 2);
    fs.tx_rollback().unwrap();
    assert_eq!(fs.phys_refs[&500].refcnt, 1);
    assert!(!fs.inodes[&2].children.contains_key("temp_clone"));
    assert!(fs.verify_refcount_invariants());
}
