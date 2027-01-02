#![forbid(unsafe_code)]

use rxnu_apfs::phys_ext_refcount_reflock_spec::*;

#[test]
fn test_phys_ext_key_and_val_wire_roundtrip() {
    let key = JPhysExtKeyWire { paddr: 0x0012_3456 };
    let enc_key = key.encode_le().expect("encode key");
    assert_eq!(JPhysExtKeyWire::decode_le(&enc_key), Ok(key));

    let bad_key = (5u64 << OBJ_TYPE_SHIFT).to_le_bytes();
    assert_eq!(
        JPhysExtKeyWire::decode_le(&bad_key),
        Err(PhysExtReflockError::InvalidRecordType {
            expected: APFS_TYPE_EXTENT,
            got: 5,
        })
    );

    let val = JPhysExtValWire {
        length_blocks: 64,
        kind: APFS_KIND_NEW as u8,
        owning_obj_id: 9001,
        refcnt: 2,
    };
    let enc_val = val.encode_le().expect("encode val");
    assert_eq!(JPhysExtValWire::decode_le(&enc_val), Ok(val));
}

#[test]
fn test_cow_clone_table_alloc_overlap_and_partial_split() {
    let mut tbl = PhysExtRefcountTable::new();
    tbl.alloc_extent(100, 10, 42).expect("alloc 100..110");
    assert_eq!(
        tbl.alloc_extent(105, 4, 43),
        Err(PhysExtReflockError::OverlappingExtent { start: 105, len: 4 })
    );

    // Clone only middle slice [102..106) -> splits into 100..102 (1), 102..106 (2), 106..110 (1)
    tbl.clone_retain_range(102, 4).expect("clone middle");
    assert_eq!(tbl.len(), 3);
    assert_eq!(tbl.get(100).unwrap().refcnt, 1);
    assert_eq!(tbl.get(102).unwrap().refcnt, 2);
    assert_eq!(tbl.get(102).unwrap().length_blocks, 4);
    assert_eq!(tbl.get(106).unwrap().refcnt, 1);
}

#[test]
fn test_cow_release_range_returns_freed_blocks() {
    let mut tbl = PhysExtRefcountTable::new();
    tbl.alloc_extent(200, 8, 7).expect("alloc");
    tbl.clone_retain_range(200, 4).expect("clone first half");

    // Releasing [200..208) frees [204..208) while keeping [200..204) at refcnt=1
    let freed = tbl.release_range(200, 8).expect("release all");
    assert_eq!(freed, vec![(204, 4)]);
    assert_eq!(tbl.get(200).unwrap().refcnt, 1);

    let freed2 = tbl.release_range(200, 4).expect("release rest");
    assert_eq!(freed2, vec![(200, 4)]);
    assert!(tbl.is_empty());
}

#[test]
fn test_reflock_first_last_and_waiters() {
    let mut rl = KernApfsReflock::new();
    assert_eq!(
        rl.try_get_ref(1, KERN_APFS_REFLOCK_IN_LOCK_IF_FIRST),
        Ok((true, KERN_APFS_REFLOCK_OUT_LOCKED))
    );
    assert!(rl.is_locked());
    assert_eq!(rl.refcount(), 1);

    // Second thread without force fails and increments waiters
    assert_eq!(
        rl.try_get_ref(2, KERN_APFS_REFLOCK_IN_WILL_WAIT),
        Ok((false, KERN_APFS_REFLOCK_OUT_DEFAULT))
    );
    assert_eq!(rl.waiters(), 1);

    rl.unlock(1).expect("unlock");
    assert_eq!(rl.waiters(), 0);
    assert_eq!(
        rl.try_put_ref(2, KERN_APFS_REFLOCK_IN_LOCK_IF_LAST),
        Ok((true, KERN_APFS_REFLOCK_OUT_LOCKED))
    );
    assert_eq!(rl.refcount(), 0);
    assert!(rl.is_locked());
}

#[test]
fn test_reflock_allow_force_and_invalid_flag_combos() {
    let mut rl = KernApfsReflock::new();
    assert_eq!(
        rl.try_get_ref(1, KERN_APFS_REFLOCK_IN_FORCE | KERN_APFS_REFLOCK_IN_LOCK_IF_FIRST),
        Err(PhysExtReflockError::InvalidReflockFlags)
    );
    assert_eq!(rl.try_lock(10, KERN_APFS_REFLOCK_IN_ALLOW_FORCE), Ok(Some(0)));
    assert!(rl.allow_force());

    // Force get succeeds while lock is held with ALLOW_FORCE
    assert_eq!(
        rl.try_get_ref(20, KERN_APFS_REFLOCK_IN_FORCE),
        Ok((true, KERN_APFS_REFLOCK_OUT_DEFAULT))
    );
    assert_eq!(rl.refcount(), 1);
    assert_eq!(rl.unlock(99), Err(PhysExtReflockError::ReflockNotOwner));
    rl.unlock(10).expect("owner unlocks");

    rl.destroy();
    assert_eq!(rl.try_lock(1, 0), Err(PhysExtReflockError::ReflockDestroyed));
}
