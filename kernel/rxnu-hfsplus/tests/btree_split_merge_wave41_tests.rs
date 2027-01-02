#![forbid(unsafe_code)]

use rxnu_hfsplus::btree_split_merge_spec::*;

#[test]
fn test_insert_lookup_single_leaf_and_invariants() {
    let mut sim = HfsBTreeSimulator::new(512, 16).expect("new sim");
    for k in [30u32, 10, 50, 20, 40] {
        sim.insert_record(k, &[k as u8; 16]).expect("insert");
    }
    assert_eq!(sim.lookup(30), Some(vec![30u8; 16]));
    assert_eq!(sim.lookup(99), None);
    let report = sim.verify_btree_invariants().expect("invariants ok");
    assert_eq!(report.tree_depth, 1);
    assert_eq!(report.leaf_records, 5);
    assert_eq!(report.visited_leaf_nodes, 1);
}

#[test]
fn test_leaf_split_creates_root_index_and_stitches_chain() {
    let mut sim = HfsBTreeSimulator::new(512, 16).expect("new sim");
    // 100B payload + 4B key = 104B/record -> max 4 records per 512B node; 5th triggers root split!
    for k in 1u32..=12 {
        sim.insert_record(k * 10, &[k as u8; 100]).expect("insert");
    }
    let report = sim.verify_btree_invariants().expect("invariants ok");
    assert!(report.tree_depth >= 2);
    assert!(report.visited_leaf_nodes >= 3);
    assert_eq!(report.leaf_records, 12);
    for k in 1u32..=12 {
        assert_eq!(sim.lookup(k * 10), Some(vec![k as u8; 100]));
    }
}

#[test]
fn test_delete_empty_leaf_coalesces_and_collapses_root() {
    let mut sim = HfsBTreeSimulator::new(512, 16).expect("new sim");
    for k in 1u32..=6 {
        sim.insert_record(k, &[k as u8; 100]).expect("insert");
    }
    assert_eq!(sim.header.tree_depth, 2);

    // Delete all keys in the right leaf until it empties & collapses back to depth 1.
    for k in 3u32..=6 {
        assert_eq!(sim.delete_record(k).expect("del"), Some(vec![k as u8; 100]));
    }
    let report = sim.verify_btree_invariants().expect("invariants after coalesce");
    assert_eq!(report.tree_depth, 1);
    assert_eq!(report.visited_leaf_nodes, 1);
    assert_eq!(report.leaf_records, 2);
}

#[test]
fn test_duplicate_key_and_missing_delete() {
    let mut sim = HfsBTreeSimulator::new(512, 8).expect("new sim");
    sim.insert_record(42, b"hello").expect("insert");
    assert_eq!(sim.insert_record(42, b"world"), Err(BTreeSimError::DuplicateKey(42)));
    assert_eq!(sim.delete_record(999), Ok(None));
}

#[test]
fn test_invalid_init_and_oversized_record_rejected() {
    assert_eq!(HfsBTreeSimulator::new(300, 8).err(), Some(BTreeSimError::InvalidNodeSize(300)));
    assert_eq!(HfsBTreeSimulator::new(512, 2).err(), Some(BTreeSimError::InsufficientNodes(2)));
    let mut sim = HfsBTreeSimulator::new(512, 8).expect("new sim");
    assert!(matches!(
        sim.insert_record(1, &[0u8; 600]),
        Err(BTreeSimError::RecordTooLarge(_))
    ));
}
