#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use rxnu_hfsplus::hardlink_private_dir_spec::*;

#[test]
fn test_inode_naming_and_finder_info_detection() {
    let f_name = format_file_inode_name(4210);
    assert_eq!(f_name, "iNode4210");
    assert_eq!(parse_file_inode_name(&f_name), Some(4210));
    assert_eq!(parse_file_inode_name("iNode"), None);
    assert_eq!(parse_file_inode_name("dir_4210"), None);

    let d_name = format_dir_inode_name(99);
    assert_eq!(d_name, "dir_99");
    assert_eq!(parse_dir_inode_name(&d_name), Some(99));
    assert_eq!(parse_dir_inode_name("iNode99"), None);

    assert!(is_file_hard_link_finder_info(HARD_LINK_FILE_TYPE, HARD_LINK_CREATOR));
    assert!(!is_file_hard_link_finder_info(DIR_LINK_FILE_TYPE, DIR_LINK_CREATOR));
    assert!(is_dir_hard_link_finder_info(DIR_LINK_FILE_TYPE, DIR_LINK_CREATOR));
    assert_eq!(HFS_PRIVATE_FILE_DATA_DIR_NAME, "\0\0\0\0HFS+ Private Data");
    assert_eq!(HFS_PRIVATE_METADATA_DIR_NAME, ".HFS+ Private Directory Data\r");
}

#[test]
fn test_validate_link_chain_ok_and_reconciled() {
    let mut nodes = BTreeMap::new();
    nodes.insert(10, LinkChainNode { cnid: 10, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 0, next_link_cnid: 20 });
    nodes.insert(20, LinkChainNode { cnid: 20, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 10, next_link_cnid: 30 });
    nodes.insert(30, LinkChainNode { cnid: 30, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 20, next_link_cnid: 0 });
    assert!(nodes[&10].has_link_chain());

    let chain = validate_link_chain(&nodes, 10, 3).expect("valid chain");
    assert_eq!(chain, vec![10, 20, 30]);
    assert_eq!(
        validate_link_chain(&nodes, 10, 2),
        Err(HardLinkError::LinkCountMismatch { expected: 2, actual: 3 })
    );
}

#[test]
fn test_validate_link_chain_detects_broken_prev_and_cycle() {
    let mut broken = BTreeMap::new();
    broken.insert(10, LinkChainNode { cnid: 10, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 0, next_link_cnid: 20 });
    broken.insert(20, LinkChainNode { cnid: 20, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 99, next_link_cnid: 0 });
    assert_eq!(
        validate_link_chain(&broken, 10, 2),
        Err(HardLinkError::BrokenPrevLink {
            node: 20,
            expected_prev: 10,
            actual_prev: 99,
        })
    );

    let mut cyc = BTreeMap::new();
    cyc.insert(10, LinkChainNode { cnid: 10, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 0, next_link_cnid: 20 });
    cyc.insert(20, LinkChainNode { cnid: 20, flags: HFS_HAS_LINK_CHAIN_MASK, prev_link_cnid: 10, next_link_cnid: 10 });
    assert_eq!(
        validate_link_chain(&cyc, 10, 2),
        Err(HardLinkError::LinkChainCycle(10))
    );
}

#[test]
fn test_dir_link_ancestor_cycle_prevention() {
    // 2 (root) <- 10 <- 20 <- 30
    let mut parents = BTreeMap::new();
    parents.insert(10, CNID_ROOT_FOLDER);
    parents.insert(20, 10);
    parents.insert(30, 20);

    // Moving 10 under 30 creates a cycle
    assert_eq!(
        check_dir_link_no_ancestor_cycle(&parents, 10, 30),
        Err(HardLinkError::AncestorCycle {
            dir_cnid: 10,
            new_parent_cnid: 30,
        })
    );
    // Moving 30 under root 2 is valid
    assert_eq!(check_dir_link_no_ancestor_cycle(&parents, 30, CNID_ROOT_FOLDER), Ok(()));
    assert_eq!(
        check_dir_link_no_ancestor_cycle(&parents, 20, 20),
        Err(HardLinkError::AncestorCycle {
            dir_cnid: 20,
            new_parent_cnid: 20,
        })
    );
}

#[test]
fn test_catalog_thread_path_resolution() {
    let mut threads = BTreeMap::new();
    threads.insert(10, (CNID_ROOT_FOLDER, String::from("System")));
    threads.insert(20, (10, String::from("Library")));
    threads.insert(30, (20, String::from("Frameworks")));

    assert_eq!(
        resolve_catalog_thread_path(&threads, CNID_ROOT_FOLDER, 16),
        Ok(String::from("/"))
    );
    assert_eq!(
        resolve_catalog_thread_path(&threads, 30, 16),
        Ok(String::from("/System/Library/Frameworks"))
    );
    assert_eq!(
        resolve_catalog_thread_path(&threads, 99, 16),
        Err(HardLinkError::ThreadMissing(99))
    );
}
