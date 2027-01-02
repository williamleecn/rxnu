#![forbid(unsafe_code)]

//! Wave 40 Track 5 (Phase 283): Apple TN1150 HFS+ File & Directory Hard-Link Indirect Node
//! Naming, FinderInfo Type/Creator Identification, Prev/Next Link-Chain Validation,
//! Ancestor Cycle Prevention, and Catalog Thread Resolution.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use crate::consts::{
    CNID_ROOT_FOLDER, CNID_ROOT_PARENT, HARD_LINK_CREATOR, HARD_LINK_FILE_TYPE,
    HFS_FOLDER_HAS_FOLDER_COUNT_BIT, HFS_FOLDER_HAS_FOLDER_COUNT_MASK, HFS_HAS_CHILD_LINK_BIT,
    HFS_HAS_CHILD_LINK_MASK, HFS_HAS_LINK_CHAIN_BIT, HFS_HAS_LINK_CHAIN_MASK,
    HFS_PRIVATE_FILE_DATA_DIR_NAME, HFS_PRIVATE_METADATA_DIR_NAME,
};

pub const FILE_INODE_PREFIX: &str = "iNode";
pub const DIR_INODE_PREFIX: &str = "dir_";
pub const DIR_LINK_CREATOR: u32 = 0x4D41_4353; // 'MACS'
pub const DIR_LINK_FILE_TYPE: u32 = 0x6664_7270; // 'fdrp'

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardLinkError {
    MissingLinkNode(u32),
    BrokenPrevLink { node: u32, expected_prev: u32, actual_prev: u32 },
    LinkChainCycle(u32),
    LinkCountMismatch { expected: u32, actual: u32 },
    AncestorCycle { dir_cnid: u32, new_parent_cnid: u32 },
    ThreadMissing(u32),
    ThreadDepthExceeded(u32),
}

/// Formats a file hard-link indirect node name (`"iNode<linkReference>"`).
pub fn format_file_inode_name(link_ref: u32) -> String {
    format!("{}{}", FILE_INODE_PREFIX, link_ref)
}

/// Parses `"iNode<linkReference>"` inside `"\0\0\0\0HFS+ Private Data"`.
pub fn parse_file_inode_name(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(FILE_INODE_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    rest.parse::<u32>().ok()
}

/// Formats a directory hard-link indirect folder name (`"dir_<linkReference>"`).
pub fn format_dir_inode_name(link_ref: u32) -> String {
    format!("{}{}", DIR_INODE_PREFIX, link_ref)
}

/// Parses `"dir_<linkReference>"` inside `".HFS+ Private Directory Data\r"`.
pub fn parse_dir_inode_name(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(DIR_INODE_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    rest.parse::<u32>().ok()
}

#[inline]
pub const fn is_file_hard_link_finder_info(file_type: u32, creator: u32) -> bool {
    file_type == HARD_LINK_FILE_TYPE && creator == HARD_LINK_CREATOR
}

#[inline]
pub const fn is_dir_hard_link_finder_info(file_type: u32, creator: u32) -> bool {
    file_type == DIR_LINK_FILE_TYPE && creator == DIR_LINK_CREATOR
}

/// Represents one hard-link Catalog record participating in a doubly-linked chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkChainNode {
    pub cnid: u32,
    pub flags: u16,
    pub prev_link_cnid: u32,
    pub next_link_cnid: u32,
}

impl LinkChainNode {
    #[inline]
    pub const fn has_link_chain(&self) -> bool {
        (self.flags & HFS_HAS_LINK_CHAIN_MASK) != 0
    }
}

/// Validates a file/directory hard-link doubly-linked chain starting at `first_cnid`
/// for cycle freedom, symmetric `prev`/`next` pointers, and link count reconciliation.
pub fn validate_link_chain(
    nodes: &BTreeMap<u32, LinkChainNode>,
    first_cnid: u32,
    expected_link_count: u32,
) -> Result<Vec<u32>, HardLinkError> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut cur = first_cnid;
    let mut expected_prev = 0u32;

    while cur != 0 {
        if !visited.insert(cur) {
            return Err(HardLinkError::LinkChainCycle(cur));
        }
        let node = nodes.get(&cur).ok_or(HardLinkError::MissingLinkNode(cur))?;
        if node.prev_link_cnid != expected_prev {
            return Err(HardLinkError::BrokenPrevLink {
                node: cur,
                expected_prev,
                actual_prev: node.prev_link_cnid,
            });
        }
        order.push(cur);
        expected_prev = cur;
        cur = node.next_link_cnid;
    }

    let actual = order.len() as u32;
    if actual != expected_link_count {
        return Err(HardLinkError::LinkCountMismatch {
            expected: expected_link_count,
            actual,
        });
    }
    Ok(order)
}

/// Ensures moving/linking `dir_cnid` under `new_parent_cnid` cannot create a directory cycle.
pub fn check_dir_link_no_ancestor_cycle(
    parent_map: &BTreeMap<u32, u32>,
    dir_cnid: u32,
    new_parent_cnid: u32,
) -> Result<(), HardLinkError> {
    if dir_cnid == new_parent_cnid {
        return Err(HardLinkError::AncestorCycle {
            dir_cnid,
            new_parent_cnid,
        });
    }
    let mut cur = new_parent_cnid;
    let mut seen = BTreeSet::new();
    while cur != 0 && cur != CNID_ROOT_PARENT {
        if cur == dir_cnid || !seen.insert(cur) {
            return Err(HardLinkError::AncestorCycle {
                dir_cnid,
                new_parent_cnid,
            });
        }
        if cur == CNID_ROOT_FOLDER {
            break;
        }
        match parent_map.get(&cur) {
            Some(&p) => cur = p,
            None => break,
        }
    }
    Ok(())
}

/// Resolves a CNID back to its POSIX path using a map of `(parent_cnid, name)` Catalog Thread records.
pub fn resolve_catalog_thread_path(
    threads: &BTreeMap<u32, (u32, String)>,
    cnid: u32,
    max_depth: usize,
) -> Result<String, HardLinkError> {
    if cnid == CNID_ROOT_FOLDER {
        return Ok(String::from("/"));
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = cnid;
    for _ in 0..max_depth {
        let (parent, name) = threads.get(&cur).ok_or(HardLinkError::ThreadMissing(cur))?;
        if *parent == CNID_ROOT_PARENT {
            break;
        }
        if !name.is_empty() {
            parts.push(name.as_str());
        }
        if *parent == CNID_ROOT_FOLDER {
            let mut path = String::new();
            for seg in parts.iter().rev() {
                path.push('/');
                path.push_str(seg);
            }
            return Ok(if path.is_empty() { String::from("/") } else { path });
        }
        cur = *parent;
    }
    Err(HardLinkError::ThreadDepthExceeded(cnid))
}
