#![forbid(unsafe_code)]

//! Zero-Copy O(log N) HFS+ Catalog B-Tree Lookup, Leaf `fLink` Directory Enumeration, and
//! Extents Overflow B-Tree Resolution (`Stages M33 & M36`).

use super::{
    get_node_record_slice, peek_catalog_raw_slices, split_extent_kv, BtHeader, BtNodeDescriptor,
    HfsCatalogRecord, HfsExtent,
};
use crate::consts::*;
use crate::unicode::{cmp_catalog_key, decode_hfs_utf16be_to_posix};
use crate::{HfsError, HfsResult};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Searches the Catalog B-Tree in O(log N) from `hdr.root_node` for exact `(target_parent, target_name_u16)`.
/// Skips UTF-16BE decoding on all binary-search probes where `parent_id != target_parent`!
pub fn btree_lookup_catalog<F, N>(
    hdr: &BtHeader,
    mut read_node: F,
    target_parent: u32,
    target_name_u16: &[u16],
) -> HfsResult<Option<(String, HfsCatalogRecord)>>
where
    F: FnMut(u32) -> HfsResult<N>,
    N: AsRef<[u8]>,
{
    if hdr.root_node == 0 || hdr.leaf_records == 0 {
        return Ok(None);
    }
    let big_keys = hdr.uses_big_keys();
    let case_sens = hdr.is_case_sensitive();
    let mut cur_node_num = hdr.root_node;

    for _depth in 0..MAX_BTREE_DEPTH {
        let node_ref = read_node(cur_node_num)?;
        let node = node_ref.as_ref();
        let desc = BtNodeDescriptor::parse_be(node)?;
        let nrecs = desc.num_records as usize;
        if nrecs == 0 {
            return Ok(None);
        }

        if desc.kind == BT_INDEX_NODE {
            let mut lo = 0usize;
            let mut hi = nrecs;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let rec = get_node_record_slice(node, mid)?;
                let (p, raw_name, _) = peek_catalog_raw_slices(rec, big_keys)?;
                let ord = match p.cmp(&target_parent) {
                    Ordering::Equal => {
                        let (units, _) = decode_hfs_utf16be_to_posix(raw_name);
                        cmp_catalog_key(p, &units, target_parent, target_name_u16, case_sens)
                    }
                    other => other,
                };
                match ord {
                    Ordering::Less | Ordering::Equal => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                }
            }
            let child_idx = if lo == 0 { 0 } else { lo - 1 };
            let rec = get_node_record_slice(node, child_idx)?;
            let (_, _, val) = peek_catalog_raw_slices(rec, big_keys)?;
            if val.len() < 4 {
                return Err(HfsError::CorruptBTree);
            }
            cur_node_num = u32::from_be_bytes(val[0..4].try_into().unwrap());
        } else if desc.kind == BT_LEAF_NODE {
            let mut lo = 0usize;
            let mut hi = nrecs;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let rec = get_node_record_slice(node, mid)?;
                let (p, raw_name, val) = peek_catalog_raw_slices(rec, big_keys)?;
                match p.cmp(&target_parent) {
                    Ordering::Less => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                    Ordering::Equal => {
                        let (units, pname) = decode_hfs_utf16be_to_posix(raw_name);
                        match cmp_catalog_key(p, &units, target_parent, target_name_u16, case_sens)
                        {
                            Ordering::Less => lo = mid + 1,
                            Ordering::Greater => hi = mid,
                            Ordering::Equal => {
                                return Ok(Some((pname, HfsCatalogRecord::parse_be(val)?)));
                            }
                        }
                    }
                }
            }
            return Ok(None);
        } else {
            return Err(HfsError::CorruptBTree);
        }
    }
    Err(HfsError::CorruptBTree)
}

/// Descends in O(log N) to the first leaf containing `(parent_cnid, "")`, then walks leaf `fLink`
/// pointers collecting all immediate children `(posix_name, HfsCatalogRecord)` of `parent_cnid`!
pub fn btree_list_children<F, N>(
    hdr: &BtHeader,
    mut read_node: F,
    parent_cnid: u32,
) -> HfsResult<Vec<(String, HfsCatalogRecord)>>
where
    F: FnMut(u32) -> HfsResult<N>,
    N: AsRef<[u8]>,
{
    if hdr.root_node == 0 || hdr.leaf_records == 0 {
        return Ok(vec![]);
    }
    let big_keys = hdr.uses_big_keys();
    let case_sens = hdr.is_case_sensitive();
    let mut cur_node_num = hdr.root_node;
    let mut reached_leaf = false;

    for _depth in 0..MAX_BTREE_DEPTH {
        let node_ref = read_node(cur_node_num)?;
        let node = node_ref.as_ref();
        let desc = BtNodeDescriptor::parse_be(node)?;
        let nrecs = desc.num_records as usize;
        if nrecs == 0 {
            return Ok(vec![]);
        }
        if desc.kind == BT_INDEX_NODE {
            let mut lo = 0usize;
            let mut hi = nrecs;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let rec = get_node_record_slice(node, mid)?;
                let (p, raw_name, _) = peek_catalog_raw_slices(rec, big_keys)?;
                let ord = match p.cmp(&parent_cnid) {
                    Ordering::Equal => {
                        let (units, _) = decode_hfs_utf16be_to_posix(raw_name);
                        cmp_catalog_key(p, &units, parent_cnid, &[], case_sens)
                    }
                    other => other,
                };
                match ord {
                    Ordering::Less | Ordering::Equal => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                }
            }
            let child_idx = if lo == 0 { 0 } else { lo - 1 };
            let rec = get_node_record_slice(node, child_idx)?;
            let (_, _, val) = peek_catalog_raw_slices(rec, big_keys)?;
            if val.len() < 4 {
                return Err(HfsError::CorruptBTree);
            }
            cur_node_num = u32::from_be_bytes(val[0..4].try_into().unwrap());
        } else if desc.kind == BT_LEAF_NODE {
            reached_leaf = true;
            break;
        } else {
            return Err(HfsError::CorruptBTree);
        }
    }
    if !reached_leaf {
        return Err(HfsError::CorruptBTree);
    }

    let mut out = Vec::new();
    let mut visited_leaves = 0usize;
    while cur_node_num != 0 && visited_leaves <= (hdr.total_nodes as usize) {
        visited_leaves += 1;
        let node_ref = read_node(cur_node_num)?;
        let node = node_ref.as_ref();
        let desc = BtNodeDescriptor::parse_be(node)?;
        if desc.kind != BT_LEAF_NODE {
            return Err(HfsError::CorruptBTree);
        }
        for idx in 0..(desc.num_records as usize) {
            let rec = get_node_record_slice(node, idx)?;
            let (p, raw_name, val) = peek_catalog_raw_slices(rec, big_keys)?;
            if p < parent_cnid {
                continue;
            }
            if p > parent_cnid {
                return Ok(out);
            }
            let (_, pname) = decode_hfs_utf16be_to_posix(raw_name);
            if pname.is_empty() || pname == HFS_PRIVATE_METADATA_DIR_NAME || pname.starts_with('\0')
            {
                continue;
            }
            let parsed = HfsCatalogRecord::parse_be(val)?;
            if !matches!(parsed, HfsCatalogRecord::Thread { .. }) {
                out.push((pname, parsed));
            }
        }
        cur_node_num = desc.flink;
    }
    Ok(out)
}

/// Looks up an overflow extent record `(fork_type, file_id, start_block)` in the Extents Overflow B-Tree.
pub fn btree_lookup_overflow_extents<F, N>(
    hdr: &BtHeader,
    mut read_node: F,
    file_id: u32,
    fork_type: u8,
    start_block: u32,
) -> HfsResult<Option<[HfsExtent; 8]>>
where
    F: FnMut(u32) -> HfsResult<N>,
    N: AsRef<[u8]>,
{
    if hdr.root_node == 0 || hdr.leaf_records == 0 {
        return Ok(None);
    }
    let big_keys = hdr.uses_big_keys();
    let target = (fork_type, file_id, start_block);
    let mut cur_node = hdr.root_node;

    for _depth in 0..MAX_BTREE_DEPTH {
        let node_ref = read_node(cur_node)?;
        let node = node_ref.as_ref();
        let desc = BtNodeDescriptor::parse_be(node)?;
        let nrecs = desc.num_records as usize;
        if nrecs == 0 {
            return Ok(None);
        }
        if desc.kind == BT_INDEX_NODE {
            let mut lo = 0usize;
            let mut hi = nrecs;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let rec = get_node_record_slice(node, mid)?;
                let (k, _) = split_extent_kv(rec, big_keys)?;
                if k <= target {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let idx = if lo == 0 { 0 } else { lo - 1 };
            let rec = get_node_record_slice(node, idx)?;
            let (_, val) = split_extent_kv(rec, big_keys)?;
            if val.len() < 4 {
                return Err(HfsError::CorruptBTree);
            }
            cur_node = u32::from_be_bytes(val[0..4].try_into().unwrap());
        } else if desc.kind == BT_LEAF_NODE {
            for idx in 0..nrecs {
                let rec = get_node_record_slice(node, idx)?;
                let (k, val) = split_extent_kv(rec, big_keys)?;
                if k == target {
                    if val.len() < 64 {
                        return Err(HfsError::CorruptBTree);
                    }
                    let mut exts = [HfsExtent::default(); 8];
                    for (i, e) in exts.iter_mut().enumerate() {
                        let off = i * 8;
                        e.start_block = u32::from_be_bytes(val[off..off + 4].try_into().unwrap());
                        e.block_count =
                            u32::from_be_bytes(val[off + 4..off + 8].try_into().unwrap());
                    }
                    return Ok(Some(exts));
                }
            }
            return Ok(None);
        } else {
            return Err(HfsError::CorruptBTree);
        }
    }
    Err(HfsError::CorruptBTree)
}
