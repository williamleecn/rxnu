//! Generic Multi-Level Apple APFS B-Tree Streaming Search, Range Scan, & Full Collector.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block_cache::StreamingBlockCache;
use crate::consts::OMAP_CACHE_CAPACITY;
use crate::hash::rd_u64;
use crate::ApfsError;

use super::{omap_lookup, NativeBTreeNode};

/// Context for resolving B-Tree child pointers (physical or virtual via OMAP).
#[derive(Debug, Clone, Copy)]
pub enum ChildAddressing {
    /// Child values in internal nodes are direct physical block numbers (`pbn`).
    Physical,
    /// Child values in internal nodes are virtual OIDs resolved via `omap_tree_pbn` at `<= max_xid`.
    Virtual { omap_tree_pbn: u64, max_xid: u64 },
}

/// Stream all `(key, val)` leaf entries satisfying `key_cmp(k) == Ordering::Equal`
/// (where `key_cmp(k)` returns `Less` if `k` is before the range, `Equal` if in range,
/// `Greater` if past the range).
///
/// Visits ONLY the B-Tree nodes overlapping the target range via `StreamingBlockCache`.
pub fn btree_scan_range<F>(
    cache: &mut StreamingBlockCache,
    root_pbn: u64,
    addr: ChildAddressing,
    key_cmp: &F,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError>
where
    F: Fn(&[u8]) -> Ordering,
{
    btree_scan_range_cached(cache, root_pbn, addr, None, key_cmp, out)
}

/// Stream all `(key, val)` leaf entries satisfying `key_cmp(k) == Ordering::Equal`,
/// memoizing virtual `oid -> pbn` resolutions in `omap_cache` when provided.
pub fn btree_scan_range_cached<F>(
    cache: &mut StreamingBlockCache,
    root_pbn: u64,
    addr: ChildAddressing,
    mut omap_cache: Option<&mut BTreeMap<u64, u64>>,
    key_cmp: &F,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError>
where
    F: Fn(&[u8]) -> Ordering,
{
    btree_scan_node(cache, root_pbn, addr, &mut omap_cache, 0, 0, 0, key_cmp, out)
}

#[allow(clippy::too_many_arguments)]
fn btree_scan_node<F>(
    cache: &mut StreamingBlockCache,
    pbn: u64,
    addr: ChildAddressing,
    omap_cache: &mut Option<&mut BTreeMap<u64, u64>>,
    mut fixed_k: usize,
    mut fixed_v: usize,
    depth: usize,
    key_cmp: &F,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError>
where
    F: Fn(&[u8]) -> Ordering,
{
    if depth >= 16 {
        return Err(ApfsError::CorruptBTree);
    }
    let (blk, verified) = cache.read_block_arc(pbn)?;
    let node = NativeBTreeNode::parse(&blk, pbn, !verified)?;
    if !verified {
        cache.mark_verified(pbn);
    }
    if let Some(info) = node.info {
        fixed_k = info.bt_key_size as usize;
        fixed_v = info.bt_val_size as usize;
    }
    if node.btn_nkeys == 0 {
        return Ok(());
    }

    if node.is_leaf() {
        // Binary search for first entry with key_cmp(k) != Less
        let mut lo = 0u32;
        let mut hi = node.btn_nkeys;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
            if key_cmp(k) == Ordering::Less {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for i in lo..node.btn_nkeys {
            let (k, v) = node.entry(i, fixed_k, fixed_v)?;
            match key_cmp(k) {
                Ordering::Less => continue,
                Ordering::Equal => out.push((k.to_vec(), v.to_vec())),
                Ordering::Greater => break,
            }
        }
        return Ok(());
    }

    // Internal node:
    // Child `i` covers `[sep_i, sep_{i+1})`.
    // Always start at `first_not_less.saturating_sub(1)` so range predicates mapping
    // multiple keys to `Ordering::Equal` never skip matching keys in child `lo - 1`.
    let mut lo = 0u32;
    let mut hi = node.btn_nkeys;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
        if key_cmp(k) == Ordering::Less {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let start_idx = lo.saturating_sub(1);
    let mut child_ids = Vec::new();
    for i in start_idx..node.btn_nkeys {
        let (k, v) = node.entry(i, fixed_k, fixed_v)?;
        if key_cmp(k) == Ordering::Greater {
            break;
        }
        if v.len() < 8 {
            return Err(ApfsError::CorruptBTree);
        }
        child_ids.push(rd_u64(v, 0)?);
    }

    for cid in child_ids {
        let child_pbn = match addr {
            ChildAddressing::Physical => cid,
            ChildAddressing::Virtual {
                omap_tree_pbn,
                max_xid,
            } => {
                if let Some(hit_pbn) = omap_cache.as_deref().and_then(|m| m.get(&cid).copied()) {
                    hit_pbn
                } else {
                    let paddr = omap_lookup(cache, omap_tree_pbn, cid, max_xid)?
                        .ok_or(ApfsError::CorruptBTree)?
                        .paddr;
                    if let Some(m) = omap_cache.as_deref_mut() {
                        if m.len() >= OMAP_CACHE_CAPACITY && !m.contains_key(&cid) {
                            if let Some(&first) = m.keys().next() {
                                m.remove(&first);
                            }
                        }
                        m.insert(cid, paddr);
                    }
                    paddr
                }
            }
        };
        btree_scan_node(
            cache,
            child_pbn,
            addr,
            omap_cache,
            fixed_k,
            fixed_v,
            depth + 1,
            key_cmp,
            out,
        )?;
    }
    Ok(())
}

/// Collect ALL `(key, val)` entries AND all physical node block addresses of a B-Tree.
pub fn btree_collect_all(
    cache: &mut StreamingBlockCache,
    root_pbn: u64,
    addr: ChildAddressing,
    out_node_pbns: &mut Vec<u64>,
    out_entries: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError> {
    btree_collect_all_node(cache, root_pbn, addr, 0, 0, 0, out_node_pbns, out_entries)
}

#[allow(clippy::too_many_arguments)]
fn btree_collect_all_node(
    cache: &mut StreamingBlockCache,
    pbn: u64,
    addr: ChildAddressing,
    mut fixed_k: usize,
    mut fixed_v: usize,
    depth: usize,
    out_node_pbns: &mut Vec<u64>,
    out_entries: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), ApfsError> {
    if depth >= 16 {
        return Err(ApfsError::CorruptBTree);
    }
    out_node_pbns.push(pbn);
    let (blk, verified) = cache.read_block_arc(pbn)?;
    let node = NativeBTreeNode::parse(&blk, pbn, !verified)?;
    if !verified {
        cache.mark_verified(pbn);
    }
    if let Some(info) = node.info {
        fixed_k = info.bt_key_size as usize;
        fixed_v = info.bt_val_size as usize;
    }
    if node.is_leaf() {
        for i in 0..node.btn_nkeys {
            let (k, v) = node.entry(i, fixed_k, fixed_v)?;
            out_entries.push((k.to_vec(), v.to_vec()));
        }
        return Ok(());
    }
    let mut child_ids = Vec::with_capacity(node.btn_nkeys as usize);
    for i in 0..node.btn_nkeys {
        let (_, v) = node.entry(i, fixed_k, fixed_v)?;
        if v.len() < 8 {
            return Err(ApfsError::CorruptBTree);
        }
        child_ids.push(rd_u64(v, 0)?);
    }
    for cid in child_ids {
        let child_pbn = match addr {
            ChildAddressing::Physical => cid,
            ChildAddressing::Virtual {
                omap_tree_pbn,
                max_xid,
            } => omap_lookup(cache, omap_tree_pbn, cid, max_xid)?
                .ok_or(ApfsError::CorruptBTree)?
                .paddr,
        };
        btree_collect_all_node(
            cache,
            child_pbn,
            addr,
            fixed_k,
            fixed_v,
            depth + 1,
            out_node_pbns,
            out_entries,
        )?;
    }
    Ok(())
}
