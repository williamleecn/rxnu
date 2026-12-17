//! Native Apple APFS B-Tree & OMAP Engine (`btree_node_phys_t`, `btree_info_t`, `omap_phys_t`).
//!
//! Supports arbitrary-depth physical and virtual Apple APFS B-Trees with both
//! fixed-size (`kvoff_t`) and variable-size (`kvloc_t`) tables, backward value
//! placement, ghost/invalid offsets, multi-level OMAP resolution, bounded-cache
//! streaming range scans, and spec-compliant multi-level B-Tree construction.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{rd_u16, rd_u32, rd_u64, verify_obj_checksum, wr_u32, wr_u64};
use crate::ApfsError;

/// Parsed 40-byte `btree_info_t` trailer located at `node_size - 40` of a root node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTreeInfo {
    pub bt_flags: u32,
    pub bt_node_size: u32,
    pub bt_key_size: u32,
    pub bt_val_size: u32,
    pub bt_longest_key: u32,
    pub bt_longest_val: u32,
    pub bt_key_count: u64,
    pub bt_node_count: u64,
}

impl BTreeInfo {
    pub fn parse(block: &[u8]) -> Result<Self, ApfsError> {
        if block.len() < BTREE_NODE_HEADER_SIZE + BTREE_INFO_SIZE {
            return Err(ApfsError::InvalidImageSize);
        }
        let off = block.len() - BTREE_INFO_SIZE;
        Ok(Self {
            bt_flags: rd_u32(block, off)?,
            bt_node_size: rd_u32(block, off + 4)?,
            bt_key_size: rd_u32(block, off + 8)?,
            bt_val_size: rd_u32(block, off + 12)?,
            bt_longest_key: rd_u32(block, off + 16)?,
            bt_longest_val: rd_u32(block, off + 20)?,
            bt_key_count: rd_u64(block, off + 24)?,
            bt_node_count: rd_u64(block, off + 32)?,
        })
    }

    pub fn write_into(&self, block: &mut [u8]) {
        let off = block.len() - BTREE_INFO_SIZE;
        wr_u32(block, off, self.bt_flags);
        wr_u32(block, off + 4, self.bt_node_size);
        wr_u32(block, off + 8, self.bt_key_size);
        wr_u32(block, off + 12, self.bt_val_size);
        wr_u32(block, off + 16, self.bt_longest_key);
        wr_u32(block, off + 20, self.bt_longest_val);
        wr_u64(block, off + 24, self.bt_key_count);
        wr_u64(block, off + 32, self.bt_node_count);
    }
}

/// Zero-copy view over an Apple `btree_node_phys_t` block.
#[derive(Debug, Clone, Copy)]
pub struct NativeBTreeNode<'a> {
    pub block: &'a [u8],
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub btn_flags: u16,
    pub btn_level: u16,
    pub btn_nkeys: u32,
    pub table_off: usize,
    pub table_len: usize,
    pub key_base: usize,
    pub val_base: usize,
    pub info: Option<BTreeInfo>,
}

impl<'a> NativeBTreeNode<'a> {
    /// Parse and validate an Apple APFS B-Tree node block.
    pub fn parse(block: &'a [u8], pbn: u64, check_cksum: bool) -> Result<Self, ApfsError> {
        if block.len() < BTREE_NODE_HEADER_SIZE {
            return Err(ApfsError::InvalidImageSize);
        }
        let btn_flags = rd_u16(block, 0x20)?;
        if check_cksum && (btn_flags & BTNODE_NOHEADER) == 0 {
            verify_obj_checksum(block, pbn)?;
        }
        let o_oid = rd_u64(block, 0x08)?;
        let o_xid = rd_u64(block, 0x10)?;
        let o_type = rd_u32(block, 0x18)?;
        let o_subtype = rd_u32(block, 0x1C)?;
        let btn_level = rd_u16(block, 0x22)?;
        let btn_nkeys = rd_u32(block, 0x24)?;
        let table_off = rd_u16(block, 0x28)? as usize;
        let table_len = rd_u16(block, 0x2A)? as usize;

        let is_root = (btn_flags & BTNODE_ROOT) != 0;
        let val_base = if is_root {
            block
                .len()
                .checked_sub(BTREE_INFO_SIZE)
                .ok_or(ApfsError::InvalidImageSize)?
        } else {
            block.len()
        };
        let key_base = BTREE_NODE_HEADER_SIZE
            .checked_add(table_off)
            .and_then(|v| v.checked_add(table_len))
            .ok_or(ApfsError::InvalidImageSize)?;
        if key_base > val_base {
            return Err(ApfsError::CorruptBTree);
        }
        let info = if is_root {
            Some(BTreeInfo::parse(block)?)
        } else {
            None
        };
        Ok(Self {
            block,
            o_oid,
            o_xid,
            o_type,
            o_subtype,
            btn_flags,
            btn_level,
            btn_nkeys,
            table_off,
            table_len,
            key_base,
            val_base,
            info,
        })
    }

    #[inline]
    pub fn is_root(&self) -> bool {
        (self.btn_flags & BTNODE_ROOT) != 0
    }

    #[inline]
    pub fn is_leaf(&self) -> bool {
        (self.btn_flags & BTNODE_LEAF) != 0
    }

    #[inline]
    pub fn is_fixed_kv(&self) -> bool {
        (self.btn_flags & BTNODE_FIXED_KV_SIZE) != 0
    }

    /// Extract `(key_slice, val_slice)` for TOC slot `idx` (`0..btn_nkeys`).
    /// For fixed-size nodes, `fixed_key_len` and `fixed_val_len` come from the root's `BTreeInfo`
    /// (for non-leaf internal nodes, the value is always an 8-byte child address/OID).
    pub fn entry(
        &self,
        idx: u32,
        fixed_key_len: usize,
        fixed_val_len: usize,
    ) -> Result<(&'a [u8], &'a [u8]), ApfsError> {
        if idx >= self.btn_nkeys {
            return Err(ApfsError::InvalidImageSize);
        }
        let toc_start = BTREE_NODE_HEADER_SIZE + self.table_off;
        if self.is_fixed_kv() {
            let slot_off = toc_start + (idx as usize) * 4;
            if slot_off + 4 > self.key_base {
                return Err(ApfsError::CorruptBTree);
            }
            let k_off = rd_u16(self.block, slot_off)? as usize;
            let v_off_raw = rd_u16(self.block, slot_off + 2)?;

            let k_start = self.key_base.checked_add(k_off).ok_or(ApfsError::InvalidImageSize)?;
            let k_end = k_start
                .checked_add(fixed_key_len)
                .ok_or(ApfsError::InvalidImageSize)?;
            if k_end > self.val_base {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &self.block[k_start..k_end];

            if v_off_raw == BTOFF_INVALID || v_off_raw == BTOFF_GHOST {
                return Ok((key, &[]));
            }
            let vlen = if self.is_leaf() { fixed_val_len } else { 8 };
            let v_start = self
                .val_base
                .checked_sub(v_off_raw as usize)
                .ok_or(ApfsError::CorruptBTree)?;
            let v_end = v_start.checked_add(vlen).ok_or(ApfsError::InvalidImageSize)?;
            if v_end > self.val_base {
                return Err(ApfsError::CorruptBTree);
            }
            Ok((key, &self.block[v_start..v_end]))
        } else {
            let slot_off = toc_start + (idx as usize) * 8;
            if slot_off + 8 > self.key_base {
                return Err(ApfsError::CorruptBTree);
            }
            let k_off = rd_u16(self.block, slot_off)? as usize;
            let k_len = rd_u16(self.block, slot_off + 2)? as usize;
            let v_off_raw = rd_u16(self.block, slot_off + 4)?;
            let v_len = rd_u16(self.block, slot_off + 6)? as usize;

            let k_start = self.key_base.checked_add(k_off).ok_or(ApfsError::InvalidImageSize)?;
            let k_end = k_start.checked_add(k_len).ok_or(ApfsError::InvalidImageSize)?;
            if k_end > self.val_base {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &self.block[k_start..k_end];

            if v_off_raw == BTOFF_INVALID || v_off_raw == BTOFF_GHOST || v_len == 0 {
                return Ok((key, &[]));
            }
            let v_start = self
                .val_base
                .checked_sub(v_off_raw as usize)
                .ok_or(ApfsError::CorruptBTree)?;
            let v_end = v_start.checked_add(v_len).ok_or(ApfsError::InvalidImageSize)?;
            if v_end > self.val_base {
                return Err(ApfsError::CorruptBTree);
            }
            Ok((key, &self.block[v_start..v_end]))
        }
    }
}

// ---------------------------------------------------------------------------
// Apple OMAP (`omap_phys_t`) Multi-Level Resolver
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapHeader {
    pub pbn: u64,
    pub flags: u32,
    pub snap_count: u32,
    pub tree_type: u32,
    pub snapshot_tree_type: u32,
    pub tree_oid: u64,
    pub snapshot_tree_oid: u64,
    pub most_recent_snap: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapVal {
    pub flags: u32,
    pub size: u32,
    pub paddr: u64,
}

/// Parse an `omap_phys_t` block at physical address `omap_pbn`.
pub fn parse_omap_header(
    cache: &mut StreamingBlockCache,
    omap_pbn: u64,
) -> Result<OmapHeader, ApfsError> {
    let (blk, verified) = cache.read_block_arc(omap_pbn)?;
    if !verified {
        verify_obj_checksum(&blk, omap_pbn)?;
    }
    let o_type = rd_u32(&blk, 0x18)?;
    if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_OMAP {
        return Err(ApfsError::CorruptBTree);
    }
    if !verified {
        cache.mark_verified(omap_pbn);
    }
    Ok(OmapHeader {
        pbn: omap_pbn,
        flags: rd_u32(&blk, 0x20)?,
        snap_count: rd_u32(&blk, 0x24)?,
        tree_type: rd_u32(&blk, 0x28)?,
        snapshot_tree_type: rd_u32(&blk, 0x2C)?,
        tree_oid: rd_u64(&blk, 0x30)?,
        snapshot_tree_oid: rd_u64(&blk, 0x38)?,
        most_recent_snap: rd_u64(&blk, 0x40)?,
    })
}

/// Resolve a virtual `oid` at transaction `<= max_xid` via a multi-level Apple OMAP B-Tree.
pub fn omap_lookup(
    cache: &mut StreamingBlockCache,
    omap_tree_pbn: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<Option<OmapVal>, ApfsError> {
    let mut cur_pbn = omap_tree_pbn;
    let mut fixed_k = 16usize;
    let mut fixed_v = 16usize;

    for _depth in 0..16 {
        let (blk, verified) = cache.read_block_arc(cur_pbn)?;
        let node = NativeBTreeNode::parse(&blk, cur_pbn, !verified)?;
        if !verified {
            cache.mark_verified(cur_pbn);
        }
        if let Some(info) = node.info {
            if info.bt_key_size != 0 {
                fixed_k = info.bt_key_size as usize;
            }
            if info.bt_val_size != 0 {
                fixed_v = info.bt_val_size as usize;
            }
        }
        if node.btn_nkeys == 0 {
            return Ok(None);
        }

        if node.is_leaf() {
            // Find the largest index with (k_oid, k_xid) <= (target_oid, max_xid)
            let mut best: Option<OmapVal> = None;
            let mut lo = 0u32;
            let mut hi = node.btn_nkeys;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
                let k_oid = rd_u64(k, 0)?;
                let k_xid = rd_u64(k, 8)?;
                match (k_oid, k_xid).cmp(&(target_oid, max_xid)) {
                    Ordering::Less | Ordering::Equal => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                }
            }
            if lo > 0 {
                let (k, v) = node.entry(lo - 1, fixed_k, fixed_v)?;
                let k_oid = rd_u64(k, 0)?;
                let k_xid = rd_u64(k, 8)?;
                if k_oid == target_oid && k_xid <= max_xid && v.len() >= 16 {
                    let flags = rd_u32(v, 0)?;
                    let size = rd_u32(v, 4)?;
                    let paddr = rd_u64(v, 8)?;
                    if (flags & OMAP_VAL_DELETED) == 0 && paddr != 0 {
                        best = Some(OmapVal { flags, size, paddr });
                    }
                }
            }
            return Ok(best);
        } else {
            // Internal node: descend into last child with first_key <= (target_oid, max_xid)
            let mut lo = 0u32;
            let mut hi = node.btn_nkeys;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let (k, _) = node.entry(mid, fixed_k, fixed_v)?;
                let k_oid = rd_u64(k, 0)?;
                let k_xid = rd_u64(k, 8)?;
                match (k_oid, k_xid).cmp(&(target_oid, max_xid)) {
                    Ordering::Less | Ordering::Equal => lo = mid + 1,
                    Ordering::Greater => hi = mid,
                }
            }
            if lo == 0 {
                return Ok(None);
            }
            let (_, v) = node.entry(lo - 1, fixed_k, fixed_v)?;
            if v.len() < 8 {
                return Err(ApfsError::CorruptBTree);
            }
            cur_pbn = rd_u64(v, 0)?;
        }
    }
    Err(ApfsError::CorruptBTree)
}

/// Collect all physical block addresses occupied by an OMAP's B-Tree nodes (plus the OMAP header itself)
/// and all live leaf `(oid, xid, OmapVal)` mappings.
pub fn omap_collect_nodes_and_entries(
    cache: &mut StreamingBlockCache,
    omap_pbn: u64,
    out_node_pbns: &mut Vec<u64>,
    out_entries: &mut Vec<(u64, u64, OmapVal)>,
) -> Result<(), ApfsError> {
    let hdr = parse_omap_header(cache, omap_pbn)?;
    out_node_pbns.push(omap_pbn);
    collect_omap_subtree(cache, hdr.tree_oid, 16, 16, 0, out_node_pbns, out_entries)
}

fn collect_omap_subtree(
    cache: &mut StreamingBlockCache,
    pbn: u64,
    mut fixed_k: usize,
    mut fixed_v: usize,
    depth: usize,
    out_node_pbns: &mut Vec<u64>,
    out_entries: &mut Vec<(u64, u64, OmapVal)>,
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
        if info.bt_key_size != 0 {
            fixed_k = info.bt_key_size as usize;
        }
        if info.bt_val_size != 0 {
            fixed_v = info.bt_val_size as usize;
        }
    }
    if node.is_leaf() {
        for i in 0..node.btn_nkeys {
            let (k, v) = node.entry(i, fixed_k, fixed_v)?;
            if k.len() >= 16 && v.len() >= 16 {
                out_entries.push((
                    rd_u64(k, 0)?,
                    rd_u64(k, 8)?,
                    OmapVal {
                        flags: rd_u32(v, 0)?,
                        size: rd_u32(v, 4)?,
                        paddr: rd_u64(v, 8)?,
                    },
                ));
            }
        }
    } else {
        let mut children = Vec::with_capacity(node.btn_nkeys as usize);
        for i in 0..node.btn_nkeys {
            let (_, v) = node.entry(i, fixed_k, fixed_v)?;
            if v.len() >= 8 {
                children.push(rd_u64(v, 0)?);
            }
        }
        for child_pbn in children {
            collect_omap_subtree(
                cache,
                child_pbn,
                fixed_k,
                fixed_v,
                depth + 1,
                out_node_pbns,
                out_entries,
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Generic Multi-Level B-Tree Streaming Search & Range Scan
// ---------------------------------------------------------------------------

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
    // Find first child that could contain an entry with `key_cmp >= Equal`:
    // that is `first_ge.saturating_sub(1)` where `first_ge` is the first sep with `key_cmp >= Equal`
    // (Wait: if `sep[first_ge] == Equal`, child `first_ge - 1` could STILL contain entries `== Equal`
    // if `key_cmp` maps an entire range of keys to `Equal`! So always start at `first_not_less.saturating_sub(1)`.)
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


pub use crate::native_btree_build::{
    build_native_btree, build_omap_header_block, BTreeBuildSpec, BuiltBTreeNode,
};
