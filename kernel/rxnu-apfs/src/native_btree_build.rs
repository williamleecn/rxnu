//! Spec-Compliant Multi-Level Apple APFS B-Tree & OMAP Block Builder.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::{sign_obj_block, wr_u16, wr_u32, wr_u64};
use crate::native_btree::BTreeInfo;
use crate::ApfsError;

// ---------------------------------------------------------------------------
// Spec-Compliant Multi-Level Apple APFS B-Tree Builder
// ---------------------------------------------------------------------------

/// Parameters controlling how an Apple APFS B-Tree is serialized.
#[derive(Debug, Clone, Copy)]
pub struct BTreeBuildSpec {
    pub block_size: usize,
    pub fixed_kv: bool,
    pub key_size: u32,
    pub val_size: u32,
    pub bt_flags: u32,
    pub root_obj_type: u32,
    pub node_obj_type: u32,
    pub obj_subtype: u32,
    pub xid: u64,
}

/// Output node produced by `build_native_btree`.
#[derive(Debug, Clone)]
pub struct BuiltBTreeNode {
    pub oid: u64,
    pub pbn: u64,
    pub is_root: bool,
    pub block: Vec<u8>,
}

/// Build a 1-level or multi-level spec-compliant Apple APFS B-Tree from already-sorted `entries`.
///
/// `alloc_node(is_root)` must return `(node_oid, node_pbn)`:
/// - For physical B-Trees (`OMAP`, `ExtentRef`, `SnapMeta`), `node_oid == node_pbn`.
/// - For virtual B-Trees (`FS Root Tree`), `node_oid` is the virtual OID (fixed for root,
///   freshly allocated for non-root nodes) and `node_pbn` is the newly allocated physical block.
/// - For ephemeral B-Trees (`SFQ`), `node_oid` is the ephemeral OID and `node_pbn` is the `xp_data` pbn.
///
/// Returns `(root_oid, root_pbn, all_built_nodes)`.
pub fn build_native_btree<A>(
    entries: &[(Vec<u8>, Vec<u8>)],
    spec: BTreeBuildSpec,
    mut alloc_node: A,
) -> Result<(u64, u64, Vec<BuiltBTreeNode>), ApfsError>
where
    A: FnMut(bool) -> Result<(u64, u64), ApfsError>,
{
    let bs = spec.block_size;
    let max_root_body = bs - BTREE_NODE_HEADER_SIZE - BTREE_INFO_SIZE;
    let max_nonroot_body = bs - BTREE_NODE_HEADER_SIZE;

    let longest_key = if spec.fixed_kv {
        spec.key_size
    } else {
        entries.iter().map(|(k, _)| k.len() as u32).max().unwrap_or(0)
    };
    let longest_val = if spec.fixed_kv {
        spec.val_size
    } else {
        entries.iter().map(|(_, v)| v.len() as u32).max().unwrap_or(0)
    };

    // Fast path: empty tree OR everything fits in a single root+leaf node.
    if entries.is_empty()
        || fits_in_single_node(entries, spec, true, max_root_body)
    {
        let (root_oid, root_pbn) = alloc_node(true)?;
        let info = BTreeInfo {
            bt_flags: spec.bt_flags,
            bt_node_size: bs as u32,
            bt_key_size: if spec.fixed_kv { spec.key_size } else { 0 },
            bt_val_size: if spec.fixed_kv { spec.val_size } else { 0 },
            bt_longest_key: longest_key,
            bt_longest_val: longest_val,
            bt_key_count: entries.len() as u64,
            bt_node_count: 1,
        };
        let blk = pack_btree_node(
            entries,
            spec,
            true,
            true,
            0,
            root_oid,
            Some(info),
        )?;
        let built = BuiltBTreeNode {
            oid: root_oid,
            pbn: root_pbn,
            is_root: true,
            block: blk,
        };
        return Ok((root_oid, root_pbn, vec![built]));
    }

    // Multi-level path: partition entries into leaf nodes first.
    let mut built_nodes: Vec<BuiltBTreeNode> = Vec::new();
    let mut level_separators: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    let mut idx = 0usize;
    while idx < entries.len() {
        let end = pack_chunk_end(entries, idx, spec, true, max_nonroot_body)?;
        let chunk = &entries[idx..end];
        let (leaf_oid, leaf_pbn) = alloc_node(false)?;
        let blk = pack_btree_node(chunk, spec, false, true, 0, leaf_oid, None)?;
        let child_ref = if (spec.bt_flags & BTREE_PHYSICAL) != 0 {
            leaf_pbn
        } else {
            leaf_oid
        };
        level_separators.push((chunk[0].0.clone(), child_ref.to_le_bytes().to_vec()));
        built_nodes.push(BuiltBTreeNode {
            oid: leaf_oid,
            pbn: leaf_pbn,
            is_root: false,
            block: blk,
        });
        idx = end;
    }

    // Build internal index levels bottom-up until separators fit inside a single root node.
    let mut level = 1u16;
    while !fits_in_single_node(&level_separators, spec, false, max_root_body) {
        let mut next_seps: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut s_idx = 0usize;
        while s_idx < level_separators.len() {
            let end = pack_chunk_end(&level_separators, s_idx, spec, false, max_nonroot_body)?;
            let chunk = &level_separators[s_idx..end];
            let (node_oid, node_pbn) = alloc_node(false)?;
            let blk = pack_btree_node(chunk, spec, false, false, level, node_oid, None)?;
            let child_ref = if (spec.bt_flags & BTREE_PHYSICAL) != 0 {
                node_pbn
            } else {
                node_oid
            };
            next_seps.push((chunk[0].0.clone(), child_ref.to_le_bytes().to_vec()));
            built_nodes.push(BuiltBTreeNode {
                oid: node_oid,
                pbn: node_pbn,
                is_root: false,
                block: blk,
            });
            s_idx = end;
        }
        level_separators = next_seps;
        level = level.saturating_add(1);
    }

    // Emit final root node at `level`.
    let (root_oid, root_pbn) = alloc_node(true)?;
    let total_node_count = (built_nodes.len() + 1) as u64;
    let info = BTreeInfo {
        bt_flags: spec.bt_flags,
        bt_node_size: bs as u32,
        bt_key_size: if spec.fixed_kv { spec.key_size } else { 0 },
        bt_val_size: if spec.fixed_kv { spec.val_size } else { 0 },
        bt_longest_key: longest_key,
        bt_longest_val: longest_val,
        bt_key_count: entries.len() as u64,
        bt_node_count: total_node_count,
    };
    let root_blk = pack_btree_node(
        &level_separators,
        spec,
        true,
        false,
        level,
        root_oid,
        Some(info),
    )?;
    built_nodes.push(BuiltBTreeNode {
        oid: root_oid,
        pbn: root_pbn,
        is_root: true,
        block: root_blk,
    });
    Ok((root_oid, root_pbn, built_nodes))
}

/// Compute exact Apple `btn_table_space.len` matching `btree_node_init_phys` in `apfs.kext`.
///
/// For `BTNODE_FIXED_KV_SIZE` nodes, Apple pre-allocates the TOC for the maximum possible number
/// of fixed-size entries: `(((block_size - 0x38) / (key_size + val_size + 4)) & 0x3FFE) << 2`.
/// For variable-size nodes, Apple aligns TOC length to an 8-byte boundary (min 64B when room permits).
#[inline]
fn compute_toc_len(spec: BTreeBuildSpec, is_leaf: bool, nkeys: usize) -> usize {
    if spec.fixed_kv {
        let ksz = spec.key_size as usize;
        let vsz = if is_leaf { spec.val_size as usize } else { 8usize };
        let max_slots = (spec.block_size - BTREE_NODE_HEADER_SIZE) / (ksz + vsz + 4);
        (max_slots & 0x3FFE) << 2
    } else {
        let raw = nkeys * 8;
        if raw == 0 {
            64
        } else {
            ((raw + 7) & !7).max(64)
        }
    }
}

fn fits_in_single_node(
    entries: &[(Vec<u8>, Vec<u8>)],
    spec: BTreeBuildSpec,
    is_leaf: bool,
    max_body: usize,
) -> bool {
    let toc_len = compute_toc_len(spec, is_leaf, entries.len());
    let toc_entry_sz = if spec.fixed_kv { 4usize } else { 8usize };
    if entries.len() * toc_entry_sz > toc_len {
        return false;
    }
    let mut kv_bytes = 0usize;
    for (k, v) in entries {
        kv_bytes = kv_bytes.saturating_add(k.len()).saturating_add(v.len());
    }
    toc_len + kv_bytes <= max_body
}

fn pack_chunk_end(
    entries: &[(Vec<u8>, Vec<u8>)],
    start: usize,
    spec: BTreeBuildSpec,
    is_leaf: bool,
    max_body: usize,
) -> Result<usize, ApfsError> {
    let toc_entry_sz = if spec.fixed_kv { 4usize } else { 8usize };
    let mut kv_bytes = 0usize;
    let mut count = 0usize;
    while start + count < entries.len() {
        let (ref k, ref v) = entries[start + count];
        let next_count = count + 1;
        let next_toc = compute_toc_len(spec, is_leaf, next_count);
        let next_kv = kv_bytes + k.len() + v.len();
        if next_count * toc_entry_sz > next_toc || next_toc + next_kv > max_body {
            if count == 0 {
                return Err(ApfsError::InvalidImageSize);
            }
            break;
        }
        kv_bytes = next_kv;
        count = next_count;
    }
    Ok(start + count)
}

fn pack_btree_node(
    entries: &[(Vec<u8>, Vec<u8>)],
    spec: BTreeBuildSpec,
    is_root: bool,
    is_leaf: bool,
    level: u16,
    oid: u64,
    info: Option<BTreeInfo>,
) -> Result<Vec<u8>, ApfsError> {
    let bs = spec.block_size;
    let mut blk = vec![0u8; bs];
    let toc_entry_sz = if spec.fixed_kv { 4usize } else { 8usize };
    let val_base = if is_root { bs - BTREE_INFO_SIZE } else { bs };
    let max_body = val_base - BTREE_NODE_HEADER_SIZE;

    let mut toc_len = compute_toc_len(spec, is_leaf, entries.len());
    if !spec.fixed_kv {
        let kv_total: usize = entries.iter().map(|(k, v)| k.len() + v.len()).sum();
        if toc_len + kv_total > max_body {
            toc_len = (entries.len() * toc_entry_sz + 7) & !7;
        }
    }

    let key_base = BTREE_NODE_HEADER_SIZE + toc_len;
    let mut k_cursor = 0usize;
    let mut v_cursor = 0usize;

    for (idx, (k, v)) in entries.iter().enumerate() {
        let k_off = k_cursor;
        let k_end = key_base + k_off + k.len();
        v_cursor += v.len();
        let v_off = v_cursor;
        let v_start = val_base
            .checked_sub(v_off)
            .ok_or(ApfsError::InvalidImageSize)?;
        if k_end > v_start {
            return Err(ApfsError::InvalidImageSize);
        }

        blk[key_base + k_off..k_end].copy_from_slice(k);
        if !v.is_empty() {
            blk[v_start..v_start + v.len()].copy_from_slice(v);
        }

        let slot = BTREE_NODE_HEADER_SIZE + idx * toc_entry_sz;
        if spec.fixed_kv {
            wr_u16(&mut blk, slot, k_off as u16);
            wr_u16(
                &mut blk,
                slot + 2,
                if v.is_empty() { BTOFF_INVALID } else { v_off as u16 },
            );
        } else {
            wr_u16(&mut blk, slot, k_off as u16);
            wr_u16(&mut blk, slot + 2, k.len() as u16);
            wr_u16(
                &mut blk,
                slot + 4,
                if v.is_empty() { BTOFF_INVALID } else { v_off as u16 },
            );
            wr_u16(&mut blk, slot + 6, v.len() as u16);
        }

        k_cursor += k.len();
    }

    let free_off = k_cursor;
    let free_len = (val_base - v_cursor)
        .checked_sub(key_base + k_cursor)
        .ok_or(ApfsError::InvalidImageSize)?;

    let mut btn_flags = 0u16;
    if is_root {
        btn_flags |= BTNODE_ROOT;
    }
    if is_leaf {
        btn_flags |= BTNODE_LEAF;
    }
    if spec.fixed_kv {
        btn_flags |= BTNODE_FIXED_KV_SIZE;
    }

    wr_u16(&mut blk, 0x20, btn_flags);
    wr_u16(&mut blk, 0x22, level);
    wr_u32(&mut blk, 0x24, entries.len() as u32);
    wr_u16(&mut blk, 0x28, 0); // btn_table_space.off
    wr_u16(&mut blk, 0x2A, toc_len as u16); // btn_table_space.len
    wr_u16(&mut blk, 0x2C, free_off as u16); // btn_free_space.off
    wr_u16(&mut blk, 0x2E, free_len as u16); // btn_free_space.len
    wr_u16(&mut blk, 0x30, BTOFF_INVALID); // btn_key_free_list.off
    wr_u16(&mut blk, 0x32, 0); // btn_key_free_list.len
    wr_u16(&mut blk, 0x34, BTOFF_INVALID); // btn_val_free_list.off
    wr_u16(&mut blk, 0x36, 0); // btn_val_free_list.len

    if let Some(bt_info) = info {
        bt_info.write_into(&mut blk);
    }

    let o_type = if is_root {
        spec.root_obj_type
    } else {
        spec.node_obj_type
    };
    sign_obj_block(&mut blk, oid, spec.xid, o_type, spec.obj_subtype);
    Ok(blk)
}

/// Build an `omap_phys_t` header block pointing to `tree_oid` (physical block number of OMAP root).
pub fn build_omap_header_block(
    block_size: usize,
    omap_pbn: u64,
    xid: u64,
    tree_pbn: u64,
    flags: u32,
) -> Vec<u8> {
    let mut blk = vec![0u8; block_size];
    wr_u32(&mut blk, 0x20, flags); // om_flags (e.g. OMAP_MANUALLY_MANAGED for container, 0 for vol)
    wr_u32(&mut blk, 0x24, 0); // om_snap_count
    wr_u32(&mut blk, 0x28, OBJECT_TYPE_BTREE_PHYS); // om_tree_type
    wr_u32(&mut blk, 0x2C, OBJECT_TYPE_BTREE_PHYS); // om_snapshot_tree_type
    wr_u64(&mut blk, 0x30, tree_pbn); // om_tree_oid
    wr_u64(&mut blk, 0x38, 0); // om_snapshot_tree_oid
    wr_u64(&mut blk, 0x40, 0); // om_most_recent_snap
    wr_u64(&mut blk, 0x48, 0); // om_pending_revert_min
    wr_u64(&mut blk, 0x50, 0); // om_pending_revert_max
    sign_obj_block(&mut blk, omap_pbn, xid, OBJECT_TYPE_OMAP_PHYS, 0);
    blk
}
