#![forbid(unsafe_code)]

use super::*;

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
