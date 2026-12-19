#![forbid(unsafe_code)]

use super::*;

pub(super) fn replace_extent_window(extents: &mut Vec<PhysExtent>, off: u64, blks: u64, new_phys: u64) {
    let end = off + blks * BLOCK_BYTES;
    let mut out = Vec::with_capacity(extents.len() + 2);
    for ext in extents.iter() {
        if ext.logical_end() <= off || ext.logical_offset >= end {
            out.push(*ext);
            continue;
        }
        if ext.logical_offset < off { out.push(PhysExtent { block_count: (off - ext.logical_offset) / BLOCK_BYTES, ..*ext }); }
        if ext.logical_end() > end {
            let used = (end - ext.logical_offset) / BLOCK_BYTES;
            out.push(PhysExtent { phys_block: ext.phys_block + used, block_count: ext.block_count - used, logical_offset: end, flags: ext.flags });
        }
    }
    out.push(PhysExtent { phys_block: new_phys, block_count: blks, logical_offset: off, flags: 0 });
    out.sort_by_key(|e| e.logical_offset);
    *extents = out;
}

pub(super) fn normalize_path(path: &str) -> Result<String, DarwinErrno> {
    if path.is_empty() || path.as_bytes().contains(&0) { return Err(EINVAL); }
    let mut out = String::from("/");
    for (i, comp) in path.split('/').filter(|c| !c.is_empty() && *c != ".").enumerate() {
        if comp.len() > APFS_SNAPSHOT_MAX_NAME_LEN { return Err(ENAMETOOLONG); }
        if i > 0 { out.push('/'); }
        out.push_str(comp);
    }
    Ok(out)
}
