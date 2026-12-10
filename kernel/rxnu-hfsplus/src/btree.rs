//! Big-Endian TN1150 Fork Extents, B-Tree Header/Node Descriptors, Zero-Copy O(log N) Catalog Search,
//! Sequential Leaf Directory Enumeration, and Extents Overflow B-Tree Resolution (`Stages M33 & M36`).

use crate::consts::*;
use crate::unicode::{cmp_catalog_key, decode_hfs_utf16be_to_posix};
use crate::{HfsError, HfsResult};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// 8-byte `HFSPlusExtentDescriptor` (`startBlock: u32, blockCount: u32`, Big-Endian).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsExtent {
    pub start_block: u32,
    pub block_count: u32,
}

/// 80-byte `HFSPlusForkData` (`logicalSize: u64, clumpSize: u32, totalBlocks: u32, extents: [HfsExtent; 8]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsForkData {
    pub logical_size: u64,
    pub clump_size: u32,
    pub total_blocks: u32,
    pub extents: [HfsExtent; 8],
}

impl HfsForkData {
    pub fn parse_be(raw: &[u8]) -> HfsResult<Self> {
        if raw.len() < 80 {
            return Err(HfsError::CorruptBTree);
        }
        let logical_size = u64::from_be_bytes(raw[0..8].try_into().unwrap());
        let clump_size = u32::from_be_bytes(raw[8..12].try_into().unwrap());
        let total_blocks = u32::from_be_bytes(raw[12..16].try_into().unwrap());
        let mut extents = [HfsExtent::default(); 8];
        for (i, ext) in extents.iter_mut().enumerate() {
            let off = 16 + i * 8;
            ext.start_block = u32::from_be_bytes(raw[off..off + 4].try_into().unwrap());
            ext.block_count = u32::from_be_bytes(raw[off + 4..off + 8].try_into().unwrap());
        }
        Ok(Self {
            logical_size,
            clump_size,
            total_blocks,
            extents,
        })
    }

    #[inline]
    pub fn inline_blocks(&self) -> u32 {
        self.extents.iter().map(|e| e.block_count).sum()
    }
}

/// 14-byte `BTNodeDescriptor` at byte `0` of every B-Tree node.
#[derive(Debug, Clone, Copy)]
pub struct BtNodeDescriptor {
    pub flink: u32,
    pub blink: u32,
    pub kind: i8,
    pub height: u8,
    pub num_records: u16,
}

impl BtNodeDescriptor {
    pub fn parse_be(node: &[u8]) -> HfsResult<Self> {
        if node.len() < 14 {
            return Err(HfsError::CorruptBTree);
        }
        Ok(Self {
            flink: u32::from_be_bytes(node[0..4].try_into().unwrap()),
            blink: u32::from_be_bytes(node[4..8].try_into().unwrap()),
            kind: node[8] as i8,
            height: node[9],
            num_records: u16::from_be_bytes([node[10], node[11]]),
        })
    }
}

/// 42-byte `BTHeaderRec` inside Record 0 of B-Tree Node 0 (`BT_HEADER_NODE`).
#[derive(Debug, Clone, Copy)]
pub struct BtHeader {
    pub tree_depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub first_leaf_node: u32,
    pub last_leaf_node: u32,
    pub node_size: usize,
    pub max_key_len: u16,
    pub total_nodes: u32,
    pub key_compare_type: u8,
    pub attributes: u32,
}

impl BtHeader {
    pub fn parse_from_node0(node0: &[u8]) -> HfsResult<Self> {
        let desc = BtNodeDescriptor::parse_be(node0)?;
        if desc.kind != BT_HEADER_NODE || desc.num_records < 1 || node0.len() < 64 {
            return Err(HfsError::CorruptBTree);
        }
        let r = &node0[14..14 + 42];
        let node_size = u16::from_be_bytes([r[18], r[19]]) as usize;
        if node_size < 512 || (node_size & (node_size - 1)) != 0 || node_size > 65536 {
            return Err(HfsError::CorruptBTree);
        }
        Ok(Self {
            tree_depth: u16::from_be_bytes([r[0], r[1]]),
            root_node: u32::from_be_bytes(r[2..6].try_into().unwrap()),
            leaf_records: u32::from_be_bytes(r[6..10].try_into().unwrap()),
            first_leaf_node: u32::from_be_bytes(r[10..14].try_into().unwrap()),
            last_leaf_node: u32::from_be_bytes(r[14..18].try_into().unwrap()),
            node_size,
            max_key_len: u16::from_be_bytes([r[20], r[21]]),
            total_nodes: u32::from_be_bytes(r[22..26].try_into().unwrap()),
            key_compare_type: r[37],
            attributes: u32::from_be_bytes(r[38..42].try_into().unwrap()),
        })
    }

    #[inline]
    pub const fn uses_big_keys(&self) -> bool {
        (self.attributes & BT_BIG_KEYS_MASK) != 0
    }

    #[inline]
    pub const fn is_case_sensitive(&self) -> bool {
        self.key_compare_type == KEY_COMPARE_BINARY
    }
}

/// Decoded Catalog Folder or File metadata returned by O(log N) B-Tree lookup.
#[derive(Debug, Clone)]
pub enum HfsCatalogRecord {
    Folder {
        cnid: u32,
        valence: u32,
        uid: u32,
        gid: u32,
        mode: u16,
        mtime_hfs: u32,
    },
    File {
        cnid: u32,
        uid: u32,
        gid: u32,
        mode: u16,
        inode_or_special: u32,
        finder_type: u32,
        finder_creator: u32,
        bsd_user_flags: u32,
        mtime_hfs: u32,
        data_fork: HfsForkData,
        resource_fork: HfsForkData,
    },
    Thread {
        is_folder: bool,
        parent_cnid: u32,
        name: String,
    },
}

impl HfsCatalogRecord {
    pub fn parse_be(val: &[u8]) -> HfsResult<Self> {
        if val.len() < 2 {
            return Err(HfsError::CorruptBTree);
        }
        let rec_type = i16::from_be_bytes([val[0], val[1]]);
        match rec_type {
            RECORD_FOLDER => {
                if val.len() < 48 {
                    return Err(HfsError::CorruptBTree);
                }
                let valence = u32::from_be_bytes(val[4..8].try_into().unwrap());
                let cnid = u32::from_be_bytes(val[8..12].try_into().unwrap());
                let mtime_hfs = u32::from_be_bytes(val[16..20].try_into().unwrap());
                let uid = u32::from_be_bytes(val[32..36].try_into().unwrap());
                let gid = u32::from_be_bytes(val[36..40].try_into().unwrap());
                let raw_mode = u16::from_be_bytes([val[42], val[43]]);
                let mode = if raw_mode == 0 {
                    S_IFDIR | 0o755
                } else if (raw_mode & S_IFMT) == 0 {
                    S_IFDIR | (raw_mode & 0o7777)
                } else {
                    raw_mode
                };
                Ok(Self::Folder {
                    cnid,
                    valence,
                    uid,
                    gid,
                    mode,
                    mtime_hfs,
                })
            }
            RECORD_FILE => {
                if val.len() < 168 {
                    return Err(HfsError::CorruptBTree);
                }
                let cnid = u32::from_be_bytes(val[8..12].try_into().unwrap());
                let mtime_hfs = u32::from_be_bytes(val[16..20].try_into().unwrap());
                let uid = u32::from_be_bytes(val[32..36].try_into().unwrap());
                let gid = u32::from_be_bytes(val[36..40].try_into().unwrap());
                let bsd_user_flags = val[41] as u32;
                let raw_mode = u16::from_be_bytes([val[42], val[43]]);
                let inode_or_special = u32::from_be_bytes(val[44..48].try_into().unwrap());
                let finder_type = u32::from_be_bytes(val[48..52].try_into().unwrap());
                let finder_creator = u32::from_be_bytes(val[52..56].try_into().unwrap());
                let data_fork = HfsForkData::parse_be(&val[88..168])?;
                let resource_fork = if val.len() >= 248 {
                    HfsForkData::parse_be(&val[168..248])?
                } else {
                    HfsForkData::default()
                };
                let mode = if raw_mode == 0 {
                    S_IFREG | 0o644
                } else if (raw_mode & S_IFMT) == 0 {
                    S_IFREG | (raw_mode & 0o7777)
                } else {
                    raw_mode
                };
                Ok(Self::File {
                    cnid,
                    uid,
                    gid,
                    mode,
                    inode_or_special,
                    finder_type,
                    finder_creator,
                    bsd_user_flags,
                    mtime_hfs,
                    data_fork,
                    resource_fork,
                })
            }
            RECORD_FOLDER_THREAD | RECORD_FILE_THREAD => {
                if val.len() < 10 {
                    return Err(HfsError::CorruptBTree);
                }
                let parent_cnid = u32::from_be_bytes(val[4..8].try_into().unwrap());
                let nchars = u16::from_be_bytes([val[8], val[9]]) as usize;
                let end = 10 + nchars * 2;
                if end > val.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let (_, name) = decode_hfs_utf16be_to_posix(&val[10..end]);
                Ok(Self::Thread {
                    is_folder: rec_type == RECORD_FOLDER_THREAD,
                    parent_cnid,
                    name,
                })
            }
            _ => Err(HfsError::CorruptBTree),
        }
    }
}

/// Returns `(record_slice)` for record `rec_idx` inside `node` (`BTNodeDescriptor` footer table).
pub fn get_node_record_slice(node: &[u8], rec_idx: usize) -> HfsResult<&[u8]> {
    let nlen = node.len();
    let off_pos = nlen
        .checked_sub(2 * (rec_idx + 1))
        .ok_or(HfsError::CorruptBTree)?;
    let next_pos = nlen
        .checked_sub(2 * rec_idx)
        .ok_or(HfsError::CorruptBTree)?;
    if off_pos < 14 || next_pos < 2 {
        return Err(HfsError::CorruptBTree);
    }
    let rec_off = u16::from_be_bytes([node[off_pos], node[off_pos + 1]]) as usize;
    let next_off = u16::from_be_bytes([node[off_pos - 2], node[off_pos - 1]]) as usize;
    if rec_off < 14 || next_off < rec_off || next_off > off_pos - 2 {
        return Err(HfsError::CorruptBTree);
    }
    Ok(&node[rec_off..next_off])
}

/// Fast zero-allocation peek returning `(parent_cnid, utf16be_name_bytes, value_slice)` without allocating UTF-16/UTF-8 strings.
#[inline]
pub fn peek_catalog_raw_slices(rec: &[u8], big_keys: bool) -> HfsResult<(u32, &[u8], &[u8])> {
    let (key_len_field_sz, key_len) = if big_keys {
        if rec.len() < 2 {
            return Err(HfsError::CorruptBTree);
        }
        (2usize, u16::from_be_bytes([rec[0], rec[1]]) as usize)
    } else {
        if rec.is_empty() {
            return Err(HfsError::CorruptBTree);
        }
        (1usize, rec[0] as usize)
    };
    let key_end = key_len_field_sz + key_len;
    if key_len < 6 || key_end > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    let key_body = &rec[key_len_field_sz..key_end];
    let parent_id = u32::from_be_bytes(key_body[0..4].try_into().unwrap());
    let name_chars = u16::from_be_bytes([key_body[4], key_body[5]]) as usize;
    let str_end = 6 + name_chars * 2;
    if str_end > key_body.len() {
        return Err(HfsError::CorruptBTree);
    }
    let mut val_off = key_end;
    if (val_off & 1) != 0 {
        val_off += 1;
    }
    if val_off > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok((parent_id, &key_body[6..str_end], &rec[val_off..]))
}

/// Parses a Catalog B-Tree record into `(parent_cnid, utf16_units, posix_name, value_slice)`.
pub fn split_catalog_kv(rec: &[u8], big_keys: bool) -> HfsResult<(u32, Vec<u16>, String, &[u8])> {
    let (parent_id, name_bytes, val) = peek_catalog_raw_slices(rec, big_keys)?;
    let (units, posix_name) = decode_hfs_utf16be_to_posix(name_bytes);
    Ok((parent_id, units, posix_name, val))
}

/// Parses an Extents Overflow B-Tree record into `((fork_type, file_id, start_block), value_slice)`.
pub fn split_extent_kv(rec: &[u8], big_keys: bool) -> HfsResult<((u8, u32, u32), &[u8])> {
    let (k_sz, key_len) = if big_keys {
        if rec.len() < 2 {
            return Err(HfsError::CorruptBTree);
        }
        (2usize, u16::from_be_bytes([rec[0], rec[1]]) as usize)
    } else {
        if rec.is_empty() {
            return Err(HfsError::CorruptBTree);
        }
        (1usize, rec[0] as usize)
    };
    let key_end = k_sz + key_len;
    if key_len < 10 || key_end > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    let kb = &rec[k_sz..key_end];
    let fork_type = kb[0];
    let file_id = u32::from_be_bytes(kb[2..6].try_into().unwrap());
    let start_block = u32::from_be_bytes(kb[6..10].try_into().unwrap());
    let mut val_off = key_end;
    if (val_off & 1) != 0 {
        val_off += 1;
    }
    if val_off > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok(((fork_type, file_id, start_block), &rec[val_off..]))
}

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
            break;
        } else {
            return Err(HfsError::CorruptBTree);
        }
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
