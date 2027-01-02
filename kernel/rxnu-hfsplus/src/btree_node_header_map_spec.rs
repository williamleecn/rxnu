#![forbid(unsafe_code)]

//! Wave 37 Track 5 (Phase 253): Apple TN1150 HFS+ B-Tree `BTNodeDescriptor` (`14`B BE),
//! reverse-end offset table validator, `BTHeaderRec` (`106`B BE), Header Node UserData
//! (`128`B) parser, and Map Record (`kBTMapNode`) MSB-first node allocation bitmap auditor.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

pub use crate::consts::{
    BT_BAD_CLOSE_MASK, BT_BIG_KEYS_MASK, BT_HEADER_NODE, BT_INDEX_NODE, BT_LEAF_NODE,
    BT_MAP_NODE, BT_VARIABLE_INDEX_KEYS_MASK, HFSX_BINARY_COMPARE, HFSX_CASE_FOLDING,
};

pub const BT_NODE_DESCRIPTOR_SIZE: usize = 14;
pub const BT_HEADER_REC_SIZE: usize = 106;
pub const BT_HEADER_USER_DATA_SIZE: usize = 128;
pub const BT_HEADER_NODE_MIN_RECORDS: u16 = 3;
pub const BT_MIN_NODE_SIZE: u16 = 512;
pub const BT_MAX_NODE_SIZE: u16 = 32_768;

pub const K_BT_LEAF_NODE: i8 = BT_LEAF_NODE;
pub const K_BT_INDEX_NODE: i8 = BT_INDEX_NODE;
pub const K_BT_HEADER_NODE: i8 = BT_HEADER_NODE;
pub const K_BT_MAP_NODE: i8 = BT_MAP_NODE;

pub const K_HFS_BTREE_TYPE: u8 = 0;
pub const K_USER_BTREE_TYPE: u8 = 128;
pub const K_RESERVED_BTREE_TYPE: u8 = 255;

pub const K_HFS_CASE_FOLDING: u8 = HFSX_CASE_FOLDING;
pub const K_HFS_BINARY_COMPARE: u8 = HFSX_BINARY_COMPARE;

pub const K_BT_BAD_CLOSE_MASK: u32 = BT_BAD_CLOSE_MASK;
pub const K_BT_BIG_KEYS_MASK: u32 = BT_BIG_KEYS_MASK;
pub const K_BT_VARIABLE_INDEX_KEYS_MASK: u32 = BT_VARIABLE_INDEX_KEYS_MASK;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BTreeStructError {
    BufferTooShort,
    NodeSizeMismatch { expected: u16, actual: usize },
    InvalidNodeSize(u16),
    InvalidNodeKind(i8),
    OffsetTableOverflow,
    NonMonotonicRecordOffsets { index: usize, prev: u16, curr: u16 },
    RecordOffsetOutOfBounds { index: usize, offset: u16, min: u16, max: u16 },
    RecordIndexOutOfBounds { index: usize, num_records: u16 },
    InvalidHeaderNodeKind(i8),
    InvalidHeaderRecordCount(u16),
    InvalidHeaderRecordSize(usize),
    InvalidUserDataRecordSize(usize),
    InvalidBTreeType(u8),
    InvalidKeyCompareType(u8),
    InvalidNodeReference { field: &'static str, node: u32, total: u32 },
    FreeNodeCountMismatch { header: u32, bitmap_free: u32 },
    MapChainCycle(u32),
    MapChainMissingNode(u32),
    NodeOutOfBounds { node: u32, total: u32 },
}

#[inline]
pub const fn is_valid_node_size(node_size: u16) -> bool {
    node_size >= BT_MIN_NODE_SIZE && node_size <= BT_MAX_NODE_SIZE && node_size.is_power_of_two()
}

#[inline]
pub const fn is_valid_node_kind(kind: i8) -> bool {
    matches!(
        kind,
        K_BT_LEAF_NODE | K_BT_INDEX_NODE | K_BT_HEADER_NODE | K_BT_MAP_NODE
    )
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, BTreeStructError> {
    let b = buf.get(off..off + 2).ok_or(BTreeStructError::BufferTooShort)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, BTreeStructError> {
    let b = buf.get(off..off + 4).ok_or(BTreeStructError::BufferTooShort)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// TN1150 `BTNodeDescriptor` (`14` bytes big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTNodeDescriptorWire {
    pub f_link: u32,
    pub b_link: u32,
    pub kind: i8,
    pub height: u8,
    pub num_records: u16,
    pub reserved: u16,
}

impl BTNodeDescriptorWire {
    pub fn encode_be(&self) -> [u8; BT_NODE_DESCRIPTOR_SIZE] {
        let mut out = [0u8; BT_NODE_DESCRIPTOR_SIZE];
        out[0..4].copy_from_slice(&self.f_link.to_be_bytes());
        out[4..8].copy_from_slice(&self.b_link.to_be_bytes());
        out[8] = self.kind as u8;
        out[9] = self.height;
        out[10..12].copy_from_slice(&self.num_records.to_be_bytes());
        out[12..14].copy_from_slice(&self.reserved.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, BTreeStructError> {
        if buf.len() < BT_NODE_DESCRIPTOR_SIZE {
            return Err(BTreeStructError::BufferTooShort);
        }
        let kind = buf[8] as i8;
        if !is_valid_node_kind(kind) {
            return Err(BTreeStructError::InvalidNodeKind(kind));
        }
        Ok(Self {
            f_link: read_u32_be(buf, 0)?,
            b_link: read_u32_be(buf, 4)?,
            kind,
            height: buf[9],
            num_records: read_u16_be(buf, 10)?,
            reserved: read_u16_be(buf, 12)?,
        })
    }
}

/// Validates a B-Tree node's descriptor and reverse-end offset table.
/// Returns the parsed descriptor and `num_records + 1` offsets (final entry is free-space start).
pub fn validate_node_offsets(
    node: &[u8],
    node_size: u16,
) -> Result<(BTNodeDescriptorWire, Vec<u16>), BTreeStructError> {
    if !is_valid_node_size(node_size) {
        return Err(BTreeStructError::InvalidNodeSize(node_size));
    }
    let ns = node_size as usize;
    if node.len() < ns {
        return Err(BTreeStructError::NodeSizeMismatch {
            expected: node_size,
            actual: node.len(),
        });
    }
    let desc = BTNodeDescriptorWire::decode_be(&node[..BT_NODE_DESCRIPTOR_SIZE])?;
    let slot_count = (desc.num_records as usize)
        .checked_add(1)
        .ok_or(BTreeStructError::OffsetTableOverflow)?;
    let table_bytes = slot_count
        .checked_mul(2)
        .ok_or(BTreeStructError::OffsetTableOverflow)?;
    if BT_NODE_DESCRIPTOR_SIZE + table_bytes > ns {
        return Err(BTreeStructError::OffsetTableOverflow);
    }

    let max_data_end = (ns - table_bytes) as u16;
    let min_data_start = BT_NODE_DESCRIPTOR_SIZE as u16;
    let mut offsets = Vec::with_capacity(slot_count);
    for i in 0..slot_count {
        let pos = ns - 2 * (i + 1);
        let off = read_u16_be(node, pos)?;
        if off < min_data_start || off > max_data_end {
            return Err(BTreeStructError::RecordOffsetOutOfBounds {
                index: i,
                offset: off,
                min: min_data_start,
                max: max_data_end,
            });
        }
        if i == 0 && off != min_data_start {
            return Err(BTreeStructError::RecordOffsetOutOfBounds {
                index: 0,
                offset: off,
                min: min_data_start,
                max: min_data_start,
            });
        }
        if i > 0 {
            let prev = offsets[i - 1];
            let bad = if i < desc.num_records as usize {
                off <= prev
            } else {
                off < prev
            };
            if bad {
                return Err(BTreeStructError::NonMonotonicRecordOffsets {
                    index: i,
                    prev,
                    curr: off,
                });
            }
        }
        offsets.push(off);
    }
    Ok((desc, offsets))
}

/// Extracts record `rec_idx` slice using offsets returned by `validate_node_offsets`.
pub fn extract_record_slice<'a>(
    node: &'a [u8],
    offsets: &[u16],
    rec_idx: usize,
) -> Result<&'a [u8], BTreeStructError> {
    if offsets.is_empty() || rec_idx + 1 >= offsets.len() {
        return Err(BTreeStructError::RecordIndexOutOfBounds {
            index: rec_idx,
            num_records: offsets.len().saturating_sub(1) as u16,
        });
    }
    let start = offsets[rec_idx] as usize;
    let end = offsets[rec_idx + 1] as usize;
    node.get(start..end).ok_or(BTreeStructError::BufferTooShort)
}

/// TN1150 `BTHeaderRec` (`106` bytes big-endian, record 0 of Header Node 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTHeaderRecWire {
    pub tree_depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub first_leaf_node: u32,
    pub last_leaf_node: u32,
    pub node_size: u16,
    pub max_key_length: u16,
    pub total_nodes: u32,
    pub free_nodes: u32,
    pub reserved1: u16,
    pub clump_size: u32,
    pub btree_type: u8,
    pub key_compare_type: u8,
    pub attributes: u32,
    pub reserved3: [u32; 16],
}

impl BTHeaderRecWire {
    pub fn encode_be(&self) -> [u8; BT_HEADER_REC_SIZE] {
        let mut out = [0u8; BT_HEADER_REC_SIZE];
        out[0..2].copy_from_slice(&self.tree_depth.to_be_bytes());
        out[2..6].copy_from_slice(&self.root_node.to_be_bytes());
        out[6..10].copy_from_slice(&self.leaf_records.to_be_bytes());
        out[10..14].copy_from_slice(&self.first_leaf_node.to_be_bytes());
        out[14..18].copy_from_slice(&self.last_leaf_node.to_be_bytes());
        out[18..20].copy_from_slice(&self.node_size.to_be_bytes());
        out[20..22].copy_from_slice(&self.max_key_length.to_be_bytes());
        out[22..26].copy_from_slice(&self.total_nodes.to_be_bytes());
        out[26..30].copy_from_slice(&self.free_nodes.to_be_bytes());
        out[30..32].copy_from_slice(&self.reserved1.to_be_bytes());
        out[32..36].copy_from_slice(&self.clump_size.to_be_bytes());
        out[36] = self.btree_type;
        out[37] = self.key_compare_type;
        out[38..42].copy_from_slice(&self.attributes.to_be_bytes());
        for (i, &word) in self.reserved3.iter().enumerate() {
            let off = 42 + i * 4;
            out[off..off + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, BTreeStructError> {
        if buf.len() < BT_HEADER_REC_SIZE {
            return Err(BTreeStructError::InvalidHeaderRecordSize(buf.len()));
        }
        let mut reserved3 = [0u32; 16];
        for (i, slot) in reserved3.iter_mut().enumerate() {
            *slot = read_u32_be(buf, 42 + i * 4)?;
        }
        let rec = Self {
            tree_depth: read_u16_be(buf, 0)?,
            root_node: read_u32_be(buf, 2)?,
            leaf_records: read_u32_be(buf, 6)?,
            first_leaf_node: read_u32_be(buf, 10)?,
            last_leaf_node: read_u32_be(buf, 14)?,
            node_size: read_u16_be(buf, 18)?,
            max_key_length: read_u16_be(buf, 20)?,
            total_nodes: read_u32_be(buf, 22)?,
            free_nodes: read_u32_be(buf, 26)?,
            reserved1: read_u16_be(buf, 30)?,
            clump_size: read_u32_be(buf, 32)?,
            btree_type: buf[36],
            key_compare_type: buf[37],
            attributes: read_u32_be(buf, 38)?,
            reserved3,
        };
        rec.validate()?;
        Ok(rec)
    }

    pub fn validate(&self) -> Result<(), BTreeStructError> {
        if !is_valid_node_size(self.node_size) {
            return Err(BTreeStructError::InvalidNodeSize(self.node_size));
        }
        if !matches!(
            self.btree_type,
            K_HFS_BTREE_TYPE | K_USER_BTREE_TYPE | K_RESERVED_BTREE_TYPE
        ) {
            return Err(BTreeStructError::InvalidBTreeType(self.btree_type));
        }
        if !matches!(
            self.key_compare_type,
            0 | K_HFS_CASE_FOLDING | K_HFS_BINARY_COMPARE
        ) {
            return Err(BTreeStructError::InvalidKeyCompareType(self.key_compare_type));
        }
        if self.total_nodes > 0 {
            for (field, node) in [
                ("root_node", self.root_node),
                ("first_leaf_node", self.first_leaf_node),
                ("last_leaf_node", self.last_leaf_node),
            ] {
                if node != 0 && node >= self.total_nodes {
                    return Err(BTreeStructError::InvalidNodeReference {
                        field,
                        node,
                        total: self.total_nodes,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Parsed TN1150 Header Node (node 0): descriptor + record 0 (`BTHeaderRec`) + record 1 (`128`B
/// UserData) + record 2 (Map Record bitmap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeaderNode {
    pub descriptor: BTNodeDescriptorWire,
    pub header: BTHeaderRecWire,
    pub user_data: [u8; BT_HEADER_USER_DATA_SIZE],
    pub map_record: Vec<u8>,
}

pub fn parse_header_node(node0: &[u8], node_size: u16) -> Result<ParsedHeaderNode, BTreeStructError> {
    let (desc, offsets) = validate_node_offsets(node0, node_size)?;
    if desc.kind != K_BT_HEADER_NODE {
        return Err(BTreeStructError::InvalidHeaderNodeKind(desc.kind));
    }
    if desc.num_records < BT_HEADER_NODE_MIN_RECORDS {
        return Err(BTreeStructError::InvalidHeaderRecordCount(desc.num_records));
    }
    let rec0 = extract_record_slice(node0, &offsets, 0)?;
    let header = BTHeaderRecWire::decode_be(rec0)?;
    let rec1 = extract_record_slice(node0, &offsets, 1)?;
    if rec1.len() != BT_HEADER_USER_DATA_SIZE {
        return Err(BTreeStructError::InvalidUserDataRecordSize(rec1.len()));
    }
    let mut user_data = [0u8; BT_HEADER_USER_DATA_SIZE];
    user_data.copy_from_slice(rec1);
    let rec2 = extract_record_slice(node0, &offsets, 2)?;
    Ok(ParsedHeaderNode {
        descriptor: desc,
        header,
        user_data,
        map_record: rec2.to_vec(),
    })
}

/// MSB-first lookup for node allocation bit inside a TN1150 Map Record.
pub fn is_node_allocated(map_bytes: &[u8], bit_index: u32) -> Option<bool> {
    let byte_idx = (bit_index / 8) as usize;
    let shift = 7 - (bit_index % 8);
    let byte = *map_bytes.get(byte_idx)?;
    Some(((byte >> shift) & 1) != 0)
}

/// MSB-first mutation for node allocation bit inside a TN1150 Map Record.
pub fn set_node_allocated(
    map_bytes: &mut [u8],
    bit_index: u32,
    allocated: bool,
) -> Result<(), BTreeStructError> {
    let byte_idx = (bit_index / 8) as usize;
    let shift = 7 - (bit_index % 8);
    let byte = map_bytes
        .get_mut(byte_idx)
        .ok_or(BTreeStructError::BufferTooShort)?;
    if allocated {
        *byte |= 1u8 << shift;
    } else {
        *byte &= !(1u8 << shift);
    }
    Ok(())
}

/// Summary produced by auditing a Header Node's Map Record and `kBTMapNode` `fLink` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapBitmapAudit {
    pub total_nodes: u32,
    pub allocated_nodes: u32,
    pub free_nodes: u32,
    pub map_nodes_visited: u32,
    pub chain_node_ids: Vec<u32>,
}

/// Walks Header Node 0's map record and continuation `kBTMapNode` chain via `fLink`,
/// checking cycle freedom and reconciling `free_nodes` against `header.free_nodes`.
pub fn audit_map_chain(
    header: &BTHeaderRecWire,
    header_node0: &[u8],
    nodes: &BTreeMap<u32, Vec<u8>>,
) -> Result<MapBitmapAudit, BTreeStructError> {
    header.validate()?;
    let parsed0 = parse_header_node(header_node0, header.node_size)?;
    let mut combined_bitmap = parsed0.map_record;
    let mut chain_node_ids = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(0u32);

    let mut next_node = parsed0.descriptor.f_link;
    let mut map_nodes_visited = 0u32;
    while next_node != 0 {
        if next_node >= header.total_nodes {
            return Err(BTreeStructError::NodeOutOfBounds {
                node: next_node,
                total: header.total_nodes,
            });
        }
        if !visited.insert(next_node) {
            return Err(BTreeStructError::MapChainCycle(next_node));
        }
        let map_buf = nodes
            .get(&next_node)
            .ok_or(BTreeStructError::MapChainMissingNode(next_node))?;
        let (desc, offsets) = validate_node_offsets(map_buf, header.node_size)?;
        if desc.kind != K_BT_MAP_NODE {
            return Err(BTreeStructError::InvalidNodeKind(desc.kind));
        }
        let map_slice = extract_record_slice(map_buf, &offsets, 0)?;
        combined_bitmap.extend_from_slice(map_slice);
        chain_node_ids.push(next_node);
        map_nodes_visited += 1;
        next_node = desc.f_link;
    }

    let mut allocated_nodes = 0u32;
    let mut free_nodes = 0u32;
    for node_id in 0..header.total_nodes {
        match is_node_allocated(&combined_bitmap, node_id) {
            Some(true) => allocated_nodes += 1,
            Some(false) => free_nodes += 1,
            None => return Err(BTreeStructError::BufferTooShort),
        }
    }
    if free_nodes != header.free_nodes {
        return Err(BTreeStructError::FreeNodeCountMismatch {
            header: header.free_nodes,
            bitmap_free: free_nodes,
        });
    }

    Ok(MapBitmapAudit {
        total_nodes: header.total_nodes,
        allocated_nodes,
        free_nodes,
        map_nodes_visited,
        chain_node_ids,
    })
}
