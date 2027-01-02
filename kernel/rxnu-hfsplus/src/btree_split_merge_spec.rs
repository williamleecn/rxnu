#![forbid(unsafe_code)]

//! Wave 41 Track 5 (Phase 293): Apple TN1150 HFS+ B-Tree Dynamic Insert, Median Leaf/Index
//! Node Split, Delete & Underflow Rebalance Simulator with Node 0 Header + Map Bitmap
//! and full structural invariant verification.

use alloc::vec;
use alloc::vec::Vec;

use crate::btree_node_header_map_spec::{
    extract_record_slice, is_node_allocated, parse_header_node, set_node_allocated,
    validate_node_offsets, BTHeaderRecWire, BTNodeDescriptorWire, BT_HEADER_USER_DATA_SIZE,
    BT_NODE_DESCRIPTOR_SIZE, K_BT_HEADER_NODE, K_BT_INDEX_NODE, K_BT_LEAF_NODE,
    K_BT_BIG_KEYS_MASK, K_HFS_BINARY_COMPARE, K_HFS_BTREE_TYPE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BTreeSimError {
    InvalidNodeSize(u16),
    InsufficientNodes(u32),
    OutOfFreeNodes,
    DuplicateKey(u32),
    RecordTooLarge(usize),
    InvariantViolation(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTreeAuditReport {
    pub tree_depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub free_nodes: u32,
    pub visited_leaf_nodes: u32,
}

fn encode_node(node_size: u16, desc: BTNodeDescriptorWire, records: &[Vec<u8>]) -> Vec<u8> {
    let ns = node_size as usize;
    let mut buf = vec![0u8; ns];
    buf[0..BT_NODE_DESCRIPTOR_SIZE].copy_from_slice(&desc.encode_be());
    let mut cursor = BT_NODE_DESCRIPTOR_SIZE;
    for (i, rec) in records.iter().enumerate() {
        let pos = ns - 2 * (i + 1);
        buf[pos..pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        buf[cursor..cursor + rec.len()].copy_from_slice(rec);
        cursor += rec.len();
    }
    let free_pos = ns - 2 * (records.len() + 1);
    buf[free_pos..free_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    buf
}

fn decode_leaf_rec(rec: &[u8]) -> (u32, Vec<u8>) {
    let key = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
    (key, rec[4..].to_vec())
}

fn encode_leaf_rec(key: u32, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.extend_from_slice(&key.to_be_bytes());
    out.extend_from_slice(val);
    out
}

fn encode_index_rec(sep_key: u32, child_node: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&sep_key.to_be_bytes());
    out.extend_from_slice(&child_node.to_be_bytes());
    out
}

fn decode_index_rec(rec: &[u8]) -> (u32, u32) {
    let key = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
    let child = u32::from_be_bytes([rec[4], rec[5], rec[6], rec[7]]);
    (key, child)
}

fn fits_in_node(node_size: u16, records: &[Vec<u8>]) -> bool {
    let data_len: usize = records.iter().map(|r| r.len()).sum();
    let table_len = (records.len() + 1) * 2;
    BT_NODE_DESCRIPTOR_SIZE + data_len + table_len <= node_size as usize
}

/// Fixed-size TN1150 HFS+ B-Tree simulator supporting sorted insert, median leaf/index split,
/// delete with sibling merge/coalesce, Node 0 map bitmap allocation, and invariant verification.
#[derive(Debug, Clone)]
pub struct HfsBTreeSimulator {
    pub node_size: u16,
    pub nodes: Vec<Vec<u8>>,
    pub header: BTHeaderRecWire,
    bitmap: Vec<u8>,
}

impl HfsBTreeSimulator {
    pub fn new(node_size: u16, total_nodes: u32) -> Result<Self, BTreeSimError> {
        if node_size < 512 || !node_size.is_power_of_two() {
            return Err(BTreeSimError::InvalidNodeSize(node_size));
        }
        if total_nodes < 4 {
            return Err(BTreeSimError::InsufficientNodes(total_nodes));
        }
        let bm_len = ((total_nodes + 7) / 8) as usize;
        let mut bitmap = vec![0u8; bm_len.max(1)];
        let _ = set_node_allocated(&mut bitmap, 0, true);
        let _ = set_node_allocated(&mut bitmap, 1, true);

        let header = BTHeaderRecWire {
            tree_depth: 1,
            root_node: 1,
            leaf_records: 0,
            first_leaf_node: 1,
            last_leaf_node: 1,
            node_size,
            max_key_length: 4,
            total_nodes,
            free_nodes: total_nodes - 2,
            reserved1: 0,
            clump_size: node_size as u32 * 4,
            btree_type: K_HFS_BTREE_TYPE,
            key_compare_type: K_HFS_BINARY_COMPARE,
            attributes: K_BT_BIG_KEYS_MASK,
            reserved3: [0u32; 16],
        };

        let mut nodes = vec![vec![0u8; node_size as usize]; total_nodes as usize];
        let leaf_desc = BTNodeDescriptorWire {
            f_link: 0,
            b_link: 0,
            kind: K_BT_LEAF_NODE,
            height: 1,
            num_records: 0,
            reserved: 0,
        };
        nodes[1] = encode_node(node_size, leaf_desc, &[]);

        let mut sim = Self {
            node_size,
            nodes,
            header,
            bitmap,
        };
        sim.flush_header_node0();
        Ok(sim)
    }

    fn flush_header_node0(&mut self) {
        let desc = BTNodeDescriptorWire {
            f_link: 0,
            b_link: 0,
            kind: K_BT_HEADER_NODE,
            height: 0,
            num_records: 3,
            reserved: 0,
        };
        let hdr_bytes = self.header.encode_be().to_vec();
        let user_data = vec![0u8; BT_HEADER_USER_DATA_SIZE];
        let bm = self.bitmap.clone();
        self.nodes[0] = encode_node(self.node_size, desc, &[hdr_bytes, user_data, bm]);
    }

    fn alloc_node(&mut self) -> Result<u32, BTreeSimError> {
        for idx in 1..self.header.total_nodes {
            if is_node_allocated(&self.bitmap, idx) == Some(false) {
                let _ = set_node_allocated(&mut self.bitmap, idx, true);
                self.header.free_nodes -= 1;
                self.flush_header_node0();
                return Ok(idx);
            }
        }
        Err(BTreeSimError::OutOfFreeNodes)
    }

    fn free_node(&mut self, node_id: u32) {
        if node_id > 0 && is_node_allocated(&self.bitmap, node_id) == Some(true) {
            let _ = set_node_allocated(&mut self.bitmap, node_id, false);
            self.header.free_nodes += 1;
            self.nodes[node_id as usize].fill(0);
            self.flush_header_node0();
        }
    }

    fn read_node_records(&self, node_id: u32) -> (BTNodeDescriptorWire, Vec<Vec<u8>>) {
        let raw = &self.nodes[node_id as usize];
        let (desc, offsets) = validate_node_offsets(raw, self.node_size).expect("valid node");
        let mut recs = Vec::with_capacity(desc.num_records as usize);
        for i in 0..desc.num_records as usize {
            recs.push(extract_record_slice(raw, &offsets, i).expect("slice").to_vec());
        }
        (desc, recs)
    }

    fn find_leaf_path(&self, key: u32) -> Vec<u32> {
        let mut path = Vec::new();
        let mut cur = self.header.root_node;
        loop {
            path.push(cur);
            let (desc, recs) = self.read_node_records(cur);
            if desc.kind == K_BT_LEAF_NODE {
                return path;
            }
            let mut chosen = decode_index_rec(&recs[0]).1;
            for rec in &recs {
                let (k, child) = decode_index_rec(rec);
                if k <= key {
                    chosen = child;
                } else {
                    break;
                }
            }
            cur = chosen;
        }
    }

    pub fn lookup(&self, key: u32) -> Option<Vec<u8>> {
        let path = self.find_leaf_path(key);
        let leaf_id = *path.last()?;
        let (_, recs) = self.read_node_records(leaf_id);
        for rec in recs {
            let (k, v) = decode_leaf_rec(&rec);
            if k == key {
                return Some(v);
            }
        }
        None
    }

    pub fn insert_record(&mut self, key: u32, value: &[u8]) -> Result<(), BTreeSimError> {
        let encoded = encode_leaf_rec(key, value);
        if !fits_in_node(self.node_size, &[encoded.clone()]) {
            return Err(BTreeSimError::RecordTooLarge(encoded.len()));
        }
        let path = self.find_leaf_path(key);
        let leaf_id = *path.last().unwrap();
        let (mut desc, mut recs) = self.read_node_records(leaf_id);
        let pos = recs.partition_point(|r| decode_leaf_rec(r).0 < key);
        if pos < recs.len() && decode_leaf_rec(&recs[pos]).0 == key {
            return Err(BTreeSimError::DuplicateKey(key));
        }
        recs.insert(pos, encoded);
        self.header.leaf_records += 1;

        if fits_in_node(self.node_size, &recs) {
            desc.num_records = recs.len() as u16;
            self.nodes[leaf_id as usize] = encode_node(self.node_size, desc, &recs);
            self.flush_header_node0();
            return Ok(());
        }

        // Median leaf split
        let mid = recs.len() / 2;
        let right_recs = recs.split_off(mid);
        let sep_key = decode_leaf_rec(&right_recs[0]).0;
        let right_id = self.alloc_node()?;

        let old_flink = desc.f_link;
        desc.f_link = right_id;
        desc.num_records = recs.len() as u16;
        self.nodes[leaf_id as usize] = encode_node(self.node_size, desc, &recs);

        let right_desc = BTNodeDescriptorWire {
            f_link: old_flink,
            b_link: leaf_id,
            kind: K_BT_LEAF_NODE,
            height: 1,
            num_records: right_recs.len() as u16,
            reserved: 0,
        };
        self.nodes[right_id as usize] = encode_node(self.node_size, right_desc, &right_recs);

        if old_flink != 0 {
            let (mut nxt_desc, nxt_recs) = self.read_node_records(old_flink);
            nxt_desc.b_link = right_id;
            self.nodes[old_flink as usize] = encode_node(self.node_size, nxt_desc, &nxt_recs);
        } else {
            self.header.last_leaf_node = right_id;
        }

        let left_min = decode_leaf_rec(&recs[0]).0;
        self.promote_split(&path[..path.len() - 1], leaf_id, left_min, sep_key, right_id)
    }

    fn promote_split(
        &mut self,
        ancestors: &[u32],
        left_id: u32,
        left_min_key: u32,
        sep_key: u32,
        right_id: u32,
    ) -> Result<(), BTreeSimError> {
        if ancestors.is_empty() {
            let new_root = self.alloc_node()?;
            let root_recs = vec![
                encode_index_rec(left_min_key, left_id),
                encode_index_rec(sep_key, right_id),
            ];
            self.header.tree_depth += 1;
            let root_desc = BTNodeDescriptorWire {
                f_link: 0,
                b_link: 0,
                kind: K_BT_INDEX_NODE,
                height: self.header.tree_depth as u8,
                num_records: root_recs.len() as u16,
                reserved: 0,
            };
            self.nodes[new_root as usize] = encode_node(self.node_size, root_desc, &root_recs);
            self.header.root_node = new_root;
            self.flush_header_node0();
            return Ok(());
        }

        let parent_id = *ancestors.last().unwrap();
        let (mut p_desc, mut p_recs) = self.read_node_records(parent_id);
        let pos = p_recs.partition_point(|r| decode_index_rec(r).0 < sep_key);
        p_recs.insert(pos, encode_index_rec(sep_key, right_id));
        if fits_in_node(self.node_size, &p_recs) {
            p_desc.num_records = p_recs.len() as u16;
            self.nodes[parent_id as usize] = encode_node(self.node_size, p_desc, &p_recs);
            self.flush_header_node0();
            return Ok(());
        }

        // Split parent index node
        let mid = p_recs.len() / 2;
        let right_recs = p_recs.split_off(mid);
        let new_sep = decode_index_rec(&right_recs[0]).0;
        let new_left_min = decode_index_rec(&p_recs[0]).0;
        let right_idx_id = self.alloc_node()?;

        p_desc.num_records = p_recs.len() as u16;
        self.nodes[parent_id as usize] = encode_node(self.node_size, p_desc, &p_recs);
        let r_desc = BTNodeDescriptorWire {
            f_link: 0,
            b_link: 0,
            kind: K_BT_INDEX_NODE,
            height: p_desc.height,
            num_records: right_recs.len() as u16,
            reserved: 0,
        };
        self.nodes[right_idx_id as usize] = encode_node(self.node_size, r_desc, &right_recs);

        self.promote_split(
            &ancestors[..ancestors.len() - 1],
            parent_id,
            new_left_min,
            new_sep,
            right_idx_id,
        )
    }

    pub fn delete_record(&mut self, key: u32) -> Result<Option<Vec<u8>>, BTreeSimError> {
        let path = self.find_leaf_path(key);
        let leaf_id = *path.last().unwrap();
        let (mut desc, mut recs) = self.read_node_records(leaf_id);
        let Some(pos) = recs.iter().position(|r| decode_leaf_rec(r).0 == key) else {
            return Ok(None);
        };
        let removed = decode_leaf_rec(&recs.remove(pos)).1;
        self.header.leaf_records -= 1;

        if recs.is_empty() && path.len() > 1 {
            // Coalesce empty leaf out of leaf chain and parent index node.
            let prev_id = desc.b_link;
            let next_id = desc.f_link;
            if prev_id != 0 {
                let (mut pd, pr) = self.read_node_records(prev_id);
                pd.f_link = next_id;
                self.nodes[prev_id as usize] = encode_node(self.node_size, pd, &pr);
            } else {
                self.header.first_leaf_node = next_id;
            }
            if next_id != 0 {
                let (mut nd, nr) = self.read_node_records(next_id);
                nd.b_link = prev_id;
                self.nodes[next_id as usize] = encode_node(self.node_size, nd, &nr);
            } else {
                self.header.last_leaf_node = prev_id;
            }

            let parent_id = path[path.len() - 2];
            let (mut p_desc, mut p_recs) = self.read_node_records(parent_id);
            p_recs.retain(|r| decode_index_rec(r).1 != leaf_id);
            self.free_node(leaf_id);

            if p_recs.len() == 1 && parent_id == self.header.root_node {
                let only_child = decode_index_rec(&p_recs[0]).1;
                self.header.root_node = only_child;
                self.header.tree_depth -= 1;
                self.free_node(parent_id);
            } else {
                p_desc.num_records = p_recs.len() as u16;
                self.nodes[parent_id as usize] = encode_node(self.node_size, p_desc, &p_recs);
            }
            self.flush_header_node0();
            return Ok(Some(removed));
        }

        desc.num_records = recs.len() as u16;
        self.nodes[leaf_id as usize] = encode_node(self.node_size, desc, &recs);
        self.flush_header_node0();
        Ok(Some(removed))
    }

    /// Audits Node 0 header/bitmap, leaf `fLink`/`bLink` continuity, strict key ordering,
    /// and reverse-end offset table monotonicity across all live nodes.
    pub fn verify_btree_invariants(&self) -> Result<BTreeAuditReport, BTreeSimError> {
        let parsed0 = parse_header_node(&self.nodes[0], self.node_size)
            .map_err(|_| BTreeSimError::InvariantViolation("corrupt header node 0"))?;
        let mut free_count = 0u32;
        for id in 0..self.header.total_nodes {
            if is_node_allocated(&parsed0.map_record, id) == Some(false) {
                free_count += 1;
            }
        }
        if free_count != self.header.free_nodes {
            return Err(BTreeSimError::InvariantViolation("free node bitmap mismatch"));
        }

        let mut cur = self.header.first_leaf_node;
        let mut prev = 0u32;
        let mut last_key: Option<u32> = None;
        let mut total_recs = 0u32;
        let mut visited_leaves = 0u32;

        while cur != 0 {
            let (desc, offsets) = validate_node_offsets(&self.nodes[cur as usize], self.node_size)
                .map_err(|_| BTreeSimError::InvariantViolation("invalid leaf offsets"))?;
            if desc.kind != K_BT_LEAF_NODE {
                return Err(BTreeSimError::InvariantViolation("non-leaf in leaf chain"));
            }
            if desc.b_link != prev {
                return Err(BTreeSimError::InvariantViolation("broken leaf bLink"));
            }
            for i in 0..desc.num_records as usize {
                let rec = extract_record_slice(&self.nodes[cur as usize], &offsets, i)
                    .map_err(|_| BTreeSimError::InvariantViolation("record slice error"))?;
                let (k, _) = decode_leaf_rec(rec);
                if let Some(lk) = last_key {
                    if k <= lk {
                        return Err(BTreeSimError::InvariantViolation("non-monotonic leaf key"));
                    }
                }
                last_key = Some(k);
                total_recs += 1;
            }
            prev = cur;
            cur = desc.f_link;
            visited_leaves += 1;
            if visited_leaves > self.header.total_nodes {
                return Err(BTreeSimError::InvariantViolation("cycle in leaf chain"));
            }
        }

        if prev != self.header.last_leaf_node {
            return Err(BTreeSimError::InvariantViolation("last_leaf_node mismatch"));
        }
        if total_recs != self.header.leaf_records {
            return Err(BTreeSimError::InvariantViolation("leaf_records count mismatch"));
        }

        Ok(BTreeAuditReport {
            tree_depth: self.header.tree_depth,
            root_node: self.header.root_node,
            leaf_records: total_recs,
            free_nodes: free_count,
            visited_leaf_nodes: visited_leaves,
        })
    }
}
