#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use rxnu_hfsplus::btree_node_header_map_spec::*;

fn build_node(node_size: u16, desc: BTNodeDescriptorWire, records: &[&[u8]]) -> Vec<u8> {
    let mut buf = vec![0u8; node_size as usize];
    buf[0..BT_NODE_DESCRIPTOR_SIZE].copy_from_slice(&desc.encode_be());
    let mut cursor = BT_NODE_DESCRIPTOR_SIZE;
    let mut offsets = Vec::with_capacity(records.len() + 1);
    for rec in records {
        offsets.push(cursor as u16);
        buf[cursor..cursor + rec.len()].copy_from_slice(rec);
        cursor += rec.len();
    }
    offsets.push(cursor as u16);
    for (i, off) in offsets.iter().enumerate() {
        let pos = node_size as usize - 2 * (i + 1);
        buf[pos..pos + 2].copy_from_slice(&off.to_be_bytes());
    }
    buf
}

fn sample_header(total_nodes: u32, free_nodes: u32) -> BTHeaderRecWire {
    BTHeaderRecWire {
        tree_depth: 1,
        root_node: 1,
        leaf_records: 4,
        first_leaf_node: 1,
        last_leaf_node: 1,
        node_size: 512,
        max_key_length: 255,
        total_nodes,
        free_nodes,
        reserved1: 0,
        clump_size: 4096,
        btree_type: K_HFS_BTREE_TYPE,
        key_compare_type: K_HFS_CASE_FOLDING,
        attributes: K_BT_BIG_KEYS_MASK | K_BT_VARIABLE_INDEX_KEYS_MASK,
        reserved3: [0u32; 16],
    }
}

#[test]
fn test_node_descriptor_roundtrip_and_invalid_kind() {
    let desc = BTNodeDescriptorWire {
        f_link: 5,
        b_link: 2,
        kind: K_BT_LEAF_NODE,
        height: 1,
        num_records: 3,
        reserved: 0,
    };
    let enc = desc.encode_be();
    assert_eq!(BTNodeDescriptorWire::decode_be(&enc), Ok(desc));

    let mut bad = enc;
    bad[8] = 99;
    assert_eq!(
        BTNodeDescriptorWire::decode_be(&bad),
        Err(BTreeStructError::InvalidNodeKind(99))
    );
}

#[test]
fn test_validate_node_offsets_monotonic_and_errors() {
    let desc = BTNodeDescriptorWire {
        f_link: 0,
        b_link: 0,
        kind: K_BT_LEAF_NODE,
        height: 1,
        num_records: 2,
        reserved: 0,
    };
    let mut node = build_node(512, desc, &[b"hello", b"world!"]);
    let (parsed, offsets) = validate_node_offsets(&node, 512).expect("valid offsets");
    assert_eq!(parsed, desc);
    assert_eq!(extract_record_slice(&node, &offsets, 0), Ok(&b"hello"[..]));
    assert_eq!(extract_record_slice(&node, &offsets, 1), Ok(&b"world!"[..]));

    // Corrupt slot 1 to be <= slot 0 (non-monotonic)
    let pos1 = 512 - 4;
    node[pos1..pos1 + 2].copy_from_slice(&14u16.to_be_bytes());
    assert!(matches!(
        validate_node_offsets(&node, 512),
        Err(BTreeStructError::NonMonotonicRecordOffsets { index: 1, .. })
    ));
}

#[test]
fn test_header_rec_roundtrip_and_validation_checks() {
    let hdr = sample_header(16, 12);
    let enc = hdr.encode_be();
    assert_eq!(enc.len(), BT_HEADER_REC_SIZE);
    assert_eq!(BTHeaderRecWire::decode_be(&enc), Ok(hdr));

    let mut bad_ns = hdr;
    bad_ns.node_size = 768; // not power of 2
    assert_eq!(
        bad_ns.validate(),
        Err(BTreeStructError::InvalidNodeSize(768))
    );

    let mut bad_root = hdr;
    bad_root.root_node = 99;
    assert_eq!(
        bad_root.validate(),
        Err(BTreeStructError::InvalidNodeReference {
            field: "root_node",
            node: 99,
            total: 16,
        })
    );
}

#[test]
fn test_parse_header_node_and_map_chain_audit() {
    // 12 total nodes: 0 (header), 1 (root/leaf), 2 (map continuation) allocated => 9 free
    let hdr = sample_header(12, 9);
    let hdr_bytes = hdr.encode_be();
    let user_data = [0x5Au8; BT_HEADER_USER_DATA_SIZE];

    // Put first 8 bits in header node map record, remaining 4 bits in continuation map node 2.
    let mut map0 = [0u8; 1];
    set_node_allocated(&mut map0, 0, true).expect("bit 0");
    set_node_allocated(&mut map0, 1, true).expect("bit 1");
    set_node_allocated(&mut map0, 2, true).expect("bit 2");

    let node0_desc = BTNodeDescriptorWire {
        f_link: 2,
        b_link: 0,
        kind: K_BT_HEADER_NODE,
        height: 0,
        num_records: 3,
        reserved: 0,
    };
    let node0 = build_node(512, node0_desc, &[&hdr_bytes, &user_data, &map0]);

    let parsed = parse_header_node(&node0, 512).expect("parse header node");
    assert_eq!(parsed.header, hdr);
    assert_eq!(parsed.user_data, user_data);
    assert_eq!(is_node_allocated(&parsed.map_record, 0), Some(true));
    assert_eq!(is_node_allocated(&parsed.map_record, 3), Some(false));

    let map2_desc = BTNodeDescriptorWire {
        f_link: 0,
        b_link: 0,
        kind: K_BT_MAP_NODE,
        height: 0,
        num_records: 1,
        reserved: 0,
    };
    let node2 = build_node(512, map2_desc, &[&[0x00u8]]);
    let mut nodes = BTreeMap::new();
    nodes.insert(2u32, node2);

    let audit = audit_map_chain(&hdr, &node0, &nodes).expect("audit ok");
    assert_eq!(audit.total_nodes, 12);
    assert_eq!(audit.allocated_nodes, 3);
    assert_eq!(audit.free_nodes, 9);
    assert_eq!(audit.map_nodes_visited, 1);
    assert_eq!(audit.chain_node_ids, vec![2]);
}

#[test]
fn test_map_chain_detects_cycle_and_free_count_mismatch() {
    let hdr = sample_header(8, 5); // claims 5 free, bitmap has 6 free (bits 0,1 allocated)
    let hdr_bytes = hdr.encode_be();
    let user_data = [0u8; BT_HEADER_USER_DATA_SIZE];
    let map0 = [0b1100_0000u8];
    let node0 = build_node(
        512,
        BTNodeDescriptorWire {
            f_link: 0,
            b_link: 0,
            kind: K_BT_HEADER_NODE,
            height: 0,
            num_records: 3,
            reserved: 0,
        },
        &[&hdr_bytes, &user_data, &map0],
    );
    assert_eq!(
        audit_map_chain(&hdr, &node0, &BTreeMap::new()),
        Err(BTreeStructError::FreeNodeCountMismatch {
            header: 5,
            bitmap_free: 6,
        })
    );

    // Cycle: node 0 -> node 2 -> node 2
    let hdr_cyc = sample_header(8, 6);
    let node0_cyc = build_node(
        512,
        BTNodeDescriptorWire {
            f_link: 2,
            b_link: 0,
            kind: K_BT_HEADER_NODE,
            height: 0,
            num_records: 3,
            reserved: 0,
        },
        &[&hdr_cyc.encode_be(), &user_data, &map0],
    );
    let node2_cyc = build_node(
        512,
        BTNodeDescriptorWire {
            f_link: 2,
            b_link: 0,
            kind: K_BT_MAP_NODE,
            height: 0,
            num_records: 1,
            reserved: 0,
        },
        &[&[0u8]],
    );
    let mut nodes = BTreeMap::new();
    nodes.insert(2u32, node2_cyc);
    assert_eq!(
        audit_map_chain(&hdr_cyc, &node0_cyc, &nodes),
        Err(BTreeStructError::MapChainCycle(2))
    );
}
