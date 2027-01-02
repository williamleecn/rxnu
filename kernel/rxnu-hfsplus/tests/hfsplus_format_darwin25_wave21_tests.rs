//! Wave 21 Track 1 (Phase 119): Darwin 25 `bsd/hfs/hfs_format.h` / TN1150 HFS+/HFSX
//! Format Constants & `HfsPlusVolume` Header Introspection Integration Tests.

use std::sync::Arc;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_storage::RamBlockDevice;

fn push_be_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_be_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode_cat_key(parent: u32, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let key_len = (6 + u16s.len() * 2) as u16;
    let mut out = Vec::with_capacity(2 + key_len as usize);
    push_be_u16(&mut out, key_len);
    push_be_u32(&mut out, parent);
    push_be_u16(&mut out, u16s.len() as u16);
    for u in u16s {
        push_be_u16(&mut out, u);
    }
    if (out.len() & 1) != 0 {
        out.push(0);
    }
    out
}

fn encode_folder_val(cnid: u32, valence: u32, mode: u16) -> Vec<u8> {
    let mut v = vec![0u8; 88];
    v[0..2].copy_from_slice(&HFS_PLUS_FOLDER_RECORD.to_be_bytes());
    v[4..8].copy_from_slice(&valence.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v
}

fn pack_btree_node(
    kind: i8,
    height: u8,
    flink: u32,
    blink: u32,
    records: &[Vec<u8>],
    node_sz: usize,
) -> Vec<u8> {
    let mut node = vec![0u8; node_sz];
    node[0..4].copy_from_slice(&flink.to_be_bytes());
    node[4..8].copy_from_slice(&blink.to_be_bytes());
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());

    let mut cursor = 14usize;
    for (i, r) in records.iter().enumerate() {
        let off_slot = node_sz - 2 * (i + 1);
        node[off_slot..off_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node[cursor..cursor + r.len()].copy_from_slice(r);
        cursor += r.len();
    }
    let free_slot = node_sz - 2 * (records.len() + 1);
    node[free_slot..free_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    node
}

fn make_bt_header_node(
    root_node: u32,
    depth: u16,
    first_leaf: u32,
    last_leaf: u32,
    leaf_recs: u32,
    total_nodes: u32,
    key_compare_type: u8,
    node_sz: usize,
) -> Vec<u8> {
    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&depth.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&last_leaf.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&516u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    hdr_rec[37] = key_compare_type;
    hdr_rec[38..42].copy_from_slice(&(BT_BIG_KEYS_MASK | BT_VARIABLE_INDEX_KEYS_MASK).to_be_bytes());
    pack_btree_node(BT_HEADER_NODE, 0, 0, 0, &[hdr_rec], node_sz)
}

fn build_minimal_volume(
    signature: u16,
    version: u16,
    attributes: u32,
    key_compare_type: u8,
) -> Arc<HfsPlusVolume> {
    let blk_sz = 4096usize;
    let total_blocks = 16u32;
    let mut disk = vec![0u8; (total_blocks as usize) * blk_sz];

    let mut root_rec = encode_cat_key(HFS_ROOT_PARENT_ID, "Wave21Vol");
    root_rec.extend_from_slice(&encode_folder_val(HFS_ROOT_FOLDER_ID, 0, S_IFDIR | 0o755));

    let cat_n0 = make_bt_header_node(1, 1, 1, 1, 1, 2, key_compare_type, blk_sz);
    let cat_n1 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &[root_rec], blk_sz);
    disk[blk_sz..2 * blk_sz].copy_from_slice(&cat_n0);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&cat_n1);

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&signature.to_be_bytes());
    vh[2..4].copy_from_slice(&version.to_be_bytes());
    vh[4..8].copy_from_slice(&attributes.to_be_bytes());
    vh[32..36].copy_from_slice(&0u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&12u32.to_be_bytes());
    // catalogFile fork at vh[272..352]: logicalSize = 2 * 4096, extent0 = (1, 2)
    vh[272..280].copy_from_slice(&((2 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());

    let ram = RamBlockDevice::from_bytes(disk);
    HfsPlusVolume::mount_partition(ram).expect("mount synthetic volume")
}

#[test]
fn test_signatures_versions_and_mount_versions() {
    assert_eq!(HFS_SIG_WORD, 0x4244);
    assert_eq!(HFS_PLUS_SIG_WORD, 0x482B);
    assert_eq!(HFSX_SIG_WORD, 0x4858);
    assert_eq!(HFS_PLUS_SIGNATURE, HFS_PLUS_SIG_WORD);
    assert_eq!(HFSX_SIGNATURE, HFSX_SIG_WORD);
    assert_eq!(HFS_PLUS_VERSION, 4);
    assert_eq!(HFSX_VERSION, 5);
    assert_eq!(HFS_PLUS_MOUNT_VERSION, 0x482B_4C78);
    assert_eq!(kHFSPlusMountVersion, 0x3130_2E30);
    assert_eq!(HFSJ_MOUNT_VERSION, 0x4846_534A);

    // Re-exported at crate root.
    assert_eq!(rxnu_hfsplus::HFS_PLUS_SIG_WORD, 0x482B);
    assert_eq!(rxnu_hfsplus::HFSX_SIG_WORD, 0x4858);
}

#[test]
fn test_reserved_cnids_1_through_16() {
    assert_eq!(HFS_ROOT_PARENT_ID, 1);
    assert_eq!(HFS_ROOT_FOLDER_ID, 2);
    assert_eq!(HFS_EXTENTS_FILE_ID, 3);
    assert_eq!(HFS_CATALOG_FILE_ID, 4);
    assert_eq!(HFS_BAD_BLOCK_FILE_ID, 5);
    assert_eq!(HFS_ALLOCATION_FILE_ID, 6);
    assert_eq!(HFS_STARTUP_FILE_ID, 7);
    assert_eq!(HFS_ATTRIBUTES_FILE_ID, 8);
    assert_eq!(HFS_REPAIR_CATALOG_FILE_ID, 14);
    assert_eq!(HFS_BOGUS_EXTENT_FILE_ID, 15);
    assert_eq!(HFS_FIRST_USER_CATALOG_NODE_ID, 16);

    assert_eq!(CNID_ROOT_PARENT, HFS_ROOT_PARENT_ID);
    assert_eq!(CNID_ROOT_FOLDER, HFS_ROOT_FOLDER_ID);
    assert_eq!(CNID_EXTENTS_FILE, HFS_EXTENTS_FILE_ID);
    assert_eq!(CNID_CATALOG_FILE, HFS_CATALOG_FILE_ID);
    assert_eq!(CNID_BAD_BLOCKS_FILE, HFS_BAD_BLOCK_FILE_ID);
    assert_eq!(CNID_ALLOCATION_FILE, HFS_ALLOCATION_FILE_ID);
    assert_eq!(CNID_STARTUP_FILE, HFS_STARTUP_FILE_ID);
    assert_eq!(CNID_ATTRIBUTES_FILE, HFS_ATTRIBUTES_FILE_ID);
}

#[test]
fn test_volume_attribute_bits_and_masks() {
    assert_eq!(HFS_VOL_HARDWARE_LOCK_BIT, 7);
    assert_eq!(HFS_VOL_UNMOUNTED_BIT, 8);
    assert_eq!(HFS_VOL_SPARED_BLOCKS_BIT, 9);
    assert_eq!(HFS_VOL_NO_CACHE_REQUIRED_BIT, 10);
    assert_eq!(HFS_BOOT_VOLUME_INCONSISTENT_BIT, 11);
    assert_eq!(HFS_CATALOG_NODE_IDS_REUSED_BIT, 12);
    assert_eq!(HFS_VOL_JOURNALED_BIT, 13);
    assert_eq!(HFS_VOL_INCONSISTENT_BIT, 14);
    assert_eq!(HFS_VOL_SOFTWARE_LOCK_BIT, 15);
    assert_eq!(HFS_VOL_UNUSED_NODE_FIX_BIT, 31);

    assert_eq!(HFS_VOL_HARDWARE_LOCK_MASK, 1u32 << 7);
    assert_eq!(HFS_VOL_UNMOUNTED_MASK, 1u32 << 8);
    assert_eq!(HFS_VOL_SPARED_BLOCKS_MASK, 1u32 << 9);
    assert_eq!(HFS_VOL_NO_CACHE_REQUIRED_MASK, 1u32 << 10);
    assert_eq!(HFS_BOOT_VOLUME_INCONSISTENT_MASK, 1u32 << 11);
    assert_eq!(HFS_CATALOG_NODE_IDS_REUSED_MASK, 1u32 << 12);
    assert_eq!(HFS_VOL_JOURNALED_MASK, 1u32 << 13);
    assert_eq!(HFS_VOL_INCONSISTENT_MASK, 1u32 << 14);
    assert_eq!(HFS_VOL_SOFTWARE_LOCK_MASK, 1u32 << 15);
    assert_eq!(HFS_VOL_UNUSED_NODE_FIX_MASK, 1u32 << 31);
}

#[test]
fn test_catalog_records_flags_btree_attrs_and_fork_types() {
    assert_eq!(HFS_PLUS_FOLDER_RECORD, 0x0001);
    assert_eq!(HFS_PLUS_FILE_RECORD, 0x0002);
    assert_eq!(HFS_PLUS_FOLDER_THREAD_RECORD, 0x0003);
    assert_eq!(HFS_PLUS_FILE_THREAD_RECORD, 0x0004);

    assert_eq!(HFS_FILE_LOCKED_BIT, 0);
    assert_eq!(HFS_THREAD_EXISTS_BIT, 1);
    assert_eq!(HFS_HAS_ATTRIBUTES_BIT, 2);
    assert_eq!(HFS_HAS_SECURITY_BIT, 3);
    assert_eq!(HFS_FOLDER_HAS_FOLDER_COUNT_BIT, 4);
    assert_eq!(HFS_HAS_LINK_CHAIN_BIT, 5);
    assert_eq!(HFS_HAS_CHILD_LINK_BIT, 6);
    assert_eq!(HFS_HAS_DATE_ADDED_BIT, 7);
    assert_eq!(HFS_FAST_DEV_PINNED_BIT, 8);
    assert_eq!(HFS_DO_NOT_FAST_DEV_PIN_BIT, 9);
    assert_eq!(HFS_FAST_DEV_CANDIDATE_BIT, 10);
    assert_eq!(HFS_AUTO_CANDIDATE_BIT, 11);

    assert_eq!(HFS_FILE_LOCKED_MASK, 0x0001);
    assert_eq!(HFS_THREAD_EXISTS_MASK, 0x0002);
    assert_eq!(HFS_HAS_ATTRIBUTES_MASK, 0x0004);
    assert_eq!(HFS_HAS_SECURITY_MASK, 0x0008);
    assert_eq!(HFS_FOLDER_HAS_FOLDER_COUNT_MASK, 0x0010);
    assert_eq!(HFS_HAS_LINK_CHAIN_MASK, 0x0020);
    assert_eq!(HFS_HAS_CHILD_LINK_MASK, 0x0040);
    assert_eq!(HFS_HAS_DATE_ADDED_MASK, 0x0080);
    assert_eq!(HFS_FAST_DEV_PINNED_MASK, 0x0100);
    assert_eq!(HFS_DO_NOT_FAST_DEV_PIN_MASK, 0x0200);
    assert_eq!(HFS_FAST_DEV_CANDIDATE_MASK, 0x0400);
    assert_eq!(HFS_AUTO_CANDIDATE_MASK, 0x0800);

    assert_eq!(BT_LEAF_NODE, -1);
    assert_eq!(BT_INDEX_NODE, 0);
    assert_eq!(BT_HEADER_NODE, 1);
    assert_eq!(BT_MAP_NODE, 2);
    assert_eq!(BT_BAD_CLOSE_MASK, 0x0000_0001);
    assert_eq!(BT_BIG_KEYS_MASK, 0x0000_0002);
    assert_eq!(BT_VARIABLE_INDEX_KEYS_MASK, 0x0000_0004);

    assert_eq!(HFSX_CASE_FOLDING, 0xCF);
    assert_eq!(HFSX_BINARY_COMPARE, 0xBC);
    assert_eq!(KEY_COMPARE_CASE_FOLDING, HFSX_CASE_FOLDING);
    assert_eq!(KEY_COMPARE_BINARY, HFSX_BINARY_COMPARE);

    assert_eq!(HFS_PLUS_ATTR_INLINE_DATA, 0x10);
    assert_eq!(HFS_PLUS_ATTR_FORK_DATA, 0x20);
    assert_eq!(HFS_PLUS_ATTR_EXTENTS, 0x30);

    assert_eq!(HFS_EXTENT_DATA_FORK, 0x00);
    assert_eq!(HFS_EXTENT_RESOURCE_FORK, 0xFF);
}

#[test]
fn test_hfsplus_volume_introspection_standard_clean() {
    let attrs = HFS_VOL_UNMOUNTED_MASK | HFS_VOL_SOFTWARE_LOCK_MASK;
    let vol = build_minimal_volume(HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION, attrs, HFSX_CASE_FOLDING);
    assert!(!vol.is_hfsx());
    assert!(!vol.is_journaled());
    assert!(vol.is_cleanly_unmounted());
    assert!(vol.is_software_locked());
    assert!(!vol.is_hardware_locked());
    assert_eq!(vol.volume_attributes(), attrs);
    assert_eq!(vol.volume_signature(), HFS_PLUS_SIG_WORD);
}

#[test]
fn test_hfsx_journaled_hardware_locked_introspection() {
    let attrs = HFS_VOL_JOURNALED_MASK | HFS_VOL_HARDWARE_LOCK_MASK | HFS_VOL_UNUSED_NODE_FIX_MASK;
    let vol = build_minimal_volume(HFSX_SIG_WORD, HFSX_VERSION, attrs, HFSX_BINARY_COMPARE);
    assert!(vol.is_hfsx());
    assert!(vol.is_journaled());
    assert!(!vol.is_cleanly_unmounted());
    assert!(!vol.is_software_locked());
    assert!(vol.is_hardware_locked());
    assert_eq!(vol.volume_attributes(), attrs);
    assert_eq!(vol.volume_signature(), HFSX_SIG_WORD);
}
