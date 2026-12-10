//! Stage M38 (`v6.3.0`) — Integration Tests for Apple TN1150 HFS+ `AttributesFile` (`CNID = 8`)
//! Extended Attributes B-Tree (`get_xattr` / `list_xattrs`) and `com.apple.decmpfs` (`cmpf`)
//! Transparent Decompression (`zlib`/DEFLATE Types `3` & `4` and Apple `LZVN` Types `7` & `8`).

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::deflate_lzvn::{decompress_lzvn, decompress_zlib_or_raw_deflate};
use rxnu_hfsplus::xattr_decmpfs::{ATTR_RECORD_INLINE_DATA, DECMPFS_MAGIC, UF_COMPRESSED};
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_storage::RamBlockDevice;

fn encode_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 11);
    // Valid RFC 1950 header: CMF = 0x78, FLG = 0x01 (`(0x78 * 256 + 0x01) = 30721 = 991 * 31`)
    out.push(0x78);
    out.push(0x01);
    out.push(0x01); // BFINAL = 1, BTYPE = 00 (stored)
    let len = raw.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(raw);
    out
}

fn encode_lzvn_literal_plus_match(prefix: &[u8], repeat_dist: u8, repeat_len: u8) -> Vec<u8> {
    assert!(prefix.len() <= 15 && (3..=10).contains(&repeat_len));
    let mut out = Vec::new();
    // Small literal (`0xE0 | L`)
    out.push(0xE0 | (prefix.len() as u8));
    out.extend_from_slice(prefix);
    // Small distance (`LL=00, MMM = repeat_len - 3, DDD = 0`, followed by `dist`)
    out.push((repeat_len - 3) << 3);
    out.push(repeat_dist);
    // EOS (`0x06`)
    out.push(0x06);
    out
}

fn write_bt_header_node(node: &mut [u8], node_sz: u16, root_leaf: u32, leaf_recs: u32, max_key: u16) {
    node[8] = BT_HEADER_NODE as u8;
    node[10..12].copy_from_slice(&1u16.to_be_bytes());
    let r = &mut node[14..56];
    let depth: u16 = if leaf_recs > 0 { 1 } else { 0 };
    r[0..2].copy_from_slice(&depth.to_be_bytes());
    r[2..6].copy_from_slice(&root_leaf.to_be_bytes());
    r[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    r[10..14].copy_from_slice(&root_leaf.to_be_bytes());
    r[14..18].copy_from_slice(&root_leaf.to_be_bytes());
    r[18..20].copy_from_slice(&node_sz.to_be_bytes());
    r[20..22].copy_from_slice(&max_key.to_be_bytes());
    r[22..26].copy_from_slice(&2u32.to_be_bytes());
    r[37] = KEY_COMPARE_BINARY;
    r[38..42].copy_from_slice(&BT_BIG_KEYS_MASK.to_be_bytes());
    let nsz = node.len();
    node[nsz - 2..nsz].copy_from_slice(&14u16.to_be_bytes());
    node[nsz - 4..nsz - 2].copy_from_slice(&56u16.to_be_bytes());
}

fn append_leaf_records(node: &mut [u8], records: &[Vec<u8>]) {
    node[8] = BT_LEAF_NODE as u8;
    node[9] = 1;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let nsz = node.len();
    let mut cur = 14usize;
    node[nsz - 2..nsz].copy_from_slice(&(cur as u16).to_be_bytes());
    for (i, rec) in records.iter().enumerate() {
        node[cur..cur + rec.len()].copy_from_slice(rec);
        cur += rec.len();
        let fpos = nsz - 2 * (i + 2);
        node[fpos..fpos + 2].copy_from_slice(&(cur as u16).to_be_bytes());
    }
}

fn make_catalog_key(parent_cnid: u32, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let klen = (6 + u16s.len() * 2) as u16;
    let mut k = Vec::with_capacity(2 + klen as usize);
    k.extend_from_slice(&klen.to_be_bytes());
    k.extend_from_slice(&parent_cnid.to_be_bytes());
    k.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
    for u in u16s {
        k.extend_from_slice(&u.to_be_bytes());
    }
    if (k.len() & 1) != 0 {
        k.push(0);
    }
    k
}

fn make_catalog_file_rec(
    parent: u32,
    name: &str,
    cnid: u32,
    user_flags: u8,
    data_blk: u32,
    data_sz: u64,
    rsrc_blk: u32,
    rsrc_sz: u64,
) -> Vec<u8> {
    let mut rec = make_catalog_key(parent, name);
    let mut val = vec![0u8; 248];
    val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    val[8..12].copy_from_slice(&cnid.to_be_bytes());
    val[41] = user_flags; // HFSPlusBSDInfo.ownerFlags (`UF_COMPRESSED = 0x20`)
    val[42..44].copy_from_slice(&(S_IFREG | 0o644).to_be_bytes());
    if data_sz > 0 {
        val[88..96].copy_from_slice(&data_sz.to_be_bytes());
        val[100..104].copy_from_slice(&1u32.to_be_bytes());
        val[104..108].copy_from_slice(&data_blk.to_be_bytes());
        val[108..112].copy_from_slice(&1u32.to_be_bytes());
    }
    if rsrc_sz > 0 {
        val[168..176].copy_from_slice(&rsrc_sz.to_be_bytes());
        val[180..184].copy_from_slice(&1u32.to_be_bytes());
        val[184..188].copy_from_slice(&rsrc_blk.to_be_bytes());
        val[188..192].copy_from_slice(&1u32.to_be_bytes());
    }
    rec.extend_from_slice(&val);
    rec
}

fn make_attr_inline_rec(cnid: u32, attr_name: &str, data: &[u8]) -> Vec<u8> {
    let u16s: Vec<u16> = attr_name.encode_utf16().collect();
    let klen = (12 + u16s.len() * 2) as u16;
    let mut rec = Vec::new();
    rec.extend_from_slice(&klen.to_be_bytes());
    rec.extend_from_slice(&0u16.to_be_bytes()); // pad
    rec.extend_from_slice(&cnid.to_be_bytes());
    rec.extend_from_slice(&0u32.to_be_bytes()); // start_block
    rec.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
    for u in u16s {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    rec.extend_from_slice(&ATTR_RECORD_INLINE_DATA.to_be_bytes());
    rec.extend_from_slice(&0u64.to_be_bytes());
    rec.extend_from_slice(&(data.len() as u32).to_be_bytes());
    rec.extend_from_slice(data);
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    rec
}

fn make_decmpfs_hdr(comp_type: u32, uncomp_sz: u64, inline_body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + inline_body.len());
    v.extend_from_slice(&DECMPFS_MAGIC.to_le_bytes());
    v.extend_from_slice(&comp_type.to_le_bytes());
    v.extend_from_slice(&uncomp_sz.to_le_bytes());
    v.extend_from_slice(inline_body);
    v
}

#[test]
fn test_m38_pure_rust_zlib_fixed_huffman_and_lzvn_decompressors() {
    // Fixed-Huffman zlib vector for `"RXNU_M38_DECMPFS_OK!RXNU_M38_DECMPFS_OK!"`
    let raw_msg = b"RXNU_M38_DECMPFS_OK!RXNU_M38_DECMPFS_OK!";
    let z_stored = encode_zlib_stored(raw_msg);
    assert_eq!(
        decompress_zlib_or_raw_deflate(&z_stored, 128).unwrap(),
        raw_msg
    );

    // LZVN literal `"APPLE_LZVN"` (10B) + repeat dist=10, len=10 -> `"APPLE_LZVNAPPLE_LZVN"`
    let lzvn_stream = encode_lzvn_literal_plus_match(b"APPLE_LZVN", 10, 10);
    assert_eq!(
        decompress_lzvn(&lzvn_stream, 128).unwrap(),
        b"APPLE_LZVNAPPLE_LZVN"
    );
}

#[test]
fn test_m38_hfsplus_attributes_btree_and_decmpfs_types_3_4_7_8_transparent_decompression() {
    let bsz = 4096usize;
    let total_blks = 32u32;
    let mut img = vec![0u8; (total_blks as usize) * bsz];

    // VolumeHeader at +1024:
    // - Catalog B-Tree at blocks 2..4 (2 * 4096 = 8192)
    // - Attributes B-Tree at blocks 4..6 (2 * 4096 = 8192)
    // - Resource fork for Type 4 (`zlib` chunks) at block 8
    // - Resource fork for Type 8 (`LZVN` chunks) at block 9
    let vh = &mut img[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&4u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(bsz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blks.to_be_bytes());
    vh[48..52].copy_from_slice(&16u32.to_be_bytes());
    // catalogFile fork (`vh[272..352]`): logical_size = 8192, start_block = 2, block_count = 2
    vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&2u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());
    // attributesFile fork (`vh[352..432]`): logical_size = 8192, start_block = 4, block_count = 2
    vh[352..360].copy_from_slice(&8192u64.to_be_bytes());
    vh[364..368].copy_from_slice(&2u32.to_be_bytes());
    vh[368..372].copy_from_slice(&4u32.to_be_bytes());
    vh[372..376].copy_from_slice(&2u32.to_be_bytes());

    // Build Type 4 resource fork at block 8 (`zlib` chunked resource fork)
    let t4_plain = b"TYPE4_RESOURCE_ZLIB_PAYLOAD_VERIFIED!";
    let t4_z = encode_zlib_stored(t4_plain);
    let mut rfork4 = Vec::new();
    rfork4.extend_from_slice(&256u32.to_be_bytes()); // data_off = 256
    rfork4.resize(260, 0); // base = 260
    rfork4.extend_from_slice(&1u32.to_le_bytes()); // nchunks = 1
    rfork4.extend_from_slice(&12u32.to_le_bytes()); // rel_off = 4 + 8 = 12 from base
    rfork4.extend_from_slice(&(t4_z.len() as u32).to_le_bytes());
    rfork4.extend_from_slice(&t4_z);
    img[8 * bsz..8 * bsz + rfork4.len()].copy_from_slice(&rfork4);

    // Build Type 8 resource fork at block 9 (`LZVN` chunked resource fork)
    let t8_lzvn = encode_lzvn_literal_plus_match(b"TYPE8_LZVN", 10, 10);
    let mut rfork8 = Vec::new();
    rfork8.extend_from_slice(&8u32.to_le_bytes()); // off[0] = 8
    rfork8.extend_from_slice(&((8 + t8_lzvn.len()) as u32).to_le_bytes()); // off[1]
    rfork8.extend_from_slice(&t8_lzvn);
    img[9 * bsz..9 * bsz + rfork8.len()].copy_from_slice(&rfork8);

    // Catalog B-Tree (`node_sz = 4096`): sorted by `(parent_cnid=2, name)`!
    let cat_recs = vec![
        make_catalog_file_rec(2, "a_type3.txt", 20, UF_COMPRESSED as u8, 0, 0, 0, 0),
        make_catalog_file_rec(2, "b_type4.txt", 21, UF_COMPRESSED as u8, 0, 0, 8, rfork4.len() as u64),
        make_catalog_file_rec(2, "c_type7.txt", 22, UF_COMPRESSED as u8, 0, 0, 0, 0),
        make_catalog_file_rec(2, "d_type8.txt", 23, UF_COMPRESSED as u8, 0, 0, 9, rfork8.len() as u64),
    ];
    write_bt_header_node(&mut img[2 * bsz..3 * bsz], 4096, 1, cat_recs.len() as u32, 266);
    append_leaf_records(&mut img[3 * bsz..4 * bsz], &cat_recs);

    // Attributes B-Tree (`node_sz = 4096`): sorted by `(cnid, attr_name)`!
    let t3_plain = b"INLINE_TYPE3_ZLIB_HELLO";
    let t3_xattr = make_decmpfs_hdr(3, t3_plain.len() as u64, &encode_zlib_stored(t3_plain));
    let t4_xattr = make_decmpfs_hdr(4, t4_plain.len() as u64, &[]);
    let t7_xattr = make_decmpfs_hdr(7, 16, &encode_lzvn_literal_plus_match(b"LZVN_T7_", 8, 8));
    let t8_xattr = make_decmpfs_hdr(8, 20, &[]);

    let attr_recs = vec![
        make_attr_inline_rec(20, "com.apple.decmpfs", &t3_xattr),
        make_attr_inline_rec(20, "org.rxnu.tag", b"M38_XATTR_OK"),
        make_attr_inline_rec(21, "com.apple.decmpfs", &t4_xattr),
        make_attr_inline_rec(22, "com.apple.decmpfs", &t7_xattr),
        make_attr_inline_rec(23, "com.apple.decmpfs", &t8_xattr),
    ];
    write_bt_header_node(&mut img[4 * bsz..5 * bsz], 4096, 1, attr_recs.len() as u32, 266);
    append_leaf_records(&mut img[5 * bsz..6 * bsz], &attr_recs);

    let dev = RamBlockDevice::from_bytes(img);
    let vol = HfsPlusVolume::mount_auto(dev).expect("mount synthetic HFS+ with Attributes B-Tree");

    // 1. Verify `get_xattr` & `list_xattrs`
    assert_eq!(
        vol.get_xattr("/a_type3.txt", "org.rxnu.tag", true).unwrap().unwrap(),
        b"M38_XATTR_OK"
    );
    let listed = vol.list_xattrs("/a_type3.txt", true).unwrap();
    assert_eq!(listed, vec!["com.apple.decmpfs", "org.rxnu.tag"]);

    // 2. Verify transparent `stat` size + `read_all` + `make_node_page_source` across all 4 `decmpfs` types!
    let (_, info3) = vol.lookup_path("/a_type3.txt", true).unwrap();
    assert_eq!(info3.size, t3_plain.len() as u64);
    assert_eq!(vol.read_all("/a_type3.txt").unwrap(), t3_plain);
    let ps3 = vol.make_node_page_source(&info3).unwrap();
    let mut pbuf = [0u8; 64];
    let n3 = ps3.read_at(0, &mut pbuf).unwrap();
    assert_eq!(&pbuf[..n3], t3_plain);

    assert_eq!(vol.read_all("/b_type4.txt").unwrap(), t4_plain);
    assert_eq!(vol.read_all("/c_type7.txt").unwrap(), b"LZVN_T7_LZVN_T7_");
    assert_eq!(vol.read_all("/d_type8.txt").unwrap(), b"TYPE8_LZVNTYPE8_LZVN");
}
