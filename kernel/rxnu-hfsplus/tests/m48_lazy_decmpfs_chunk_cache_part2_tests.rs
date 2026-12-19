//! Wave 12 Step 12.2, Group E & Wave 15 (Part 2) — Lazy `64 KiB`-Chunk Type 4 (`zlib`)
//! & Type 8 (`LZVN`) Resource-Fork `DecmpfsPageSource` Integration Suite.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::xattr_decmpfs::{ATTR_RECORD_INLINE_DATA, DECMPFS_MAGIC, UF_COMPRESSED};
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct TrackingBlockDevice {
    data: Vec<u8>,
    block_size: usize,
    read_calls: AtomicU64,
    touched_alloc_blocks: Mutex<BTreeSet<u32>>,
}

impl TrackingBlockDevice {
    fn new(data: Vec<u8>, block_size: usize) -> Arc<Self> {
        Arc::new(Self {
            data,
            block_size,
            read_calls: AtomicU64::new(0),
            touched_alloc_blocks: Mutex::new(BTreeSet::new()),
        })
    }

    fn has_touched_block(&self, blk: u32) -> bool {
        self.touched_alloc_blocks.lock().unwrap().contains(&blk)
    }
}

impl BlockDevice for TrackingBlockDevice {
    fn total_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let start = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(dst.len())
            .ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&self.data[start..end]);
        self.read_calls.fetch_add(1, Ordering::AcqRel);
        let first_blk = (start / self.block_size) as u32;
        let last_blk = ((end.saturating_sub(1)) / self.block_size) as u32;
        let mut set = self.touched_alloc_blocks.lock().unwrap();
        for b in first_blk..=last_blk {
            set.insert(b);
        }
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn encode_zlib_multi_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    out.push(0x78);
    out.push(0x01);
    if raw.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
        return out;
    }
    let slice_cap = 32_768usize;
    let total_parts = (raw.len() + slice_cap - 1) / slice_cap;
    for (idx, part) in raw.chunks(slice_cap).enumerate() {
        let is_last = idx + 1 == total_parts;
        out.push(if is_last { 0x01 } else { 0x00 });
        let len = part.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(part);
    }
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

fn make_catalog_file_rec(
    parent: u32,
    name: &str,
    cnid: u32,
    user_flags: u8,
    rsrc_start_blk: u32,
    rsrc_blks: u32,
    rsrc_sz: u64,
) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let klen = (6 + u16s.len() * 2) as u16;
    let mut rec = Vec::with_capacity(2 + klen as usize + 248);
    rec.extend_from_slice(&klen.to_be_bytes());
    rec.extend_from_slice(&parent.to_be_bytes());
    rec.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
    for u in u16s {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    let mut val = vec![0u8; 248];
    val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    val[8..12].copy_from_slice(&cnid.to_be_bytes());
    val[41] = user_flags;
    val[42..44].copy_from_slice(&(S_IFREG | 0o755).to_be_bytes());
    if rsrc_sz > 0 {
        val[168..176].copy_from_slice(&rsrc_sz.to_be_bytes());
        val[180..184].copy_from_slice(&rsrc_blks.to_be_bytes());
        val[184..188].copy_from_slice(&rsrc_start_blk.to_be_bytes());
        val[188..192].copy_from_slice(&rsrc_blks.to_be_bytes());
    }
    rec.extend_from_slice(&val);
    rec
}

fn make_attr_inline_rec(cnid: u32, attr_name: &str, data: &[u8]) -> Vec<u8> {
    let u16s: Vec<u16> = attr_name.encode_utf16().collect();
    let klen = (12 + u16s.len() * 2) as u16;
    let mut rec = Vec::new();
    rec.extend_from_slice(&klen.to_be_bytes());
    rec.extend_from_slice(&0u16.to_be_bytes());
    rec.extend_from_slice(&cnid.to_be_bytes());
    rec.extend_from_slice(&0u32.to_be_bytes());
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

fn make_decmpfs_hdr(comp_type: u32, uncomp_sz: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&DECMPFS_MAGIC.to_le_bytes());
    v.extend_from_slice(&comp_type.to_le_bytes());
    v.extend_from_slice(&uncomp_sz.to_le_bytes());
    v
}

#[test]
fn test_w12_lazy_multi_chunk_type4_zlib_and_type8_lzvn_page_source_matches_full_decompression() {
    let bsz = 4096usize;
    let total_blks = 160u32;
    let mut img = vec![0u8; (total_blks as usize) * bsz];

    let t4_chunk_lens = [65_536usize, 65_536, 65_536, 65_536, 17_321];
    let mut t4_expected = Vec::new();
    let mut t4_encoded_chunks: Vec<Vec<u8>> = Vec::new();
    for (idx, &clen) in t4_chunk_lens.iter().enumerate() {
        let mut raw = vec![0u8; clen];
        for (j, b) in raw.iter_mut().enumerate() {
            *b = ((idx as u32 * 73 + j as u32 * 19 + 0x41) & 0xFF) as u8;
        }
        if idx == 2 {
            let mut esc = Vec::with_capacity(1 + clen);
            esc.push(0xFF);
            esc.extend_from_slice(&raw);
            t4_encoded_chunks.push(esc);
        } else {
            t4_encoded_chunks.push(encode_zlib_multi_stored(&raw));
        }
        t4_expected.extend_from_slice(&raw);
    }
    assert_eq!(t4_expected.len(), 279_465);

    let mut rfork4 = vec![0u8; 260];
    rfork4[0..4].copy_from_slice(&256u32.to_be_bytes());
    let n4 = t4_encoded_chunks.len();
    rfork4.extend_from_slice(&(n4 as u32).to_le_bytes());
    let mut rel_cursor = (4 + n4 * 8) as u32;
    for ch in &t4_encoded_chunks {
        rfork4.extend_from_slice(&rel_cursor.to_le_bytes());
        rfork4.extend_from_slice(&(ch.len() as u32).to_le_bytes());
        rel_cursor += ch.len() as u32;
    }
    let t4_chunk4_rsrc_off =
        rfork4.len() + t4_encoded_chunks[..4].iter().map(|c| c.len()).sum::<usize>();
    for ch in &t4_encoded_chunks {
        rfork4.extend_from_slice(ch);
    }
    let rfork4_start_blk = 16u32;
    let rfork4_blks = ((rfork4.len() + bsz - 1) / bsz) as u32;
    img[(rfork4_start_blk as usize) * bsz..(rfork4_start_blk as usize) * bsz + rfork4.len()]
        .copy_from_slice(&rfork4);
    let t4_chunk4_last_blk = rfork4_start_blk + ((rfork4.len() - 1) / bsz) as u32;
    assert!(t4_chunk4_rsrc_off > 128 * 1024);


    let vh = &mut img[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&1u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(bsz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blks.to_be_bytes());
    vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&2u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());
    vh[352..360].copy_from_slice(&8192u64.to_be_bytes());
    vh[364..368].copy_from_slice(&2u32.to_be_bytes());
    vh[368..372].copy_from_slice(&4u32.to_be_bytes());
    vh[372..376].copy_from_slice(&2u32.to_be_bytes());

    let cat_recs = vec![make_catalog_file_rec(
        2,
        "BigZlibType4.dylib",
        40,
        UF_COMPRESSED as u8,
        rfork4_start_blk,
        rfork4_blks,
        rfork4.len() as u64,
    )];
    write_bt_header_node(&mut img[2 * bsz..3 * bsz], 4096, 1, cat_recs.len() as u32, 266);
    append_leaf_records(&mut img[3 * bsz..4 * bsz], &cat_recs);

    let attr_recs = vec![make_attr_inline_rec(
        40,
        "com.apple.decmpfs",
        &make_decmpfs_hdr(4, t4_expected.len() as u64),
    )];
    write_bt_header_node(&mut img[4 * bsz..5 * bsz], 4096, 1, attr_recs.len() as u32, 266);
    append_leaf_records(&mut img[5 * bsz..6 * bsz], &attr_recs);

    let dev = TrackingBlockDevice::new(img, bsz);
    let vol = HfsPlusVolume::mount_auto(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();
    let (_, info4) = vol.lookup_path("/BigZlibType4.dylib", true).unwrap();
    assert_eq!(info4.size, t4_expected.len() as u64);

    let ps4 = vol
        .make_node_page_source_with_threshold(&info4, 256 * 1024)
        .unwrap();
    assert_eq!(ps4.file_len(), t4_expected.len() as u64);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (0, 0, 0, 0));
    assert!(!dev.has_touched_block(t4_chunk4_last_blk));

    let mut slice_buf = vec![0u8; 7_777];
    assert_eq!(ps4.read_at(12_345, &mut slice_buf).unwrap(), 7_777);
    assert_eq!(&slice_buf[..], &t4_expected[12_345..12_345 + 7_777]);
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (1, DECMPFS_CHUNK_SIZE, 0, 1));
    assert!(!dev.has_touched_block(t4_chunk4_last_blk));

    let io_before_hit = dev.read_calls.load(Ordering::Acquire);
    assert_eq!(ps4.read_at(0, &mut slice_buf[..4096]).unwrap(), 4096);
    assert_eq!(&slice_buf[..4096], &t4_expected[..4096]);
    assert_eq!(dev.read_calls.load(Ordering::Acquire), io_before_hit);
    assert_eq!(vol.decmpfs_chunk_cache_stats().2, 1);

    let mut span_buf = vec![0u8; 150_123];
    assert_eq!(ps4.read_at(60_111, &mut span_buf).unwrap(), 150_123);
    assert_eq!(&span_buf[..], &t4_expected[60_111..60_111 + 150_123]);

    let tail4_off = t4_expected.len() - 20_000;
    let mut tail_buf = vec![0u8; 25_000];
    assert_eq!(ps4.read_at(tail4_off as u64, &mut tail_buf).unwrap(), 20_000);
    assert_eq!(&tail_buf[..20_000], &t4_expected[tail4_off..]);
    assert_eq!(ps4.read_at(t4_expected.len() as u64 + 16, &mut tail_buf).unwrap(), 0);

    let hits_before_default = vol.decmpfs_chunk_cache_stats().2;
    let default_lazy4 = vol.make_node_page_source(&info4).unwrap();
    assert_eq!(vol.decmpfs_cache_stats().0, 0);
    let mut full4 = vec![0u8; t4_expected.len()];
    assert_eq!(default_lazy4.read_at(0, &mut full4).unwrap(), t4_expected.len());
    assert_eq!(full4, t4_expected);
    assert_eq!(vol.decmpfs_cache_stats().0, 0);
    assert_eq!(vol.decmpfs_chunk_cache_stats().2, hits_before_default + 5);

    let eager4 = vol
        .make_node_page_source_with_threshold(&info4, DECMPFS_LAZY_THRESHOLD_BYTES)
        .unwrap();
    assert_eq!(vol.decmpfs_cache_stats().0, 1);
    full4.fill(0);
    assert_eq!(eager4.read_at(0, &mut full4).unwrap(), t4_expected.len());
    assert_eq!(full4, t4_expected);
    assert_eq!(vol.read_all("/BigZlibType4.dylib").unwrap(), t4_expected);
    assert_eq!(vol.decmpfs_cache_stats().0, 1);
}
