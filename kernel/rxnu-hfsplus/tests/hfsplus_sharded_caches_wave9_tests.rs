#![forbid(unsafe_code)]

//! Wave 9 Track 1 Integration Tests for `rxnu-hfsplus`:
//! 1. Verifies 16-shard 64-byte cache-line alignment (`addr % 64 == 0`, inter-shard spacing `>= 64`)
//!    across all 9 sharded `HfsPlusVolume` caches (`block_cache`, `btree_cache`, `dentry_cache`,
//!    `path_cache`, `dir_cache`, `decmpfs_cache`, `decmpfs_chunk_cache`, `decmpfs_scratch`,
//!    and `decmpfs_rsrc_index`).
//! 2. Verifies SplitMix64 / FNV-1a shard hash distribution and ASCII case-folding stability.
//! 3. Exercises 8-thread `Barrier`-synchronized concurrent `lookup_path`, `readdir`, `readdir_arc`,
//!    `read_all`, `read_file_at`, `readlink`, and negative-path lookups over a mounted synthetic
//!    HFS+ v4 volume image with deterministic byte-for-byte verification.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::{
    shard_idx_pair_u32, shard_idx_parent_name, shard_idx_str, shard_idx_u64, HfsError,
    HfsNodeKind, HfsPlusVolume, HFSPLUS_CACHE_SHARDS,
};
use rxnu_storage::RamBlockDevice;

const BLK_SZ: usize = 4096;
const FILE_COUNT_IN_DIR: usize = 16;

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
    v[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    v[4..8].copy_from_slice(&valence.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v
}

fn encode_file_val(cnid: u32, mode: u16, logical_size: u64, start_blk: u32, blk_cnt: u32) -> Vec<u8> {
    let mut v = vec![0u8; 248];
    v[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v[88..96].copy_from_slice(&logical_size.to_be_bytes());
    v[100..104].copy_from_slice(&blk_cnt.to_be_bytes());
    v[104..108].copy_from_slice(&start_blk.to_be_bytes());
    v[108..112].copy_from_slice(&blk_cnt.to_be_bytes());
    v
}

fn encode_thread_val(rec_type: i16, parent: u32, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let mut v = Vec::with_capacity(10 + u16s.len() * 2);
    push_be_u16(&mut v, rec_type as u16);
    push_be_u16(&mut v, 0);
    push_be_u32(&mut v, parent);
    push_be_u16(&mut v, u16s.len() as u16);
    for u in u16s {
        push_be_u16(&mut v, u);
    }
    v
}

fn build_btree_node(kind: i8, height: u8, flink: u32, records: &[Vec<u8>], node_sz: usize) -> Vec<u8> {
    let mut node = vec![0u8; node_sz];
    node[0..4].copy_from_slice(&flink.to_be_bytes());
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());

    let mut off = 14usize;
    let mut offs = Vec::with_capacity(records.len() + 1);
    for r in records {
        offs.push(off as u16);
        node[off..off + r.len()].copy_from_slice(r);
        off += r.len();
    }
    offs.push(off as u16);
    for (i, &val) in offs.iter().enumerate() {
        let slot = node_sz - (i + 1) * 2;
        node[slot..slot + 2].copy_from_slice(&val.to_be_bytes());
    }
    node
}

fn build_header_node(total_nodes: u32, root_node: u32, leaf_recs: u32, first_leaf: u32, node_sz: usize) -> Vec<u8> {
    let mut hdr = vec![0u8; 106];
    hdr[0..2].copy_from_slice(&1u16.to_be_bytes()); // treeDepth
    hdr[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr[14..18].copy_from_slice(&first_leaf.to_be_bytes());
    hdr[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr[20..22].copy_from_slice(&516u16.to_be_bytes()); // maxKeyLength
    hdr[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    hdr[37] = KEY_COMPARE_CASE_FOLDING;
    hdr[38..42].copy_from_slice(&BT_BIG_KEYS_MASK.to_be_bytes());
    let map = vec![0u8; node_sz - 14 - 106 - 128 - 8];
    let recs = vec![hdr, vec![0u8; 128], map];
    build_btree_node(BT_HEADER_NODE, 0, 0, &recs, node_sz)
}

fn make_record(key: Vec<u8>, val: Vec<u8>) -> Vec<u8> {
    let mut r = key;
    r.extend_from_slice(&val);
    r
}

fn file_pattern(file_idx: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(((file_idx * 37 + i * 13 + (i >> 8) * 7) & 0xFF) as u8);
    }
    out
}

fn build_synthetic_hfsplus_volume() -> (Arc<HfsPlusVolume>, Vec<Vec<u8>>) {
    // Layout (4 KiB allocation blocks, 8 KiB B-Tree nodes):
    //   blk 0: boot + VolumeHeader at byte +1024
    //   blk 1..=2: Catalog B-Tree node 0 (header, 8 KiB)
    //   blk 3..=4: Catalog B-Tree node 1 (leaf, 8 KiB)
    //   blk 5..: 16 regular files (each 2 blocks = 8 KiB) + 4 symlinks (1 block each)
    let node_sz = 8192usize;
    let total_blocks = 64u32;
    let mut img = vec![0u8; (total_blocks as usize) * BLK_SZ];

    // Write deterministic file payloads starting at block 5.
    let mut payloads = Vec::with_capacity(FILE_COUNT_IN_DIR);
    let mut cur_blk = 5u32;
    let file_len = 5000usize; // spans 2 blocks
    let mut leaf_recs: Vec<(u32, String, Vec<u8>)> = Vec::new();

    // Root thread record (CNID 2)
    leaf_recs.push((
        CNID_ROOT_FOLDER,
        String::new(),
        encode_thread_val(RECORD_FOLDER_THREAD, CNID_ROOT_PARENT, "Wave9Vol"),
    ));

    // Folders under root: /data (CNID 16), /links (CNID 17)
    let data_cnid = 16u32;
    let links_cnid = 17u32;
    leaf_recs.push((
        CNID_ROOT_FOLDER,
        String::from("data"),
        encode_folder_val(data_cnid, FILE_COUNT_IN_DIR as u32, S_IFDIR | 0o755),
    ));
    leaf_recs.push((
        CNID_ROOT_FOLDER,
        String::from("links"),
        encode_folder_val(links_cnid, 4, S_IFDIR | 0o755),
    ));

    // Regular files inside /data: file_00.bin .. file_15.bin
    for i in 0..FILE_COUNT_IN_DIR {
        let name = format!("file_{:02}.bin", i);
        let data = file_pattern(i, file_len);
        let start_off = (cur_blk as usize) * BLK_SZ;
        img[start_off..start_off + data.len()].copy_from_slice(&data);
        payloads.push(data);
        let cnid = 100u32 + (i as u32);
        leaf_recs.push((
            data_cnid,
            name,
            encode_file_val(cnid, S_IFREG | 0o644, file_len as u64, cur_blk, 2),
        ));
        cur_blk += 2;
    }

    // Dedicated blocks after file payloads for each symlink target.
    for i in 0..4usize {
        let target = format!("/data/file_{:02}.bin", i);
        let tbytes = target.as_bytes();
        let sblk = cur_blk;
        cur_blk += 1;
        let img_off = (sblk as usize) * BLK_SZ;
        img[img_off..img_off + tbytes.len()].copy_from_slice(tbytes);
        let cnid = 200u32 + (i as u32);
        leaf_recs.push((
            links_cnid,
            format!("sym_{}", i),
            encode_file_val(cnid, S_IFLNK | 0o777, tbytes.len() as u64, sblk, 1),
        ));
    }

    // Sort catalog leaf records by (parent_cnid, ASCII lowercase name).
    leaf_recs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase())));
    let encoded_recs: Vec<Vec<u8>> = leaf_recs
        .iter()
        .map(|(p, n, v)| make_record(encode_cat_key(*p, n), v.clone()))
        .collect();

    let hdr_node = build_header_node(2, 1, encoded_recs.len() as u32, 1, node_sz);
    let leaf_node = build_btree_node(BT_LEAF_NODE, 1, 0, &encoded_recs, node_sz);
    img[BLK_SZ..BLK_SZ + node_sz].copy_from_slice(&hdr_node);
    img[BLK_SZ + node_sz..BLK_SZ + node_sz * 2].copy_from_slice(&leaf_node);

    // Volume Header at byte +1024
    let vh = &mut img[VOLUME_HEADER_BYTE_OFFSET as usize..VOLUME_HEADER_BYTE_OFFSET as usize + VOLUME_HEADER_SIZE];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&((FILE_COUNT_IN_DIR + 4) as u32).to_be_bytes());
    vh[36..40].copy_from_slice(&3u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(BLK_SZ as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&8u32.to_be_bytes());
    // Catalog fork at offset 272: logical_size = 2 * node_sz (4 blocks), extent = (1, 4)
    let cat_off = 272usize;
    vh[cat_off..cat_off + 8].copy_from_slice(&((2 * node_sz) as u64).to_be_bytes());
    vh[cat_off + 12..cat_off + 16].copy_from_slice(&4u32.to_be_bytes());
    vh[cat_off + 16..cat_off + 20].copy_from_slice(&1u32.to_be_bytes());
    vh[cat_off + 20..cat_off + 24].copy_from_slice(&4u32.to_be_bytes());

    let dev = RamBlockDevice::from_bytes(img);
    let vol = HfsPlusVolume::mount_partition(dev).expect("mount synthetic HFS+ v4 volume");
    (vol, payloads)
}

fn assert_shards_aligned_and_spaced(name: &str, addrs: &[usize; HFSPLUS_CACHE_SHARDS]) {
    for (i, &addr) in addrs.iter().enumerate() {
        assert_eq!(
            addr % 64,
            0,
            "{} shard {} addr {:#x} is not 64-byte aligned",
            name,
            i,
            addr
        );
    }
    let mut sorted = *addrs;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        let diff = pair[1] - pair[0];
        assert!(
            diff >= 64,
            "{} inter-shard spacing {} < 64 ({:#x} vs {:#x})",
            name,
            diff,
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn test_wave9_all_nine_caches_16_shards_64b_aligned() {
    assert_eq!(HFSPLUS_CACHE_SHARDS, 16);
    let (vol, _) = build_synthetic_hfsplus_volume();
    let layout = vol.cache_shard_layout();
    assert_eq!(layout.align, 64);

    assert_shards_aligned_and_spaced("block_cache", &layout.block_cache);
    assert_shards_aligned_and_spaced("btree_cache", &layout.btree_cache);
    assert_shards_aligned_and_spaced("dentry_cache", &layout.dentry_cache);
    assert_shards_aligned_and_spaced("path_cache", &layout.path_cache);
    assert_shards_aligned_and_spaced("dir_cache", &layout.dir_cache);
    assert_shards_aligned_and_spaced("decmpfs_cache", &layout.decmpfs_cache);
    assert_shards_aligned_and_spaced("decmpfs_chunk_cache", &layout.decmpfs_chunk_cache);
    assert_shards_aligned_and_spaced("decmpfs_scratch", &layout.decmpfs_scratch);
    assert_shards_aligned_and_spaced("decmpfs_rsrc_index", &layout.decmpfs_rsrc_index);
}

#[test]
fn test_wave9_shard_hash_distribution_and_folding() {
    let mut blk_seen = [false; HFSPLUS_CACHE_SHARDS];
    let mut node_seen = [false; HFSPLUS_CACHE_SHARDS];
    let mut dentry_seen = [false; HFSPLUS_CACHE_SHARDS];
    let mut path_seen = [false; HFSPLUS_CACHE_SHARDS];

    for i in 0..1024u32 {
        blk_seen[shard_idx_u64(i as u64)] = true;
        node_seen[shard_idx_pair_u32(CNID_CATALOG_FILE, i)] = true;
        let seg = format!("entry_{}", i);
        dentry_seen[shard_idx_parent_name(16, &seg)] = true;
        let path = format!("/System/Library/File_{}", i);
        path_seen[shard_idx_str(&path)] = true;
    }

    assert!(blk_seen.iter().all(|&b| b), "block hash did not cover all 16 shards");
    assert!(node_seen.iter().all(|&b| b), "btree node hash did not cover all 16 shards");
    assert!(dentry_seen.iter().all(|&b| b), "dentry hash did not cover all 16 shards");
    assert!(path_seen.iter().all(|&b| b), "path hash did not cover all 16 shards");

    assert_eq!(
        shard_idx_parent_name(16, "File_00.Bin"),
        shard_idx_parent_name(16, "file_00.bin")
    );
}

#[test]
fn test_wave9_8_thread_concurrent_reads_and_lookups() {
    let (vol, payloads) = build_synthetic_hfsplus_volume();
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let vol = Arc::clone(&vol);
        let payloads = payloads.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for round in 0..4usize {
                let entries = vol.readdir("/data").expect("readdir /data");
                assert_eq!(entries.len(), FILE_COUNT_IN_DIR);
                let entries_arc = vol.readdir_arc("/data").expect("readdir_arc /data");
                assert_eq!(entries_arc.len(), FILE_COUNT_IN_DIR);

                for idx in 0..FILE_COUNT_IN_DIR {
                    let fidx = (idx + tid + round) % FILE_COUNT_IN_DIR;
                    let path = format!("/data/file_{:02}.bin", fidx);

                    let (_, info) = vol.lookup_path(&path, true).expect("lookup_path");
                    assert_eq!(info.size, payloads[fidx].len() as u64);
                    assert!(matches!(info.kind, HfsNodeKind::RegularFile { .. }));

                    let all = vol.read_all(&path).expect("read_all");
                    assert_eq!(all, payloads[fidx], "read_all mismatch for {}", path);

                    let mut range_buf = vec![0u8; 512];
                    let off = 3900u64; // straddles 4 KiB block boundary
                    let n = vol
                        .read_file_at(&path, off, &mut range_buf)
                        .expect("read_file_at");
                    assert_eq!(n, 512);
                    assert_eq!(
                        &range_buf[..],
                        &payloads[fidx][off as usize..(off as usize) + 512]
                    );
                }

                // Symlink readlink + follow
                let sidx = (tid + round) % 4;
                let spath = format!("/links/sym_{}", sidx);
                let expected_target = format!("/data/file_{:02}.bin", sidx);
                assert_eq!(vol.readlink(&spath).expect("readlink"), expected_target);
                let resolved = vol.read_all(&spath).expect("read_all through symlink");
                assert_eq!(resolved, payloads[sidx]);

                // Negative path cache hit under concurrency
                let missing = format!("/data/does_not_exist_{}.bin", tid);
                assert_eq!(vol.lookup_path(&missing, true).unwrap_err(), HfsError::NotFound);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert!(vol.positive_path_cache_hits() > 0);
    assert!(vol.negative_cache_hits() > 0);
    assert!(vol.dir_cache_len() >= 1);
}
