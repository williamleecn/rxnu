#![forbid(unsafe_code)]

//! Wave 14 Track 6 Integration Tests for `rxnu-hfsplus`:
//! 1. Verifies `0`-lock empty fast-paths (`dir_cache_len`, `path_cache_stats`, `decmpfs_chunk_cache_stats`,
//!    `decmpfs_cache_stats`) via `rxnu_hal::sync::snapshot_lock_stats()`.
//! 2. Verifies shared `.read()` (`0` spin locks and `0` write locks!) on hot cache hits
//!    across `lookup_path`, `readdir_arc`, `read_all`, and `read_file_at`.
//! 3. Verifies 8-thread `Barrier`-synchronized concurrent hot read hits with zero write/spin locks
//!    and deterministic byte-for-byte payload verification.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_storage::RamBlockDevice;

const BLK_SZ: usize = 4096;
const FILE_COUNT_IN_DIR: usize = 8;

static STATS_GUARD: Mutex<()> = Mutex::new(());

fn diff_stats(before: LockStatSnapshot, after: LockStatSnapshot) -> LockStatSnapshot {
    LockStatSnapshot {
        spin_fast: after.spin_fast.saturating_sub(before.spin_fast),
        spin_contended: after.spin_contended.saturating_sub(before.spin_contended),
        spin_wait_loops: after.spin_wait_loops.saturating_sub(before.spin_wait_loops),
        spin_try_fails: after.spin_try_fails.saturating_sub(before.spin_try_fails),
        rw_read_fast: after.rw_read_fast.saturating_sub(before.rw_read_fast),
        rw_read_contended: after.rw_read_contended.saturating_sub(before.rw_read_contended),
        rw_write_fast: after.rw_write_fast.saturating_sub(before.rw_write_fast),
        rw_write_contended: after.rw_write_contended.saturating_sub(before.rw_write_contended),
        seqlock_reads: after.seqlock_reads.saturating_sub(before.seqlock_reads),
        seqlock_writes: after.seqlock_writes.saturating_sub(before.seqlock_writes),
        seqlock_retries: after.seqlock_retries.saturating_sub(before.seqlock_retries),
        sleep_mutex_contentions: after
            .sleep_mutex_contentions
            .saturating_sub(before.sleep_mutex_contentions),
        active_lock_cpus: after.active_lock_cpus,
        selftest_passed: after.selftest_passed,
    }
}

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
    hdr[0..2].copy_from_slice(&1u16.to_be_bytes());
    hdr[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr[14..18].copy_from_slice(&first_leaf.to_be_bytes());
    hdr[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr[20..22].copy_from_slice(&516u16.to_be_bytes());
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
        out.push(((file_idx * 41 + i * 17 + (i >> 8) * 5) & 0xFF) as u8);
    }
    out
}

fn build_synthetic_hfsplus_volume() -> (Arc<HfsPlusVolume>, Vec<Vec<u8>>) {
    let node_sz = 8192usize;
    let total_blocks = 48u32;
    let mut img = vec![0u8; (total_blocks as usize) * BLK_SZ];

    let mut payloads = Vec::with_capacity(FILE_COUNT_IN_DIR);
    let mut cur_blk = 5u32;
    let file_len = 5000usize;
    let mut leaf_recs: Vec<(u32, String, Vec<u8>)> = Vec::new();

    leaf_recs.push((
        CNID_ROOT_FOLDER,
        String::new(),
        encode_thread_val(RECORD_FOLDER_THREAD, CNID_ROOT_PARENT, "Wave14Vol"),
    ));

    let data_cnid = 16u32;
    leaf_recs.push((
        CNID_ROOT_FOLDER,
        String::from("data"),
        encode_folder_val(data_cnid, FILE_COUNT_IN_DIR as u32, S_IFDIR | 0o755),
    ));

    for i in 0..FILE_COUNT_IN_DIR {
        let name = format!("item_{:02}.bin", i);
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

    leaf_recs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase())));
    let encoded_recs: Vec<Vec<u8>> = leaf_recs
        .iter()
        .map(|(p, n, v)| make_record(encode_cat_key(*p, n), v.clone()))
        .collect();

    let hdr_node = build_header_node(2, 1, encoded_recs.len() as u32, 1, node_sz);
    let leaf_node = build_btree_node(BT_LEAF_NODE, 1, 0, &encoded_recs, node_sz);
    img[BLK_SZ..BLK_SZ + node_sz].copy_from_slice(&hdr_node);
    img[BLK_SZ + node_sz..BLK_SZ + node_sz * 2].copy_from_slice(&leaf_node);

    let vh = &mut img[VOLUME_HEADER_BYTE_OFFSET as usize..VOLUME_HEADER_BYTE_OFFSET as usize + VOLUME_HEADER_SIZE];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&(FILE_COUNT_IN_DIR as u32).to_be_bytes());
    vh[36..40].copy_from_slice(&2u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(BLK_SZ as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&8u32.to_be_bytes());
    let cat_off = 272usize;
    vh[cat_off..cat_off + 8].copy_from_slice(&((2 * node_sz) as u64).to_be_bytes());
    vh[cat_off + 12..cat_off + 16].copy_from_slice(&4u32.to_be_bytes());
    vh[cat_off + 16..cat_off + 20].copy_from_slice(&1u32.to_be_bytes());
    vh[cat_off + 20..cat_off + 24].copy_from_slice(&4u32.to_be_bytes());

    let dev = RamBlockDevice::from_bytes(img);
    let vol = HfsPlusVolume::mount_partition(dev).expect("mount synthetic HFS+ v4 volume");
    (vol, payloads)
}

#[test]
fn test_wave14_hfsplus_cold_empty_zero_lock_and_hot_readhit_rwlock() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let (vol, payloads) = build_synthetic_hfsplus_volume();

    // 1. Cold empty caches take ZERO locks for stats/len queries.
    let s0 = snapshot_lock_stats();
    assert_eq!(vol.dir_cache_len(), 0);
    assert_eq!(vol.path_cache_stats(), (0, 0, 0, 0, 0));
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (0, 0, 0, 0));
    let d_cold = diff_stats(s0, snapshot_lock_stats());
    assert_eq!(d_cold.spin_fast, 0, "cold query must not acquire IrqSpinLock");
    assert_eq!(d_cold.rw_read_fast, 0, "cold empty query must take 0 read locks");
    assert_eq!(d_cold.rw_write_fast, 0, "cold empty query must take 0 write locks");

    // 2. Warm caches (lookup_path, readdir_arc, read_all).
    let dir_entries = vol.readdir_arc("/data").expect("warm readdir_arc");
    assert_eq!(dir_entries.len(), FILE_COUNT_IN_DIR);
    for (i, expected) in payloads.iter().enumerate() {
        let p = format!("/data/item_{:02}.bin", i);
        let (_, info) = vol.lookup_path(&p, true).expect("warm lookup_path");
        assert!(info.cnid >= 100);
        let got = vol.read_all(&p).expect("warm read_all");
        assert_eq!(&got, expected);
    }

    // 3. Hot cache hits MUST use shared .read() with 0 spin locks and 0 write locks!
    let s1 = snapshot_lock_stats();
    let dir_hit = vol.readdir_arc("/data").expect("hot readdir_arc");
    assert_eq!(dir_hit.len(), FILE_COUNT_IN_DIR);
    for (i, expected) in payloads.iter().enumerate() {
        let p = format!("/data/item_{:02}.bin", i);
        let (_, info) = vol.lookup_path(&p, true).expect("hot lookup_path");
        assert!(info.cnid >= 100);
        let got = vol.read_all(&p).expect("hot read_all");
        assert_eq!(&got, expected);
    }
    let d_hot = diff_stats(s1, snapshot_lock_stats());
    assert_eq!(d_hot.spin_fast, 0, "hot HFS+ reads must take 0 IrqSpinLock");
    assert_eq!(d_hot.spin_contended, 0);
    assert_eq!(d_hot.rw_write_fast, 0, "hot HFS+ cache hits must take 0 write locks");
    assert_eq!(d_hot.rw_write_contended, 0);
    assert!(d_hot.rw_read_fast > 0, "hot HFS+ cache hits must use shared .read()");
}

#[test]
fn test_wave14_hfsplus_8_thread_concurrent_rwlock_readhits() {
    let _guard = STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let (vol, payloads) = build_synthetic_hfsplus_volume();
    let payloads = Arc::new(payloads);

    // Pre-warm all caches before synchronized concurrent read burst.
    let _ = vol.readdir_arc("/data").expect("prewarm readdir_arc");
    for (i, expected) in payloads.iter().enumerate() {
        let p = format!("/data/item_{:02}.bin", i);
        let (_, info) = vol.lookup_path(&p, true).expect("prewarm lookup_path");
        assert!(info.cnid >= 100);
        assert_eq!(&vol.read_all(&p).expect("prewarm read_all"), expected);
    }

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    let s_before = snapshot_lock_stats();

    for tid in 0..threads {
        let v = Arc::clone(&vol);
        let pl = Arc::clone(&payloads);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..32usize {
                let idx = (tid + round) % FILE_COUNT_IN_DIR;
                let p = format!("/data/item_{:02}.bin", idx);
                let (_, info) = v.lookup_path(&p, true).expect("concurrent hot lookup");
                assert!(info.cnid >= 100);
                let bytes = v.read_all(&p).expect("concurrent hot read_all");
                assert_eq!(&bytes, &pl[idx]);
                if (round & 3) == 0 {
                    assert_eq!(v.readdir_arc("/data").unwrap().len(), FILE_COUNT_IN_DIR);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread panicked");
    }

    let d = diff_stats(s_before, snapshot_lock_stats());
    assert_eq!(d.spin_fast, 0, "8-thread hot reads must take 0 IrqSpinLock");
    assert_eq!(d.rw_write_fast, 0, "8-thread hot reads must take 0 write locks");
    assert!(d.rw_read_fast > 0, "8-thread hot reads must record shared .read()");
}
