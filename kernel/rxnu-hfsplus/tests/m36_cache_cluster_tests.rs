//! Stage M36 (`v6.1.0`) HFS+ Performance & Cache Integration Tests:
//! - Verifies dual-mode (`follow_leaf = false` & `follow_leaf = true`) positive AND negative path/dentry caching
//!   achieves **zero** disk sector reads on repeated VFS `readlink` / `lookup_path(..., false)` / `NotFound` calls!
//! - Verifies `64 KiB` (`16 * 4 KiB`) contiguous-extent cluster read-ahead batches sequential file reads into
//!   a single multi-sector block-device DMA transfer!

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hfsplus::consts::{HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION, RECORD_FILE, RECORD_FOLDER};
use rxnu_hfsplus::{HfsError, HfsNodeKind, HfsPlusVolume};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct CountingRamDisk {
    data: Vec<u8>,
    read_calls: AtomicU64,
    max_transfer_bytes: AtomicU64,
}

impl CountingRamDisk {
    fn new(data: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            data,
            read_calls: AtomicU64::new(0),
            max_transfer_bytes: AtomicU64::new(0),
        })
    }
}

impl BlockDevice for CountingRamDisk {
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
        let len = dst.len() as u64;
        let mut prev = self.max_transfer_bytes.load(Ordering::Acquire);
        while len > prev {
            match self.max_transfer_bytes.compare_exchange_weak(
                prev,
                len,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(cur) => prev = cur,
            }
        }
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn push_cat_rec(records: &mut Vec<Vec<u8>>, parent_cnid: u32, name: &str, value: &[u8]) {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let key_len: u16 = (6 + utf16.len() * 2) as u16;
    let mut rec = Vec::with_capacity(2 + (key_len as usize) + value.len());
    rec.extend_from_slice(&key_len.to_be_bytes());
    rec.extend_from_slice(&parent_cnid.to_be_bytes());
    rec.extend_from_slice(&(utf16.len() as u16).to_be_bytes());
    for u in utf16 {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    rec.extend_from_slice(value);
    records.push(rec);
}

fn pack_bt_node(node_size: usize, kind: i8, height: u8, records: &[Vec<u8>]) -> Vec<u8> {
    let mut node = vec![0u8; node_size];
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let mut cursor = 14usize;
    for (idx, r) in records.iter().enumerate() {
        let off_pos = node_size - 2 * (idx + 1);
        node[off_pos..off_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node[cursor..cursor + r.len()].copy_from_slice(r);
        cursor += r.len();
    }
    let free_pos = node_size - 2 * (records.len() + 1);
    node[free_pos..free_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    node
}

#[test]
fn test_m36_dual_mode_positive_negative_path_cache_and_64kib_cluster_readahead() {
    let blk_sz = 4096usize;
    // Block 0: VH, Blocks 1..=2: Catalog B-Tree (2 * 4096), Blocks 4..=19: 64 KiB contiguous file (`16` blocks)
    let total_blocks = 24usize;
    let mut disk = vec![0u8; total_blocks * blk_sz];

    // Catalog Node 1 (Leaf): `/lib` (CNID 10) -> `/lib/libCore.dylib` (CNID 20, 64 KiB @ blocks 4..20)
    let mut folder_val = vec![0u8; 88];
    folder_val[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    folder_val[4..8].copy_from_slice(&1u32.to_be_bytes());
    folder_val[8..12].copy_from_slice(&10u32.to_be_bytes());
    folder_val[42..44].copy_from_slice(&0o040755u16.to_be_bytes());

    let mut file_val = vec![0u8; 248];
    file_val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    file_val[8..12].copy_from_slice(&20u32.to_be_bytes());
    file_val[42..44].copy_from_slice(&0o100755u16.to_be_bytes());
    file_val[88..96].copy_from_slice(&((16 * blk_sz) as u64).to_be_bytes());
    file_val[100..104].copy_from_slice(&16u32.to_be_bytes());
    file_val[104..108].copy_from_slice(&4u32.to_be_bytes()); // start_block = 4
    file_val[108..112].copy_from_slice(&16u32.to_be_bytes()); // block_count = 16 (`64 KiB` contiguous!)

    let mut leaf_recs = Vec::new();
    push_cat_rec(&mut leaf_recs, 2, "lib", &folder_val);
    push_cat_rec(&mut leaf_recs, 10, "libCore.dylib", &file_val);
    let leaf_node = pack_bt_node(blk_sz, -1, 1, &leaf_recs);

    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&1u16.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&(leaf_recs.len() as u32).to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(blk_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&518u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&2u32.to_be_bytes());
    hdr_rec[37] = 0xCF;
    hdr_rec[38..42].copy_from_slice(&2u32.to_be_bytes());
    let hdr_node = pack_bt_node(blk_sz, 1, 0, &[hdr_rec, vec![0u8; 128], vec![0xC0u8; 256]]);

    disk[blk_sz..2 * blk_sz].copy_from_slice(&hdr_node);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&leaf_node);
    for b in 0..16usize {
        for byte in &mut disk[(4 + b) * blk_sz..(5 + b) * blk_sz] {
            *byte = b'A' + (b as u8);
        }
    }

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&1u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&(total_blocks as u32).to_be_bytes());
    vh[272..280].copy_from_slice(&((2 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());

    let dev = CountingRamDisk::new(disk);
    let vol = HfsPlusVolume::mount_auto(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();

    // Warm positive (`follow_leaf = false` & `true`) and negative (`/AppleInternal/missing.dylib`) lookups
    let (_, info0) = vol.lookup_path("/lib/libCore.dylib", false).unwrap();
    let _ = vol.lookup_path("/lib/libCore.dylib", true).unwrap();
    assert_eq!(
        vol.lookup_path("/AppleInternal/missing.dylib", false).unwrap_err(),
        HfsError::NotFound
    );

    let reads_before = dev.read_calls.load(Ordering::Acquire);
    for _ in 0..200 {
        let _ = vol.lookup_path("/lib/libCore.dylib", false).unwrap();
        let _ = vol.lookup_path("/lib/libCore.dylib", true).unwrap();
        let _ = vol.readlink("/lib/libCore.dylib");
        assert!(vol.lookup_path("/AppleInternal/missing.dylib", false).is_err());
    }
    assert_eq!(
        dev.read_calls.load(Ordering::Acquire),
        reads_before,
        "repeated positive & negative dual-mode HFS+ path lookups must hit O(1) cache with 0 disk I/Os"
    );

    // First 4 KiB page fault on the 64 KiB contiguous file triggers a single 64 KiB (`65,536` B) cluster read-ahead,
    // serving all remaining 15 4 KiB pages from `block_cache` with **0** additional disk reads!
    let HfsNodeKind::RegularFile { data_fork, .. } = info0.kind else {
        panic!("expected regular file");
    };
    let page_src = vol.make_page_source(info0.cnid, data_fork);
    let io_before_file = dev.read_calls.load(Ordering::Acquire);
    let mut pg = [0u8; 4096];
    for p_idx in 0..16u64 {
        assert_eq!(
            rxnu_mach::vm::FilePageSource::read_at(&*page_src, p_idx * 4096, &mut pg).unwrap(),
            4096
        );
        assert!(pg.iter().all(|&b| b == b'A' + (p_idx as u8)));
    }
    assert_eq!(
        dev.read_calls.load(Ordering::Acquire),
        io_before_file + 1,
        "all 16 x 4 KiB pages (64 KiB) must be satisfied by 1 single 64 KiB SG-DMA cluster transfer!"
    );
    assert_eq!(dev.max_transfer_bytes.load(Ordering::Acquire), 65_536);
}
