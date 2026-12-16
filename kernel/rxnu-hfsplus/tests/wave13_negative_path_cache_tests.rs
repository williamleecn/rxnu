//! Wave 13 (`Phase XLIX`, `M244`) — HFS+ Zero-Alloc Positive & Negative (`ENOENT`) Path Cache Tests:
//! - Verifies `PATH_CACHE_CAPACITY == 16_384` and `DENTRY_CACHE_CAPACITY == 32_768`.
//! - Verifies positive & negative (`HfsError::NotFound`) path cache hits across `follow_leaf = false`
//!   and `follow_leaf = true`, asserting `path_cache_hits()`, `positive_path_cache_hits()`,
//!   `negative_cache_hits()`, and `0` disk sector reads on repeated probes.
//! - Verifies dangling symlink leaf isolation: negative caching of `lookup_path("/lib/dangling.dylib", true)`
//!   (`NotFound`) NEVER breaks `lookup_path("/lib/dangling.dylib", false)` or `readlink("/lib/dangling.dylib")`!

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hfsplus::consts::{
    DENTRY_CACHE_CAPACITY, HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION, NEGATIVE_PATH_CACHE_CAPACITY,
    PATH_CACHE_CAPACITY, RECORD_FILE, RECORD_FOLDER,
};
use rxnu_hfsplus::{HfsError, HfsNodeKind, HfsPlusVolume};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct CountingRamDisk {
    data: Vec<u8>,
    read_calls: AtomicU64,
}

impl CountingRamDisk {
    fn new(data: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            data,
            read_calls: AtomicU64::new(0),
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

fn build_synthetic_hfs_with_dangling_and_valid_symlinks() -> Arc<CountingRamDisk> {
    let blk_sz = 4096usize;
    let total_blocks = 12usize;
    let mut disk = vec![0u8; total_blocks * blk_sz];

    // `/lib` folder (CNID 10)
    let mut folder_val = vec![0u8; 88];
    folder_val[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    folder_val[4..8].copy_from_slice(&3u32.to_be_bytes());
    folder_val[8..12].copy_from_slice(&10u32.to_be_bytes());
    folder_val[42..44].copy_from_slice(&0o040755u16.to_be_bytes());

    // `/lib/dangling.dylib` symlink -> `/lib/missing_target.dylib` (CNID 21, block 4)
    let dangling_target = b"/lib/missing_target.dylib";
    disk[4 * blk_sz..4 * blk_sz + dangling_target.len()].copy_from_slice(dangling_target);
    let mut dangling_val = vec![0u8; 248];
    dangling_val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    dangling_val[8..12].copy_from_slice(&21u32.to_be_bytes());
    dangling_val[42..44].copy_from_slice(&0o120777u16.to_be_bytes());
    dangling_val[88..96].copy_from_slice(&(dangling_target.len() as u64).to_be_bytes());
    dangling_val[100..104].copy_from_slice(&1u32.to_be_bytes());
    dangling_val[104..108].copy_from_slice(&4u32.to_be_bytes());
    dangling_val[108..112].copy_from_slice(&1u32.to_be_bytes());

    // `/lib/libReal.dylib` regular file (CNID 22, block 5)
    let real_payload = b"MACHO_REAL_DYLIB";
    disk[5 * blk_sz..5 * blk_sz + real_payload.len()].copy_from_slice(real_payload);
    let mut real_val = vec![0u8; 248];
    real_val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    real_val[8..12].copy_from_slice(&22u32.to_be_bytes());
    real_val[42..44].copy_from_slice(&0o100755u16.to_be_bytes());
    real_val[88..96].copy_from_slice(&(real_payload.len() as u64).to_be_bytes());
    real_val[100..104].copy_from_slice(&1u32.to_be_bytes());
    real_val[104..108].copy_from_slice(&5u32.to_be_bytes());
    real_val[108..112].copy_from_slice(&1u32.to_be_bytes());

    // `/lib/libAlias.dylib` valid symlink -> `libReal.dylib` (CNID 23, block 6)
    let valid_target = b"libReal.dylib";
    disk[6 * blk_sz..6 * blk_sz + valid_target.len()].copy_from_slice(valid_target);
    let mut valid_sym_val = vec![0u8; 248];
    valid_sym_val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    valid_sym_val[8..12].copy_from_slice(&23u32.to_be_bytes());
    valid_sym_val[42..44].copy_from_slice(&0o120777u16.to_be_bytes());
    valid_sym_val[88..96].copy_from_slice(&(valid_target.len() as u64).to_be_bytes());
    valid_sym_val[100..104].copy_from_slice(&1u32.to_be_bytes());
    valid_sym_val[104..108].copy_from_slice(&6u32.to_be_bytes());
    valid_sym_val[108..112].copy_from_slice(&1u32.to_be_bytes());

    // Note: HFS+ case-folding catalog B-Tree keys in a leaf node must be sorted by `(parent_cnid, utf16_casefold(name))`:
    // `(2, "lib")`, `(10, "dangling.dylib")`, `(10, "libAlias.dylib")`, `(10, "libReal.dylib")`.
    let mut leaf_recs = Vec::new();
    push_cat_rec(&mut leaf_recs, 2, "lib", &folder_val);
    push_cat_rec(&mut leaf_recs, 10, "dangling.dylib", &dangling_val);
    push_cat_rec(&mut leaf_recs, 10, "libAlias.dylib", &valid_sym_val);
    push_cat_rec(&mut leaf_recs, 10, "libReal.dylib", &real_val);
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

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&3u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&(total_blocks as u32).to_be_bytes());
    vh[272..280].copy_from_slice(&((2 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());

    CountingRamDisk::new(disk)
}

#[test]
fn test_wave13_capacities_and_negative_cache_dangling_symlink_isolation() {
    assert_eq!(PATH_CACHE_CAPACITY, 16_384);
    assert_eq!(NEGATIVE_PATH_CACHE_CAPACITY, 16_384);
    assert_eq!(DENTRY_CACHE_CAPACITY, 32_768);

    let dev = build_synthetic_hfs_with_dangling_and_valid_symlinks();
    let vol = HfsPlusVolume::mount_auto(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();
    assert_eq!(vol.path_cache_hits(), 0);
    assert_eq!(vol.negative_cache_hits(), 0);

    // 1. Probe dangling symlink with `follow_leaf = true` FIRST (`stat` / `open` fails with `NotFound`)!
    assert_eq!(
        vol.lookup_path("/lib/dangling.dylib", true).unwrap_err(),
        HfsError::NotFound
    );
    // Repeated `follow_leaf = true` must hit negative path cache with 0 disk I/O!
    let io_before_dangling_repeat = dev.read_calls.load(Ordering::Acquire);
    for _ in 0..10 {
        assert_eq!(
            vol.lookup_path("/lib/dangling.dylib", true).unwrap_err(),
            HfsError::NotFound
        );
    }
    assert_eq!(
        dev.read_calls.load(Ordering::Acquire),
        io_before_dangling_repeat
    );
    assert_eq!(vol.negative_cache_hits(), 10);

    // 2. Crucially, `readlink` & `lookup_path(..., false)` on `/lib/dangling.dylib` MUST STILL SUCCEED!
    assert_eq!(
        vol.readlink("/lib/dangling.dylib").unwrap(),
        "/lib/missing_target.dylib"
    );
    let (canon_link, link_info) = vol.lookup_path("/lib/dangling.dylib", false).unwrap();
    assert_eq!(canon_link, "/lib/dangling.dylib");
    assert!(matches!(
        link_info.kind,
        HfsNodeKind::Symlink { ref target } if target == "/lib/missing_target.dylib"
    ));

    // 3. Direct missing path (`hops == 0`) probed with `follow_leaf = true` warms negative cache for BOTH modes!
    assert_eq!(
        vol.lookup_path("/lib/ja.lproj/Localizable.strings", true)
            .unwrap_err(),
        HfsError::NotFound
    );
    let neg_before = vol.negative_cache_hits();
    let io_before_neg = dev.read_calls.load(Ordering::Acquire);
    assert_eq!(
        vol.lookup_path("/lib/ja.lproj/Localizable.strings", true)
            .unwrap_err(),
        HfsError::NotFound
    );
    assert_eq!(
        vol.lookup_path("/lib/ja.lproj/Localizable.strings", false)
            .unwrap_err(),
        HfsError::NotFound
    );
    assert_eq!(dev.read_calls.load(Ordering::Acquire), io_before_neg);
    assert_eq!(vol.negative_cache_hits(), neg_before + 2);

    // 4. Positive symlink (`follow_leaf = true` -> `libReal.dylib`, `follow_leaf = false` -> `Symlink`)
    let (resolved_real, real_info) = vol.lookup_path("/lib/libAlias.dylib", true).unwrap();
    assert_eq!(resolved_real, "/lib/libReal.dylib");
    assert_eq!(real_info.cnid, 22);
    let pos_before = vol.positive_path_cache_hits();
    let _ = vol.lookup_path("/lib/libAlias.dylib", true).unwrap();
    let _ = vol.lookup_path("/lib/libReal.dylib", true).unwrap();
    assert_eq!(vol.positive_path_cache_hits(), pos_before + 2);
    assert_eq!(
        vol.path_cache_hits(),
        vol.positive_path_cache_hits() + vol.negative_cache_hits()
    );
}
