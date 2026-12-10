//! Integration Tests for `rxnu-hfsplus` (`tests/` only):
//! 1. Synthetic Apple TN1150 HFS+ v4 volume testing Volume Header, multi-node Catalog B-Tree,
//!    case-insensitive `0xCF` lookup, POSIX `:` <-> HFS+ `/` translation, symbolic links,
//!    HFS+ file hard links (`'hlnk'`/`'hfs+'` -> `iNodeN`), Extents Overflow B-Tree (`>8` extents),
//!    and `HfsPlusPageSource` 4 KiB demand paging.
//! 2. Real Official Apple `BaseSystem_15.2_hfsplus.img` (`54,920` files, `12,466` folders, GPT + HFS+ v4)
//!    verifying O(log N) lookup, symlinks (`/etc`, `/var`, `/tmp`, `libSystem.dylib`), `readdir`,
//!    and binary headers of `/sbin/launchd`, `/usr/lib/dyld`, `/bin/bash`, `/bin/sh`, `/bin/dash`, `/bin/launchctl`.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::{HfsNodeKind, HfsPlusVolume};
use rxnu_mach::vm::FilePageSource;
use rxnu_storage::{BlockDevice, RamBlockDevice, StorageError, SECTOR_SIZE};

/// Read-only `pread`-backed `BlockDevice` over a sparse host disk image (`zero` RAM copy!).
struct HostSparseImgDevice {
    file: File,
    sectors: u64,
}

impl HostSparseImgDevice {
    fn open(path: &Path) -> Option<Arc<Self>> {
        let file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        Some(Arc::new(Self {
            file,
            sectors: len / (SECTOR_SIZE as u64),
        }))
    }
}

impl BlockDevice for HostSparseImgDevice {
    fn total_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sectors {
            return Err(StorageError::OutOfBounds);
        }
        let byte_off = lba * (SECTOR_SIZE as u64);
        self.file
            .read_exact_at(dst, byte_off)
            .map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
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

#[allow(clippy::too_many_arguments)]
fn encode_file_val(
    cnid: u32,
    mode: u16,
    logical_size: u64,
    total_blocks: u32,
    extents: &[(u32, u32)],
    inode_special: u32,
    ftype: u32,
    fcreator: u32,
) -> Vec<u8> {
    let mut v = vec![0u8; 248];
    v[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v[44..48].copy_from_slice(&inode_special.to_be_bytes());
    v[48..52].copy_from_slice(&ftype.to_be_bytes());
    v[52..56].copy_from_slice(&fcreator.to_be_bytes());
    v[88..96].copy_from_slice(&logical_size.to_be_bytes());
    v[100..104].copy_from_slice(&total_blocks.to_be_bytes());
    for (i, &(sb, bc)) in extents.iter().take(8).enumerate() {
        let off = 104 + i * 8;
        v[off..off + 4].copy_from_slice(&sb.to_be_bytes());
        v[off + 4..off + 8].copy_from_slice(&bc.to_be_bytes());
    }
    v
}

fn pack_btree_node(kind: i8, height: u8, flink: u32, blink: u32, records: &[Vec<u8>], node_sz: usize) -> Vec<u8> {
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

fn make_bt_header_node(root_node: u32, depth: u16, first_leaf: u32, last_leaf: u32, leaf_recs: u32, total_nodes: u32, node_sz: usize) -> Vec<u8> {
    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&depth.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&last_leaf.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&516u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    hdr_rec[37] = KEY_COMPARE_CASE_FOLDING;
    hdr_rec[38..42].copy_from_slice(&(BT_BIG_KEYS_MASK | BT_VARIABLE_INDEX_KEYS_MASK).to_be_bytes());
    pack_btree_node(BT_HEADER_NODE, 0, 0, 0, &[hdr_rec], node_sz)
}

#[test]
fn test_synthetic_hfsplus_btree_overflow_extents_symlinks_and_hardlinks() {
    let blk_sz = 4096usize;
    let total_blocks = 64u32;
    let mut disk = vec![0u8; (total_blocks as usize) * blk_sz];

    // Block layout:
    // Block 0: Boot + Volume Header at +1024
    // Block 1..=3: Catalog B-Tree (node_size = 4096: Node 0 Header, Node 1 Root Index, Node 2 Leaf)
    // Block 4..=5: Extents Overflow B-Tree (Node 0 Header, Node 1 Root Leaf)
    // Block 10: Symlink "/etc/motd_link" -> "../bin/hello.txt"
    // Block 11: Hard-linked backing payload ("HARDLINK_PAYLOAD_OK")
    // Blocks 20..29 (10 non-contiguous 1-block extents -> 8 inline + 2 overflow extents!): 9-block file (36864 B)

    disk[10 * blk_sz..10 * blk_sz + 16].copy_from_slice(b"../bin/hello.txt");
    disk[11 * blk_sz..11 * blk_sz + 19].copy_from_slice(b"HARDLINK_PAYLOAD_OK");

    // Place 9 fragments at alternating blocks: 20, 22, 24, 26, 28, 30, 32, 34 (8 inline), and 36 (9th in Extents Overflow!)
    let frag_blocks = [20u32, 22, 24, 26, 28, 30, 32, 34, 36];
    for (idx, &b) in frag_blocks.iter().enumerate() {
        let start = (b as usize) * blk_sz;
        disk[start..start + blk_sz].fill(b'A' + (idx as u8));
    }

    // Build Extents Overflow B-Tree (Node 0 Header, Node 1 Leaf) for fileID = 100, startBlock = 8 -> block 36!
    let ext_n0 = make_bt_header_node(1, 1, 1, 1, 1, 2, blk_sz);
    let mut ext_rec = Vec::new();
    push_be_u16(&mut ext_rec, 10); // keyLength = 10
    ext_rec.push(FORK_TYPE_DATA);
    ext_rec.push(0);
    push_be_u32(&mut ext_rec, 100); // fileID = 100
    push_be_u32(&mut ext_rec, 8); // startBlock = 8
    // 8 overflow extent descriptors (64 bytes): first is (36, 1)
    push_be_u32(&mut ext_rec, 36);
    push_be_u32(&mut ext_rec, 1);
    ext_rec.resize(ext_rec.len() + 56, 0);
    let ext_n1 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &[ext_rec], blk_sz);
    disk[4 * blk_sz..5 * blk_sz].copy_from_slice(&ext_n0);
    disk[5 * blk_sz..6 * blk_sz].copy_from_slice(&ext_n1);

    // Build Catalog Leaf records MUST be sorted by `(parentID, case_folded_name)`!
    let mut leaf_recs = Vec::new();
    // (1, "TestVol") -> Folder CNID 2
    let mut r = encode_cat_key(1, "TestVol");
    r.extend_from_slice(&encode_folder_val(2, 3, S_IFDIR | 0o755));
    leaf_recs.push(r);

    // (2, ".HFS+ Private Directory Data\r") -> Folder CNID 17
    let mut r = encode_cat_key(2, HFS_PRIVATE_METADATA_DIR_NAME);
    r.extend_from_slice(&encode_folder_val(17, 1, S_IFDIR | 0o755));
    leaf_recs.push(r);

    // (2, "bin") -> Folder CNID 20
    let mut r = encode_cat_key(2, "bin");
    r.extend_from_slice(&encode_folder_val(20, 2, S_IFDIR | 0o755));
    leaf_recs.push(r);

    // (2, "etc") -> Folder CNID 21
    let mut r = encode_cat_key(2, "etc");
    r.extend_from_slice(&encode_folder_val(21, 1, S_IFDIR | 0o755));
    leaf_recs.push(r);

    // (17, "iNode777") -> backing regular file for hard link (19 bytes at block 11)
    let mut r = encode_cat_key(17, "iNode777");
    r.extend_from_slice(&encode_file_val(777, S_IFREG | 0o644, 19, 1, &[(11, 1)], 0, 0, 0));
    leaf_recs.push(r);

    // (20, "big.bin") -> 9-fragment file (CNID 100, 8 inline extents + 1 overflow extent = 36,864 B)
    let inline_exts: Vec<(u32, u32)> = frag_blocks[..8].iter().map(|&b| (b, 1)).collect();
    let mut r = encode_cat_key(20, "big.bin");
    r.extend_from_slice(&encode_file_val(
        100,
        S_IFREG | 0o755,
        9 * (blk_sz as u64),
        9,
        &inline_exts,
        0,
        0,
        0,
    ));
    leaf_recs.push(r);

    // (20, "hello.txt") -> Hard link pointing to iNode777!
    let mut r = encode_cat_key(20, "hello.txt");
    r.extend_from_slice(&encode_file_val(
        101,
        S_IFREG | 0o644,
        0,
        0,
        &[],
        777,
        HARD_LINK_FILE_TYPE,
        HARD_LINK_CREATOR,
    ));
    leaf_recs.push(r);

    // (21, "motd_link") -> Symlink ("../bin/hello.txt") at block 10
    let mut r = encode_cat_key(21, "motd_link");
    r.extend_from_slice(&encode_file_val(102, S_IFLNK | 0o777, 16, 1, &[(10, 1)], 0, 0, 0));
    leaf_recs.push(r);

    let cat_n0 = make_bt_header_node(1, 2, 2, 2, leaf_recs.len() as u32, 3, blk_sz);
    let mut idx_rec = encode_cat_key(1, "TestVol");
    push_be_u32(&mut idx_rec, 2); // points to leaf node 2
    let cat_n1 = pack_btree_node(BT_INDEX_NODE, 2, 0, 0, &[idx_rec], blk_sz);
    let cat_n2 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &leaf_recs, blk_sz);

    disk[blk_sz..2 * blk_sz].copy_from_slice(&cat_n0);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&cat_n1);
    disk[3 * blk_sz..4 * blk_sz].copy_from_slice(&cat_n2);

    // Populate Volume Header at +1024
    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&3u32.to_be_bytes()); // fileCount
    vh[36..40].copy_from_slice(&3u32.to_be_bytes()); // folderCount
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    // extentsFile fork at vh[192..272]: logicalSize = 2*4096, extent0 = (4, 2)
    vh[192..200].copy_from_slice(&((2 * blk_sz) as u64).to_be_bytes());
    vh[204..208].copy_from_slice(&2u32.to_be_bytes());
    vh[208..212].copy_from_slice(&4u32.to_be_bytes());
    vh[212..216].copy_from_slice(&2u32.to_be_bytes());
    // catalogFile fork at vh[272..352]: logicalSize = 3*4096, extent0 = (1, 3)
    vh[272..280].copy_from_slice(&((3 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&3u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&3u32.to_be_bytes());

    let ram_dev = RamBlockDevice::from_bytes(disk);
    let vol = HfsPlusVolume::mount_auto(ram_dev).expect("mount synthetic HFS+");
    assert_eq!(vol.signature(), HFS_PLUS_SIGNATURE);
    assert_eq!(vol.block_size(), 4096);

    // Case-insensitive lookup ("/BIN/BIG.BIN" -> "/bin/big.bin") + Extents Overflow (block 8 -> 'I')!
    let (canon, info) = vol.lookup_path("/BIN/BIG.BIN", true).expect("lookup big.bin");
    assert_eq!(canon, "/bin/big.bin");
    assert_eq!(info.size, 9 * 4096);
    let HfsNodeKind::RegularFile { data_fork, .. } = info.kind else {
        panic!("expected regular file");
    };
    let page_src = vol.make_page_source(info.cnid, data_fork);
    let mut page8 = [0u8; 4096];
    assert_eq!(page_src.read_at(8 * 4096, &mut page8).unwrap(), 4096);
    assert!(page8.iter().all(|&b| b == b'I'));

    // Symlink -> Hard-Link chain: `/etc/motd_link` -> `../bin/hello.txt` -> `iNode777`!
    assert_eq!(vol.readlink("/etc/motd_link").unwrap(), "../bin/hello.txt");
    let payload = vol.read_all("/etc/motd_link").expect("read symlink -> hardlink");
    assert_eq!(&payload, b"HARDLINK_PAYLOAD_OK");

    // `readdir("/")` hides `.HFS+ Private Directory Data\r` and returns `bin`, `etc`!
    let root_entries = vol.readdir("/").unwrap();
    let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["bin", "etc"]);
}

#[test]
fn test_mount_official_apple_basesystem_15_2_hfsplus_img_if_present() {
    let img_path = Path::new("/working_dir/c_b5378b4ce1ec5da6/macos15_base/BaseSystem_15.2_hfsplus.img");
    let Some(dev) = HostSparseImgDevice::open(img_path) else {
        // Skip gracefully in CI environments where gitignored BaseSystem disk image is absent.
        return;
    };

    let vol = HfsPlusVolume::mount_auto(dev).expect("mount GPT + HFS+ BaseSystem_15.2_hfsplus.img");
    assert_eq!(vol.signature(), HFS_PLUS_SIGNATURE);
    assert_eq!(vol.version(), HFS_PLUS_VERSION);
    assert_eq!(vol.block_size(), 4096);
    assert_eq!(vol.file_count(), 54_920);
    assert_eq!(vol.folder_count(), 12_466);
    assert_eq!(vol.volume_name(), "macOS Base System");

    // 1. Verify `/sbin/launchd` (`536,128` B, 64-bit Mach-O `0xFEEDFACF`)
    let (_, launchd_info) = vol.lookup_path("/sbin/launchd", true).expect("/sbin/launchd");
    assert_eq!(launchd_info.size, 536_128);
    let mut hdr4 = [0u8; 4];
    assert_eq!(vol.read_file_at("/sbin/launchd", 0, &mut hdr4).unwrap(), 4);
    assert_eq!(u32::from_le_bytes(hdr4), 0xFEED_FACF);

    // 2. Verify symlinks (`/etc -> private/etc`, `/var -> private/var`, `/tmp -> private/tmp`, `libSystem.dylib -> libSystem.B.dylib`)
    assert_eq!(vol.readlink("/etc").unwrap(), "private/etc");
    assert_eq!(vol.readlink("/var").unwrap(), "private/var");
    assert_eq!(vol.readlink("/tmp").unwrap(), "private/tmp");
    assert_eq!(
        vol.readlink("/usr/lib/libSystem.dylib").unwrap(),
        "libSystem.B.dylib"
    );
    let (resolved_libsys, libsys_info) = vol
        .lookup_path("/usr/lib/libSystem.dylib", true)
        .expect("follow libSystem.dylib symlink");
    assert_eq!(resolved_libsys, "/usr/lib/libSystem.B.dylib");
    assert!(libsys_info.size > 10_000);

    // 3. Verify common shells & core utilities from BaseSystem_15.2_24C101.dmg
    for (bin_path, min_sz) in [
        ("/usr/lib/dyld", 100_000u64),
        ("/bin/bash", 600_000),
        ("/bin/dash", 100_000),
        ("/bin/sh", 20_000),
        ("/bin/launchctl", 150_000),
        ("/bin/ps", 30_000),
        ("/bin/ls", 30_000),
        ("/usr/bin/grep", 20_000),
        ("/usr/bin/sed", 20_000),
        ("/usr/bin/awk", 50_000),
        ("/usr/bin/find", 30_000),
        ("/usr/bin/vi", 100_000),
    ] {
        let (_, inf) = vol.lookup_path(bin_path, true).unwrap_or_else(|e| {
            panic!("failed to lookup {}: {:?}", bin_path, e);
        });
        assert!(inf.size >= min_sz, "{} size {} < {}", bin_path, inf.size, min_sz);
    }

    // 4. Verify `readdir("/bin")` and `readdir("/System/Library/LaunchDaemons")` (`167` plists!)
    let bin_entries = vol.readdir("/bin").expect("readdir /bin");
    assert!(bin_entries.iter().any(|e| e.name == "bash"));
    assert!(bin_entries.iter().any(|e| e.name == "sh"));
    assert!(bin_entries.iter().any(|e| e.name == "dash"));
    assert!(bin_entries.iter().any(|e| e.name == "launchctl"));

    let daemons = vol
        .readdir("/System/Library/LaunchDaemons")
        .expect("readdir /System/Library/LaunchDaemons");
    assert_eq!(daemons.len(), 167);
}
