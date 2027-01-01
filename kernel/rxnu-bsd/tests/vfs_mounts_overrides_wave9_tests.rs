#![forbid(unsafe_code)]

//! Wave 9 Track 7 Integration Tests:
//! 1. 64B cache-line alignment & 16-shard distribution for `ShardedPathOverrideMap` & `ShardedScmRightsTable`.
//! 2. Zero-lock empty fast-paths on fresh `RamFs` (mounts, overrides, `SCM_RIGHTS`).
//! 3. Override correctness across `insert` / `get` / `update` / `rename` / `hardlink` / `remove`.
//! 4. 8-thread `Barrier` concurrent `SCM_RIGHTS` push/pop across distinct sockets.
//! 5. 8-thread `Barrier` concurrent `chmod` / `chown` / `chflags` / `utimes` stress.
//! 6. Dynamic HFS+ mount / lookup / unmount updating `AtomicBool` presence flag & clearing `0o111` stub mode.

use rxnu_bsd::mount_privexec::MNT_RDONLY;
use rxnu_bsd::vfs::sharded_overrides::{
    scm_rights_shard_align, vfs_override_path_shard_index, vfs_override_shard_align,
    vfs_scm_rights_shard_index, VFS_OVERRIDE_SHARDS,
};
use rxnu_bsd::vfs::{
    provision_dynamic_ramdisk_in_vfs, OpenFile, RamFs, VfsEntry, UF_HIDDEN_DARWIN,
};
use rxnu_hfsplus::consts::*;
use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

const UF_NODUMP_DARWIN: u32 = 0x0000_0001;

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

fn encode_file_val(
    cnid: u32,
    mode: u16,
    logical_size: u64,
    total_blocks: u32,
    extents: &[(u32, u32)],
) -> Vec<u8> {
    let mut v = vec![0u8; 248];
    v[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v[88..96].copy_from_slice(&logical_size.to_be_bytes());
    v[100..104].copy_from_slice(&total_blocks.to_be_bytes());
    for (i, &(sb, bc)) in extents.iter().take(8).enumerate() {
        let off = 104 + i * 8;
        v[off..off + 4].copy_from_slice(&sb.to_be_bytes());
        v[off + 4..off + 8].copy_from_slice(&bc.to_be_bytes());
    }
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
    hdr_rec[37] = KEY_COMPARE_CASE_FOLDING;
    hdr_rec[38..42].copy_from_slice(&(BT_BIG_KEYS_MASK | BT_VARIABLE_INDEX_KEYS_MASK).to_be_bytes());
    pack_btree_node(BT_HEADER_NODE, 0, 0, 0, &[hdr_rec], node_sz)
}

fn build_synthetic_hfs_volume(vol_name: &str) -> Vec<u8> {
    let blk_sz = 4096usize;
    let total_blocks = 32u32;
    let mut disk = vec![0u8; (total_blocks as usize) * blk_sz];
    let payload = b"wave9 track7 hfs+ ok\n";
    disk[6 * blk_sz..6 * blk_sz + payload.len()].copy_from_slice(payload);

    let ext_n0 = make_bt_header_node(0, 0, 0, 0, 0, 1, blk_sz);
    disk[4 * blk_sz..5 * blk_sz].copy_from_slice(&ext_n0);

    let mut leaf_recs = Vec::new();
    let mut r = encode_cat_key(1, vol_name);
    r.extend_from_slice(&encode_folder_val(2, 1, S_IFDIR | 0o755));
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "");
    let vol_u16: Vec<u16> = vol_name.encode_utf16().collect();
    push_be_u16(&mut r, RECORD_FOLDER_THREAD as u16);
    push_be_u16(&mut r, 0);
    push_be_u32(&mut r, 1);
    push_be_u16(&mut r, vol_u16.len() as u16);
    for u in vol_u16 {
        push_be_u16(&mut r, u);
    }
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "README.txt");
    r.extend_from_slice(&encode_file_val(
        21,
        S_IFREG | 0o644,
        payload.len() as u64,
        1,
        &[(6, 1)],
    ));
    leaf_recs.push(r);

    let cat_n0 = make_bt_header_node(1, 2, 2, 2, leaf_recs.len() as u32, 3, blk_sz);
    let mut idx_rec = encode_cat_key(1, vol_name);
    push_be_u32(&mut idx_rec, 2);
    let cat_n1 = pack_btree_node(BT_INDEX_NODE, 2, 0, 0, &[idx_rec], blk_sz);
    let cat_n2 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &leaf_recs, blk_sz);

    disk[blk_sz..2 * blk_sz].copy_from_slice(&cat_n0);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&cat_n1);
    disk[3 * blk_sz..4 * blk_sz].copy_from_slice(&cat_n2);

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&1u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&16u32.to_be_bytes());
    vh[192..200].copy_from_slice(&(blk_sz as u64).to_be_bytes());
    vh[204..208].copy_from_slice(&1u32.to_be_bytes());
    vh[208..212].copy_from_slice(&4u32.to_be_bytes());
    vh[212..216].copy_from_slice(&1u32.to_be_bytes());
    vh[272..280].copy_from_slice(&((3 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&3u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&3u32.to_be_bytes());
    disk
}

#[test]
fn test_wave9_t7_shard_alignment_and_distribution() {
    assert_eq!(VFS_OVERRIDE_SHARDS, 16);
    assert!(vfs_override_shard_align() >= 64);
    assert!(scm_rights_shard_align() >= 64);

    let mut path_shards = BTreeSet::new();
    let mut scm_shards = BTreeSet::new();
    for i in 0..256u32 {
        path_shards.insert(vfs_override_path_shard_index(&format!("/tmp/wave9_item_{i}")));
        scm_shards.insert(vfs_scm_rights_shard_index(i));
    }
    assert_eq!(path_shards.len(), 16, "expected full 16-shard spread for paths");
    assert_eq!(scm_shards.len(), 16, "expected full 16-shard spread for sockets");
}

#[test]
fn test_wave9_t7_empty_lockfree_fastpaths() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.dynamic_mount_presence_lockfree(), (false, false, false, false));
    assert_eq!(vfs.path_override_active_counts(), (0, 0, 0, 0));
    assert_eq!(vfs.scm_rights_active_queues(), 0);
    assert!(!vfs.is_active_mountpoint("/Volumes/Missing"));
    assert!(vfs.is_active_mountpoint("/"));
    assert!(vfs.is_active_mountpoint("/dev"));
    assert_eq!(vfs.get_path_bsd_flags("/dev", false), UF_HIDDEN_DARWIN);
    assert_eq!(vfs.get_path_owner("/tmp", false), None);
    assert_eq!(vfs.get_dir_mode_override("/tmp", false), None);
    assert!(vfs.pop_scm_rights(42).is_none());
    assert_eq!(vfs.fast_fsid0_for_path("/tmp"), 0x0100_0001);
    let stfs = vfs.statfs_for_path("/");
    assert_eq!(stfs.mnton, "/");
    assert!(!vfs.is_bsd_disk_unit_mounted(9));
}

#[test]
fn test_wave9_t7_override_lifecycle_rename_and_cleanup() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/w9").unwrap();
    vfs.insert_file("/w9/a", b"hello".to_vec()).unwrap();

    vfs.set_path_bsd_flags("/w9/a", UF_HIDDEN_DARWIN | UF_NODUMP_DARWIN, true)
        .unwrap();
    vfs.set_path_owner("/w9/a", Some(501), Some(20), true).unwrap();
    vfs.set_path_mtime_ns("/w9/a", 1_700_000_000, 123_456, true)
        .unwrap();
    vfs.set_dir_mode_override("/w9", 0o700, true).unwrap();

    assert_eq!(
        vfs.get_path_bsd_flags("/w9/a", true),
        UF_HIDDEN_DARWIN | UF_NODUMP_DARWIN
    );
    assert_eq!(vfs.get_path_owner("/w9/a", true), Some((501, 20)));
    assert_eq!(vfs.get_dir_mode_override("/w9", true), Some(0o700));
    let (_, bflags_n, owner_n, dmode_n) = vfs.path_override_active_counts();
    assert_eq!((bflags_n, owner_n, dmode_n), (1, 1, 1));

    // Rename moves overrides atomically across shards.
    vfs.rename("/w9/a", "/w9/b").unwrap();
    assert_eq!(vfs.get_path_bsd_flags("/w9/a", true), 0);
    assert_eq!(vfs.get_path_owner("/w9/a", true), None);
    assert_eq!(
        vfs.get_path_bsd_flags("/w9/b", true),
        UF_HIDDEN_DARWIN | UF_NODUMP_DARWIN
    );
    assert_eq!(vfs.get_path_owner("/w9/b", true), Some((501, 20)));

    // Clear flags back to 0 drops active count cleanly.
    vfs.set_path_bsd_flags("/w9/b", 0, true).unwrap();
    vfs.remove_path_metadata_overrides("/w9");
    let (_, bflags_after, owner_after, dmode_after) = vfs.path_override_active_counts();
    assert_eq!((bflags_after, owner_after, dmode_after), (0, 0, 0));
}

#[test]
fn test_wave9_t7_scm_rights_8_thread_concurrency() {
    let vfs = RamFs::new(false);
    let threads = 8usize;
    let ops_per_thread = 40u32;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::new();
    for tid in 0..threads {
        let vfs_c = Arc::clone(&vfs);
        let bar_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let sid = (1000 + tid) as u32;
            bar_c.wait();
            for i in 0..ops_per_thread {
                let f1 = OpenFile::new(VfsEntry::CharNull, 0, 0, &vfs_c);
                let f2 = OpenFile::new(VfsEntry::CharNull, 0, 0, &vfs_c);
                vfs_c.push_scm_rights(sid, vec![f1, f2]);
                if i % 5 == 0 {
                    vfs_c.push_scm_rights(sid, vec![OpenFile::new(VfsEntry::CharNull, 0, 0, &vfs_c)]);
                    vfs_c.pop_back_scm_rights(sid);
                }
                let popped = vfs_c.pop_scm_rights(sid).expect("scm rights entry");
                assert_eq!(popped.len(), 2);
            }
            assert!(vfs_c.pop_scm_rights(sid).is_none());
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(vfs.scm_rights_active_queues(), 0);
}

#[test]
fn test_wave9_t7_8_thread_metadata_and_hfs_mount_stress() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/stress").unwrap();
    vfs.mkdir("/Volumes").unwrap();
    for tid in 0..8usize {
        let dir = format!("/stress/d{tid}");
        let file = format!("/stress/f{tid}");
        vfs.mkdir(&dir).unwrap();
        vfs.insert_file(&file, b"payload".to_vec()).unwrap();
    }

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let vfs_c = Arc::clone(&vfs);
        let bar_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let dir = format!("/stress/d{tid}");
            let file = format!("/stress/f{tid}");
            bar_c.wait();
            for iter in 0..32u32 {
                let mode = 0o700 + (iter as u16 & 0o077);
                vfs_c.set_dir_mode_override(&dir, mode, true).unwrap();
                vfs_c
                    .set_path_owner(&file, Some(500 + tid as u32), Some(20 + iter), true)
                    .unwrap();
                vfs_c
                    .set_path_bsd_flags(&file, UF_HIDDEN_DARWIN | (iter & 1) * UF_NODUMP_DARWIN, true)
                    .unwrap();
                vfs_c
                    .set_path_mtime_ns(&file, 1_700_000_000 + iter as i64, iter as i64, true)
                    .unwrap();
                assert_eq!(vfs_c.get_dir_mode_override(&dir, true), Some(mode));
                assert_eq!(
                    vfs_c.get_path_owner(&file, true),
                    Some((500 + tid as u32, 20 + iter))
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Dynamic HFS+ mount / lookup / unmount updates lock-free presence flag.
    let img = build_synthetic_hfs_volume("Wave9Hfs");
    let sectors = (img.len() / 512) as u64;
    let (unit, bsd_name, dev) = provision_dynamic_ramdisk_in_vfs(&vfs, sectors, 512).unwrap();
    assert_eq!(dev.write_bytes_at(0, &img).unwrap(), img.len());
    vfs.mkdir("/Volumes/Wave9Hfs").unwrap();
    vfs.set_dir_mode_override("/Volumes/Wave9Hfs", 0o111, false)
        .unwrap();

    assert_eq!(vfs.dynamic_mount_presence_lockfree(), (false, false, false, false));
    vfs.mount_dynamic_hfs_from_fspec_with_owner(
        &format!("/dev/{bsd_name}"),
        "/Volumes/Wave9Hfs",
        MNT_RDONLY,
        0x4900_0001,
        501,
    )
    .unwrap();
    assert_eq!(vfs.dynamic_mount_presence_lockfree(), (false, false, false, true));
    assert!(vfs.is_bsd_disk_unit_mounted(unit));
    assert!(vfs.is_active_mountpoint("/Volumes/Wave9Hfs"));
    assert_eq!(vfs.get_dir_mode_override("/Volumes/Wave9Hfs", true), None);
    let stfs = vfs.statfs_for_path("/Volumes/Wave9Hfs/README.txt");
    assert_eq!(stfs.mnton, "/Volumes/Wave9Hfs");
    assert_eq!(stfs.fsid0, 0x4900_0001);

    assert!(vfs.unmount_dynamic_hfs_volume("/Volumes/Wave9Hfs").unwrap());
    assert_eq!(vfs.dynamic_mount_presence_lockfree(), (false, false, false, false));
    assert!(!vfs.is_bsd_disk_unit_mounted(unit));
    assert!(!vfs.is_active_mountpoint("/Volumes/Wave9Hfs"));
}
