#![forbid(unsafe_code)]
//! Integration tests for Wave 44 Track 10 (Phase 328):
//! `devfs_fifofs_specfs_swapon_darwin25`.

extern crate alloc;

use rxnu_bsd::devfs_fifofs_specfs_swapon_darwin25::{
    fsuc_is_valid, major, makedev, minor, spec_hash, vlimit_to_rlimit, DevfsTree, DevnodeType,
    FifoInfo, FifoOpenStatus, NullfsTable, SpecHashTable, SpecIoctl, SwapRegistry, VlimitAdapter,
    DEVFS_BLOCK, DEVFS_CHAR, DEVMAXNAMESIZE, DEVMAXPATHSIZE, EAGAIN, EBUSY, EEXIST, ELOOP,
    ENAMETOOLONG, ENOENT, ENXIO, EPERM, EPIPE, EROFS, FSUC_INITIALIZE, FSUC_MOUNT, FSUC_PROBE,
    FSUR_RECOGNIZED, GID_WHEEL, LIM_CPU, LIM_MAXRSS, LIM_NORAISE, MS_ENCRYPTED, MS_PREFER,
    NULLM_CACHE, O_NONBLOCK, O_RDONLY, O_WRONLY, SI_MOUNTEDON, SPECHSZ, UID_ROOT,
    VLIMIT_INFINITY,
};
use rxnu_bsd::rlimit_ledger_consts::{RLIMIT_AS, RLIMIT_CPU, RLIM_INFINITY};

#[test]
fn devfs_tree_make_link_lookup_and_remove() {
    assert_eq!(DEVMAXNAMESIZE, 32);
    assert_eq!(DEVMAXPATHSIZE, 128);
    let mut tree = DevfsTree::new();
    let rdev = makedev(14, 3);
    assert_eq!(major(rdev), 14);
    assert_eq!(minor(rdev), 3);

    let h = tree
        .devfs_make_node(rdev, DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0o666, "/dev/null")
        .unwrap();
    tree.devfs_make_link(h, "/dev/null_alias").unwrap();
    assert_eq!(tree.devfs_make_node(rdev, DEVFS_CHAR, 0, 0, 0o666, "/dev/null"), Err(EEXIST));

    let found = tree.lookup_path("/dev/null_alias").unwrap();
    assert_eq!(found.node_type, DevnodeType::Char);
    assert_eq!(found.dev, rdev);
    assert_eq!(tree.lookup_dev(rdev).unwrap().path, "/dev/null");

    let long_name = alloc::format!("/dev/{}", "a".repeat(DEVMAXNAMESIZE));
    assert_eq!(
        tree.devfs_make_node(makedev(1, 1), DEVFS_BLOCK, 0, 0, 0o600, &long_name),
        Err(ENAMETOOLONG)
    );

    tree.devfs_remove(h).unwrap();
    assert!(tree.lookup_path("/dev/null").is_none());
    assert!(tree.lookup_path("/dev/null_alias").is_none());
    assert_eq!(tree.node_count(), 0);
}

#[test]
fn fifo_rendezvous_enxio_eof_and_epipe() {
    let mut fifo = FifoInfo::new(16);
    assert_eq!(fifo.fifo_open(O_WRONLY | O_NONBLOCK), Err(ENXIO));
    assert_eq!(fifo.fifo_open(O_RDONLY | O_NONBLOCK), Ok(FifoOpenStatus::Opened));
    assert_eq!(fifo.fifo_open(O_WRONLY | O_NONBLOCK), Ok(FifoOpenStatus::Opened));

    assert_eq!(fifo.fifo_write(b"hello"), Ok(5));
    assert_eq!(fifo.fifo_charcount(), 5);
    assert_eq!(fifo.fifo_freespace(), 11);

    let mut out = [0u8; 8];
    assert_eq!(fifo.fifo_read(&mut out, true), Ok(5));
    assert_eq!(&out[..5], b"hello");

    fifo.fifo_close(O_WRONLY);
    assert_eq!(fifo.fifo_read(&mut out, false), Ok(0));

    fifo.fifo_close(O_RDONLY);
    assert_eq!(fifo.fifo_write(b"x"), Err(EPIPE));
}

#[test]
fn specfs_hash_exclusive_block_mount_and_ioctl() {
    assert_eq!(SPECHSZ, 64);
    let mut tbl = SpecHashTable::new();
    let blk = makedev(1, 0);
    let chr = makedev(2, 5);
    assert!(spec_hash(blk) < SPECHSZ);

    tbl.register(blk, true, 4096, 4096 * 1024, true).unwrap();
    tbl.register(chr, false, 1, 0, false).unwrap();

    assert_eq!(tbl.spec_ioctl(blk, SpecIoctl::GetBlockSize), Ok(4096));
    assert_eq!(tbl.spec_ioctl(blk, SpecIoctl::GetBlockCount), Ok(1024));
    assert_eq!(tbl.spec_ioctl(blk, SpecIoctl::GetDevSize), Ok(4096 * 1024));

    assert_eq!(tbl.spec_open(chr, false), Ok(1));
    assert_eq!(tbl.spec_open(chr, false), Ok(2));

    assert_eq!(tbl.spec_open(blk, true), Ok(1));
    assert_ne!(tbl.get(blk).unwrap().si_flags & SI_MOUNTEDON, 0);
    assert_eq!(tbl.spec_open(blk, false), Err(EBUSY));
    assert_eq!(tbl.spec_close(blk, true), Ok(0));
    assert_eq!(tbl.spec_open(blk, false), Ok(1));
    assert_eq!(tbl.spec_open(blk, true), Err(EBUSY));
}

#[test]
fn nullfs_translate_ro_enforcement_and_loop_rejection() {
    let mut ntable = NullfsTable::new();
    assert_eq!(ntable.mount("/mnt/loop", "/mnt/loop", false, NULLM_CACHE, 0, 0), Err(ELOOP));
    assert_eq!(ntable.mount("/mnt/loop", "/mnt/loop/sub", false, 0, 0, 0), Err(ELOOP));

    ntable.mount("/System/View", "/Library/Data", true, NULLM_CACHE, 0, 0).unwrap();
    assert_eq!(
        ntable.translate_path("/System/View/app/info.plist", false),
        Ok("/Library/Data/app/info.plist".into())
    );
    assert_eq!(ntable.translate_path("/System/View/app/info.plist", true), Err(EROFS));
    assert_eq!(ntable.mount("/Library/Data/cycle", "/System/View", false, 0, 0, 0), Err(ELOOP));
}

#[test]
fn loadable_fs_and_mach_swapon_priority_registry() {
    assert!(fsuc_is_valid(FSUC_PROBE));
    assert!(fsuc_is_valid(FSUC_INITIALIZE));
    assert!(fsuc_is_valid(FSUC_MOUNT));
    assert!(!fsuc_is_valid(b'z'));
    assert_eq!(FSUR_RECOGNIZED, -1);

    let mut swap = SwapRegistry::new();
    swap.mach_swapon("/var/vm/swapfile0", 1 << 30, 10, MS_ENCRYPTED).unwrap();
    swap.mach_swapon("/var/vm/swapfile1", 2 << 30, 5, MS_PREFER | MS_ENCRYPTED).unwrap();
    assert_eq!(swap.mach_swapon("/var/vm/swapfile0", 1 << 30, 1, 0), Err(EBUSY));

    let ordered = swap.active_entries_by_priority();
    assert_eq!(ordered[0].path, "/var/vm/swapfile1");
    assert_eq!(swap.total_swap_bytes(), 3 << 30);
    assert_eq!(swap.encrypted_swap_bytes(), 3 << 30);

    swap.mach_swapoff("/var/vm/swapfile1").unwrap();
    assert_eq!(swap.mach_swapoff("/var/vm/swapfile1"), Err(ENOENT));
    assert_eq!(swap.total_swap_bytes(), 1 << 30);
}

#[test]
fn vlimit_to_rlimit_adapter_and_noraise() {
    assert_eq!(vlimit_to_rlimit(LIM_CPU), Ok(RLIMIT_CPU));
    assert_eq!(vlimit_to_rlimit(LIM_MAXRSS), Ok(RLIMIT_AS));

    let mut adapter = VlimitAdapter::default();
    assert_eq!(adapter.apply_vlimit(LIM_CPU, 60), Ok(60));
    assert_eq!(adapter.apply_vlimit(LIM_MAXRSS, VLIMIT_INFINITY), Ok(RLIM_INFINITY));
    assert_eq!(adapter.apply_vlimit(LIM_NORAISE, 1), Ok(1));
    assert_eq!(adapter.apply_vlimit(LIM_CPU, 120), Err(EPERM));
    assert_eq!(adapter.apply_vlimit(LIM_CPU, 30), Ok(30));
    assert_eq!(adapter.get_rlimit(LIM_CPU), Some(30));
}

#[test]
fn fifo_backpressure_and_multiple_readers_writers() {
    let mut fifo = FifoInfo::new(4);
    assert_eq!(fifo.fifo_open(O_RDONLY), Ok(FifoOpenStatus::WaitingForPeer));
    assert_eq!(fifo.fifo_open(O_WRONLY), Ok(FifoOpenStatus::Opened));
    assert_eq!(fifo.fifo_open(O_WRONLY), Ok(FifoOpenStatus::Opened));

    assert_eq!(fifo.fifo_write(b"abcdef"), Ok(4));
    assert_eq!(fifo.fifo_charcount(), 4);
    assert_eq!(fifo.fifo_freespace(), 0);

    fifo.fifo_close(O_WRONLY);
    let mut buf = [0u8; 4];
    assert_eq!(fifo.fifo_read(&mut buf, true), Ok(4));
    assert_eq!(&buf, b"abcd");
    assert_eq!(fifo.fifo_read(&mut buf, true), Err(EAGAIN));

    fifo.fifo_close(O_WRONLY);
    assert_eq!(fifo.fifo_read(&mut buf, true), Ok(0));
}
