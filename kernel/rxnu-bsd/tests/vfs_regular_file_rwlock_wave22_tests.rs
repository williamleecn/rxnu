//! Wave 22 Track 5 (Phase 130) integration tests:
//! `SyncedFileBuf(IrqRwLock<Vec<u8>>)` `0`-`IrqSpinLock` Multi-Core Parallel Read / Pread /
//! Mmap-Fault / Stat Upgrade Across `RegularFile`, `RamFsPageSource` & `sdk_mmap`.

use rxnu_bsd::macos_cli_clang_git::{
    get_or_create_shared_regular_file_shm, lookup_shared_regular_file_shm,
    sync_shared_regular_file_shm_to_buf,
};
use rxnu_bsd::vfs::{FdTable, RamFs, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, SEEK_END};
use rxnu_hal::sync::snapshot_lock_stats;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn make_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect()
}

#[test]
fn ramfs_page_source_8_thread_parallel_reads_zero_spin_and_zero_rw_write() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let data = make_pattern(16 * 1024);
    vfs.insert_file("/tmp/w22_mmap_fault.bin", data.clone())
        .expect("insert_file");

    let fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let src = {
        let mut t = fds;
        let fd = t.open("/tmp/w22_mmap_fault.bin", O_RDONLY).expect("open");
        t.get_file_page_source(fd).expect("get_file_page_source")
    };

    assert_eq!(src.file_len(), data.len() as u64);

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let src_c = Arc::clone(&src);
        let data_c = data.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut page = [0u8; 4096];
            bar.wait();
            for iter in 0..64usize {
                let page_idx = (tid + iter) % 4;
                let off = page_idx * 4096;
                assert_eq!(src_c.file_len(), data_c.len() as u64);
                let n = src_c.read_at(off as u64, &mut page).expect("read_at");
                assert_eq!(n, 4096);
                assert_eq!(&page[..], &data_c[off..off + 4096]);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();

    let spin_delta = after.spin_fast - before.spin_fast;
    let rw_write_delta = after.rw_write_fast - before.rw_write_fast;
    let rw_read_delta = after.rw_read_fast - before.rw_read_fast;
    assert_eq!(
        spin_delta, 0,
        "RamFsPageSource file_len/read_at must acquire 0 IrqSpinLocks"
    );
    assert_eq!(
        rw_write_delta, 0,
        "RamFsPageSource file_len/read_at must acquire 0 IrqRwLock write locks"
    );
    assert!(
        rw_read_delta >= 8 * 64 * 2,
        "expected shared rw_read acquisitions for parallel fault reads, got {rw_read_delta}"
    );
}

#[test]
fn concurrent_8_thread_pread_uses_shared_rw_read_zero_rw_write() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let data = make_pattern(8192);
    vfs.insert_file("/tmp/w22_pread.bin", data.clone())
        .expect("insert_file");

    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let fd = fds.open("/tmp/w22_pread.bin", O_RDONLY).expect("open");
    let fds = Arc::new(fds);
    // Warm up UBC cache entries for both 4KB pages so steady-state parallel pread
    // measures only the hot read path (0 IrqRwLock writes on file buf or UBC).
    let mut warm = [0u8; 8192];
    assert_eq!(fds.pread(fd, &mut warm, 0).expect("warm pread"), 8192);

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let fds_c = Arc::clone(&fds);
        let data_c = data.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut out = [0u8; 512];
            bar.wait();
            for iter in 0..48usize {
                let off = ((tid * 512) + (iter * 256)) % (data_c.len() - 512);
                let n = fds_c.pread(fd, &mut out, off).expect("pread");
                assert_eq!(n, 512);
                assert_eq!(&out[..], &data_c[off..off + 512]);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        after.rw_write_fast - before.rw_write_fast,
        0,
        "concurrent pread must acquire 0 IrqRwLock write locks"
    );
    assert!(
        after.rw_read_fast - before.rw_read_fast >= 8 * 48,
        "expected shared rw_read acquisitions during pread"
    );
}

#[test]
fn concurrent_8_thread_stat_readdir_read_file_bytes_zero_rw_write() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let data = make_pattern(4096);
    vfs.insert_file("/tmp/w22_stat_dir/item.bin", data.clone())
        .expect("insert_file");

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8usize {
        let vfs_c = Arc::clone(&vfs);
        let data_c = data.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..32usize {
                let st = vfs_c
                    .stat_path_ex("/tmp/w22_stat_dir/item.bin", true)
                    .expect("stat_path_ex");
                assert_eq!(st.size, data_c.len() as u64);

                let entries = vfs_c
                    .list_dir_entries_typed("/tmp/w22_stat_dir")
                    .expect("list_dir_entries_typed");
                let found = entries
                    .iter()
                    .find(|(name, _, _)| name == "item.bin")
                    .expect("item.bin in dir");
                assert_eq!(found.2, data_c.len() as u64);

                let bytes = vfs_c
                    .read_file_bytes("/tmp/w22_stat_dir/item.bin")
                    .expect("read_file_bytes");
                assert_eq!(&bytes[..], &data_c[..]);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        after.rw_write_fast - before.rw_write_fast,
        0,
        "stat/readdir/read_file_bytes must acquire 0 IrqRwLock write locks"
    );
    assert!(
        after.rw_read_fast - before.rw_read_fast >= 8 * 32 * 3,
        "expected shared rw_read acquisitions during stat/readdir/read_file_bytes"
    );
}

#[test]
fn write_pwrite_read_lseek_o_append_and_cache_id_rotation() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let fd = fds
        .open("/tmp/w22_rw.bin", O_CREAT | O_RDWR)
        .expect("open creat");

    let (_, _, _, cache_id_ref, _) = fds
        .get_regular_file_backing(fd)
        .expect("get_regular_file_backing");
    let id0 = cache_id_ref.load(Ordering::Acquire);

    assert_eq!(fds.write(fd, b"hello world").expect("write"), 11);
    let id1 = cache_id_ref.load(Ordering::Acquire);
    assert_ne!(id0, id1, "write must rotate cache_id");

    assert_eq!(fds.pwrite(fd, b"RXNU!", 6).expect("pwrite"), 5);
    let id2 = cache_id_ref.load(Ordering::Acquire);
    assert_ne!(id1, id2, "pwrite must rotate cache_id");

    assert_eq!(fds.lseek(fd, 0, SEEK_END).expect("lseek SEEK_END"), 11);
    let mut buf = [0u8; 16];
    assert_eq!(fds.pread(fd, &mut buf, 0).expect("pread"), 11);
    assert_eq!(&buf[..11], b"hello RXNU!");

    let fd_app = fds
        .open("/tmp/w22_rw.bin", O_RDWR | O_APPEND)
        .expect("open append");
    assert_eq!(fds.poll_fd_readiness(fd), (0, true));
    assert_eq!(fds.write(fd_app, b"+SMP").expect("append write"), 4);

    let full = vfs.read_file_bytes("/tmp/w22_rw.bin").expect("read_file_bytes");
    assert_eq!(&full[..], b"hello RXNU!+SMP");
    assert_eq!(fds.lseek(fd_app, 0, SEEK_END).expect("lseek end"), 15);
    let _ = fds.lseek(fd, 0, 0).expect("lseek 0");
    assert_eq!(fds.poll_fd_readiness(fd), (15, true));
}

#[test]
fn o_trunc_clears_buffer_and_rotates_cache_id() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/w22_trunc.bin", make_pattern(2048))
        .expect("insert_file");

    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let fd_ro = fds.open("/tmp/w22_trunc.bin", O_RDONLY).expect("open ro");
    let (_, _, _, cache_id_ref, _) = fds
        .get_regular_file_backing(fd_ro)
        .expect("get_regular_file_backing");
    let id_before = cache_id_ref.load(Ordering::Acquire);

    let _fd_tr = fds
        .open("/tmp/w22_trunc.bin", O_RDWR | O_TRUNC)
        .expect("open trunc");
    let id_after = cache_id_ref.load(Ordering::Acquire);
    assert_ne!(id_before, id_after, "O_TRUNC must rotate cache_id");

    let st = vfs
        .stat_path_ex("/tmp/w22_trunc.bin", true)
        .expect("stat_path_ex");
    assert_eq!(st.size, 0);
    let bytes = vfs
        .read_file_bytes("/tmp/w22_trunc.bin")
        .expect("read_file_bytes");
    assert!(bytes.is_empty());
}

#[test]
fn shared_regular_file_shm_writeback_coherence_with_synced_file_buf() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let initial = vec![0xAAu8; 4096];
    vfs.insert_file("/tmp/w22_shared_shm.bin", initial.clone())
        .expect("insert_file");

    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let fd = fds.open("/tmp/w22_shared_shm.bin", O_RDWR).expect("open");
    let (_, path, buf, cache_id, mode) = fds
        .get_regular_file_backing(fd)
        .expect("get_regular_file_backing");

    let shm = get_or_create_shared_regular_file_shm(&path, &buf, mode, 4096, false)
        .expect("get_or_create_shared_regular_file_shm");
    assert!(lookup_shared_regular_file_shm(&buf).is_some());

    let id_before = cache_id.load(Ordering::Acquire);
    let patch = b"WAVE22_MAP_SHARED_OK";
    shm.write_existing_bytes_at(128, patch, false);

    // Sync SHM changes back into SyncedFileBuf and verify cache_id rotation.
    sync_shared_regular_file_shm_to_buf(&buf, &cache_id, false);
    assert_ne!(
        cache_id.load(Ordering::Acquire),
        id_before,
        "MAP_SHARED writeback sync must rotate cache_id"
    );

    // Verify coherence via pread, read_file_bytes, and direct SyncedFileBuf::read().
    let mut readback = vec![0u8; patch.len()];
    assert_eq!(fds.pread(fd, &mut readback, 128).expect("pread"), patch.len());
    assert_eq!(&readback[..], patch);
    assert_eq!(&buf.read()[128..128 + patch.len()], patch);
    let full = vfs
        .read_file_bytes("/tmp/w22_shared_shm.bin")
        .expect("read_file_bytes");
    assert_eq!(&full[128..128 + patch.len()], patch);
    assert_eq!(full[0], 0xAA);
}
