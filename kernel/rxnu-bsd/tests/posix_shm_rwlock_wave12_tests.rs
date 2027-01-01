#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::posix_shm::PosixShmObject;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::snapshot_lock_stats;

fn total_spin_locks(s: &rxnu_hal::sync::LockStatSnapshot) -> u64 {
    s.spin_fast + s.spin_contended
}

fn total_rw_writes(s: &rxnu_hal::sync::LockStatSnapshot) -> u64 {
    s.rw_write_fast + s.rw_write_contended
}

fn total_rw_reads(s: &rxnu_hal::sync::LockStatSnapshot) -> u64 {
    s.rw_read_fast + s.rw_read_contended
}

#[test]
fn ensure_backed_pages_zero_locks_once_backed() {
    let shm = PosixShmObject::new(String::from("apple.shm.notification_center"), 0o644);
    assert_eq!(shm.backed_sim_pages(), 0);
    assert_eq!(shm.backed_hw_pages(), 0);

    shm.ensure_backed_pages(4, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), 4);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        shm.ensure_backed_pages(4, false).unwrap();
        shm.ensure_backed_pages(1, false).unwrap();
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        total_spin_locks(&after),
        total_spin_locks(&before),
        "already-backed ensure_backed_pages must acquire 0 spin locks"
    );
    assert_eq!(
        total_rw_writes(&after),
        total_rw_writes(&before),
        "already-backed ensure_backed_pages must acquire 0 rw write locks"
    );
    assert_eq!(
        total_rw_reads(&after),
        total_rw_reads(&before),
        "already-backed ensure_backed_pages must acquire 0 rw read locks"
    );
}

#[test]
fn empty_sharded_posix_shm_lookup_and_unlink_zero_locks() {
    let vfs = RamFs::new(false);
    assert_eq!(vfs.active_posix_shm_count(), 0);

    let before = snapshot_lock_stats();
    for i in 0..32 {
        let name = format!("/missing_shm_{}", i);
        assert_eq!(vfs.shm_open(&name, 0, 0o600, false).err(), Some(Errno::Enoent));
        assert_eq!(vfs.shm_unlink(&name).err(), Some(Errno::Enoent));
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        total_spin_locks(&after),
        total_spin_locks(&before),
        "empty ShardedPosixShm lookup/unlink must acquire 0 spin locks"
    );
    assert_eq!(
        total_rw_reads(&after),
        total_rw_reads(&before),
        "empty ShardedPosixShm lookup/unlink must acquire 0 rw read locks"
    );
    assert_eq!(
        total_rw_writes(&after),
        total_rw_writes(&before),
        "empty ShardedPosixShm lookup/unlink must acquire 0 rw write locks"
    );
}

#[test]
fn read_bytes_at_uses_rw_read_not_write_lock() {
    let shm = PosixShmObject::new(String::from("logd.shm.ring"), 0o600);
    let payload = b"hello-tahoe-26.7.3-notifyd";
    shm.write_bytes_at(16, payload, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), 1);

    let mut buf = [0u8; 64];
    let before = snapshot_lock_stats();
    for _ in 0..32 {
        let n = shm.read_bytes_at(16, &mut buf[..payload.len()], false).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(&buf[..payload.len()], payload);
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        total_rw_writes(&after),
        total_rw_writes(&before),
        "read_bytes_at must acquire 0 rw write locks"
    );
    assert!(
        total_rw_reads(&after) > total_rw_reads(&before),
        "read_bytes_at must use IrqRwLock shared read fast-path"
    );
}

#[test]
fn resize_shrink_and_tail_zeroing_updates_drop_synced_len() {
    let shm = PosixShmObject::new(String::from("instlogd.shm.buf"), 0o600);
    let data = vec![0xABu8; PAGE_SIZE * 2 + 256];
    shm.write_bytes_at(0, &data, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), 3);
    assert_eq!(shm.size_bytes(), (PAGE_SIZE * 2 + 256) as u64);

    // Shrink into the middle of page 1 (keeps 2 pages, zeroes tail of page 1).
    let target = PAGE_SIZE + 128;
    shm.resize(target, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), 2);
    assert_eq!(shm.size_bytes(), target as u64);

    let mut head = vec![0u8; target];
    assert_eq!(shm.read_bytes_at(0, &mut head, false).unwrap(), target);
    assert!(head.iter().all(|&b| b == 0xAB));

    // Grow back and confirm the previously-zeroed tail of page 1 is zero.
    shm.resize(PAGE_SIZE * 2, false).unwrap();
    let mut tail = vec![0xFFu8; PAGE_SIZE - 128];
    assert_eq!(shm.read_bytes_at(target, &mut tail, false).unwrap(), tail.len());
    assert!(tail.iter().all(|&b| b == 0), "shrunk partial page tail must be zeroed");

    // Shrink all the way to 0.
    shm.resize(0, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), 0);
    assert_eq!(shm.size_bytes(), 0);
}

#[test]
fn eight_thread_barrier_concurrent_reader_writer_stress() {
    let shm = PosixShmObject::new(String::from("stress.shm.wave12"), 0o644);
    let pages = 8;
    shm.resize(pages * PAGE_SIZE, false).unwrap();
    shm.ensure_backed_pages(pages, false).unwrap();
    assert_eq!(shm.backed_sim_pages(), pages);

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let shm_c = Arc::clone(&shm);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid < 2 {
                // Writers update their own disjoint page while ensuring backed pages.
                let base = tid * PAGE_SIZE;
                let marker = (0x40 + tid) as u8;
                let buf = [marker; 128];
                for iter in 0..200 {
                    shm_c.ensure_backed_pages(pages, false).unwrap();
                    let off = base + ((iter * 16) % (PAGE_SIZE - 128));
                    shm_c.write_bytes_at(off, &buf, false).unwrap();
                }
            } else {
                // Readers concurrently verify fast-path reads across all backed pages.
                let mut rbuf = [0u8; 64];
                for iter in 0..300 {
                    shm_c.ensure_backed_pages(pages, false).unwrap();
                    let off = (iter * 97 + tid * 31) % (pages * PAGE_SIZE - 64);
                    let n = shm_c.read_bytes_at(off, &mut rbuf, false).unwrap();
                    assert_eq!(n, 64);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    assert_eq!(shm.backed_sim_pages(), pages);
}
