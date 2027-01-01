#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_storage::{BlockDevice, RamBlockDevice, SECTOR_SIZE};
use std::sync::{Barrier, Mutex};
use std::thread;

static STATS_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn test_ram_block_device_reads_use_zero_spin_and_write_locks() {
    let _serial = STATS_SERIAL.lock().unwrap();
    let sectors = 64u64;
    let mut raw = vec![0u8; (sectors as usize) * SECTOR_SIZE];
    for s in 0..sectors as usize {
        raw[s * SECTOR_SIZE..(s + 1) * SECTOR_SIZE].fill((s as u8).wrapping_mul(7).wrapping_add(3));
    }
    let dev = RamBlockDevice::from_bytes(raw);

    // Geometry getter is 0-lock.
    let before_geom = snapshot_lock_stats();
    assert_eq!(dev.total_sectors(), sectors);
    let after_geom = snapshot_lock_stats();
    assert_eq!(after_geom.spin_fast, before_geom.spin_fast);
    assert_eq!(after_geom.spin_contended, before_geom.spin_contended);
    assert_eq!(after_geom.rw_read_fast, before_geom.rw_read_fast);
    assert_eq!(after_geom.rw_write_fast, before_geom.rw_write_fast);

    // Reads & snapshot acquire shared rw_read only (0 spin, 0 write).
    let before = snapshot_lock_stats();
    let mut buf = [0u8; SECTOR_SIZE * 2];
    for lba in (0..sectors).step_by(2) {
        dev.read_sectors(lba, &mut buf).expect("read_sectors");
        assert_eq!(buf[0], (lba as u8).wrapping_mul(7).wrapping_add(3));
        assert_eq!(
            buf[SECTOR_SIZE],
            ((lba + 1) as u8).wrapping_mul(7).wrapping_add(3)
        );
    }
    let snap = dev.snapshot_bytes();
    assert_eq!(snap.len(), (sectors as usize) * SECTOR_SIZE);
    dev.flush().expect("flush");
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
    assert!(
        after.rw_read_fast.saturating_add(after.rw_read_contended)
            > before.rw_read_fast.saturating_add(before.rw_read_contended),
        "expected RamBlockDevice reads to increment IrqRwLock read counters"
    );

    // Writes acquire exclusive rw_write (0 spin).
    let before_w = snapshot_lock_stats();
    let pattern = [0x5Au8; SECTOR_SIZE];
    dev.write_sectors(0, &pattern).expect("write_sectors");
    let after_w = snapshot_lock_stats();
    assert_eq!(after_w.spin_fast, before_w.spin_fast);
    assert_eq!(after_w.spin_contended, before_w.spin_contended);
    assert!(
        after_w.rw_write_fast.saturating_add(after_w.rw_write_contended)
            > before_w.rw_write_fast.saturating_add(before_w.rw_write_contended),
        "expected RamBlockDevice writes to increment IrqRwLock write counters"
    );
}

#[test]
fn test_ram_block_device_8_thread_barrier_concurrent_rw_stress() {
    let _serial = STATS_SERIAL.lock().unwrap();
    let sectors = 32u64;
    let dev = RamBlockDevice::new_zeroed(sectors);
    let init = [0x11u8; SECTOR_SIZE];
    for lba in 0..sectors {
        dev.write_sectors(lba, &init).expect("init sector");
    }

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8usize {
        let d = Arc::clone(&dev);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; SECTOR_SIZE];
            let mut wbuf = [0u8; SECTOR_SIZE];
            b.wait();
            if tid < 6 {
                // 6 concurrent readers: every sector must contain a single uniform byte
                // (never torn across a write).
                for i in 0..400usize {
                    let lba = ((tid + i) as u64) % sectors;
                    d.read_sectors(lba, &mut buf).expect("concurrent read");
                    let first = buf[0];
                    assert!(
                        buf.iter().all(|&byte| byte == first),
                        "torn sector read observed on lba {lba}"
                    );
                }
            } else {
                // 2 concurrent writers writing uniform-byte sectors.
                for i in 0..120usize {
                    let lba = ((tid + i) as u64) % sectors;
                    let val = ((tid as u8) << 4) ^ (i as u8);
                    wbuf.fill(val);
                    d.write_sectors(lba, &wbuf).expect("concurrent write");
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }

    // Final consistency check across all sectors.
    let mut verify = [0u8; SECTOR_SIZE];
    for lba in 0..sectors {
        dev.read_sectors(lba, &mut verify).expect("final read");
        let first = verify[0];
        assert!(verify.iter().all(|&b| b == first));
    }
}
