#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_fat32::{format_fat32_volume, Fat32Volume};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_storage::RamBlockDevice;
use std::sync::{Barrier, Mutex};
use std::thread;

static STATS_SERIAL: Mutex<()> = Mutex::new(());

fn setup_volume() -> Arc<Fat32Volume> {
    let raw_disk = vec![0u8; 8192 * 512];
    let dev = RamBlockDevice::from_bytes(raw_disk);
    format_fat32_volume(dev.as_ref(), "W11FAT32").expect("format FAT32");
    let vol = Fat32Volume::mount(Arc::clone(&dev) as Arc<_>).expect("mount FAT32");
    vol.mkdir("/sdk").expect("mkdir /sdk");
    vol.write_file("/sdk/header.h", &b"// RXNU_FAT32_RWLOCK_PAYLOAD\n".repeat(40))
        .expect("write /sdk/header.h");
    vol.write_file("/sdk/probe.txt", b"PROBE_DATA_V1")
        .expect("write /sdk/probe.txt");
    vol
}

#[test]
fn test_fat32_reads_use_zero_spin_and_write_locks() {
    let _serial = STATS_SERIAL.lock().unwrap();
    let vol = setup_volume();

    // volume_label() is 0-lock.
    let before_lbl = snapshot_lock_stats();
    assert_eq!(vol.volume_label(), "W11FAT32");
    let after_lbl = snapshot_lock_stats();
    assert_eq!(after_lbl.spin_fast, before_lbl.spin_fast);
    assert_eq!(after_lbl.rw_read_fast, before_lbl.rw_read_fast);
    assert_eq!(after_lbl.rw_write_fast, before_lbl.rw_write_fast);

    // All read operations must acquire only shared rw_read (0 spin, 0 write).
    let before = snapshot_lock_stats();
    let st = vol.stat_path("/sdk/header.h").expect("stat_path");
    assert!(!st.is_dir && st.size_bytes > 0);
    let entries = vol.list_dir("/sdk").expect("list_dir");
    assert_eq!(entries.len(), 2);
    let full = vol.read_file("/sdk/header.h").expect("read_file");
    assert_eq!(full, b"// RXNU_FAT32_RWLOCK_PAYLOAD\n".repeat(40));
    let mut slice = [0u8; 29];
    let n = vol
        .read_range("/sdk/header.h", 0, &mut slice)
        .expect("read_range");
    assert_eq!(n, 29);
    assert_eq!(&slice, b"// RXNU_FAT32_RWLOCK_PAYLOAD\n");
    vol.flush().expect("flush");
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.rw_write_contended, before.rw_write_contended);
    assert!(
        after.rw_read_fast.saturating_add(after.rw_read_contended)
            > before.rw_read_fast.saturating_add(before.rw_read_contended),
        "expected Fat32Volume reads to increment IrqRwLock read counters"
    );

    // Mutating operations acquire exclusive rw_write (0 spin).
    let before_w = snapshot_lock_stats();
    vol.write_file("/sdk/mut.txt", b"MUTATED")
        .expect("write_file");
    let after_w = snapshot_lock_stats();
    assert_eq!(after_w.spin_fast, before_w.spin_fast);
    assert_eq!(after_w.spin_contended, before_w.spin_contended);
    assert!(
        after_w.rw_write_fast.saturating_add(after_w.rw_write_contended)
            > before_w.rw_write_fast.saturating_add(before_w.rw_write_contended),
        "expected Fat32Volume write to increment IrqRwLock write counters"
    );
}

#[test]
fn test_fat32_8_thread_barrier_concurrent_rw_stress() {
    let _serial = STATS_SERIAL.lock().unwrap();
    let vol = setup_volume();
    let expected_header = b"// RXNU_FAT32_RWLOCK_PAYLOAD\n".repeat(40);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8usize {
        let v = Arc::clone(&vol);
        let b = Arc::clone(&barrier);
        let exp = expected_header.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            if tid < 6 {
                let mut range_buf = [0u8; 29];
                for _ in 0..40usize {
                    let st = v.stat_path("/sdk/header.h").expect("concurrent stat");
                    assert_eq!(st.size_bytes as usize, exp.len());
                    let list = v.list_dir("/sdk").expect("concurrent list_dir");
                    assert!(list.iter().any(|e| e.name == "header.h"));
                    let data = v.read_file("/sdk/header.h").expect("concurrent read_file");
                    assert_eq!(data, exp);
                    let n = v
                        .read_range("/sdk/header.h", 29, &mut range_buf)
                        .expect("concurrent read_range");
                    assert_eq!(n, 29);
                    assert_eq!(&range_buf, b"// RXNU_FAT32_RWLOCK_PAYLOAD\n");
                }
            } else {
                let path = if tid == 6 {
                    "/sdk/writer6.log"
                } else {
                    "/sdk/writer7.log"
                };
                for i in 0..20usize {
                    let payload = format!("writer-{tid}-iter-{i}");
                    v.write_file(path, payload.as_bytes())
                        .expect("concurrent write_file");
                    let got = v.read_file(path).expect("read back own file");
                    assert_eq!(got, payload.as_bytes());
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }

    assert_eq!(
        vol.read_file("/sdk/writer6.log").expect("final w6"),
        b"writer-6-iter-19"
    );
    assert_eq!(
        vol.read_file("/sdk/writer7.log").expect("final w7"),
        b"writer-7-iter-19"
    );
}
