#![forbid(unsafe_code)]

//! Wave 21 Track 5 Integration Tests (Phase 123):
//! - `RamFs` shared-region / VT / PTY / HID / RAMDisk / console-FIFO `IrqRwLock` read-scalability
//! - `RwApfsBackend::Native(Arc<SharedNativeApfsVol>)` `0`-`IrqSpinLock` upgrade

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_apfs::{NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_DATA};
use rxnu_bsd::vfs::hdix_ramdisk::provision_dynamic_ramdisk_in_vfs;
use rxnu_bsd::vfs::tty_sshd::register_vt_console_output_hook;
use rxnu_bsd::vfs::{RamFs, VfsEntry};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_storage::RamBlockDevice;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn total_spin_rw_delta(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

#[test]
fn shared_region_state_read_write_and_lock_compat() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fs = RamFs::new(false);

    let before = snapshot_lock_stats();
    {
        let mut w = fs.shared_region_state.write();
        w.mapped_start_address = Some(0x1_8000_0000);
        w.slide_bytes = 0x2000;
    }
    {
        let mut compat = fs.shared_region_state.lock();
        compat.segment_count = 7;
    }
    let (addr, slide, segs) = {
        let r = fs.shared_region_state.read();
        (r.mapped_start_address, r.slide_bytes, r.segment_count)
    };
    let after = snapshot_lock_stats();

    assert_eq!(addr, Some(0x1_8000_0000));
    assert_eq!(slide, 0x2000);
    assert_eq!(segs, 7);

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "shared_region_state read/write/lock must take 0 IrqSpinLock");
    assert_eq!(rw_read, 1, "expected 1 rw_read on shared_region_state.read()");
    assert_eq!(rw_write, 2, "expected 2 rw_write on write() + compat lock()");
}

#[test]
fn ramfs_read_only_helpers_zero_spin_lock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fs = RamFs::new(false);

    let before = snapshot_lock_stats();
    let _ = fs.shared_region_state.read().mapped_start_address;
    let _ = fs.vt0_captured_output();
    let _ = fs.console_rx_available();
    let _ = fs.dynamic_ramdisk_unit_count();
    let _ = fs.is_dynamic_ramdisk_unit(4);
    let _ = fs.allocated_pty_slot_count();
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "RamFs read-only helpers must take 0 IrqSpinLock");
    assert_eq!(rw_write, 0, "RamFs read-only helpers must take 0 rw_write");
    assert_eq!(rw_read, 6, "expected 6 shared rw_read acquisitions, got {rw_read}");
}

#[test]
fn eight_thread_concurrent_ramfs_reads_zero_spin_lock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fs = RamFs::new(false);
    {
        let mut sr = fs.shared_region_state.write();
        sr.mapped_start_address = Some(0x1_9000_0000);
        sr.slide_bytes = 0x4000;
    }
    let _ = fs.allocate_ptmx_master().unwrap();
    let _ = fs.allocate_ptmx_master().unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let fs = Arc::clone(&fs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                assert_eq!(
                    fs.shared_region_state.read().mapped_start_address,
                    Some(0x1_9000_0000)
                );
                let _ = fs.vt0_captured_output();
                let _ = fs.dynamic_ramdisk_unit_count();
                assert!(fs.allocated_pty_slot_count() >= 1);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "8-thread concurrent RamFs reads must take 0 IrqSpinLock");
    assert_eq!(rw_write, 0, "8-thread concurrent RamFs reads must take 0 rw_write");
    assert!(
        rw_read >= 3200,
        "expected >= 3200 shared rw_read acquisitions, got {rw_read}"
    );
}

#[test]
fn vt_capture_and_console_rx_fifo_use_rwlock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    register_vt_console_output_hook(None);
    let fs = RamFs::new(false);

    let before = snapshot_lock_stats();
    let n = fs.write_vt0_console(b"wave21\n").unwrap();
    assert_eq!(n, 7);
    let cap = fs.vt0_captured_output();
    assert!(cap.ends_with(b"wave21\r\n") || cap.ends_with(b"wave21\n"));
    let _ = fs.ingest_console_serial_byte(b'A');
    assert_eq!(fs.console_rx_available(), 1);
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "VT capture and console_rx_fifo must take 0 IrqSpinLock");
    assert!(rw_read >= 2, "expected >= 2 rw_read locks, got {rw_read}");
    assert!(rw_write >= 4, "expected >= 4 rw_write locks, got {rw_write}");
}

#[test]
fn native_apfs_data_volume_uses_shared_rw_backend_and_telemetry_zero_spin() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let total_blocks: u64 = 512;
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * 4096]);
    let mut vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "Wave21Data",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format native APFS data volume");
    vol.ensure_parent_dirs_cow("/Library/Preferences/w21.txt")
        .unwrap();
    vol.write_file_cow("/Library/Preferences/w21.txt", b"W21_STREAM_OK", 0o644)
        .unwrap();
    vol.flush().unwrap();

    let fs = RamFs::new(false);
    let imported = fs
        .mount_rw_native_apfs_data_volume(vol, "disk1s1")
        .expect("mount_rw_native_apfs_data_volume");
    assert!(imported >= 1);

    let before = snapshot_lock_stats();
    let telem = fs.apfs_data_volume_telemetry().expect("telemetry present");
    let after = snapshot_lock_stats();

    assert_eq!(telem.0, "disk1s1");
    assert_eq!(telem.3, total_blocks);
    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "NativeApfs telemetry must take 0 IrqSpinLock");
    assert_eq!(rw_write, 0, "NativeApfs telemetry must take 0 rw_write");
    assert!(rw_read >= 2, "expected >= 2 rw_read locks (mount option + SharedNativeApfsVol)");
}

#[test]
fn dynamic_native_apfs_rw_mount_concurrent_streaming_reads_and_cow_write() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fs = RamFs::new(false);
    let total_blocks: u64 = 512;
    let (unit, bsd_name, blk_dev) =
        provision_dynamic_ramdisk_in_vfs(&fs, total_blocks * 4096, 4096).unwrap();
    assert_eq!(fs.dynamic_ramdisk_unit_count(), 1);
    assert!(fs.is_dynamic_ramdisk_unit(unit));

    let (dev, start_lba) = blk_dev.backing_block_device_and_start_lba().unwrap();
    let mut formatted = NativeApfsVolume::format_on_device(
        dev.clone(),
        start_lba,
        total_blocks,
        "Wave21Dyn",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .unwrap();
    formatted
        .write_file_cow("/hello.bin", b"WAVE21_DYNAMIC_APFS_OK", 0o644)
        .unwrap();
    formatted.flush().unwrap();
    drop(formatted);

    let fspec = format!("/dev/{}", bsd_name);
    let imported = fs
        .mount_dynamic_native_apfs_from_fspec(&fspec, "/Volumes/Wave21Dyn", 0, 0x2100_0001)
        .expect("mount dynamic native APFS");
    assert!(imported >= 1);

    // 8-thread concurrent streaming reads via FilePageSource backed by SharedNativeApfsVol::Rw
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let fs = Arc::clone(&fs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..20 {
                match fs.lookup_ex("/Volumes/Wave21Dyn/hello.bin", true).unwrap() {
                    VfsEntry::StreamingApfsFile { source, .. } => {
                        let mut buf = [0u8; 22];
                        let n = source.read_at(0, &mut buf).unwrap();
                        assert_eq!(&buf[..n], b"WAVE21_DYNAMIC_APFS_OK");
                    }
                    _ => panic!("expected StreamingApfsFile"),
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // CoW write and unmount persist check
    fs.insert_file_with_mode(
        "/Volumes/Wave21Dyn/cow_written.txt",
        0o100644,
        b"COW_PERSISTED_W21".to_vec(),
    )
    .unwrap();
    assert!(fs.unmount_dynamic_apfs_volume("/Volumes/Wave21Dyn").unwrap());

    let mut reopened = NativeApfsContainer::open(dev, start_lba)
        .unwrap()
        .open_volume(0)
        .unwrap();
    assert_eq!(
        reopened.read_file("/cow_written.txt").unwrap(),
        b"COW_PERSISTED_W21"
    );
}
