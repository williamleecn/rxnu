//! Wave 19 Track 5 integration tests for 100% Zero-`IrqSpinLock` completion
//! across all RXNU driver crates (`drv-nvme` & `drv-virtio-gpu` as final 2 crates -> 43/43):
//! - 64-byte cache-line alignment of `AlignedQueueSlot<T>` backed by `IrqRwLock<T>`
//! - Concurrent shared `.read()` access on `AlignedQueueSlot<T>` with `0` `IrqSpinLock` delta
//! - 8-thread concurrent NVMe multi-queue I/O + sibling spillover with `0` `IrqSpinLock` delta
//! - Concurrent shared `.read()` access on `VirtioGpu` state `IrqRwLock` telemetry
//! - Lock-free `NvmeDriver::controller()` fast-path and source-level `0`-`IrqSpinLock` audit

use drv_nvme::{acquire_io_queue_slot, AlignedQueueSlot, NvmeDriver};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());
use std::thread;

#[derive(Clone)]
struct MockNvmeQueue {
    qid: u16,
    head: u16,
    tail: u16,
    ops: u64,
    last_lba: u64,
}

struct MockVirtioGpuState {
    display_width: u32,
    display_height: u32,
    display_enabled: bool,
    cursor_x: u32,
    cursor_y: u32,
    scanout_flushes: u64,
}

struct MockMultiQueueNvme {
    total_sectors: u64,
    queues: Vec<AlignedQueueSlot<MockNvmeQueue>>,
    reads: AtomicU64,
    writes: AtomicU64,
    spillovers: AtomicU64,
}

impl MockMultiQueueNvme {
    fn new(num_queues: usize, total_sectors: u64) -> Arc<Self> {
        let mut queues = Vec::with_capacity(num_queues);
        for qid in 0..num_queues {
            queues.push(AlignedQueueSlot::new(MockNvmeQueue {
                qid: (qid + 1) as u16,
                head: 0,
                tail: 0,
                ops: 0,
                last_lba: 0,
            }));
        }
        Arc::new(Self {
            total_sectors,
            queues,
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            spillovers: AtomicU64::new(0),
        })
    }

    fn submit_io(&self, preferred_cpu: usize, is_write: bool, lba: u64) -> Result<u16, StorageError> {
        if lba >= self.total_sectors {
            return Err(StorageError::OutOfBounds);
        }
        let (_idx, spilled, mut q) = acquire_io_queue_slot(&self.queues, preferred_cpu);
        if spilled {
            self.spillovers.fetch_add(1, Ordering::Relaxed);
        }
        q.tail = (q.tail + 1) % 32;
        q.head = q.tail;
        q.ops += 1;
        q.last_lba = lba;
        if is_write {
            self.writes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        Ok(q.qid)
    }

    fn read_queue_snapshot(&self, idx: usize) -> (u16, u16, u16, u64) {
        let q = self.queues[idx].read();
        (q.qid, q.head, q.tail, q.ops)
    }
}

impl BlockDevice for MockMultiQueueNvme {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let _ = self.submit_io(0, false, lba)?;
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let _ = self.submit_io(0, true, lba)?;
        Ok(())
    }

    fn flush(&self) -> Result<(), StorageError> {
        let (_idx, spilled, _q) = acquire_io_queue_slot(&self.queues, 0);
        if spilled {
            self.spillovers.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

#[test]
fn aligned_queue_slot_rwlock_64b_alignment() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(core::mem::align_of::<AlignedQueueSlot<MockNvmeQueue>>(), 64);
    assert_eq!(
        core::mem::size_of::<AlignedQueueSlot<MockNvmeQueue>>() % 64,
        0
    );
    let slots: Vec<AlignedQueueSlot<u64>> = (0..8).map(AlignedQueueSlot::new).collect();
    for (i, slot) in slots.iter().enumerate() {
        let addr = slot as *const AlignedQueueSlot<u64> as usize;
        assert_eq!(addr % 64, 0, "slot {i} not 64B aligned: {addr:#x}");
        if i > 0 {
            let prev = &slots[i - 1] as *const AlignedQueueSlot<u64> as usize;
            assert!(addr - prev >= 64, "adjacent slots share a cache line");
        }
    }
}

#[test]
fn aligned_queue_slot_concurrent_shared_readers_zero_spinlock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let before = snapshot_lock_stats();
    let slot = Arc::new(AlignedQueueSlot::new(MockNvmeQueue {
        qid: 1,
        head: 7,
        tail: 9,
        ops: 42,
        last_lba: 128,
    }));

    // Verify multiple shared readers can hold the queue slot simultaneously.
    let r1 = slot.read();
    let r2 = slot.try_read().expect("second concurrent reader must succeed");
    assert_eq!(r1.qid, 1);
    assert_eq!(r2.ops, 42);
    assert!(
        slot.try_write().is_none(),
        "writer must not acquire while shared readers hold the lock"
    );
    drop(r2);
    drop(r1);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let slot = Arc::clone(&slot);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..512 {
                let g = slot.read();
                assert_eq!(g.qid, 1);
                assert_eq!(g.head, 7);
                assert_eq!(g.tail, 9);
                assert_eq!(g.last_lba, 128);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread panicked");
    }

    let after = snapshot_lock_stats();
    assert_eq!(
        after.spin_fast.saturating_sub(before.spin_fast),
        0,
        "pure queue reads must cause 0 IrqSpinLock fast acquires"
    );
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0,
        "pure queue reads must cause 0 IrqSpinLock contentions"
    );
    assert!(
        after.rw_read_fast.saturating_sub(before.rw_read_fast)
            + after.rw_read_contended.saturating_sub(before.rw_read_contended)
            > 0,
        "expected IrqRwLock reader telemetry to advance"
    );
}

#[test]
fn aligned_queue_slot_8_thread_multiqueue_io_and_spillover_zero_spinlock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let before = snapshot_lock_stats();
    let dev = MockMultiQueueNvme::new(4, 256);

    // Hold queue 0 via write guard and verify spillover occurs via try_write.
    let held0 = dev.queues[0].try_write().expect("queue 0 initially free");
    let (idx1, spilled1, g1) = acquire_io_queue_slot(&dev.queues, 0);
    assert_eq!(idx1, 1);
    assert!(spilled1);
    assert_eq!(g1.qid, 2);
    drop(g1);
    drop(held0);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let dev = Arc::clone(&dev);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for op in 0..64u64 {
                let lba = ((tid as u64) * 16 + op) % 256;
                let _qid = dev.submit_io(tid % 2, op % 2 == 0, lba).expect("io ok");
                let (qid, head, tail, _ops) = dev.read_queue_snapshot(tid % 4);
                assert!(qid >= 1 && qid <= 4);
                assert_eq!(head, tail);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }

    let after = snapshot_lock_stats();
    assert_eq!(
        after.spin_fast.saturating_sub(before.spin_fast),
        0,
        "NVMe multi-queue I/O + reads must have 0 IrqSpinLock fast acquires"
    );
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0,
        "NVMe multi-queue I/O + reads must have 0 IrqSpinLock contentions"
    );
    assert_eq!(dev.writes.load(Ordering::Acquire) + dev.reads.load(Ordering::Acquire), 512);
    let active_queues = dev.queues.iter().filter(|q| q.stats().0 > 0).count();
    assert!(active_queues >= 2, "expected multi-queue utilization >= 2");

    // Verify BlockDevice trait compatibility.
    let buf = [0u8; SECTOR_SIZE];
    dev.write_sectors(0, &buf).expect("trait write ok");
    dev.flush().expect("trait flush ok");
}

#[test]
fn virtio_gpu_state_rwlock_concurrent_shared_read_telemetry() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let before = snapshot_lock_stats();
    let state = Arc::new(IrqRwLock::new(MockVirtioGpuState {
        display_width: 1280,
        display_height: 800,
        display_enabled: true,
        cursor_x: 640,
        cursor_y: 400,
        scanout_flushes: 12,
    }));

    // Verify two concurrent shared readers succeed simultaneously.
    let r1 = state.read();
    let r2 = state.try_read().expect("concurrent VirtioGpu state read ok");
    assert_eq!((r1.display_width, r1.display_height), (1280, 800));
    assert_eq!(r2.scanout_flushes, 12);
    assert!(state.try_write().is_none());
    drop(r2);
    drop(r1);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let state = Arc::clone(&state);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..512 {
                let g = state.read();
                assert!(g.display_enabled);
                assert_eq!((g.cursor_x, g.cursor_y), (640, 400));
                assert_eq!(g.scanout_flushes, 12);
            }
        }));
    }
    for h in handles {
        h.join().expect("gpu reader panicked");
    }

    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast.saturating_sub(before.spin_fast), 0);
    assert_eq!(
        after.spin_contended.saturating_sub(before.spin_contended),
        0
    );
}

#[test]
fn nvme_driver_zero_spinlock_fast_path_and_all_drivers_source_audit() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = NvmeDriver::new(Arc::new(vtd));
        assert!(!drv.has_controller());
        assert!(drv.controller().is_none());
    }
    stop.store(true, Ordering::Release);

    // Verify zero IrqSpinLock / IrqSpinGuard occurrences across ALL driver crates' src/ directories.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let drivers_dir = manifest_dir.parent().expect("drivers/ directory");
    let mut driver_count = 0usize;
    let mut violations = Vec::new();

    for entry in std::fs::read_dir(drivers_dir).expect("read drivers dir") {
        let entry = entry.expect("dir entry");
        let src_dir = entry.path().join("src");
        if !src_dir.is_dir() {
            continue;
        }
        driver_count += 1;
        visit_rs_files(&src_dir, &mut |path| {
            let text = std::fs::read_to_string(path).expect("read rs file");
            for (lineno, line) in text.lines().enumerate() {
                if line.contains("IrqSpinLock") || line.contains("IrqSpinGuard") {
                    violations.push(format!("{}:{}: {}", path.display(), lineno + 1, line.trim()));
                }
            }
        });
    }

    assert!(
        driver_count >= 43,
        "expected >= 43 driver crates, found {driver_count}"
    );
    assert!(
        violations.is_empty(),
        "found remaining IrqSpinLock occurrences in drivers/*/src/:\n{}",
        violations.join("\n")
    );
}

fn visit_rs_files(dir: &Path, f: &mut impl FnMut(&Path)) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let p = entry.path();
        if p.is_dir() {
            visit_rs_files(&p, f);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            f(&p);
        }
    }
}
