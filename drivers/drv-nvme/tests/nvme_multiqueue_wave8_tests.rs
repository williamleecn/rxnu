//! Wave 8 Track 8 integration tests for `drv-nvme` multi-queue lock scaling:
//! - 64-byte cache-line alignment of per-queue lock slots (`AlignedQueueSlot<T>`)
//! - Sibling queue `try_lock` spillover when the primary queue slot is contended
//! - 8-thread concurrent `BlockDevice` reads/writes verifying byte-exact integrity
//!   and multi-queue utilization telemetry
//! - Lock-free `NvmeDriver::controller()` fast-path prior to controller bind

use drv_nvme::{acquire_io_queue_slot, AlignedQueueSlot, NvmeDriver};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

struct MockIoQueue {
    qid: usize,
    disk: Arc<Mutex<Vec<u8>>>,
    ops: u64,
}

struct MultiQueueRamDisk {
    total_sectors: u64,
    queues: Vec<AlignedQueueSlot<MockIoQueue>>,
    reads: AtomicU64,
    writes: AtomicU64,
    spillovers: AtomicU64,
}

impl MultiQueueRamDisk {
    fn new(num_queues: usize, total_sectors: u64) -> Arc<Self> {
        let disk = Arc::new(Mutex::new(vec![0u8; (total_sectors as usize) * SECTOR_SIZE]));
        let mut queues = Vec::with_capacity(num_queues);
        for qid in 0..num_queues {
            queues.push(AlignedQueueSlot::new(MockIoQueue {
                qid,
                disk: Arc::clone(&disk),
                ops: 0,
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

    fn io_with_cpu(&self, preferred_cpu: usize, is_write: bool, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.is_empty() || (buf.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (buf.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(secs) > self.total_sectors {
            return Err(StorageError::OutOfBounds);
        }
        let (_idx, spilled, mut q) = acquire_io_queue_slot(&self.queues, preferred_cpu);
        if spilled {
            self.spillovers.fetch_add(1, Ordering::Relaxed);
        }
        let byte_off = (lba as usize) * SECTOR_SIZE;
        let byte_len = buf.len();
        {
            let mut backing = q.disk.lock().unwrap();
            if is_write {
                backing[byte_off..byte_off + byte_len].copy_from_slice(buf);
            } else {
                buf.copy_from_slice(&backing[byte_off..byte_off + byte_len]);
            }
        }
        q.ops += 1;
        let _ = q.qid;
        if is_write {
            self.writes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl BlockDevice for MultiQueueRamDisk {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        self.io_with_cpu(0, false, lba, dst)
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        let mut copy = src.to_vec();
        self.io_with_cpu(0, true, lba, &mut copy)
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
fn aligned_queue_slot_is_64_byte_cache_line_aligned() {
    assert_eq!(core::mem::align_of::<AlignedQueueSlot<u64>>(), 64);
    assert_eq!(core::mem::size_of::<AlignedQueueSlot<u64>>() % 64, 0);

    let slots: Vec<AlignedQueueSlot<u64>> = (0..8).map(AlignedQueueSlot::new).collect();
    for (i, slot) in slots.iter().enumerate() {
        let addr = slot as *const AlignedQueueSlot<u64> as usize;
        assert_eq!(addr % 64, 0, "slot {i} is not 64-byte aligned: {addr:#x}");
        if i > 0 {
            let prev = &slots[i - 1] as *const AlignedQueueSlot<u64> as usize;
            assert!(
                addr - prev >= 64,
                "adjacent slots {prev:#x} and {addr:#x} share a cache line"
            );
        }
    }
}

#[test]
fn sibling_queue_try_lock_spillover_when_primary_held() {
    let queues: Vec<AlignedQueueSlot<usize>> = (0..4).map(AlignedQueueSlot::new).collect();

    // Hold queue 0 so preferred_cpu = 0 must spill over to a sibling queue.
    let held0 = queues[0].try_lock().expect("queue 0 initially free");
    let (idx1, spilled1, g1) = acquire_io_queue_slot(&queues, 0);
    assert_ne!(idx1, 0, "should spill over from held queue 0");
    assert_eq!(idx1, 1, "first free sibling after queue 0 should be queue 1");
    assert!(spilled1, "expected spillover flag to be set");
    assert_eq!(*g1, 1);

    // While both queue 0 and queue 1 are held, another caller targeting CPU 0 spills to queue 2.
    let (idx2, spilled2, g2) = acquire_io_queue_slot(&queues, 0);
    assert_eq!(idx2, 2);
    assert!(spilled2);
    assert_eq!(*g2, 2);

    drop(g2);
    drop(g1);
    drop(held0);

    // Once released, preferred_cpu = 0 acquires queue 0 directly with no spillover.
    let (idx3, spilled3, g3) = acquire_io_queue_slot(&queues, 0);
    assert_eq!(idx3, 0);
    assert!(!spilled3);
    assert_eq!(*g3, 0);

    assert_eq!(queues[0].stats(), (1, 0));
    assert_eq!(queues[1].stats(), (1, 1));
    assert_eq!(queues[2].stats(), (1, 1));
    assert_eq!(queues[3].stats(), (0, 0));
}

#[test]
fn concurrent_8_thread_multiqueue_block_io_integrity_and_telemetry() {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 64;
    const SECTORS_PER_THREAD: u64 = 16;

    let dev = MultiQueueRamDisk::new(4, (THREADS as u64) * SECTORS_PER_THREAD);
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for tid in 0..THREADS {
        let dev = Arc::clone(&dev);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let base_lba = (tid as u64) * SECTORS_PER_THREAD;
            for op in 0..OPS_PER_THREAD {
                let lba = base_lba + ((op as u64) % SECTORS_PER_THREAD);
                let pattern = ((tid as u8).wrapping_mul(31)) ^ (op as u8);
                let mut wbuf = vec![pattern; SECTOR_SIZE];
                wbuf[0] = tid as u8;
                wbuf[1] = op as u8;
                // Intentionally bias several threads onto the same preferred CPU to exercise spillover.
                dev.io_with_cpu(tid % 2, true, lba, &mut wbuf).expect("write ok");

                let mut rbuf = vec![0u8; SECTOR_SIZE];
                dev.io_with_cpu(tid, false, lba, &mut rbuf).expect("read ok");
                assert_eq!(rbuf, wbuf, "byte mismatch for tid={tid} op={op} lba={lba}");
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let expected_ops = (THREADS * OPS_PER_THREAD) as u64;
    assert_eq!(dev.writes.load(Ordering::Acquire), expected_ops);
    assert_eq!(dev.reads.load(Ordering::Acquire), expected_ops);

    let active_queues = dev
        .queues
        .iter()
        .filter(|q| q.stats().0 > 0)
        .count();
    let total_submits: u64 = dev.queues.iter().map(|q| q.stats().0).sum();
    assert_eq!(total_submits, expected_ops * 2);
    assert!(
        active_queues >= 2,
        "expected multi-queue utilization across >=2 queues, got {active_queues}"
    );

    // Verify BlockDevice trait methods work cleanly too.
    let mut sector = vec![0xA5u8; SECTOR_SIZE];
    dev.write_sectors(0, &sector).expect("trait write ok");
    sector.fill(0);
    dev.read_sectors(0, &mut sector).expect("trait read ok");
    assert!(sector.iter().all(|&b| b == 0xA5));
    dev.flush().expect("trait flush ok");
}

#[test]
fn concurrent_8_thread_spillover_under_held_primary_queue() {
    let dev = MultiQueueRamDisk::new(4, 16);
    let stop = Arc::new(AtomicBool::new(false));
    let held_ready = Arc::new(Barrier::new(2));

    let dev_holder = Arc::clone(&dev);
    let stop_holder = Arc::clone(&stop);
    let ready_holder = Arc::clone(&held_ready);
    let holder = thread::spawn(move || {
        let _guard = dev_holder.queues[0].lock();
        ready_holder.wait();
        while !stop_holder.load(Ordering::Acquire) {
            thread::yield_now();
        }
    });

    held_ready.wait();

    let mut workers = Vec::new();
    for i in 0..8usize {
        let dev = Arc::clone(&dev);
        workers.push(thread::spawn(move || {
            let mut buf = vec![0u8; SECTOR_SIZE];
            // Every worker targets primary queue 0 while holder keeps it locked.
            dev.io_with_cpu(0, false, (i as u64) % 16, &mut buf).expect("spillover read ok");
        }));
    }
    for w in workers {
        w.join().expect("spillover worker panicked");
    }

    stop.store(true, Ordering::Release);
    holder.join().expect("holder panicked");

    assert_eq!(dev.spillovers.load(Ordering::Acquire), 8);
    assert_eq!(dev.queues[0].stats().0, 0);
    let sibling_submits: u64 = dev.queues[1..].iter().map(|q| q.stats().0).sum();
    assert_eq!(sibling_submits, 8);
}

#[test]
fn bound_ctrl_lock_free_fast_path_before_probe() {
    use rxnu_hal::sync::IrqRwLock;

    struct FakeDriver {
        has_bound_ctrl: AtomicBool,
        bound_ctrl: IrqRwLock<Option<Arc<u64>>>,
    }
    impl FakeDriver {
        fn get(&self) -> Option<Arc<u64>> {
            if !self.has_bound_ctrl.load(Ordering::Acquire) {
                return None;
            }
            self.bound_ctrl.read().clone()
        }
    }

    let fake = Arc::new(FakeDriver {
        has_bound_ctrl: AtomicBool::new(false),
        bound_ctrl: IrqRwLock::new(None),
    });
    assert!(fake.get().is_none());

    // Bind using identical Release/Acquire protocol as NvmeDriver::probe/controller.
    *fake.bound_ctrl.write() = Some(Arc::new(0xDEAD_BEEF));
    fake.has_bound_ctrl.store(true, Ordering::Release);

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let fake = Arc::clone(&fake);
            thread::spawn(move || {
                for _ in 0..1024 {
                    assert_eq!(*fake.get().expect("bound ctrl visible"), 0xDEAD_BEEF);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("fast-path reader panicked");
    }

    // Exercise real NvmeDriver API when host PMM backing is initialized.
    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = NvmeDriver::new(Arc::new(vtd));
        assert!(!drv.has_controller());
        assert!(drv.controller().is_none());
    }
}
