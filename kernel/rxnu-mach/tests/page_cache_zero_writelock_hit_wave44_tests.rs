#![forbid(unsafe_code)]

//! Wave 44 Track 9 Integration Tests:
//! 100% Zero-Write-Lock `GLOBAL_FILE_PAGE_CACHE` Hit Fast-Path Across All 64 Shards.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, is_global_page_cached,
    read_cached_hw_page_slice, warm_file_page_cache_range, FilePageSource, TaskVmSpace, VmProt,
};
use rxnu_mach::KernReturn;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn lock_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

struct MemFileSource {
    cid: u64,
    bytes: Vec<u8>,
    reads: AtomicU64,
    immutable: bool,
}

impl FilePageSource for MemFileSource {
    fn cache_id(&self) -> u64 {
        self.cid
    }
    fn file_len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let off = file_offset as usize;
        if off >= self.bytes.len() {
            return Ok(0);
        }
        let take = (self.bytes.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&self.bytes[off..off + take]);
        Ok(take)
    }
    fn is_immutable_backing(&self) -> bool {
        self.immutable
    }
}

fn make_patterned_bytes(pages: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; pages * PAGE_SIZE];
    for p in 0..pages {
        let base = p * PAGE_SIZE;
        let fill = seed.wrapping_add(p as u8);
        out[base..base + PAGE_SIZE].fill(fill);
        out[base] = 0x5A ^ (p as u8);
    }
    out
}

#[test]
fn concurrent_8_thread_is_global_page_cached_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let num_pages = 64;
    let cid = alloc_file_page_cache_id();
    let src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid,
        bytes: make_patterned_bytes(num_pages, 0x11),
        reads: AtomicU64::new(0),
        immutable: true,
    });
    assert_eq!(warm_file_page_cache_range(&src, 0, num_pages, false), num_pages);

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..64usize {
                let p = (tid * 7 + round) % num_pages;
                assert_eq!(is_global_page_cached(cid, (p * PAGE_SIZE) as u64), (true, true));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    invalidate_global_page_cache_file(cid);

    assert_eq!(spin, 0, "8-thread is_global_page_cached must take 0 spinlocks");
    assert_eq!(rw_write, 0, "8-thread is_global_page_cached must take 0 rw write locks");
    assert!(
        rw_read >= 8 * 64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 64
    );
}

#[test]
fn concurrent_8_thread_read_cached_hw_page_slice_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let num_pages = 64;
    let cid = alloc_file_page_cache_id();
    let src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid,
        bytes: make_patterned_bytes(num_pages, 0x33),
        reads: AtomicU64::new(0),
        immutable: true,
    });
    assert_eq!(warm_file_page_cache_range(&src, 0, num_pages, false), num_pages);

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; 16];
            b.wait();
            for round in 0..64usize {
                let p = (tid * 5 + round) % num_pages;
                let n = read_cached_hw_page_slice(cid, (p * PAGE_SIZE) as u64, 0, &mut buf)
                    .expect("cached page slice hit");
                assert_eq!(n, 16);
                assert_eq!(buf[0], 0x5A ^ (p as u8));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    invalidate_global_page_cache_file(cid);

    assert_eq!(spin, 0, "8-thread cached slice reads must take 0 spinlocks");
    assert_eq!(rw_write, 0, "8-thread cached slice reads must take 0 rw write locks");
    assert!(
        rw_read >= 8 * 64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * 64
    );
}

#[test]
fn concurrent_8_thread_demand_fault_on_populated_cache_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let num_pages = 32;
    let cid = alloc_file_page_cache_id();
    let raw_src = Arc::new(MemFileSource {
        cid,
        bytes: make_patterned_bytes(num_pages, 0x77),
        reads: AtomicU64::new(0),
        immutable: false,
    });
    let src: Arc<dyn FilePageSource> = raw_src.clone();
    assert_eq!(warm_file_page_cache_range(&src, 0, num_pages, false), num_pages);
    let reads_after_warm = raw_src.reads.load(Ordering::SeqCst);

    // Pre-create 8 independent simulated TaskVmSpaces with lazy RO mappings (no eager prefault).
    let span = num_pages * PAGE_SIZE;
    let mut tasks = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut vm = TaskVmSpace::new(false);
        vm.set_eager_cached_prefault(false);
        let va = vm
            .map_mmap_file_lazy(0, false, span, VmProt::RO, Arc::clone(&src), 0, span as u64)
            .unwrap();
        tasks.push((vm, va));
    }

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for (mut vm, va) in tasks {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for p in 0..num_pages {
                let addr = va + (p * PAGE_SIZE) as u64;
                let got = vm.read_user_bytes(addr, 4).unwrap();
                assert_eq!(got[0], 0x5A ^ (p as u8));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    let reads_after_faults = raw_src.reads.load(Ordering::SeqCst);
    invalidate_global_page_cache_file(cid);

    assert_eq!(reads_after_faults, reads_after_warm, "all faults must hit cache");
    assert_eq!(spin, 0, "8-thread cached demand faults must take 0 spinlocks");
    assert_eq!(rw_write, 0, "8-thread cached demand faults must take 0 rw write locks");
    assert!(
        rw_read >= 8 * num_pages as u64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * num_pages
    );
}

#[test]
fn concurrent_8_thread_unpinned_ephemeral_demand_fault_hit_zero_writelock() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let num_pages = 16;
    let cid = alloc_file_page_cache_id();
    let raw_src = Arc::new(MemFileSource {
        cid,
        bytes: make_patterned_bytes(num_pages, 0x99),
        reads: AtomicU64::new(0),
        immutable: false,
    });
    let src: Arc<dyn FilePageSource> = raw_src.clone();

    // Populate cache via a single warmup TaskVmSpace.
    let span = num_pages * PAGE_SIZE;
    {
        let mut warm_vm = TaskVmSpace::new(false);
        warm_vm.set_eager_cached_prefault(false);
        let va = warm_vm
            .map_mmap_file_lazy(0, false, span, VmProt::RO, Arc::clone(&src), 0, span as u64)
            .unwrap();
        for p in 0..num_pages {
            let got = warm_vm.read_user_bytes(va + (p * PAGE_SIZE) as u64, 4).unwrap();
            assert_eq!(got[0], 0x5A ^ (p as u8));
        }
    }
    assert_eq!(is_global_page_cached(cid, 0), (true, false));
    let reads_after_warm = raw_src.reads.load(Ordering::SeqCst);

    let mut tasks = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut vm = TaskVmSpace::new(false);
        vm.set_eager_cached_prefault(false);
        let va = vm
            .map_mmap_file_lazy(0, false, span, VmProt::RO, Arc::clone(&src), 0, span as u64)
            .unwrap();
        tasks.push((vm, va));
    }

    let barrier = Arc::new(Barrier::new(8));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for (mut vm, va) in tasks {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for p in 0..num_pages {
                let addr = va + (p * PAGE_SIZE) as u64;
                let got = vm.read_user_bytes(addr, 4).unwrap();
                assert_eq!(got[0], 0x5A ^ (p as u8));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    let reads_after_faults = raw_src.reads.load(Ordering::SeqCst);
    invalidate_global_page_cache_file(cid);

    assert_eq!(reads_after_faults, reads_after_warm, "all ephemeral faults must hit cache");
    assert_eq!(spin, 0, "8-thread unpinned cache hits must take 0 spinlocks");
    assert_eq!(rw_write, 0, "8-thread unpinned cache hits must take 0 rw write locks");
    assert!(
        rw_read >= 8 * num_pages as u64,
        "expected >= {} rw_read acquisitions, got {rw_read}",
        8 * num_pages
    );
}
