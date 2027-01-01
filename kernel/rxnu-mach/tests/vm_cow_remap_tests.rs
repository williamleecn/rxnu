#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::*;
use rxnu_mach::{KernReturn, NamedEntryBacking};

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

#[test]
fn test_zero_copy_subrange_memory_entry_split_live_cross_task_and_align_mask() {
    let mut vm_a = TaskVmSpace::new(false);
    let base_a = vm_a
        .map_mmap_anonymous_lazy(0, false, 4 * PAGE_SIZE, VmProt::RW)
        .unwrap();

    vm_a.write_user_bytes(base_a, b"P0_PRIV!").unwrap();
    vm_a.write_user_bytes(base_a + (PAGE_SIZE as u64), b"P1_INIT!")
        .unwrap();
    vm_a.write_user_bytes(base_a + 2 * (PAGE_SIZE as u64), b"P2_INIT!")
        .unwrap();
    vm_a.write_user_bytes(base_a + 3 * (PAGE_SIZE as u64), b"P3_PRIV!")
        .unwrap();

    assert_eq!(
        vm_a.export_or_pin_shared_range(base_a + 8 * (PAGE_SIZE as u64), PAGE_SIZE, false)
            .err(),
        Some(KernReturn::InvalidAddress)
    );
    let ro_va = vm_a
        .map_fixed_range(0x0000_2200_0000_0000, PAGE_SIZE, b"RO_DATA", VmProt::RO)
        .map(|_| 0x0000_2200_0000_0000u64)
        .unwrap();
    assert_eq!(
        vm_a.export_or_pin_shared_range(ro_va, PAGE_SIZE, true).err(),
        Some(KernReturn::ProtectionFailure)
    );

    let (entry, out_len) = vm_a
        .create_mach_named_memory_entry(2 * PAGE_SIZE, base_a + (PAGE_SIZE as u64), 0x03)
        .unwrap();
    assert_eq!(out_len, (2 * PAGE_SIZE) as u64);
    assert_eq!(vm_a.vma_count(), 4);
    assert!(vm_a.shared_region_info(base_a).is_none());
    assert_eq!(
        vm_a.shared_region_info(base_a + (PAGE_SIZE as u64))
            .map(|(s, w, _)| (s.len(), w)),
        Some((2, true))
    );
    assert!(vm_a
        .shared_region_info(base_a + 3 * (PAGE_SIZE as u64))
        .is_none());

    let (phys_addrs, keep_alive, sim_rw) = match &entry.backing {
        NamedEntryBacking::SharedPages {
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        } => (
            Arc::clone(phys_addrs),
            keep_alive_frames.clone(),
            sim_rw_pages.clone(),
        ),
        _ => panic!("expected zero-copy SharedPages backing"),
    };

    let mut vm_b = TaskVmSpace::new(false);
    let va_b = vm_b
        .map_shared_pages_aligned(
            0,
            true,
            0x0003_FFFF,
            2 * PAGE_SIZE,
            VmProt::RW,
            0,
            phys_addrs,
            keep_alive,
            sim_rw,
        )
        .unwrap();
    assert_eq!(va_b & 0x0003_FFFF, 0, "must honor 256 KiB align_mask!");
    assert_eq!(
        vm_a.shared_backing_key(base_a + (PAGE_SIZE as u64)),
        vm_b.shared_backing_key(va_b),
        "cross-process ulock shared_backing_key must match immediately!"
    );

    assert_eq!(&vm_b.read_user_bytes(va_b, 8).unwrap(), b"P1_INIT!");
    assert_eq!(
        &vm_b.read_user_bytes(va_b + (PAGE_SIZE as u64), 8).unwrap(),
        b"P2_INIT!"
    );
    vm_a.write_user_bytes(base_a + (PAGE_SIZE as u64), b"WEBKIT_A")
        .unwrap();
    assert_eq!(&vm_b.read_user_bytes(va_b, 8).unwrap(), b"WEBKIT_A");

    vm_b.write_user_bytes(va_b + (PAGE_SIZE as u64), b"SAFARI_B")
        .unwrap();
    assert_eq!(
        &vm_a
            .read_user_bytes(base_a + 2 * (PAGE_SIZE as u64), 8)
            .unwrap(),
        b"SAFARI_B"
    );
    assert_eq!(&entry.read_copy_slice(PAGE_SIZE, 8), b"SAFARI_B");

    let (_p_b, pa_c, ka_c, sim_c) = vm_b
        .export_or_pin_shared_range(va_b + (PAGE_SIZE as u64), PAGE_SIZE, true)
        .unwrap();
    let mut vm_c = TaskVmSpace::new(false);
    let va_c = vm_c
        .map_shared_pages_aligned(0, true, 0xFFF, PAGE_SIZE, VmProt::RO, 0, pa_c, ka_c, sim_c)
        .unwrap();

    vm_a.unmap_range(base_a + (PAGE_SIZE as u64), 2 * PAGE_SIZE)
        .unwrap();
    drop(entry);
    vm_b.write_user_bytes(va_b + (PAGE_SIZE as u64), b"LIVE_BC!")
        .unwrap();
    assert_eq!(&vm_c.read_user_bytes(va_c, 8).unwrap(), b"LIVE_BC!");
    assert_eq!(&vm_a.read_user_bytes(base_a, 8).unwrap(), b"P0_PRIV!");
    assert_eq!(
        &vm_a
            .read_user_bytes(base_a + 3 * (PAGE_SIZE as u64), 8)
            .unwrap(),
        b"P3_PRIV!"
    );
}

#[test]
fn test_pinned_second_chance_clock_lru_and_wave13_consts() {
    assert_eq!(MAX_IMMUTABLE_RO_CACHE_FRAMES, 98_304);
    assert_eq!(MAX_EAGER_PREFAULT_CACHED_PAGES, 256);
    assert_eq!(FAULT_READAHEAD_CLUSTER_PAGES, 32);

    let pinned_cid = alloc_file_page_cache_id();
    let pinned_src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid: pinned_cid,
        bytes: vec![0xAA; 2 * PAGE_SIZE],
        reads: AtomicU64::new(0),
        immutable: true,
    });
    assert_eq!(warm_file_page_cache_range(&pinned_src, 0, 2, false), 2);
    assert_eq!(is_global_page_cached(pinned_cid, 0), (true, true));
    assert_eq!(
        is_global_page_cached(pinned_cid, PAGE_SIZE as u64),
        (true, true)
    );

    // Non-immutable ephemeral file (`immutable: false`) is eligible for Clock-LRU eviction!
    let ephem_cid = alloc_file_page_cache_id();
    let ephem_src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid: ephem_cid,
        bytes: vec![0x55; 2 * PAGE_SIZE],
        reads: AtomicU64::new(0),
        immutable: false,
    });
    let mut vm = TaskVmSpace::new(false);
    vm.set_eager_cached_prefault(false);
    let eva = vm
        .map_mmap_file_lazy(
            0,
            false,
            2 * PAGE_SIZE,
            VmProt::RO,
            Arc::clone(&ephem_src),
            0,
            (2 * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm.read_user_bytes(eva, 4).unwrap(), vec![0x55; 4]);
    assert_eq!(
        vm.read_user_bytes(eva + (PAGE_SIZE as u64), 4).unwrap(),
        vec![0x55; 4]
    );
    assert_eq!(is_global_page_cached(ephem_cid, 0), (true, false));
    assert_eq!(
        is_global_page_cached(ephem_cid, PAGE_SIZE as u64),
        (true, false)
    );

    let evicted = trim_global_page_cache_to(0);
    assert!(evicted >= 2);
    assert_eq!(is_global_page_cached(ephem_cid, 0), (false, false));
    assert_eq!(
        is_global_page_cached(ephem_cid, PAGE_SIZE as u64),
        (false, false)
    );
    assert_eq!(is_global_page_cached(pinned_cid, 0), (true, true));
    assert_eq!(
        is_global_page_cached(pinned_cid, PAGE_SIZE as u64),
        (true, true)
    );

    invalidate_global_page_cache_file(pinned_cid);
    invalidate_global_page_cache_file(ephem_cid);
}

#[test]
fn test_m244_zero_btreemap_borrowed_ro_32_page_cluster_sharing_cow_and_lifecycle() {
    let cid = alloc_file_page_cache_id();
    let total_pages = 36usize; // 144 KiB (> 32-page 128 KiB cluster!)
    let mut file_bytes = vec![0u8; total_pages * PAGE_SIZE];
    for p in 0..total_pages {
        let tag = alloc::format!("DYLIB_PAGE_{:02}__", p);
        file_bytes[p * PAGE_SIZE..p * PAGE_SIZE + tag.len()].copy_from_slice(tag.as_bytes());
    }
    let raw_src = Arc::new(MemFileSource {
        cid,
        bytes: file_bytes,
        reads: AtomicU64::new(0),
        immutable: true,
    });
    let src: Arc<dyn FilePageSource> = raw_src.clone();

    let pool_before = immutable_ro_frame_pool_count();

    // Process 1 (`WindowServer`) maps 36 pages RX lazily with 32-page read-ahead enabled.
    let mut vm1 = TaskVmSpace::new(false);
    vm1.set_eager_cached_prefault(true);
    let b1 = vm1
        .map_mmap_file_lazy(
            0,
            false,
            total_pages * PAGE_SIZE,
            VmProt::RX,
            Arc::clone(&src),
            0,
            (total_pages * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm1.resident_page_count(), 0);
    assert_eq!(vm1.resident_btree_entry_count(), 0);

    // Single read at page 0 faults 32 contiguous pages (128 KiB) in ONE `read_at` call & ZERO BTreeMap entries!
    assert_eq!(
        &vm1.read_user_bytes(b1, 15).unwrap(),
        b"DYLIB_PAGE_00__"
    );
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 1);
    assert_eq!(vm1.demand_faults_resolved, 1);
    assert_eq!(vm1.borrowed_ro_page_count(), 32);
    assert_eq!(vm1.resident_btree_entry_count(), 0);
    assert_eq!(vm1.resident_page_count(), 32);
    let pool_after_vm1 = immutable_ro_frame_pool_count();
    assert!(pool_after_vm1 >= pool_before + 32);

    // Reading page 31 hits already-installed PTE_BORROWED_RO with 0 new faults & 0 new `read_at`s!
    assert_eq!(
        &vm1.read_user_bytes(b1 + 31 * (PAGE_SIZE as u64), 15)
            .unwrap(),
        b"DYLIB_PAGE_31__"
    );
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 1);
    assert_eq!(vm1.demand_faults_resolved, 1);

    // Process 2 (`Safari`) mmaps all 36 pages with eager cached prefault:
    // the 32 cached pages install eagerly via `map_4k_borrowed_ro_slice` with 0 faults & 0 new frames!
    let mut vm2 = TaskVmSpace::new(false);
    vm2.set_eager_cached_prefault(true);
    let b2 = vm2
        .map_mmap_file_lazy(
            0,
            false,
            total_pages * PAGE_SIZE,
            VmProt::RO,
            Arc::clone(&src),
            0,
            (total_pages * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm2.borrowed_ro_page_count(), 32);
    assert_eq!(vm2.resident_btree_entry_count(), 0);
    assert_eq!(vm2.demand_faults_resolved, 0);
    assert!(immutable_ro_frame_pool_count() >= pool_after_vm1);
    assert_eq!(
        vm1.translate_borrowed_ro_vaddr(b1 + 17 * (PAGE_SIZE as u64)),
        vm2.translate_borrowed_ro_vaddr(b2 + 17 * (PAGE_SIZE as u64)),
        "Process 1 and Process 2 must share the exact same PTE_BORROWED_RO frame address!"
    );

    // Process 3 (`dyld` `__DATA_CONST` relocation pattern): `RO -> mprotect(RW) -> write page 5 -> mprotect(RO)`.
    let mut vm3 = TaskVmSpace::new(false);
    vm3.set_eager_cached_prefault(true);
    let b3 = vm3
        .map_mmap_file_lazy(
            0,
            false,
            8 * PAGE_SIZE,
            VmProt::RO,
            Arc::clone(&src),
            0,
            (8 * PAGE_SIZE) as u64,
        )
        .unwrap();
    assert_eq!(vm3.borrowed_ro_page_count(), 8);
    assert_eq!(vm3.resident_btree_entry_count(), 0);

    vm3.mprotect_region(b3, 8 * PAGE_SIZE, VmProt::RW).unwrap();
    // Borrowed PTEs stay read-only (`PTE_BORROWED_RO`) across `mprotect(RW)` until an actual write traps CoW!
    assert_eq!(vm3.borrowed_ro_page_count(), 8);
    assert_eq!(vm3.resident_btree_entry_count(), 0);

    vm3.write_user_bytes(b3 + 5 * (PAGE_SIZE as u64), b"RELOC_PTR_FIXED")
        .unwrap();
    assert_eq!(vm3.cow_faults_resolved, 1);
    assert_eq!(vm3.borrowed_ro_page_count(), 7);
    assert_eq!(vm3.resident_btree_entry_count(), 1);
    assert!(vm3
        .translate_borrowed_ro_vaddr(b3 + 5 * (PAGE_SIZE as u64))
        .is_none());
    assert!(vm3
        .translate_borrowed_ro_vaddr(b3 + 6 * (PAGE_SIZE as u64))
        .is_some());

    vm3.mprotect_region(b3, 8 * PAGE_SIZE, VmProt::RO).unwrap();
    assert_eq!(
        vm3.write_user_bytes(b3 + 6 * (PAGE_SIZE as u64), b"DENY"),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(
        &vm3.read_user_bytes(b3 + 5 * (PAGE_SIZE as u64), 15).unwrap(),
        b"RELOC_PTR_FIXED"
    );
    // Process 1 & Process 2's shared page 5 in IMMUTABLE_RO_FRAME_POOL is 100% untouched!
    assert_eq!(
        &vm1.read_user_bytes(b1 + 5 * (PAGE_SIZE as u64), 15).unwrap(),
        b"DYLIB_PAGE_05__"
    );
    assert_eq!(
        &vm2.read_user_bytes(b2 + 5 * (PAGE_SIZE as u64), 15).unwrap(),
        b"DYLIB_PAGE_05__"
    );

    // Read-only `export_or_pin_shared_range` on a borrowed-RO page copies out cleanly without polluting cache!
    let (_prot, _pas, _ka, _sim) = vm2
        .export_or_pin_shared_range(b2 + 2 * (PAGE_SIZE as u64), PAGE_SIZE, false)
        .unwrap();
    assert_eq!(vm2.borrowed_ro_page_count(), 31);
    assert_eq!(vm2.resident_btree_entry_count(), 1);

    // `mprotect(PROT_NONE)` unmaps borrowed PTEs; partial `unmap_range` and `reset_for_execve` clean up 100%!
    vm1.mprotect_region(b1, 4 * PAGE_SIZE, VmProt::NONE).unwrap();
    assert_eq!(vm1.borrowed_ro_page_count(), 28);
    vm1.unmap_range(b1 + 4 * (PAGE_SIZE as u64), 8 * PAGE_SIZE)
        .unwrap();
    assert_eq!(vm1.borrowed_ro_page_count(), 20);
    vm1.reset_for_execve();
    assert_eq!(vm1.borrowed_ro_page_count(), 0);
    assert_eq!(vm1.resident_page_count(), 0);

    // Trimming global cache skips unpinned immutable borrowed-RO entries (`cached_ro_phys / sim_ro_phys != 0`)!
    let _ = trim_global_page_cache_to(0);
    assert_eq!(is_global_page_cached(cid, 0), (true, false));

    invalidate_global_page_cache_file(cid);
}
