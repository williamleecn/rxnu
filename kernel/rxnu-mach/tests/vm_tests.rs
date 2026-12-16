#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::{PagePerms, PAGE_SIZE};
use rxnu_mach::vm::*;
use rxnu_mach::{KernReturn, NamedEntryBacking};

struct MemFileSource {
    cid: u64,
    bytes: Vec<u8>,
    reads: AtomicU64,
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
}

#[test]
fn test_vma_interval_splitting_map_fixed_mprotect_munmap_and_page_cache() {
    let cid = alloc_file_page_cache_id();
    let mut raw_file = vec![0u8; 6000]; // 1 full page (4096B) + 1904B partial second page
    raw_file[0..8].copy_from_slice(b"__TEXT00");
    raw_file[4096..4104].copy_from_slice(b"__DATA00");
    raw_file[5992..6000].copy_from_slice(b"TAIL_END");
    let src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid,
        bytes: raw_file,
        reads: AtomicU64::new(0),
    });

    let mut vm1 = TaskVmSpace::new(false);
    // 1. Reserve 5-page (20 KiB) span as PROT_NONE (dyld pattern!)
    let base = vm1
        .map_mmap_anonymous_lazy(0, false, 5 * PAGE_SIZE, VmProt::NONE)
        .unwrap();
    assert_eq!(vm1.vma_count(), 1);
    assert_eq!(vm1.resident_page_count(), 0);
    // PROT_NONE access must fail with ProtectionFailure!
    assert_eq!(
        vm1.read_user_bytes(base, 8),
        Err(KernReturn::ProtectionFailure)
    );

    // 2. MAP_FIXED __TEXT at [base, base + 4096) RX from file_off=0
    vm1.map_mmap_file_lazy(base, true, PAGE_SIZE, VmProt::RX, Arc::clone(&src), 0, 4096)
        .unwrap();
    // 3. MAP_FIXED __DATA at [base + 4096, base + 3*4096) RW with valid_bytes=1904 and BSS tail (8192 - 1904 = 6288B)!
    vm1.map_mmap_file_lazy(
        base + 4096,
        true,
        2 * PAGE_SIZE,
        VmProt::RW,
        Arc::clone(&src),
        4096,
        1904,
    )
    .unwrap();
    // VMAs are now: [base..+4K RX], [base+4K..+12K RW], [base+12K..+20K PROT_NONE]!
    assert_eq!(vm1.vma_count(), 3);
    assert_eq!(vm1.resident_page_count(), 0);

    // 4. Read spanning __TEXT -> __DATA boundary (multi-VMA auto-fault!)
    let cross = vm1.read_user_bytes(base + 4092, 12).unwrap();
    assert_eq!(&cross[0..4], &[0, 0, 0, 0]);
    assert_eq!(&cross[4..12], b"__DATA00");
    // Verify partial tail + BSS zeroing on page 1 and pure BSS page 2!
    assert_eq!(
        &vm1.read_user_bytes(base + 4096 + 1896, 16).unwrap(),
        b"TAIL_END\0\0\0\0\0\0\0\0"
    );
    assert_eq!(&vm1.read_user_bytes(base + 8192, 8).unwrap(), &[0u8; 8]);

    // 5. Private CoW write to __DATA page 1 must NOT pollute PageCache for a second process `vm2`!
    vm1.write_user_bytes(base + 4096, b"PRIV_MOD").unwrap();
    assert_eq!(vm1.cow_faults_resolved, 1);

    let mut vm2 = TaskVmSpace::new(false);
    let (_, hits_before, _) = global_page_cache_stats();
    let b2 = vm2
        .map_mmap_file_lazy(0, false, PAGE_SIZE, VmProt::RO, Arc::clone(&src), 4096, 1904)
        .unwrap();
    assert_eq!(&vm2.read_user_bytes(b2, 8).unwrap(), b"__DATA00");
    let (_, hits_after, _) = global_page_cache_stats();
    assert_eq!(
        hits_after,
        hits_before + 1,
        "second process must hit GLOBAL_FILE_PAGE_CACHE!"
    );

    // 6. Sub-range mprotect (`RW -> RO`, like `__DATA_CONST` hardening!) and sub-range munmap!
    vm1.mprotect_region(base + 4096, PAGE_SIZE, VmProt::RO)
        .unwrap();
    assert_eq!(
        vm1.write_user_bytes(base + 4096, b"FAIL"),
        Err(KernReturn::ProtectionFailure)
    );
    // Second page of __DATA (`base + 8192`) remains RW!
    vm1.write_user_bytes(base + 8192, b"BSS_OK!!").unwrap();
    assert_eq!(&vm1.read_user_bytes(base + 8192, 8).unwrap(), b"BSS_OK!!");

    vm1.unmap_range(base + 4096, PAGE_SIZE).unwrap();
    assert_eq!(
        vm1.read_user_bytes(base + 4096, 4),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(&vm1.read_user_bytes(base, 8).unwrap(), b"__TEXT00");
    invalidate_global_page_cache_file(cid);
}

#[test]
fn test_read_user_u64_and_batched_multipage_protect_unmap() {
    let mut vm = TaskVmSpace::new(false);
    let base = vm
        .map_mmap_anonymous_lazy(0, false, 4 * PAGE_SIZE, VmProt::RW)
        .unwrap();

    let v_aligned: u64 = 0x1122_3344_5566_7788;
    let v_unaligned: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let v_page_end: u64 = 0x0102_0304_0506_0708;
    let v_cross_page: u64 = 0xA1B2_C3D4_E5F6_0718;
    let v_p2: u64 = 0x5258_4E55_2026_0002;
    let v_p3: u64 = 0x5258_4E55_2026_0003;

    vm.write_user_bytes(base, &v_aligned.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + 13, &v_unaligned.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + 0xFF0, &v_page_end.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + 0xFFF, &v_cross_page.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + (2 * PAGE_SIZE as u64), &v_p2.to_le_bytes())
        .unwrap();
    vm.write_user_bytes(base + (3 * PAGE_SIZE as u64), &v_p3.to_le_bytes())
        .unwrap();

    assert_eq!(vm.read_user_u64(base), Ok(v_aligned));
    assert_eq!(vm.read_user_u64(base + 13), Ok(v_unaligned));
    assert_eq!(vm.read_user_u64(base + 0xFF0), Ok(v_page_end));
    assert_eq!(vm.read_user_u64(base + 0xFFF), Ok(v_cross_page));
    assert_eq!(vm.read_user_u64(base + (2 * PAGE_SIZE as u64)), Ok(v_p2));
    assert_eq!(vm.read_user_u64(base + (3 * PAGE_SIZE as u64)), Ok(v_p3));

    assert_eq!(
        vm.read_user_u64(base + (4 * PAGE_SIZE as u64)),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        vm.read_user_u64(base + (4 * PAGE_SIZE as u64) - 4),
        Err(KernReturn::InvalidAddress)
    );

    vm.protect_range(base + (PAGE_SIZE as u64), 2 * PAGE_SIZE, VmProt::RO)
        .unwrap();
    assert_eq!(
        vm.write_user_bytes(base + (PAGE_SIZE as u64), b"NOPE"),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(vm.read_user_u64(base + 0xFFF), Ok(v_cross_page));
    assert_eq!(vm.read_user_u64(base + (2 * PAGE_SIZE as u64)), Ok(v_p2));
    vm.protect_range(base + (2 * PAGE_SIZE as u64), PAGE_SIZE, VmProt::NONE)
        .unwrap();
    assert_eq!(
        vm.read_user_u64(base + (2 * PAGE_SIZE as u64)),
        Err(KernReturn::ProtectionFailure)
    );

    vm.unmap_range(base + (PAGE_SIZE as u64), 2 * PAGE_SIZE)
        .unwrap();
    assert_eq!(
        vm.read_user_u64(base + 0xFFF),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        vm.read_user_u64(base + (PAGE_SIZE as u64)),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        vm.read_user_u64(base + (2 * PAGE_SIZE as u64)),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(vm.read_user_u64(base), Ok(v_aligned));
    assert_eq!(vm.read_user_u64(base + (3 * PAGE_SIZE as u64)), Ok(v_p3));
}

#[test]
fn test_multi_vma_copy_page_boundary_cstring_and_coalesced_mirror_shared_phys() {
    let mut vm = TaskVmSpace::new(false);

    let base = 0x0000_2000_0000_0000u64;
    vm.map_mmap_anonymous_lazy(base, false, 2 * PAGE_SIZE, VmProt::RW)
        .unwrap();
    vm.map_mmap_anonymous_lazy(base + 2 * (PAGE_SIZE as u64), false, PAGE_SIZE, VmProt::RW)
        .unwrap();
    vm.map_fixed_range(
        base + 3 * (PAGE_SIZE as u64),
        PAGE_SIZE,
        b"RO_TAIL_SEGMENT!",
        VmProt::RO,
    )
    .unwrap();
    assert_eq!(vm.vma_count(), 3);

    let span_payload: Vec<u8> = (0..5000usize).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    let write_start = base + (PAGE_SIZE as u64) - 200;
    vm.write_user_bytes(write_start, &span_payload).unwrap();
    assert_eq!(
        vm.read_user_bytes(write_start, span_payload.len()).unwrap(),
        span_payload
    );

    let before_ro_err = vm.read_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, 12).unwrap();
    assert_eq!(
        vm.write_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, b"0123456789AB"),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(
        vm.read_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, 12).unwrap(),
        before_ro_err
    );
    let rw_to_ro = vm
        .read_user_bytes(base + 3 * (PAGE_SIZE as u64) - 4, 20)
        .unwrap();
    assert_eq!(&rw_to_ro[4..20], b"RO_TAIL_SEGMENT!");

    let long_s: String = (0..220).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let mut long_c = long_s.as_bytes().to_vec();
    long_c.push(0);
    let straddle_va = base + (PAGE_SIZE as u64) - 37;
    vm.write_user_bytes(straddle_va, &long_c).unwrap();
    assert_eq!(vm.read_user_cstring(straddle_va, 1024), Ok(long_s));

    let solo_page = 0x0000_2100_0000_0000u64;
    vm.map_mmap_anonymous_lazy(solo_page, false, PAGE_SIZE, VmProt::RW)
        .unwrap();
    vm.write_user_bytes(solo_page + (PAGE_SIZE as u64) - 6, b"rxnu!\0")
        .unwrap();
    assert_eq!(
        vm.read_user_cstring(solo_page + (PAGE_SIZE as u64) - 6, 1024),
        Ok(String::from("rxnu!"))
    );
    vm.write_user_bytes(solo_page + (PAGE_SIZE as u64) - 4, b"ABCD")
        .unwrap();
    assert_eq!(
        vm.read_user_cstring(solo_page + (PAGE_SIZE as u64) - 4, 1024),
        Err(KernReturn::InvalidAddress)
    );

    let mut mirror_vm = TaskVmSpace::new(false);
    let sc_base = 0x0000_7FF8_0020_0000u64;
    let pages = [
        (sc_base, 0x9000_0000, PagePerms::USER_RX),
        (sc_base + 0x1000, 0x9000_5000, PagePerms::USER_RX),
        (sc_base + 0x2000, 0x9000_9000, PagePerms::USER_RX),
        (sc_base + 0x3000, 0x9001_0000, PagePerms::USER_RW),
        (sc_base + 0x4000, 0x9001_4000, PagePerms::USER_RW),
        (sc_base + 0x8000, 0x9002_0000, PagePerms::USER_RO),
    ];
    mirror_vm.mirror_shared_phys_mappings(&pages).unwrap();
    assert_eq!(mirror_vm.vma_count(), 3);
    assert_eq!(mirror_vm.resident_page_count(), 6);
    assert_eq!(
        mirror_vm.query_vm_region(sc_base),
        Some((sc_base, 3 * (PAGE_SIZE as u64), VmProt::RX))
    );
    assert_eq!(
        mirror_vm.query_vm_region(sc_base + 0x3000),
        Some((sc_base + 0x3000, 2 * (PAGE_SIZE as u64), VmProt::RW))
    );
    assert_eq!(
        mirror_vm.query_vm_region(sc_base + 0x8000),
        Some((sc_base + 0x8000, PAGE_SIZE as u64, VmProt::RO))
    );
    mirror_vm
        .write_user_bytes(sc_base + 0x3FF8, b"SHARED_CACHE_RW!")
        .unwrap();
    assert_eq!(
        &mirror_vm.read_user_bytes(sc_base + 0x3FF8, 16).unwrap(),
        b"SHARED_CACHE_RW!"
    );
    mirror_vm
        .unmap_range(sc_base + 0x1000, PAGE_SIZE)
        .unwrap();
    assert_eq!(
        mirror_vm.query_vm_region(sc_base),
        Some((sc_base, PAGE_SIZE as u64, VmProt::RX))
    );
    assert_eq!(
        mirror_vm.query_vm_region(sc_base + 0x2000),
        Some((sc_base + 0x2000, PAGE_SIZE as u64, VmProt::RX))
    );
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

    // Error guards: unmapped range -> InvalidAddress; writable request on RO VMA -> ProtectionFailure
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

    // Pin ONLY middle 2 pages `[base_a + 4K .. base_a + 12K)` via `create_mach_named_memory_entry`
    let (entry, out_len) = vm_a
        .create_mach_named_memory_entry(2 * PAGE_SIZE, base_a + (PAGE_SIZE as u64), 0x03)
        .unwrap();
    assert_eq!(out_len, (2 * PAGE_SIZE) as u64);
    // Process A's 4-page VMA split into `[base..+4K]`, `[base+4K..+12K DriverSharedPhys]`, `[base+12K..+16K]` (+ ro_va = 4)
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

    // Map into Process B (`Safari` UIProcess) with 256 KiB alignment (`align_mask = 0x3_FFFF`)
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

    // Process B sees initial bytes AND live writes from Process A AFTER mach_vm_map!
    assert_eq!(&vm_b.read_user_bytes(va_b, 8).unwrap(), b"P1_INIT!");
    assert_eq!(
        &vm_b.read_user_bytes(va_b + (PAGE_SIZE as u64), 8).unwrap(),
        b"P2_INIT!"
    );
    vm_a.write_user_bytes(base_a + (PAGE_SIZE as u64), b"WEBKIT_A")
        .unwrap();
    assert_eq!(&vm_b.read_user_bytes(va_b, 8).unwrap(), b"WEBKIT_A");

    // Process B writes back -> Process A and `read_copy_slice` observe it live!
    vm_b.write_user_bytes(va_b + (PAGE_SIZE as u64), b"SAFARI_B")
        .unwrap();
    assert_eq!(
        &vm_a
            .read_user_bytes(base_a + 2 * (PAGE_SIZE as u64), 8)
            .unwrap(),
        b"SAFARI_B"
    );
    assert_eq!(&entry.read_copy_slice(PAGE_SIZE, 8), b"SAFARI_B");

    // Re-share sub-page 1 of Process B into Process C (`mach_vm_remap` / chained share)
    let (_p_b, pa_c, ka_c, sim_c) = vm_b
        .export_or_pin_shared_range(va_b + (PAGE_SIZE as u64), PAGE_SIZE, true)
        .unwrap();
    let mut vm_c = TaskVmSpace::new(false);
    let va_c = vm_c
        .map_shared_pages_aligned(0, true, 0xFFF, PAGE_SIZE, VmProt::RO, 0, pa_c, ka_c, sim_c)
        .unwrap();

    // Unmap Process A's shared middle range AND drop `entry`: Process B & C retain live backing without UAF!
    vm_a.unmap_range(base_a + (PAGE_SIZE as u64), 2 * PAGE_SIZE)
        .unwrap();
    drop(entry);
    vm_b.write_user_bytes(va_b + (PAGE_SIZE as u64), b"LIVE_BC!")
        .unwrap();
    assert_eq!(&vm_c.read_user_bytes(va_c, 8).unwrap(), b"LIVE_BC!");
    // Process A's surrounding private pages 0 & 3 remain untouched!
    assert_eq!(&vm_a.read_user_bytes(base_a, 8).unwrap(), b"P0_PRIV!");
    assert_eq!(
        &vm_a
            .read_user_bytes(base_a + 3 * (PAGE_SIZE as u64), 8)
            .unwrap(),
        b"P3_PRIV!"
    );
}

#[test]
fn test_map_jit_lazy_1gib_reservation_rwx_and_mprotect_region_raw() {
    assert_eq!(
        VmProt::from_mach_prot(0x07),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(VmProt::from_mach_prot_for_jit(0x07, true), Ok(VmProt::RWX));
    assert_eq!(
        VmProt::RWX.to_page_perms(),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(
        VmProt::RWX.to_page_perms_allow_jit(true),
        Ok(PagePerms::USER_RWX)
    );

    let mut vm = TaskVmSpace::new(false);
    // JavaScriptCore `FixedVMPool` 1 GiB lazy `MAP_JIT` reservation allocates 0 frames up front!
    let jit_size = 1024 * 1024 * 1024;
    let jit_base = vm
        .map_mmap_anonymous_jit_lazy(0, false, jit_size, VmProt::RWX)
        .unwrap();
    assert_eq!(vm.resident_page_count(), 0);
    assert!(vm.is_jit_vaddr(jit_base));
    assert_eq!(
        vm.query_vm_region(jit_base),
        Some((jit_base, jit_size as u64, VmProt::RWX))
    );

    // Emit JIT stub (`mov rax, rdi; ret`) into page 0 and page 1
    let stub = [0x48u8, 0x89, 0xF8, 0xC3];
    vm.write_user_bytes(jit_base, &stub).unwrap();
    vm.write_user_bytes(jit_base + (PAGE_SIZE as u64), &stub)
        .unwrap();
    assert_eq!(vm.resident_page_count(), 2);

    // Split sub-range transitions on `MAP_JIT` VMA: `RWX -> RX -> NONE -> RWX`
    vm.mprotect_region_raw(jit_base, PAGE_SIZE, 0x05).unwrap();
    assert!(vm.is_jit_vaddr(jit_base));
    assert_eq!(
        vm.write_user_bytes(jit_base, &[0x90]),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(&vm.read_user_bytes(jit_base, 4).unwrap(), &stub);

    vm.mprotect_region_raw(jit_base, PAGE_SIZE, 0x00).unwrap();
    assert_eq!(
        vm.read_user_bytes(jit_base, 4),
        Err(KernReturn::ProtectionFailure)
    );

    vm.mprotect_region_raw(jit_base, PAGE_SIZE, 0x07).unwrap();
    assert_eq!(&vm.read_user_bytes(jit_base, 4).unwrap(), &stub);
    vm.write_user_bytes(jit_base + 4, &[0x90, 0x90]).unwrap();
    assert_eq!(
        &vm.read_user_bytes(jit_base, 6).unwrap(),
        &[0x48, 0x89, 0xF8, 0xC3, 0x90, 0x90]
    );

    // Non-JIT VMA MUST reject `mprotect(..., PROT_READ | PROT_WRITE | PROT_EXEC)` (`W^X` enforced!)
    let normal_rw = vm
        .map_mmap_anonymous_lazy(0, false, PAGE_SIZE, VmProt::RW)
        .unwrap();
    assert!(!vm.is_jit_vaddr(normal_rw));
    assert_eq!(
        vm.mprotect_region_raw(normal_rw, PAGE_SIZE, 0x07),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(
        vm.query_vm_region(normal_rw),
        Some((normal_rw, PAGE_SIZE as u64, VmProt::RW))
    );
}

#[test]
fn test_pinned_second_chance_clock_lru_and_wave12_consts() {
    assert_eq!(MAX_EAGER_PREFAULT_CACHED_PAGES, 32);
    assert_eq!(FAULT_READAHEAD_CLUSTER_PAGES, 16);

    let pinned_cid = alloc_file_page_cache_id();
    let pinned_src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid: pinned_cid,
        bytes: vec![0xAA; 2 * PAGE_SIZE],
        reads: AtomicU64::new(0),
    });
    assert_eq!(warm_file_page_cache_range(&pinned_src, 0, 2, false), 2);
    assert_eq!(is_global_page_cached(pinned_cid, 0), (true, true));
    assert_eq!(
        is_global_page_cached(pinned_cid, PAGE_SIZE as u64),
        (true, true)
    );

    let ephem_cid = alloc_file_page_cache_id();
    let ephem_src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid: ephem_cid,
        bytes: vec![0x55; 2 * PAGE_SIZE],
        reads: AtomicU64::new(0),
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

    // Trimming cache to 0 evicts all unpinned entries via Clock-LRU while preserving all pinned boot frames!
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

    // Clean up test cache IDs
    invalidate_global_page_cache_file(pinned_cid);
    invalidate_global_page_cache_file(ephem_cid);
}
