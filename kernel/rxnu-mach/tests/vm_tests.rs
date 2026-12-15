#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::*;
use rxnu_mach::KernReturn;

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
    assert_eq!(&vm1.read_user_bytes(base + 4096 + 1896, 16).unwrap(), b"TAIL_END\0\0\0\0\0\0\0\0");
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
    assert_eq!(hits_after, hits_before + 1, "second process must hit GLOBAL_FILE_PAGE_CACHE!");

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
    // Cross-page write & read at offset 0xFFF..0x1007 (1B in page 0, 7B in page 1)
    vm.write_user_bytes(base + 0xFFF, &v_cross_page.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + (2 * PAGE_SIZE as u64), &v_p2.to_le_bytes()).unwrap();
    vm.write_user_bytes(base + (3 * PAGE_SIZE as u64), &v_p3.to_le_bytes()).unwrap();

    assert_eq!(vm.read_user_u64(base), Ok(v_aligned));
    assert_eq!(vm.read_user_u64(base + 13), Ok(v_unaligned));
    assert_eq!(vm.read_user_u64(base + 0xFF0), Ok(v_page_end));
    assert_eq!(vm.read_user_u64(base + 0xFFF), Ok(v_cross_page));
    assert_eq!(vm.read_user_u64(base + (2 * PAGE_SIZE as u64)), Ok(v_p2));
    assert_eq!(vm.read_user_u64(base + (3 * PAGE_SIZE as u64)), Ok(v_p3));

    // Unmapped & straddling-into-unmapped addresses must return InvalidAddress
    assert_eq!(
        vm.read_user_u64(base + (4 * PAGE_SIZE as u64)),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        vm.read_user_u64(base + (4 * PAGE_SIZE as u64) - 4),
        Err(KernReturn::InvalidAddress)
    );

    // Multi-page protect_range (pages 1..3 -> RO, then page 2 -> NONE)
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

    // Multi-page unmap_range across pages 1..3 leaves page 0 and page 3 intact
    vm.unmap_range(base + (PAGE_SIZE as u64), 2 * PAGE_SIZE)
        .unwrap();
    assert_eq!(vm.read_user_u64(base + 0xFFF), Err(KernReturn::InvalidAddress));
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
