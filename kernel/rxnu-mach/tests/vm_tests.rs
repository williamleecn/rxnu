#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::{PagePerms, PAGE_SIZE};
use rxnu_mach::vm::*;
use rxnu_mach::KernReturn;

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
fn test_vma_interval_splitting_map_fixed_mprotect_munmap_and_page_cache() {
    let cid = alloc_file_page_cache_id();
    let mut raw_file = vec![0u8; 6000];
    raw_file[0..8].copy_from_slice(b"__TEXT00");
    raw_file[4096..4104].copy_from_slice(b"__DATA00");
    raw_file[5992..6000].copy_from_slice(b"TAIL_END");
    let src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
        cid,
        bytes: raw_file,
        reads: AtomicU64::new(0),
        immutable: true,
    });

    let mut vm1 = TaskVmSpace::new(false);
    let base = vm1
        .map_mmap_anonymous_lazy(0, false, 5 * PAGE_SIZE, VmProt::NONE)
        .unwrap();
    assert_eq!(vm1.vma_count(), 1);
    assert_eq!(vm1.resident_page_count(), 0);
    assert_eq!(
        vm1.read_user_bytes(base, 8),
        Err(KernReturn::ProtectionFailure)
    );

    vm1.map_mmap_file_lazy(base, true, PAGE_SIZE, VmProt::RX, Arc::clone(&src), 0, 4096)
        .unwrap();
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
    assert_eq!(vm1.vma_count(), 3);
    assert_eq!(vm1.resident_page_count(), 0);

    let cross = vm1.read_user_bytes(base + 4092, 12).unwrap();
    assert_eq!(&cross[0..4], &[0, 0, 0, 0]);
    assert_eq!(&cross[4..12], b"__DATA00");
    assert_eq!(
        &vm1.read_user_bytes(base + 4096 + 1896, 16).unwrap(),
        b"TAIL_END\0\0\0\0\0\0\0\0"
    );
    assert_eq!(&vm1.read_user_bytes(base + 8192, 8).unwrap(), &[0u8; 8]);
    // Untouched borrowed pages (__TEXT page 0 and __DATA page 1) take 0 BTreeMap entries!
    assert_eq!(vm1.borrowed_ro_page_count(), 2);
    assert_eq!(vm1.resident_btree_entry_count(), 1); // only BSS anonymous zero page 2

    // Private CoW write to __DATA page 1 splits ONLY page 1 out of PTE_BORROWED_RO!
    vm1.write_user_bytes(base + 4096, b"PRIV_MOD").unwrap();
    assert_eq!(vm1.cow_faults_resolved, 1);
    assert_eq!(vm1.borrowed_ro_page_count(), 1);
    assert_eq!(vm1.resident_btree_entry_count(), 2);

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

    vm1.mprotect_region(base + 4096, PAGE_SIZE, VmProt::RO)
        .unwrap();
    assert_eq!(
        vm1.write_user_bytes(base + 4096, b"FAIL"),
        Err(KernReturn::ProtectionFailure)
    );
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
    vm.write_user_bytes(base + 13, &v_unaligned.to_le_bytes())
        .unwrap();
    vm.write_user_bytes(base + 0xFF0, &v_page_end.to_le_bytes())
        .unwrap();
    vm.write_user_bytes(base + 0xFFF, &v_cross_page.to_le_bytes())
        .unwrap();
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

    let before_ro_err = vm
        .read_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, 12)
        .unwrap();
    assert_eq!(
        vm.write_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, b"0123456789AB"),
        Err(KernReturn::ProtectionFailure)
    );
    assert_eq!(
        vm.read_user_bytes(base + 2 * (PAGE_SIZE as u64) + 4090, 12)
            .unwrap(),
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

    let stub = [0x48u8, 0x89, 0xF8, 0xC3];
    vm.write_user_bytes(jit_base, &stub).unwrap();
    vm.write_user_bytes(jit_base + (PAGE_SIZE as u64), &stub)
        .unwrap();
    assert_eq!(vm.resident_page_count(), 2);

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
