//! Stage M249 (`Wave 14`, `Phase L`, `v49.0.0` GA) `rxnu-hal` TCB Tests:
//! 1. Cross-`2 MiB` PT-leaf batch mapping for `map_4k_borrowed_ro_slice` (`PTE_BORROWED_RO`, `W^X`, PT accounting).
//! 2. Cross-`2 MiB` PT-leaf batch mapping for `map_4k_slice` across 3 `PT` leaf tables & mapped copy I/O.
//! 3. Hierarchical `unmapped_prefix_len` skipping absent `512 GiB` (`PML4`), `1 GiB` (`PDPT`), and `2 MiB` (`PD`)
//!    entries in O(1) hops plus partially-mapped `2 MiB` `PT` leaf scans.
//! 4. Single-lock `dealloc_frames_batch` recycling, zero-fill sanitization, and `UserPmap::drop` 0-leak teardown.

use std::collections::BTreeSet;
use rxnu_hal::mm::{
    alloc_frame, allocated_frame_count, copy_from_phys, copy_to_phys, dealloc_frame,
    dealloc_frames_batch, with_host_frame_arena, PagePerms, PhysFrame, UserPmap, KERNEL_PMAP,
    PAGE_SIZE,
};
use rxnu_hal::HalError;

const TWO_MIB: u64 = 2 * 1024 * 1024;
const ONE_GIB: u64 = 1024 * 1024 * 1024;
const FIVE_TWELVE_GIB: u64 = 512 * ONE_GIB;

#[test]
fn m249_cross_2mib_boundary_map_4k_borrowed_ro_slice_and_pt_accounting() {
    with_host_frame_arena(256, || {
        assert_eq!(allocated_frame_count(), 0);
        let backing: Vec<PhysFrame> = (0..32).map(|_| alloc_frame().unwrap()).collect();
        let pas: Vec<u64> = backing.iter().map(|f| f.phys_addr()).collect();
        assert_eq!(allocated_frame_count(), 32);

        // Real 4-level CR3 UserPmap straddling a 2 MiB boundary (16 pages in PT0[496..512] + 16 in PT1[0..16])
        let start_va = 0x0000_0001_0020_0000u64 - 16 * (PAGE_SIZE as u64);
        {
            let pmap = UserPmap::new().unwrap();
            assert_eq!(pmap.pt_frame_count(), 0);
            assert_eq!(allocated_frame_count(), 33); // 32 data frames + 1 PML4

            assert_eq!(
                pmap.map_4k_borrowed_ro_slice(start_va, &pas, PagePerms::USER_RW),
                Err(HalError::InvalidArgument)
            );
            assert_eq!(pmap.pt_frame_count(), 0);

            let newly = pmap
                .map_4k_borrowed_ro_slice(start_va, &pas, PagePerms::USER_RX)
                .unwrap();
            assert_eq!(newly, 32);
            // Exactly 1 PDPT + 1 PD + 2 PT leaf frames = 4 intermediate table frames!
            assert_eq!(pmap.pt_frame_count(), 4);
            assert_eq!(allocated_frame_count(), 37);

            // Re-mapping across the 2 MiB boundary reports 0 newly borrowed slots & allocates 0 extra PT frames
            assert_eq!(
                pmap.map_4k_borrowed_ro_slice(start_va, &pas, PagePerms::USER_RO)
                    .unwrap(),
                0
            );
            assert_eq!(pmap.pt_frame_count(), 4);

            for (i, &expected_pa) in pas.iter().enumerate() {
                let va = start_va + (i * PAGE_SIZE) as u64;
                assert_eq!(pmap.translate(va + 0x345), Some(expected_pa + 0x345));
                assert_eq!(pmap.translate_borrowed_ro_4k(va + 0x345), Some(expected_pa));
            }
            // W^X immutability holds on both sides of the 2 MiB PT leaf boundary
            assert_eq!(
                pmap.set_perms_4k(start_va, PagePerms::USER_RW),
                Err(HalError::WxViolation)
            );
            assert_eq!(
                pmap.set_perms_4k(start_va + 20 * (PAGE_SIZE as u64), PagePerms::USER_RW),
                Err(HalError::WxViolation)
            );
        }
        assert_eq!(allocated_frame_count(), 32);

        // Mirror on host-simulated fallback UserPmap
        let sim = UserPmap::new_host_simulated();
        assert_eq!(
            sim.map_4k_borrowed_ro_slice(start_va, &pas, PagePerms::USER_RX)
                .unwrap(),
            32
        );
        assert_eq!(sim.translate_borrowed_ro_4k(start_va + 15 * 4096), Some(pas[15]));
        assert_eq!(sim.translate_borrowed_ro_4k(start_va + 16 * 4096), Some(pas[16]));

        let mut reclaim = backing;
        dealloc_frames_batch(&mut reclaim);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn m249_cross_2mib_boundary_map_4k_slice_three_pt_leaves_and_copy_io() {
    with_host_frame_arena(640, || {
        // 540 contiguous 4 KiB pages starting at slot 500 -> spans 3 PT leaf tables (12 + 512 + 16 pages)!
        let page_count = 540usize;
        let mut frames: Vec<PhysFrame> = (0..page_count).map(|_| alloc_frame().unwrap()).collect();
        let pas: Vec<u64> = frames.iter().map(|f| f.phys_addr()).collect();
        let start_va = 0x0000_0002_0000_0000u64 + 500 * (PAGE_SIZE as u64);

        {
            let pmap = UserPmap::new().unwrap();
            // W^X violation rejected upfront before allocating any intermediate page tables
            assert_eq!(
                pmap.map_4k_slice(start_va, &pas, PagePerms::USER_RWX),
                Err(HalError::WxViolation)
            );
            assert_eq!(pmap.pt_frame_count(), 0);

            pmap.map_4k_slice(start_va, &pas, PagePerms::USER_RW).unwrap();
            // 1 PDPT + 1 PD + 3 PT leaf frames = 5 intermediate page-table frames
            assert_eq!(pmap.pt_frame_count(), 5);

            for (i, &pa) in pas.iter().enumerate() {
                let va = start_va + (i * PAGE_SIZE) as u64;
                assert_eq!(pmap.translate(va + 0x88), Some(pa + 0x88));
                assert_eq!(pmap.translate_borrowed_ro_4k(va), None);
            }

            // Verify copy I/O seamlessly crosses both 2 MiB PT boundaries (between page 11->12 and 523->524)
            let boundary1_va = start_va + 11 * (PAGE_SIZE as u64) + 4090;
            let boundary2_va = start_va + 523 * (PAGE_SIZE as u64) + 4090;
            let msg1 = b"RXNU_PT0_TO_PT1!";
            let msg2 = b"RXNU_PT1_TO_PT2!";
            pmap.copy_to_mapped_vaddr(boundary1_va, msg1).unwrap();
            pmap.copy_to_mapped_vaddr(boundary2_va, msg2).unwrap();
            let mut read1 = [0u8; 16];
            let mut read2 = [0u8; 16];
            pmap.copy_from_mapped_vaddr(boundary1_va, &mut read1).unwrap();
            pmap.copy_from_mapped_vaddr(boundary2_va, &mut read2).unwrap();
            assert_eq!(&read1, msg1);
            assert_eq!(&read2, msg2);

            // Also verify kernel Pmap::map_4k_slice batch path across a 2 MiB boundary
            let k_start = 0x0000_0004_001F_8000u64;
            KERNEL_PMAP
                .map_4k_slice(k_start, &pas[..24], PagePerms::KERNEL_RW)
                .unwrap();
            assert_eq!(KERNEL_PMAP.translate(k_start), Some(pas[0]));
            assert_eq!(
                KERNEL_PMAP.translate(k_start + 23 * (PAGE_SIZE as u64)),
                Some(pas[23])
            );
        }

        // Host-simulated UserPmap slice parity across 3 x 2 MiB regions
        let sim = UserPmap::new_host_simulated();
        sim.map_4k_slice(start_va, &pas, PagePerms::USER_RO).unwrap();
        assert_eq!(sim.translate(start_va + 539 * (PAGE_SIZE as u64)), Some(pas[539]));

        dealloc_frames_batch(&mut frames);
        // Only the 4 permanent kernel PT frames from `KERNEL_PMAP.map_4k_slice` remain
        assert_eq!(allocated_frame_count(), 4);
    });
}

#[test]
fn m249_hierarchical_unmapped_prefix_len_skips_512gib_1gib_2mib_and_partial_pt() {
    with_host_frame_arena(128, || {
        let sentinel_frame = alloc_frame().unwrap();
        let sentinel_pa = sentinel_frame.phys_addr();

        {
            let pmap = UserPmap::new().unwrap();
            let sim = UserPmap::new_host_simulated();

            // 1. Absent PML4 (`512 GiB` boundary at `0x0000_0080_0000_0000`):
            // Map a sentinel 5 pages past PML4[1] (`512 GiB + 5 * 4 KiB`), leave PML4[0] completely absent!
            let pml4_1_sentinel = FIVE_TWELVE_GIB + 5 * (PAGE_SIZE as u64);
            pmap.map_4k(pml4_1_sentinel, sentinel_pa, PagePerms::USER_RO)
                .unwrap();
            sim.map_4k(pml4_1_sentinel, sentinel_pa, PagePerms::USER_RO)
                .unwrap();

            let scan_from_pml4_0 = FIVE_TWELVE_GIB - 16 * (PAGE_SIZE as u64);
            assert_eq!(pmap.unmapped_prefix_len(scan_from_pml4_0, 64), 21);
            assert_eq!(sim.unmapped_prefix_len(scan_from_pml4_0, 64), 21);
            // Clamped to `max_pages` when `max_pages` ends inside the absent PML4[0] subtree
            assert_eq!(pmap.unmapped_prefix_len(scan_from_pml4_0, 10), 10);
            assert_eq!(sim.unmapped_prefix_len(scan_from_pml4_0, 10), 10);

            // 2. Absent PDPT (`1 GiB` hole inside populated PML4[0]) & absent PD (`2 MiB` hole):
            // Map at `4 GiB + 4 MiB + 19 * 4 KiB` (`PML4[0]`, `PDPT[4]`, `PD[2]`, `PT[19]`)
            // leaving `PDPT[3]` (`3 GiB..4 GiB`) absent and `PD[0..2]` (`4 GiB..4 GiB + 4 MiB`) absent!
            let partial_pt_sentinel =
                4 * ONE_GIB + 2 * TWO_MIB + 19 * (PAGE_SIZE as u64);
            pmap.map_4k(partial_pt_sentinel, sentinel_pa, PagePerms::USER_RO)
                .unwrap();
            sim.map_4k(partial_pt_sentinel, sentinel_pa, PagePerms::USER_RO)
                .unwrap();

            // Scanning from `3 GiB` (`PDPT[3]` absent = 262,144 pages) + `PD[0..2]` absent (1,024 pages) + 19 pages
            let expected_1gib_plus = (ONE_GIB / (PAGE_SIZE as u64)) as usize + 1024 + 19;
            assert_eq!(
                pmap.unmapped_prefix_len(3 * ONE_GIB, expected_1gib_plus + 100),
                expected_1gib_plus
            );
            assert_eq!(
                sim.unmapped_prefix_len(3 * ONE_GIB, expected_1gib_plus + 100),
                expected_1gib_plus
            );

            // 3. Scanning across 2 absent `2 MiB` PD entries (`4 GiB .. 4 GiB + 4 MiB`) into partially-mapped PT[19]
            assert_eq!(pmap.unmapped_prefix_len(4 * ONE_GIB, 2048), 1024 + 19);
            assert_eq!(sim.unmapped_prefix_len(4 * ONE_GIB, 2048), 1024 + 19);

            // 4. Scanning directly inside the partially-mapped 2 MiB PT leaf table (`PD[2]`)
            let pd2_base = 4 * ONE_GIB + 2 * TWO_MIB;
            assert_eq!(pmap.unmapped_prefix_len(pd2_base + 10 * 4096, 32), 9);
            assert_eq!(pmap.unmapped_prefix_len(partial_pt_sentinel, 32), 0);
            assert_eq!(pmap.unmapped_prefix_len(partial_pt_sentinel + 4096, 32), 32);
            assert_eq!(sim.unmapped_prefix_len(pd2_base + 10 * 4096, 32), 9);
            assert_eq!(sim.unmapped_prefix_len(partial_pt_sentinel, 32), 0);
            assert_eq!(sim.unmapped_prefix_len(partial_pt_sentinel + 4096, 32), 32);
        }

        dealloc_frame(sentinel_frame);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn m249_dealloc_frames_batch_single_lock_recycle_and_zero_leak_reuse() {
    with_host_frame_arena(256, || {
        // Empty batch must early-return cleanly
        let mut empty: Vec<PhysFrame> = Vec::new();
        dealloc_frames_batch(&mut empty);
        assert_eq!(allocated_frame_count(), 0);

        // Exhaust all 256 managed frames
        let mut batch: Vec<PhysFrame> = Vec::with_capacity(256);
        let mut first_addrs = BTreeSet::new();
        for i in 0..256usize {
            let f = alloc_frame().expect("alloc within 256-frame arena");
            let pa = f.phys_addr();
            assert!(first_addrs.insert(pa), "duplicate frame PA 0x{:x}", pa);
            let poison = [0xA5u8 ^ (i as u8); PAGE_SIZE];
            copy_to_phys(pa, &poison).unwrap();
            batch.push(f);
        }
        assert_eq!(allocated_frame_count(), 256);
        assert_eq!(alloc_frame(), Err(HalError::OutOfMemory));

        // Batch reclaim all 256 frames in a single lock acquisition without double-Drop!
        dealloc_frames_batch(&mut batch);
        assert!(batch.is_empty());
        assert_eq!(allocated_frame_count(), 0);

        // Re-allocate all 256 frames: must recycle the exact same 256 physical addresses & zero-fill every byte!
        let mut reused_addrs = BTreeSet::new();
        for _ in 0..256usize {
            let f = alloc_frame().expect("recycled frame must be available");
            let pa = f.phys_addr();
            reused_addrs.insert(pa);
            let mut verify = [0xFFu8; PAGE_SIZE];
            copy_from_phys(pa, &mut verify).unwrap();
            assert!(
                verify.iter().all(|&b| b == 0),
                "recycled frame 0x{:x} was not scrubbed to zero",
                pa
            );
            batch.push(f);
        }
        assert_eq!(reused_addrs, first_addrs);
        assert_eq!(allocated_frame_count(), 256);

        dealloc_frames_batch(&mut batch);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn m249_user_pmap_drop_batch_reclaims_multi_region_page_tables_zero_leaks() {
    // Only 64 frames in the arena, yet 24 process spawn+exit cycles each allocate ~13 page-table frames
    // (~312 total frame allocations) — proves 100% batch reclamation in `UserPmap::drop` with 0 leaks!
    with_host_frame_arena(64, || {
        let mut shared_cache_frames: Vec<PhysFrame> =
            (0..16).map(|_| alloc_frame().unwrap()).collect();
        let pas: Vec<u64> = shared_cache_frames.iter().map(|f| f.phys_addr()).collect();
        assert_eq!(allocated_frame_count(), 16);

        for cycle in 0..24u64 {
            let pmap = UserPmap::new().unwrap();
            let base_rx = 0x0000_0001_001F_8000u64 + (cycle % 4) * TWO_MIB;
            let base_rw = 0x0000_0090_001F_8000u64 + (cycle % 4) * TWO_MIB;

            let newly = pmap
                .map_4k_borrowed_ro_slice(base_rx, &pas, PagePerms::USER_RX)
                .unwrap();
            assert_eq!(newly, 16);
            pmap.map_4k_slice(base_rw, &pas, PagePerms::USER_RW).unwrap();
            assert!(pmap.pt_frame_count() >= 8);
            assert_eq!(pmap.translate_borrowed_ro_4k(base_rx + 15 * 4096), Some(pas[15]));
            assert_eq!(pmap.translate(base_rw + 15 * 4096), Some(pas[15]));
        }

        // Every single per-process PML4/PDPT/PD/PT frame across all 24 processes must be reclaimed
        assert_eq!(allocated_frame_count(), 16);
        dealloc_frames_batch(&mut shared_cache_frames);
        assert_eq!(allocated_frame_count(), 0);
    });
}
