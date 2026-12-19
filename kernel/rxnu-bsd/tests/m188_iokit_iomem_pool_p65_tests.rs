#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`, Phase XXXVIII) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOBufferMemoryDescriptor` / `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only
//! Sub-Slice Guard & `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`,
//! `IoKitIoMemPoolSubsystem`, `GLOBAL_IOKIT_IOMEM_POOL`, `IoBufferPoolAllocSliceWire` `48B`,
//! `IoDmaCommandSegmentWire` `40B`, and `sysctl [1, 269]` `kern.iokit_iomem_pool_summary`).
// Phase LXV (< 400L modularity split — part 2).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_iomem_pool::*;

#[test]
fn test_m188_04_subslice_zero_copy_iova_bounds_overflow_and_read_only_elevation_guard() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // Allocate 64 KiB read-only root buffer (desc 1, IOVA 0x5800_0000) and 64 KiB RW root buffer (desc 2, IOVA 0x5900_0000).
    let mut ro_buf = IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 65_536).encode();
    sub.ioctl(2001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut ro_buf).unwrap();
    let ro_id = IoBufferPoolAllocSliceWire::decode(&ro_buf).unwrap().out_desc_id;

    let mut rw_buf =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 65_536).encode();
    sub.ioctl(2001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rw_buf).unwrap();
    let rw_id = IoBufferPoolAllocSliceWire::decode(&rw_buf).unwrap().out_desc_id;

    // Missing parent_desc_id (0 or 999) -> Enoent.
    for missing in [0u32, 999] {
        let mut s =
            IoBufferPoolAllocSliceWire::new_create_subslice(missing, IOMEM_DIR_IN_RO, 0, 4096)
                .encode();
        assert_eq!(sub.ioctl(2001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s), Err(Errno::Enoent));
    }

    // OOB slices, zero length, and u64::MAX checked_add overflow -> Einval.
    for (off, len) in [
        (0u64, 0u64),
        (65_536, 1),
        (61_440, 4097),
        (u64::MAX - 15, 32),
    ] {
        let mut s =
            IoBufferPoolAllocSliceWire::new_create_subslice(rw_id, IOMEM_DIR_IN_RO, off, len)
                .encode();
        assert_eq!(sub.ioctl(2001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s), Err(Errno::Einval));
    }

    // Read-Only guard: attempting OUT_WO or INOUT_RW sub-slice on RO parent (even as root!) -> Eperm + guard_denials!
    for bad_dir in [IOMEM_DIR_OUT_WO, IOMEM_DIR_INOUT_RW] {
        let mut elev =
            IoBufferPoolAllocSliceWire::new_create_subslice(ro_id, bad_dir, 4096, 8192).encode();
        assert_eq!(sub.ioctl(1, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut elev), Err(Errno::Eperm));
    }
    assert_eq!(sub.guard_denials_count(), 2);

    // Valid RO sub-slice on RO parent at offset 0x3000, length 0x4000 -> out_iova_base = 0x5800_3000.
    let mut ro_sub =
        IoBufferPoolAllocSliceWire::new_create_subslice(ro_id, IOMEM_DIR_IN_RO, 0x3000, 0x4000)
            .encode();
    assert_eq!(sub.ioctl(2002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut ro_sub), Ok(48));
    let ro_sub_out = IoBufferPoolAllocSliceWire::decode(&ro_sub).unwrap();
    assert_eq!(
        (ro_sub_out.out_desc_id, ro_sub_out.out_active_descs, ro_sub_out.out_iova_base),
        (3, 3, 0x5800_3000)
    );

    // Valid exact-tail RO sub-slice on RW parent (narrowing RW -> RO is permitted!).
    let mut rw_sub = IoBufferPoolAllocSliceWire::new_create_subslice(
        rw_id,
        IOMEM_DIR_IN_RO,
        65_536 - 4096,
        4096,
    )
    .encode();
    assert_eq!(sub.ioctl(2002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rw_sub), Ok(48));
    let rw_sub_out = IoBufferPoolAllocSliceWire::decode(&rw_sub).unwrap();
    assert_eq!(rw_sub_out.out_iova_base, 0x5900_0000 + 61_440);
    assert_eq!(sub.subslices_created_count(), 2);
    assert_eq!(sub.desc_snapshot(ro_id).unwrap().child_count, 1);
    assert_eq!(sub.desc_snapshot(rw_id).unwrap().child_count, 1);
}

#[test]
fn test_m188_05_release_ownership_ebusy_child_and_pin_guards_preventing_dangling_dma() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // PID 3001 allocates root buffer; PID 3002 creates shared subslice on it.
    let mut root_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 32_768).encode();
    sub.ioctl(3001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut root_w).unwrap();
    let root_id = IoBufferPoolAllocSliceWire::decode(&root_w).unwrap().out_desc_id;

    let mut sub_w =
        IoBufferPoolAllocSliceWire::new_create_subslice(root_id, IOMEM_DIR_OUT_WO, 4096, 8192)
            .encode();
    sub.ioctl(3002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut sub_w).unwrap();
    let sub_id = IoBufferPoolAllocSliceWire::decode(&sub_w).unwrap().out_desc_id;

    // Missing desc_id -> Enoent; wrong unprivileged PID (9999) -> Eperm.
    let mut rel_missing = IoBufferPoolAllocSliceWire::new_release_desc(777).encode();
    assert_eq!(
        sub.ioctl(3001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_missing),
        Err(Errno::Enoent)
    );
    let mut rel_wrong_pid = IoBufferPoolAllocSliceWire::new_release_desc(sub_id).encode();
    assert_eq!(
        sub.ioctl(9999, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_wrong_pid),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.guard_denials_count(), 0);

    // Owner PID 3001 tries to release root buffer while child_count == 1 -> Ebusy + guard_denials = 1.
    let mut rel_root = IoBufferPoolAllocSliceWire::new_release_desc(root_id).encode();
    assert_eq!(
        sub.ioctl(3001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_root),
        Err(Errno::Ebusy)
    );
    assert_eq!(sub.guard_denials_count(), 1);

    // Pin subslice for DMA, then owner PID 3002 tries to release pinned subslice -> Ebusy + guard_denials = 2.
    let mut pin = IoDmaCommandSegmentWire::new_prepare_pin(sub_id, 0x0FFF, 4096).encode();
    assert_eq!(sub.ioctl(3002, 501, IOMPOOL_IOC_DMA_PREPARE, &mut pin), Ok(40));
    let mut rel_sub = IoBufferPoolAllocSliceWire::new_release_desc(sub_id).encode();
    assert_eq!(
        sub.ioctl(3002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_sub),
        Err(Errno::Ebusy)
    );
    assert_eq!(sub.guard_denials_count(), 2);

    // Unpin subslice, release subslice (decrements root.child_count -> 0), then root override (euid=0) releases root_id.
    let mut unpin = IoDmaCommandSegmentWire::new_complete_unpin(sub_id).encode();
    assert_eq!(sub.ioctl(3002, 501, IOMPOOL_IOC_DMA_PREPARE, &mut unpin), Ok(40));
    assert_eq!(sub.ioctl(3002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_sub), Ok(48));
    assert_eq!(sub.desc_snapshot(root_id).unwrap().child_count, 0);

    assert_eq!(sub.ioctl(1, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_root), Ok(48));
    assert_eq!(sub.active_descs_count(), 0);
}

#[test]
fn test_m188_06_iodmacommand_64bit_segment_auditor_alignment_segmentation_and_unpin() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // Allocate 100 KiB (25 pages = 102_400 B) root buffer -> IOVA 0x5800_0000.
    let mut root_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 102_400).encode();
    sub.ioctl(4001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut root_w).unwrap();
    let root_id = IoBufferPoolAllocSliceWire::decode(&root_w).unwrap().out_desc_id;

    // Create sub-page unaligned subslice at offset 0x0800 (2048 B), length 6144 B -> IOVA 0x5800_0800.
    let mut sub_unaligned =
        IoBufferPoolAllocSliceWire::new_create_subslice(root_id, IOMEM_DIR_IN_RO, 0x0800, 6144)
            .encode();
    sub.ioctl(4001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut sub_unaligned).unwrap();
    let unaligned_id = IoBufferPoolAllocSliceWire::decode(&sub_unaligned).unwrap().out_desc_id;

    // Missing desc_id -> Enoent.
    let mut p_miss = IoDmaCommandSegmentWire::new_prepare_pin(99, 0x0FFF, 4096).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut p_miss), Err(Errno::Enoent));

    // Non-(2^k - 1) align_mask (e.g. 0x1000, 0x0002, 0x1234) or max_seg_len < 4096 -> Einval.
    for (mask, max_seg) in [(0x1000u32, 4096u32), (2, 4096), (0x1234, 8192), (0x0FFF, 4095), (0, 0)]
    {
        let mut bad = IoDmaCommandSegmentWire::new_prepare_pin(root_id, mask, max_seg).encode();
        assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut bad), Err(Errno::Einval));
    }

    // Unaligned subslice (0x5800_0800) fails 4 KiB alignment mask (0x0FFF) with Einval,
    // but passes 2 KiB alignment mask (0x07FF)!
    let mut p_4k = IoDmaCommandSegmentWire::new_prepare_pin(unaligned_id, 0x0FFF, 4096).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut p_4k), Err(Errno::Einval));

    let mut p_2k = IoDmaCommandSegmentWire::new_prepare_pin(unaligned_id, 0x07FF, 4096).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut p_2k), Ok(40));
    let p_2k_out = IoDmaCommandSegmentWire::decode(&p_2k).unwrap();
    assert_eq!(
        (
            p_2k_out.out_seg0_iova,
            p_2k_out.out_seg0_len,
            p_2k_out.out_segment_count,
            p_2k_out.out_pinned_descs,
        ),
        (0x5800_0800, 4096, 2, 1)
    );

    // Root buffer (102_400 B) prepared with 64 KiB (65_536 B) max_seg_len & 64 KiB mask (0xFFFF):
    // seg_count = ceil(102_400 / 65_536) = 2, seg0_len = 65_536, pinned_descs = 2.
    let mut p_root = IoDmaCommandSegmentWire::new_prepare_pin(root_id, 0xFFFF, 65_536).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut p_root), Ok(40));
    let p_root_out = IoDmaCommandSegmentWire::decode(&p_root).unwrap();
    assert_eq!(
        (
            p_root_out.out_seg0_iova,
            p_root_out.out_seg0_len,
            p_root_out.out_segment_count,
            p_root_out.out_pinned_descs,
        ),
        (0x5800_0000, 65_536, 2, 2)
    );

    // Also verify single-segment case where max_seg_len > length_bytes (seg0_len = length_bytes, seg_count = 1).
    let mut p_single =
        IoDmaCommandSegmentWire::new_prepare_pin(unaligned_id, 0x07FF, 16_384).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut p_single), Ok(40));
    let p_single_out = IoDmaCommandSegmentWire::decode(&p_single).unwrap();
    assert_eq!(
        (p_single_out.out_seg0_len, p_single_out.out_segment_count, p_single_out.out_pinned_descs),
        (6144, 1, 2)
    );
    assert_eq!(sub.dma_prepares_count(), 3);

    // Unpin root_id -> pinned_descs drops to 1; second COMPLETE_UNPIN on already-unpinned root_id -> Einval.
    let mut u_root = IoDmaCommandSegmentWire::new_complete_unpin(root_id).encode();
    assert_eq!(sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut u_root), Ok(40));
    let u_root_out = IoDmaCommandSegmentWire::decode(&u_root).unwrap();
    assert_eq!((u_root_out.out_seg0_iova, u_root_out.out_pinned_descs), (0x5800_0000, 1));
    assert_eq!(
        sub.ioctl(4001, 501, IOMPOOL_IOC_DMA_PREPARE, &mut u_root),
        Err(Errno::Einval)
    );
}
