#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`, Phase XXXVIII) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOBufferMemoryDescriptor` / `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only
//! Sub-Slice Guard & `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`,
//! `IoKitIoMemPoolSubsystem`, `GLOBAL_IOKIT_IOMEM_POOL`, `IoBufferPoolAllocSliceWire` `48B`,
//! `IoDmaCommandSegmentWire` `40B`, and `sysctl [1, 269]` `kern.iokit_iomem_pool_summary`).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_iomem_pool::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m188_01_constants_oids_directions_flags_limits_and_ioctls() {
    assert_eq!(DEV_IOMEMPOOL_PATH, "/dev/iomempool");
    assert_eq!(KERN_IOKIT_IOMEM_POOL_SUMMARY_OID, 269);
    assert_eq!(CTL_KERN_IOKIT_IOMEM_POOL_SUMMARY, 269);
    assert_eq!(
        SYSCTL_IOKIT_IOMEM_POOL_SUMMARY_NAME,
        "kern.iokit_iomem_pool_summary"
    );
    assert_eq!(
        SYSCTL_KERN_IOKIT_IOMEM_POOL_SUMMARY_NAME,
        "kern.iokit_iomem_pool_summary"
    );
    assert_eq!(
        (
            IOMEM_DIR_IN_RO,
            IOMEM_DIR_OUT_WO,
            IOMEM_DIR_INOUT_RW,
            IOMEM_DIR_MASK,
        ),
        (1, 2, 3, 0x03)
    );
    assert_eq!(IOMEM_OPT_CONTIGUOUS_WIRED, 1 << 8);
    assert_eq!(
        (IOMPOOL_MAX_DESCS, IOMPOOL_SYNTH_IOVA_BASE, IOMPOOL_SYNTH_IOVA_STRIDE),
        (64, 0x5800_0000, 0x0100_0000)
    );
    assert_eq!(
        (IOMEM_MIN_BUFFER_LEN, IOMEM_MAX_BUFFER_LEN, IOMEM_UNPRIV_CONTIGUOUS_MAX_LEN),
        (4096, 16 * 1024 * 1024, 1024 * 1024)
    );
    assert_eq!(
        (IOMPOOL_IOC_ALLOC_SLICE, IOBUFFER_ALLOC_SLICE_WIRE_LEN),
        (0xC030_4901, 48)
    );
    assert_eq!(
        (IOMPOOL_IOC_DMA_PREPARE, IODMA_COMMAND_SEG_WIRE_LEN),
        (0xC028_4902, 40)
    );
    assert_eq!(
        (
            IOMPOOL_OP_ALLOC_BUFFER,
            IOMPOOL_OP_CREATE_SUBSLICE,
            IOMPOOL_OP_RELEASE_DESC,
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (IOMPOOL_DMA_OP_PREPARE_PIN, IOMPOOL_DMA_OP_COMPLETE_UNPIN),
        (1, 2)
    );
    assert_eq!(synthesize_root_iova_base(0), 0x5800_0000);
    assert_eq!(synthesize_root_iova_base(3), 0x5B00_0000);
    assert_eq!(
        [0, 1, 2, 3].map(iomem_dir_name),
        ["InvalidDir", "InRO", "OutWO", "InOutRW"]
    );
}

#[test]
fn test_m188_02_wire_codecs_exact_48b_and_40b_little_endian_offsets() {
    assert_eq!(
        (
            IoBufferPoolAllocSliceWire::SIZE,
            core::mem::size_of::<IoBufferPoolAllocSliceWire>(),
        ),
        (48, 48)
    );
    assert_eq!(
        (
            IoDmaCommandSegmentWire::SIZE,
            core::mem::size_of::<IoDmaCommandSegmentWire>(),
        ),
        (40, 40)
    );

    let aw = IoBufferPoolAllocSliceWire {
        op: IOMPOOL_OP_CREATE_SUBSLICE,
        dir_flags: IOMEM_DIR_INOUT_RW | IOMEM_OPT_CONTIGUOUS_WIRED,
        parent_desc_id: 7,
        desc_id_in: 12,
        offset_bytes: 0x0001_2000,
        length_bytes: 0x0004_8000,
        out_desc_id: 19,
        out_active_descs: 5,
        out_iova_base: 0x5901_2000,
    };
    let raw48 = aw.encode();
    assert_eq!(u32::from_le_bytes(raw48[0..4].try_into().unwrap()), 2);
    assert_eq!(
        u32::from_le_bytes(raw48[4..8].try_into().unwrap()),
        IOMEM_DIR_INOUT_RW | IOMEM_OPT_CONTIGUOUS_WIRED
    );
    assert_eq!(u32::from_le_bytes(raw48[8..12].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(raw48[12..16].try_into().unwrap()), 12);
    assert_eq!(u64::from_le_bytes(raw48[16..24].try_into().unwrap()), 0x0001_2000);
    assert_eq!(u64::from_le_bytes(raw48[24..32].try_into().unwrap()), 0x0004_8000);
    assert_eq!(u32::from_le_bytes(raw48[32..36].try_into().unwrap()), 19);
    assert_eq!(u32::from_le_bytes(raw48[36..40].try_into().unwrap()), 5);
    assert_eq!(u64::from_le_bytes(raw48[40..48].try_into().unwrap()), 0x5901_2000);
    assert_eq!(IoBufferPoolAllocSliceWire::decode(&raw48), Some(aw));
    assert_eq!(IoBufferPoolAllocSliceWire::decode(&raw48[..47]), None);

    let dw = IoDmaCommandSegmentWire {
        op: IOMPOOL_DMA_OP_PREPARE_PIN,
        desc_id: 19,
        align_mask: 0x0FFF,
        max_seg_len: 65_536,
        out_seg0_iova: 0x5901_2000,
        out_seg0_len: 65_536,
        out_segment_count: 5,
        out_pinned_descs: 2,
    };
    let raw40 = dw.encode();
    assert_eq!(u32::from_le_bytes(raw40[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw40[4..8].try_into().unwrap()), 19);
    assert_eq!(u32::from_le_bytes(raw40[8..12].try_into().unwrap()), 0x0FFF);
    assert_eq!(u32::from_le_bytes(raw40[12..16].try_into().unwrap()), 65_536);
    assert_eq!(u64::from_le_bytes(raw40[16..24].try_into().unwrap()), 0x5901_2000);
    assert_eq!(u64::from_le_bytes(raw40[24..32].try_into().unwrap()), 65_536);
    assert_eq!(u32::from_le_bytes(raw40[32..36].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(raw40[36..40].try_into().unwrap()), 2);
    assert_eq!(IoDmaCommandSegmentWire::decode(&raw40), Some(dw));
    assert_eq!(IoDmaCommandSegmentWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m188_03_root_buffer_allocation_iova_stride_page_alignment_and_contiguous_wired_privilege() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // Invalid pid=0, dir=0, <4096, >16MiB, and unaligned lengths -> Einval.
    let mut ok_req = IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 4096).encode();
    assert_eq!(sub.ioctl(0, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut ok_req), Err(Errno::Einval));

    for (dir, len) in [
        (0u32, 4096u64),
        (4, 4096),
        (IOMEM_DIR_IN_RO, 0),
        (IOMEM_DIR_IN_RO, 2048),
        (IOMEM_DIR_IN_RO, 4097),
        (IOMEM_DIR_INOUT_RW, 16 * 1024 * 1024 + 4096),
    ] {
        let mut bad = IoBufferPoolAllocSliceWire::new_alloc_buffer(dir, len).encode();
        assert_eq!(sub.ioctl(1001, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut bad), Err(Errno::Einval));
    }

    // Unprivileged (euid=501) CONTIGUOUS_WIRED <= 1 MiB succeeds (seq=0 -> 0x5800_0000).
    let mut cw_1m = IoBufferPoolAllocSliceWire::new_alloc_buffer(
        IOMEM_DIR_INOUT_RW | IOMEM_OPT_CONTIGUOUS_WIRED,
        1024 * 1024,
    )
    .encode();
    assert_eq!(sub.ioctl(1001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut cw_1m), Ok(48));
    let out1 = IoBufferPoolAllocSliceWire::decode(&cw_1m).unwrap();
    assert_eq!(
        (out1.out_desc_id, out1.out_active_descs, out1.out_iova_base),
        (1, 1, 0x5800_0000)
    );

    // Unprivileged (euid=501) CONTIGUOUS_WIRED > 1 MiB (e.g. 2 MiB) -> Eperm & guard_denials = 1.
    let mut cw_2m = IoBufferPoolAllocSliceWire::new_alloc_buffer(
        IOMEM_DIR_INOUT_RW | IOMEM_OPT_CONTIGUOUS_WIRED,
        2 * 1024 * 1024,
    )
    .encode();
    assert_eq!(
        sub.ioctl(1001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut cw_2m),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.guard_denials_count(), 1);

    // Unprivileged non-contiguous 4 MiB succeeds (seq=1 -> 0x5900_0000).
    let mut paged_4m =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_OUT_WO, 4 * 1024 * 1024).encode();
    assert_eq!(sub.ioctl(1001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut paged_4m), Ok(48));
    let out2 = IoBufferPoolAllocSliceWire::decode(&paged_4m).unwrap();
    assert_eq!(
        (out2.out_desc_id, out2.out_active_descs, out2.out_iova_base),
        (2, 2, 0x5900_0000)
    );

    // Privileged root (euid=0) CONTIGUOUS_WIRED 16 MiB succeeds (seq=2 -> 0x5A00_0000).
    let mut root_16m = IoBufferPoolAllocSliceWire::new_alloc_buffer(
        IOMEM_DIR_INOUT_RW | IOMEM_OPT_CONTIGUOUS_WIRED,
        16 * 1024 * 1024,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut root_16m), Ok(48));
    let out3 = IoBufferPoolAllocSliceWire::decode(&root_16m).unwrap();
    assert_eq!(
        (out3.out_desc_id, out3.out_active_descs, out3.out_iova_base),
        (3, 3, 0x5A00_0000)
    );
}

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

#[test]
fn test_m188_07_max_64_descs_enomem_cap_and_slot_reuse() {
    let sub = IoKitIoMemPoolSubsystem::new();

    let mut first_id = 0u32;
    for i in 0..IOMPOOL_MAX_DESCS {
        let mut w = IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 4096).encode();
        assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut w), Ok(48));
        let out = IoBufferPoolAllocSliceWire::decode(&w).unwrap();
        if i == 0 {
            first_id = out.out_desc_id;
        }
        assert_eq!(out.out_active_descs, (i as u32) + 1);
    }
    assert_eq!(sub.active_descs_count(), 64);

    // 65th root allocation AND 65th subslice allocation both fail with Errno::Enomem.
    let mut extra_root =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 4096).encode();
    assert_eq!(
        sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_root),
        Err(Errno::Enomem)
    );
    let mut extra_sub =
        IoBufferPoolAllocSliceWire::new_create_subslice(first_id, IOMEM_DIR_IN_RO, 0, 2048)
            .encode();
    assert_eq!(
        sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_sub),
        Err(Errno::Enomem)
    );

    // Release one descriptor -> slot immediately reusable for a subslice!
    let mut rel = IoBufferPoolAllocSliceWire::new_release_desc(2).encode();
    assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel), Ok(48));
    assert_eq!(sub.active_descs_count(), 63);
    assert_eq!(sub.ioctl(5000, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut extra_sub), Ok(48));
    assert_eq!(sub.active_descs_count(), 64);
}

#[test]
fn test_m188_08_on_process_exit_unpins_and_releases_subslices_then_roots_including_cross_pid() {
    let sub = IoKitIoMemPoolSubsystem::new();

    // PID 6001 owns shared root R1; PID 6002 creates pinned subslice S_shared on R1 AND owns its own pinned root R2 + subslice S2.
    let mut r1_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 65_536).encode();
    sub.ioctl(6001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut r1_w).unwrap();
    let r1 = IoBufferPoolAllocSliceWire::decode(&r1_w).unwrap().out_desc_id;

    let mut s_shared_w =
        IoBufferPoolAllocSliceWire::new_create_subslice(r1, IOMEM_DIR_IN_RO, 4096, 8192).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s_shared_w).unwrap();
    let s_shared = IoBufferPoolAllocSliceWire::decode(&s_shared_w).unwrap().out_desc_id;

    let mut r2_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 16_384).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut r2_w).unwrap();
    let r2 = IoBufferPoolAllocSliceWire::decode(&r2_w).unwrap().out_desc_id;

    let mut s2_w =
        IoBufferPoolAllocSliceWire::new_create_subslice(r2, IOMEM_DIR_OUT_WO, 0, 4096).encode();
    sub.ioctl(6002, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut s2_w).unwrap();
    let s2 = IoBufferPoolAllocSliceWire::decode(&s2_w).unwrap().out_desc_id;

    for id in [s_shared, r2, s2] {
        let mut pin = IoDmaCommandSegmentWire::new_prepare_pin(id, 0x0FFF, 4096).encode();
        sub.ioctl(6002, 501, IOMPOOL_IOC_DMA_PREPARE, &mut pin).unwrap();
    }
    assert_eq!((sub.active_descs_count(), sub.pinned_descs_count()), (4, 3));
    assert_eq!(sub.desc_snapshot(r1).unwrap().child_count, 1);

    // Exiting pid 0 is a no-op; exiting crashed PID 6002 unpins & reaps s_shared, s2, r2 AND decrements r1.child_count -> 0!
    sub.on_process_exit(0);
    assert_eq!(sub.active_descs_count(), 4);
    sub.on_process_exit(6002);
    assert_eq!((sub.active_descs_count(), sub.pinned_descs_count()), (1, 0));
    assert_eq!(sub.desc_snapshot(r1).unwrap().child_count, 0);

    // Now PID 6001 can cleanly release R1 without Ebusy!
    let mut rel_r1 = IoBufferPoolAllocSliceWire::new_release_desc(r1).encode();
    assert_eq!(sub.ioctl(6001, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_r1), Ok(48));
    assert_eq!(sub.active_descs_count(), 0);
}

#[test]
fn test_m188_09_malformed_ioctls_unknown_cmds_and_opcodes() {
    let sub = IoKitIoMemPoolSubsystem::new();

    assert_eq!(sub.ioctl(700, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 4, 99] {
        let mut w = IoBufferPoolAllocSliceWire {
            op: bad_op,
            ..IoBufferPoolAllocSliceWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_ALLOC_SLICE, &mut w), Err(Errno::Einval));
    }

    for bad_dma_op in [0u32, 3, 77] {
        let mut w = IoDmaCommandSegmentWire {
            op: bad_dma_op,
            ..IoDmaCommandSegmentWire::zeroed()
        }
        .encode();
        assert_eq!(sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut w), Err(Errno::Einval));
    }

    let mut unpin_zero = IoDmaCommandSegmentWire::new_complete_unpin(0).encode();
    assert_eq!(
        sub.ioctl(700, 0, IOMPOOL_IOC_DMA_PREPARE, &mut unpin_zero),
        Err(Errno::Enoent)
    );
}

#[test]
fn test_m188_10_dev_iomempool_user_va_ioctl_read_at_poll_readiness_and_exact_sysctl_summary() {
    let sub = IoKitIoMemPoolSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(18801, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(18802, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, 0, &root_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_iomempool(0xCAFE_0000, root_va, &root_proc),
        Err(Errno::Enotty)
    );

    // App tries unprivileged 2 MiB CONTIGUOUS_WIRED -> Eperm (guard_denials = 1).
    let deny_w = IoBufferPoolAllocSliceWire::new_alloc_buffer(
        IOMEM_DIR_IN_RO | IOMEM_OPT_CONTIGUOUS_WIRED,
        2 * 1024 * 1024,
    );
    app_proc.task.vm.lock().write_user_bytes(app_va, &deny_w.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, app_va, &app_proc),
        Err(Errno::Eperm)
    );

    // Root allocates 2 MiB CONTIGUOUS_WIRED RO buffer (active_descs = 1).
    root_proc.task.vm.lock().write_user_bytes(root_va, &deny_w.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, root_va, &root_proc),
        Ok(0)
    );
    let root_resp = IoBufferPoolAllocSliceWire::decode(
        &root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(root_va, IOBUFFER_ALLOC_SLICE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((root_resp.out_desc_id, root_resp.out_iova_base), (1, 0x5800_0000));

    // App creates a 64 KiB RO zero-copy subslice at offset 0x1_0000 and pins it via user VA.
    let sub_req = IoBufferPoolAllocSliceWire::new_create_subslice(
        root_resp.out_desc_id,
        IOMEM_DIR_IN_RO,
        0x1_0000,
        65_536,
    );
    app_proc
        .task
        .vm
        .lock()
        .write_user_bytes(app_va + 0x80, &sub_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_ALLOC_SLICE, app_va + 0x80, &app_proc),
        Ok(0)
    );
    let sub_resp = IoBufferPoolAllocSliceWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x80, IOBUFFER_ALLOC_SLICE_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub_resp.out_iova_base, 0x5801_0000);

    let dma_req = IoDmaCommandSegmentWire::new_prepare_pin(sub_resp.out_desc_id, 0xFFFF, 16_384);
    app_proc
        .task
        .vm
        .lock()
        .write_user_bytes(app_va + 0x100, &dma_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_iomempool(IOMPOOL_IOC_DMA_PREPARE, app_va + 0x100, &app_proc),
        Ok(0)
    );
    let dma_resp = IoDmaCommandSegmentWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x100, IODMA_COMMAND_SEG_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (dma_resp.out_seg0_iova, dma_resp.out_seg0_len, dma_resp.out_segment_count),
        (0x5801_0000, 16_384, 4)
    );

    let expected_summary =
        "active_descs=2 subslices_created=1 dma_prepares=1 pinned_descs=1 guard_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IOMEMPOOL_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 24];
    let n_slice = sub.read_at(6, &mut slice_buf).unwrap();
    assert_eq!(
        &slice_buf[..n_slice],
        &sub.format_status().as_bytes()[6..6 + n_slice]
    );
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 8, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m188_11_global_iokit_iomem_pool_static_lifecycle_snapshots_and_reset() {
    GLOBAL_IOKIT_IOMEM_POOL.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_IOMEM_POOL.format_sysctl_summary(),
        "active_descs=0 subslices_created=0 dma_prepares=0 pinned_descs=0 guard_denials=0"
    );

    let mut alloc_w =
        IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_IN_RO, 16_384).encode();
    GLOBAL_IOKIT_IOMEM_POOL
        .ioctl(9100, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut alloc_w)
        .unwrap();
    let root_id = IoBufferPoolAllocSliceWire::decode(&alloc_w).unwrap().out_desc_id;

    let snap = GLOBAL_IOKIT_IOMEM_POOL.desc_snapshot(root_id).unwrap();
    assert_eq!(
        (snap.owner_pid, snap.length_bytes, snap.iova_base, snap.pinned),
        (9100, 16_384, 0x5800_0000, false)
    );
    assert_eq!(GLOBAL_IOKIT_IOMEM_POOL.snapshot_all_descs().len(), 1);
    assert_eq!(GLOBAL_IOKIT_IOMEM_POOL.desc_snapshot(0), None);

    GLOBAL_IOKIT_IOMEM_POOL.reset_for_test();
    let idle = GLOBAL_IOKIT_IOMEM_POOL.state_snapshot();
    assert_eq!(
        (idle.active_descs, idle.pinned_descs, idle.total_root_bytes),
        (0, 0, 0)
    );
    assert_eq!(
        GLOBAL_IOKIT_IOMEM_POOL.format_summary(),
        "active_descs=0 subslices_created=0 dma_prepares=0 pinned_descs=0 guard_denials=0"
    );
}
