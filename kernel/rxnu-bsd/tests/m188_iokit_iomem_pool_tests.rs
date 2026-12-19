#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`, Phase XXXVIII) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOBufferMemoryDescriptor` / `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only
//! Sub-Slice Guard & `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`,
//! `IoKitIoMemPoolSubsystem`, `GLOBAL_IOKIT_IOMEM_POOL`, `IoBufferPoolAllocSliceWire` `48B`,
//! `IoDmaCommandSegmentWire` `40B`, and `sysctl [1, 269]` `kern.iokit_iomem_pool_summary`).
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_iomem_pool::*;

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
