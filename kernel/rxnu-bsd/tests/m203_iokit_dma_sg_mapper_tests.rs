#![forbid(unsafe_code)]

//! Stage M203 (`v39.3.0`, Phase XLI) — External Host Integration Tests (Part 1: `01..07`) for
//! Darwin 24.2 IOKit `IODMACommand` / `IOMultiVMAddrMapper` 64-Bit Scatter-Gather Segment
//! Coalescer, `4 GiB` / `maxSegmentSize` Boundary Splitter, & Zero-Bounce Alignment Auditor.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_dma_sg_mapper::*;

#[test]
fn test_m203_01_constants_oids_flags_ops_addr_modes_and_helper_predicates() {
    assert_eq!(DEV_IODMASG_PATH, "/dev/iodmasg");
    assert_eq!(KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_OID, 284);
    assert_eq!(CTL_KERN_IOKIT_DMA_SG_MAPPER_SUMMARY, 284);
    assert_eq!(KERN_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME, "kern.iokit_dma_sg_mapper_summary");
    assert_eq!(SYSCTL_IOKIT_DMA_SG_MAPPER_SUMMARY_NAME, "kern.iokit_dma_sg_mapper_summary");
    assert_eq!(IODMA_BOUNDARY_4G, 0x1_0000_0000);
    assert_eq!((IODMA_ADDR_BITS_32, IODMA_ADDR_BITS_64), (32, 64));
    assert_eq!(
        (
            IODMA_FLAG_NO_4G_CROSS,
            IODMA_FLAG_ZERO_BOUNCE_STRICT,
            IODMA_FLAG_RAW_PHYS_BYPASS,
            IODMA_VALID_FLAGS_MASK,
        ),
        (1 << 0, 1 << 1, 1 << 2, 0x0007)
    );
    assert_eq!((IODMA_OP_CREATE_SPEC, IODMA_OP_COMPLETE_RELEASE), (1, 2));
    assert_eq!((IODMASG_IOC_PREPARE_SPEC, IODMASG_PREPARE_SPEC_WIRE_LEN), (0xC030_4401, 48));
    assert_eq!((IODMASG_IOC_GEN_SEGMENTS, IODMASG_GEN_SEGMENTS_WIRE_LEN), (0xC028_4402, 40));
    assert_eq!((IODMA_MIN_MAX_SEGMENT_SIZE, IODMA_MAX_SPECS), (4096, 64));
    assert!(is_valid_dma_addr_bits(32) && is_valid_dma_addr_bits(64) && !is_valid_dma_addr_bits(48));
    assert!(
        is_valid_dma_alignment(1)
            && is_valid_dma_alignment(4096)
            && !is_valid_dma_alignment(0)
            && !is_valid_dma_alignment(4095)
    );
    assert!(!span_crosses_4g_boundary(0xFFFF_F000, 0x1000));
    assert!(span_crosses_4g_boundary(0xFFFF_F000, 0x1001));
    assert_eq!(
        [0, 1, 2, 3].map(iodma_spec_op_name),
        ["InvalidOp", "CreateSpec", "CompleteRelease", "InvalidOp"]
    );
}

#[test]
fn test_m203_02_wire_codecs_exact_48b_and_40b_little_endian_offsets() {
    assert_eq!(
        (IoDmaCommandSpecWire::SIZE, core::mem::size_of::<IoDmaCommandSpecWire>()),
        (48, 48)
    );
    assert_eq!(
        (IoDmaSegmentGenWire::SIZE, core::mem::size_of::<IoDmaSegmentGenWire>()),
        (40, 40)
    );

    let spec_w = IoDmaCommandSpecWire {
        op: IODMA_OP_CREATE_SPEC,
        cmd_id: 203,
        addr_bits: IODMA_ADDR_BITS_64,
        max_sg_entries: 16,
        flags: IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT,
        alignment_bytes: 4096,
        max_segment_size: 65_536,
        dma_tag_cookie: 0xCAFE_BABE_0203_3930,
        out_active_specs: 5,
        out_status: 0,
        out_total_generations: 99,
    };
    let raw48 = spec_w.encode();
    assert_eq!(u32::from_le_bytes(raw48[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw48[4..8].try_into().unwrap()), 203);
    assert_eq!((raw48[8], raw48[9]), (64, 16));
    assert_eq!(u16::from_le_bytes(raw48[10..12].try_into().unwrap()), 0x0003);
    assert_eq!(u32::from_le_bytes(raw48[12..16].try_into().unwrap()), 4096);
    assert_eq!(u64::from_le_bytes(raw48[16..24].try_into().unwrap()), 65_536);
    assert_eq!(u64::from_le_bytes(raw48[24..32].try_into().unwrap()), 0xCAFE_BABE_0203_3930);
    assert_eq!(u32::from_le_bytes(raw48[32..36].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(raw48[36..40].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(raw48[40..48].try_into().unwrap()), 99);
    assert_eq!(IoDmaCommandSpecWire::decode(&raw48), Some(spec_w));
    assert_eq!(IoDmaCommandSpecWire::decode(&raw48[..47]), None);

    let gen_w = IoDmaSegmentGenWire {
        cmd_id: 203,
        run0_byte_len: 0x4000,
        run0_iova_base: 0xFFFF_C000,
        run1_iova_base: 0x1_0000_0000,
        run1_byte_len: 0x4000,
        out_emitted_segments: 2,
        out_coalesced_merges: 1,
        out_first_seg_len: 0x4000,
    };
    let raw40 = gen_w.encode();
    assert_eq!(u32::from_le_bytes(raw40[0..4].try_into().unwrap()), 203);
    assert_eq!(u32::from_le_bytes(raw40[4..8].try_into().unwrap()), 0x4000);
    assert_eq!(u64::from_le_bytes(raw40[8..16].try_into().unwrap()), 0xFFFF_C000);
    assert_eq!(u64::from_le_bytes(raw40[16..24].try_into().unwrap()), 0x1_0000_0000);
    assert_eq!(u32::from_le_bytes(raw40[24..28].try_into().unwrap()), 0x4000);
    assert_eq!(u32::from_le_bytes(raw40[28..32].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw40[32..36].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw40[36..40].try_into().unwrap()), 0x4000);
    assert_eq!(IoDmaSegmentGenWire::decode(&raw40), Some(gen_w));
    assert_eq!(IoDmaSegmentGenWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m203_03_create_spec_validation_and_raw_phys_bypass_suser_privilege_guard() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    let bad_cases = [
        IoDmaCommandSpecWire::new_create_spec(0, 64, 16, 0, 4096, 4096, 1),
        IoDmaCommandSpecWire::new_create_spec(1, 31, 16, 0, 4096, 4096, 1),
        IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0x0008, 4096, 4096, 1),
        IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0, 0, 4096, 1),
        IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0, 3000, 4096, 1),
        IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0, 4096, 4095, 1),
    ];
    for req in bad_cases {
        let mut buf = req.encode();
        assert_eq!(sub.ioctl(1001, 0, IODMASG_IOC_PREPARE_SPEC, &mut buf), Err(Errno::Einval));
    }
    assert_eq!(sub.perm_denials_count(), 0);

    let raw_phys = IoDmaCommandSpecWire::new_create_spec(
        10,
        64,
        16,
        IODMA_FLAG_RAW_PHYS_BYPASS,
        4096,
        65_536,
        0xAA55,
    );
    let mut unpriv_buf = raw_phys.encode();
    assert_eq!(
        sub.ioctl(1002, 501, IODMASG_IOC_PREPARE_SPEC, &mut unpriv_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 1);

    let mut root_buf = raw_phys.encode();
    assert_eq!(sub.ioctl(1001, 0, IODMASG_IOC_PREPARE_SPEC, &mut root_buf), Ok(48));
    let out = IoDmaCommandSpecWire::decode(&root_buf).unwrap();
    assert_eq!((out.out_active_specs, out.out_status), (1, 0));
    assert_eq!(sub.spec_snapshot(10).unwrap().dma_tag_cookie, 0xAA55);
}

#[test]
fn test_m203_04_addr_bits_32_ceiling_vs_addr_bits_64_high_iova_and_overflow_guards() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    let mut s32 =
        IoDmaCommandSpecWire::new_create_spec(32, IODMA_ADDR_BITS_32, 8, 0, 4096, 65_536, 0)
            .encode();
    sub.ioctl(2001, 501, IODMASG_IOC_PREPARE_SPEC, &mut s32).unwrap();

    let mut s64 =
        IoDmaCommandSpecWire::new_create_spec(64, IODMA_ADDR_BITS_64, 8, 0, 4096, 65_536, 0)
            .encode();
    sub.ioctl(2001, 501, IODMASG_IOC_PREPARE_SPEC, &mut s64).unwrap();

    let mut fit32 = IoDmaSegmentGenWire::new_single_run(32, 0xFFFF_F000, 0x1000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut fit32), Ok(40));

    let mut over_r0 = IoDmaSegmentGenWire::new_single_run(32, 0xFFFF_F000, 0x2000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut over_r0), Err(Errno::Einval));

    let mut over_r1 =
        IoDmaSegmentGenWire::new_two_runs(32, 0x1000_0000, 0x1000, 0x1_0000_0000, 0x1000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut over_r1), Err(Errno::Einval));
    assert_eq!(sub.alignment_mask_rejects_count(), 2);

    let mut ok64 = IoDmaSegmentGenWire::new_single_run(64, 0x0000_0008_4000_0000, 0x8000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut ok64), Ok(40));

    let mut wrap64 = IoDmaSegmentGenWire::new_single_run(64, u64::MAX - 0x0FFF, 0x2000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut wrap64), Err(Errno::Einval));
    assert_eq!(sub.alignment_mask_rejects_count(), 3);
}

#[test]
fn test_m203_05_zero_bounce_strict_alignment_auditor_on_run0_and_run1_base_and_len() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    let mut spec = IoDmaCommandSpecWire::new_create_spec(
        55,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_ZERO_BOUNCE_STRICT,
        4096,
        65_536,
        0,
    )
    .encode();
    sub.ioctl(3001, 501, IODMASG_IOC_PREPARE_SPEC, &mut spec).unwrap();

    let bad_runs = [
        IoDmaSegmentGenWire::new_single_run(55, 0x5200_0040, 0x1000),
        IoDmaSegmentGenWire::new_single_run(55, 0x5200_0000, 0x1040),
        IoDmaSegmentGenWire::new_two_runs(55, 0x5200_0000, 0x1000, 0x5200_1080, 0x1000),
        IoDmaSegmentGenWire::new_two_runs(55, 0x5200_0000, 0x1000, 0x5200_1000, 0x1800),
    ];
    for bad in bad_runs {
        let mut buf = bad.encode();
        assert_eq!(sub.ioctl(3001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut buf), Err(Errno::Einval));
    }
    assert_eq!(sub.alignment_mask_rejects_count(), 4);
    assert_eq!(sub.sg_lists_generated_count(), 0);

    let mut aligned =
        IoDmaSegmentGenWire::new_two_runs(55, 0x5200_0000, 0x2000, 0x5200_2000, 0x2000).encode();
    assert_eq!(sub.ioctl(3001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut aligned), Ok(40));
    let out = IoDmaSegmentGenWire::decode(&aligned).unwrap();
    assert_eq!(
        (out.out_emitted_segments, out.out_coalesced_merges, out.out_first_seg_len),
        (1, 1, 0x4000)
    );
}

#[test]
fn test_m203_06_adjacent_two_run_coalescing_with_and_without_4g_straddle_split() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    let mut spec = IoDmaCommandSpecWire::new_create_spec(
        203,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT,
        4096,
        65_536,
        0xCAFE_0203,
    )
    .encode();
    sub.ioctl(4001, 501, IODMASG_IOC_PREPARE_SPEC, &mut spec).unwrap();

    let mut straddle =
        IoDmaSegmentGenWire::new_two_runs(203, 0xFFFF_C000, 0x4000, 0x1_0000_0000, 0x4000).encode();
    assert_eq!(sub.ioctl(4001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut straddle), Ok(40));
    let out1 = IoDmaSegmentGenWire::decode(&straddle).unwrap();
    assert_eq!(
        (out1.out_emitted_segments, out1.out_coalesced_merges, out1.out_first_seg_len),
        (2, 1, 0x4000)
    );
    assert_eq!((sub.coalesced_merges_count(), sub.boundary_splits_count()), (1, 1));

    let mut single_straddle =
        IoDmaSegmentGenWire::new_single_run(203, 0xFFFF_E000, 0x6000).encode();
    assert_eq!(sub.ioctl(4001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut single_straddle), Ok(40));
    let out2 = IoDmaSegmentGenWire::decode(&single_straddle).unwrap();
    assert_eq!(
        (out2.out_emitted_segments, out2.out_coalesced_merges, out2.out_first_seg_len),
        (2, 0, 0x2000)
    );
    assert_eq!((sub.coalesced_merges_count(), sub.boundary_splits_count()), (1, 2));
}

#[test]
fn test_m203_07_non_adjacent_two_runs_and_combined_4g_plus_max_segment_size_splitting() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    let mut spec = IoDmaCommandSpecWire::new_create_spec(
        77,
        IODMA_ADDR_BITS_64,
        32,
        IODMA_FLAG_NO_4G_CROSS,
        64,
        8192,
        0,
    )
    .encode();
    sub.ioctl(4100, 501, IODMASG_IOC_PREPARE_SPEC, &mut spec).unwrap();

    let mut disjoint =
        IoDmaSegmentGenWire::new_two_runs(77, 0xFFFF_D000, 12_288, 0x2_0000_0000, 20_480).encode();
    assert_eq!(sub.ioctl(4100, 501, IODMASG_IOC_GEN_SEGMENTS, &mut disjoint), Ok(40));
    let out = IoDmaSegmentGenWire::decode(&disjoint).unwrap();
    assert_eq!(
        (out.out_emitted_segments, out.out_coalesced_merges, out.out_first_seg_len),
        (5, 0, 8192)
    );
    assert_eq!((sub.coalesced_merges_count(), sub.boundary_splits_count()), (0, 3));
}
