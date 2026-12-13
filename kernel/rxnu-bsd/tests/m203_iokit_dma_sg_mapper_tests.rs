#![forbid(unsafe_code)]

//! Stage M203 (`v39.3.0`, Phase XLI) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IODMACommand` / `IOMultiVMAddrMapper` 64-Bit Scatter-Gather Segment Coalescer, `4 GiB` /
//! `maxSegmentSize` Boundary Splitter & Zero-Bounce Alignment Auditor (`/dev/iodmasg`,
//! `IoKitDmaSgMapperSubsystem`, `GLOBAL_IOKIT_DMA_SG_MAPPER`, `IoDmaCommandSpecWire` `48B`,
//! `IoDmaSegmentGenWire` `40B`, and `sysctl [1, 284]` `kern.iokit_dma_sg_mapper_summary`).

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_dma_sg_mapper::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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
    assert!(is_valid_dma_alignment(1) && is_valid_dma_alignment(4096) && !is_valid_dma_alignment(0) && !is_valid_dma_alignment(4095));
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

    // cmd_id == 0, invalid addr_bits, invalid flags, non-power-of-two alignment, max_segment_size < 4096 -> Einval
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

    // Unprivileged RAW_PHYS_BYPASS -> Eperm + perm_denials = 1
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

    // Root succeeds with RAW_PHYS_BYPASS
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

    // Top page [0xFFFF_F000, 0x1_0000_0000) fits exactly within 32-bit ceiling!
    let mut fit32 = IoDmaSegmentGenWire::new_single_run(32, 0xFFFF_F000, 0x1000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut fit32), Ok(40));

    // Exceeding 0x1_0000_0000 on run0 OR run1 in 32-bit mode -> Einval + alignment_mask_rejects
    let mut over_r0 = IoDmaSegmentGenWire::new_single_run(32, 0xFFFF_F000, 0x2000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut over_r0), Err(Errno::Einval));

    let mut over_r1 =
        IoDmaSegmentGenWire::new_two_runs(32, 0x1000_0000, 0x1000, 0x1_0000_0000, 0x1000).encode();
    assert_eq!(sub.ioctl(2001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut over_r1), Err(Errno::Einval));
    assert_eq!(sub.alignment_mask_rejects_count(), 2);

    // Same high >4 GiB address succeeds in 64-bit mode, while u64 wrap is rejected!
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

    // Unaligned run0 base, unaligned run0 len, unaligned run1 base, unaligned run1 len -> 4 rejects!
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

    // Properly 4 KiB-aligned two-run submission succeeds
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

    // Matches bin-iodmasgctl exact spec: cmd_id=203, 64-bit, flags=NO_4G_CROSS|ZERO_BOUNCE_STRICT, align=4096, max_seg=65536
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

    // 1. Two adjacent 16 KiB runs straddling 4 GiB: [0xFFFF_C000..0x1_0000_0000] + [0x1_0000_0000..0x1_0000_4000]
    //    Coalesces into 32 KiB span (coalesced_merges=1), then splits at 0x1_0000_0000 into 2x 16 KiB segments (boundary_splits=1)!
    let mut straddle =
        IoDmaSegmentGenWire::new_two_runs(203, 0xFFFF_C000, 0x4000, 0x1_0000_0000, 0x4000).encode();
    assert_eq!(sub.ioctl(4001, 501, IODMASG_IOC_GEN_SEGMENTS, &mut straddle), Ok(40));
    let out1 = IoDmaSegmentGenWire::decode(&straddle).unwrap();
    assert_eq!(
        (out1.out_emitted_segments, out1.out_coalesced_merges, out1.out_first_seg_len),
        (2, 1, 0x4000)
    );
    assert_eq!((sub.coalesced_merges_count(), sub.boundary_splits_count()), (1, 1));

    // 2. Single 24 KiB run straddling 4 GiB: [0xFFFF_E000..0x1_0000_4000] -> splits into 8 KiB + 16 KiB!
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

    // Spec with NO_4G_CROSS and max_segment_size = 8192 (8 KiB)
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

    // Disjoint runs:
    // - run0: 12 KiB @ 0xFFFF_D000..0x1_0000_0000 -> 2 segments (8 KiB + 4 KiB -> 1 split)
    // - run1: 20 KiB @ 0x2_0000_0000..0x2_0000_5000 -> 3 segments (8 KiB + 8 KiB + 4 KiB -> 2 splits)
    // Total emitted = 5 segments, coalesced_merges = 0, boundary_splits = 3, first_seg_len = 8192!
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

#[test]
fn test_m203_08_complete_release_ownership_perm_denials_and_64_spec_enomem_capacity() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    for i in 1..=(IODMA_MAX_SPECS as u32) {
        let mut cw = IoDmaCommandSpecWire::new_create_spec(i, 64, 16, 0, 4096, 16_384, i as u64)
            .encode();
        assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw), Ok(48));
        assert_eq!(IoDmaCommandSpecWire::decode(&cw).unwrap().out_active_specs, i);
    }
    assert_eq!(sub.active_specs_count(), 64);

    // 65th distinct cmd_id fails with Enomem; updating existing owned cmd_id 1 succeeds in-place!
    let mut extra = IoDmaCommandSpecWire::new_create_spec(65, 64, 16, 0, 4096, 16_384, 65).encode();
    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut extra), Err(Errno::Enomem));

    let mut hijack = IoDmaCommandSpecWire::new_create_spec(1, 64, 16, 0, 4096, 32_768, 99).encode();
    assert_eq!(sub.ioctl(5999, 501, IODMASG_IOC_PREPARE_SPEC, &mut hijack), Err(Errno::Eperm));
    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut hijack), Ok(48));

    // Unprivileged non-owner COMPLETE_RELEASE -> Eperm + perm_denials; owner & root release cleanly!
    let mut rel_unpriv = IoDmaCommandSpecWire::new_complete_release(2).encode();
    assert_eq!(sub.ioctl(5999, 501, IODMASG_IOC_PREPARE_SPEC, &mut rel_unpriv), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials_count(), 2);

    assert_eq!(sub.ioctl(5001, 501, IODMASG_IOC_PREPARE_SPEC, &mut rel_unpriv), Ok(48));
    let mut rel_root = IoDmaCommandSpecWire::new_complete_release(3).encode();
    assert_eq!(sub.ioctl(1, 0, IODMASG_IOC_PREPARE_SPEC, &mut rel_root), Ok(48));
    assert_eq!(sub.active_specs_count(), 62);

    assert_eq!(sub.ioctl(5002, 501, IODMASG_IOC_PREPARE_SPEC, &mut extra), Ok(48));
    assert_eq!(sub.active_specs_count(), 63);
}

#[test]
fn test_m203_09_on_process_exit_reaps_only_exiting_pid_specs() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    for (cid, pid) in [(101u32, 6001u32), (102, 6002), (103, 6002), (104, 6003)] {
        let mut cw = IoDmaCommandSpecWire::new_create_spec(cid, 64, 8, 0, 4096, 4096, 0).encode();
        sub.ioctl(pid, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
    }
    assert_eq!(sub.active_specs_count(), 4);

    sub.on_process_exit(0);
    assert_eq!(sub.active_specs_count(), 4);

    sub.on_process_exit(6002);
    assert_eq!(sub.active_specs_count(), 2);
    let remaining: Vec<u32> = sub.snapshot_all_specs().into_iter().map(|s| s.cmd_id).collect();
    assert_eq!(remaining, vec![101, 104]);
}

#[test]
fn test_m203_10_malformed_ioctls_short_buffers_unknown_cmds_and_missing_cmd_ids() {
    let sub = IoKitDmaSgMapperSubsystem::new();

    assert_eq!(sub.ioctl(700, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_GEN_SEGMENTS, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 3, 99] {
        let mut w = IoDmaCommandSpecWire { op: bad_op, ..IoDmaCommandSpecWire::zeroed() }.encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut w), Err(Errno::Einval));
    }

    for missing_id in [0u32, 404] {
        let mut rel = IoDmaCommandSpecWire::new_complete_release(missing_id).encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_PREPARE_SPEC, &mut rel), Err(Errno::Enoent));
        let mut gen = IoDmaSegmentGenWire::new_single_run(missing_id, 0x1000, 4096).encode();
        assert_eq!(sub.ioctl(700, 0, IODMASG_IOC_GEN_SEGMENTS, &mut gen), Err(Errno::Enoent));
    }

    let mut cw = IoDmaCommandSpecWire::new_create_spec(7, 64, 8, 0, 4096, 4096, 0).encode();
    sub.ioctl(700, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
    let mut len0 = IoDmaSegmentGenWire::new_single_run(7, 0x1000, 0).encode();
    assert_eq!(sub.ioctl(700, 501, IODMASG_IOC_GEN_SEGMENTS, &mut len0), Err(Errno::Einval));
}

#[test]
fn test_m203_11_dev_iodmasg_user_va_ioctl_read_at_poll_readiness_and_exact_summary() {
    let sub = IoKitDmaSgMapperSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(20301, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(20302, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_iodmasg(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    // App denied RAW_PHYS_BYPASS -> Eperm (perm_denials = 1)
    let raw_spec = IoDmaCommandSpecWire::new_create_spec(
        203,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT | IODMA_FLAG_RAW_PHYS_BYPASS,
        4096,
        65_536,
        0xCAFE_0203,
    );
    app_proc.task.vm.lock().write_user_bytes(app_va, &raw_spec.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, app_va, &app_proc), Err(Errno::Eperm));

    // Root registers spec 203 (active_specs = 1)
    root_proc.task.vm.lock().write_user_bytes(root_va, &raw_spec.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_PREPARE_SPEC, root_va, &root_proc), Ok(0));

    // App submits straddling adjacent 16 KiB + 16 KiB runs -> coalesced_merges=1, boundary_splits=1, sg_lists_generated=1
    let gen_ok =
        IoDmaSegmentGenWire::new_two_runs(203, 0xFFFF_C000, 0x4000, 0x1_0000_0000, 0x4000);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &gen_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iodmasg(IODMASG_IOC_GEN_SEGMENTS, app_va + 0x80, &app_proc), Ok(0));
    let gen_resp = IoDmaSegmentGenWire::decode(
        &app_proc
            .task
            .vm
            .lock()
            .read_user_bytes(app_va + 0x80, IODMASG_GEN_SEGMENTS_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (gen_resp.out_emitted_segments, gen_resp.out_coalesced_merges, gen_resp.out_first_seg_len),
        (2, 1, 0x4000)
    );

    // App submits unaligned run -> Einval (alignment_mask_rejects = 1)
    let gen_bad = IoDmaSegmentGenWire::new_single_run(203, 0x5200_0040, 0x1000);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x100, &gen_bad.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iodmasg(IODMASG_IOC_GEN_SEGMENTS, app_va + 0x100, &app_proc),
        Err(Errno::Einval)
    );

    let expected_summary =
        "active_specs=1 sg_lists_generated=1 coalesced_merges=1 boundary_splits=1 alignment_mask_rejects=1 perm_denials=1";
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IODMASG_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 24];
    let n_slice = sub.read_at(4, &mut slice_buf).unwrap();
    assert_eq!(&slice_buf[..n_slice], &sub.format_status().as_bytes()[4..4 + n_slice]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 16, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m203_12_global_static_and_multithreaded_sg_generation_concurrency() {
    GLOBAL_IOKIT_DMA_SG_MAPPER.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_DMA_SG_MAPPER.format_summary(),
        "active_specs=0 sg_lists_generated=0 coalesced_merges=0 boundary_splits=0 alignment_mask_rejects=0 perm_denials=0"
    );

    let mut cw = IoDmaCommandSpecWire::new_create_spec(9, 64, 16, 0, 4096, 4096, 0).encode();
    GLOBAL_IOKIT_DMA_SG_MAPPER.ioctl(9300, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
    assert_eq!(GLOBAL_IOKIT_DMA_SG_MAPPER.spec_snapshot(0), None);
    assert_eq!(GLOBAL_IOKIT_DMA_SG_MAPPER.spec_snapshot(9).unwrap().owner_pid, 9300);
    GLOBAL_IOKIT_DMA_SG_MAPPER.reset_for_test();

    let shared = Arc::new(IoKitDmaSgMapperSubsystem::new());
    let mut base_spec = IoDmaCommandSpecWire::new_create_spec(
        300,
        IODMA_ADDR_BITS_64,
        16,
        IODMA_FLAG_NO_4G_CROSS | IODMA_FLAG_ZERO_BOUNCE_STRICT,
        4096,
        65_536,
        0,
    )
    .encode();
    shared.ioctl(9400, 0, IODMASG_IOC_PREPARE_SPEC, &mut base_spec).unwrap();

    let mut handles = Vec::new();
    for _ in 0..4u32 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..40u32 {
                let mut req = IoDmaSegmentGenWire::new_two_runs(
                    300,
                    0xFFFF_C000,
                    0x4000,
                    0x1_0000_0000,
                    0x4000,
                )
                .encode();
                s.ioctl(9400, 501, IODMASG_IOC_GEN_SEGMENTS, &mut req).unwrap();
                let out = IoDmaSegmentGenWire::decode(&req).unwrap();
                assert_eq!((out.out_emitted_segments, out.out_coalesced_merges), (2, 1));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let snap = shared.state_snapshot();
    assert_eq!(
        (
            snap.active_specs,
            snap.sg_lists_generated,
            snap.coalesced_merges,
            snap.boundary_splits,
        ),
        (1, 160, 160, 160)
    );
}
