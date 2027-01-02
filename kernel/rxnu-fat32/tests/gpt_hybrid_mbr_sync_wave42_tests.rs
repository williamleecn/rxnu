#![forbid(unsafe_code)]

use rxnu_fat32::gpt_hybrid_mbr_sync_spec::{
    audit_gpt_mbr_consistency, build_hybrid_mbr_from_gpt, build_protective_mbr,
    lba_to_chs_clamped, parse_mbr_entries, GptSyncPartition, HybridMbrError, MbrAuditFinding,
    MBR_CHS_MAX_BYTES, MBR_STATUS_BOOTABLE, MBR_TABLE_OFFSET, MBR_TYPE_APPLE_HFS,
    MBR_TYPE_EXFAT_NTFS, MBR_TYPE_FAT32_LBA, MBR_TYPE_PROTECTIVE_GPT,
};

#[test]
fn protective_mbr_covers_disk_and_passes_audit() {
    let total = 200_000u64;
    let mbr = build_protective_mbr(total);
    let entries = parse_mbr_entries(&mbr);
    assert_eq!(entries[0].part_type, MBR_TYPE_PROTECTIVE_GPT);
    assert_eq!(entries[0].start_lba, 1);
    assert_eq!(entries[0].sector_count as u64, total - 1);
    assert!(entries[1].is_empty());

    let rep = audit_gpt_mbr_consistency(&mbr, total, &[]);
    assert!(rep.is_consistent(), "unexpected findings: {:?}", rep.findings);
    assert!(rep.has_protective_ee);
    assert_eq!(rep.non_empty_slots, 1);
}

#[test]
fn chs_clamping_saturates_large_lba() {
    assert_eq!(lba_to_chs_clamped(20_000_000), MBR_CHS_MAX_BYTES);
    // LBA 1 -> C=0, H=0, S=2
    assert_eq!(lba_to_chs_clamped(1), [0x00, 0x02, 0x00]);
}

#[test]
fn hybrid_mbr_bootcamp_roundtrip_passes_audit() {
    let total = 2_000_000u64;
    let gpt = [
        GptSyncPartition { first_lba: 2048, last_lba: 4095, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
        GptSyncPartition { first_lba: 4096, last_lba: 500_000, mbr_type: MBR_TYPE_APPLE_HFS, bootable: false },
        GptSyncPartition { first_lba: 500_001, last_lba: 1_500_000, mbr_type: MBR_TYPE_EXFAT_NTFS, bootable: true },
    ];
    let mbr = build_hybrid_mbr_from_gpt(total, &gpt).unwrap();
    let entries = parse_mbr_entries(&mbr);
    assert_eq!(entries[0].part_type, MBR_TYPE_PROTECTIVE_GPT);
    assert_eq!(entries[0].start_lba, 1);
    assert_eq!(entries[0].sector_count, 2047);
    assert_eq!(entries[3].status, MBR_STATUS_BOOTABLE);

    let rep = audit_gpt_mbr_consistency(&mbr, total, &gpt);
    assert!(rep.is_consistent(), "unexpected findings: {:?}", rep.findings);
    assert_eq!(rep.non_empty_slots, 4);
}

#[test]
fn hybrid_mbr_rejects_more_than_three_or_overlapping_gpt_parts() {
    let four = [
        GptSyncPartition { first_lba: 100, last_lba: 199, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
        GptSyncPartition { first_lba: 200, last_lba: 299, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
        GptSyncPartition { first_lba: 300, last_lba: 399, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
        GptSyncPartition { first_lba: 400, last_lba: 499, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
    ];
    assert_eq!(
        build_hybrid_mbr_from_gpt(1000, &four),
        Err(HybridMbrError::TooManyHybridPartitions)
    );

    let overlap = [
        GptSyncPartition { first_lba: 100, last_lba: 250, mbr_type: MBR_TYPE_FAT32_LBA, bootable: false },
        GptSyncPartition { first_lba: 200, last_lba: 300, mbr_type: MBR_TYPE_EXFAT_NTFS, bootable: false },
    ];
    assert_eq!(
        build_hybrid_mbr_from_gpt(1000, &overlap),
        Err(HybridMbrError::OverlappingPartitions)
    );
}

#[test]
fn audit_detects_missing_ee_overlap_mismatch_and_multiple_active() {
    let total = 10_000u64;
    let gpt = [
        GptSyncPartition { first_lba: 100, last_lba: 299, mbr_type: MBR_TYPE_FAT32_LBA, bootable: true },
        GptSyncPartition { first_lba: 300, last_lba: 499, mbr_type: MBR_TYPE_APPLE_HFS, bootable: true },
    ];
    let mut mbr = build_hybrid_mbr_from_gpt(total, &gpt).unwrap();
    // Corrupt slot 0 type (drop 0xEE guard) and make slot 2 overlap slot 1.
    mbr[MBR_TABLE_OFFSET + 4] = MBR_TYPE_FAT32_LBA;
    mbr[MBR_TABLE_OFFSET + 32 + 8..MBR_TABLE_OFFSET + 32 + 12].copy_from_slice(&200u32.to_le_bytes());

    let rep = audit_gpt_mbr_consistency(&mbr, total, &gpt);
    assert!(!rep.is_consistent());
    assert!(rep.findings.contains(&MbrAuditFinding::MissingProtectiveEeGuard));
    assert!(rep.findings.contains(&MbrAuditFinding::MultipleActiveFlags));
    assert!(rep.findings.contains(&MbrAuditFinding::OverlappingEntries { slot_a: 1, slot_b: 2 }));
    assert!(rep.findings.iter().any(|f| matches!(f, MbrAuditFinding::GptLbaMismatch { slot: 2, .. })));
}
