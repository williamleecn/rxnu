#![forbid(unsafe_code)]

use rxnu_rkext_loader::mh_fileset_kc_darwin25::{
    build_minimal_mh_fileset_kc, find_fileset_entry_by_bundle_id, parse_mh_fileset_kc,
    FilesetParseError, FILESET_ENTRY_CMD_MIN_SIZE, KC_KERNEL_ENTRY_ID, LC_FILESET_ENTRY,
    LC_REQ_DYLD, MACH_HEADER_64_SIZE, MH_EXECUTE, MH_FILESET, MH_KEXT_BUNDLE, MH_MAGIC_64,
    PLATFORM_DRIVERKIT, PLATFORM_MACOS,
};

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_SUBTYPE_X86_64_ALL: u32 = 3;

const UUID_KERNEL: [u8; 16] = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
];
const UUID_NVME: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
];
const UUID_APFS: [u8; 16] = [
    0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
];

fn sample_boot_kc() -> Vec<u8> {
    build_minimal_mh_fileset_kc(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        0x0000_0001,
        &[
            (KC_KERNEL_ENTRY_ID, 0xFFFF_FF80_0020_0000, MH_EXECUTE, Some(UUID_KERNEL)),
            ("com.apple.iokit.IONVMeFamily", 0xFFFF_FF80_0100_0000, MH_KEXT_BUNDLE, Some(UUID_NVME)),
            ("com.apple.filesystems.apfs", 0xFFFF_FF80_0200_0000, MH_KEXT_BUNDLE, Some(UUID_APFS)),
        ],
    )
}

#[test]
fn constants_match_darwin25_loader_h() {
    assert_eq!(MH_FILESET, 0xC);
    assert_eq!(LC_FILESET_ENTRY, 0x35 | LC_REQ_DYLD);
    assert_eq!(LC_FILESET_ENTRY, 0x8000_0035);
    assert_eq!(FILESET_ENTRY_CMD_MIN_SIZE, 32);
    assert_eq!(PLATFORM_MACOS, 1);
    assert_eq!(PLATFORM_DRIVERKIT, 10);
    assert_eq!(KC_KERNEL_ENTRY_ID, "com.apple.kernel");
}

#[test]
fn parses_multi_kext_bootkc_and_extracts_uuids() {
    let kc = sample_boot_kc();
    let (summary, entries) = parse_mh_fileset_kc(&kc).expect("valid BootKC must parse");

    assert_eq!(summary.cputype, CPU_TYPE_X86_64);
    assert_eq!(summary.cpusubtype, CPU_SUBTYPE_X86_64_ALL);
    assert_eq!(summary.flags, 0x0000_0001);
    assert_eq!(summary.entry_count, 3);
    assert!(summary.has_kernel_entry);

    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].entry_id, "com.apple.kernel");
    assert_eq!(entries[0].vmaddr, 0xFFFF_FF80_0020_0000);
    assert_eq!(entries[0].embedded_filetype, Some(MH_EXECUTE));
    assert_eq!(entries[0].embedded_uuid, Some(UUID_KERNEL));

    assert_eq!(entries[1].entry_id, "com.apple.iokit.IONVMeFamily");
    assert_eq!(entries[1].vmaddr, 0xFFFF_FF80_0100_0000);
    assert_eq!(entries[1].embedded_filetype, Some(MH_KEXT_BUNDLE));
    assert_eq!(entries[1].embedded_uuid, Some(UUID_NVME));

    assert_eq!(entries[2].entry_id, "com.apple.filesystems.apfs");
    assert_eq!(entries[2].vmaddr, 0xFFFF_FF80_0200_0000);
    assert_eq!(entries[2].embedded_filetype, Some(MH_KEXT_BUNDLE));
    assert_eq!(entries[2].embedded_uuid, Some(UUID_APFS));
}

#[test]
fn lookup_by_bundle_id_finds_existing_and_returns_none_for_missing() {
    let kc = sample_boot_kc();
    let found = find_fileset_entry_by_bundle_id(&kc, "com.apple.iokit.IONVMeFamily")
        .expect("lookup should succeed")
        .expect("IONVMeFamily must exist");
    assert_eq!(found.embedded_filetype, Some(MH_KEXT_BUNDLE));
    assert_eq!(found.embedded_uuid, Some(UUID_NVME));

    let missing = find_fileset_entry_by_bundle_id(&kc, "com.example.nonexistent")
        .expect("lookup should succeed");
    assert_eq!(missing, None);
}

#[test]
fn auxkc_without_kernel_entry_reports_has_kernel_entry_false() {
    let auxkc = build_minimal_mh_fileset_kc(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        0,
        &[("com.example.ThirdPartyKext", 0xFFFF_FF80_0300_0000, MH_KEXT_BUNDLE, None)],
    );
    let (summary, entries) = parse_mh_fileset_kc(&auxkc).expect("AuxKC must parse");
    assert_eq!(summary.entry_count, 1);
    assert!(!summary.has_kernel_entry);
    assert_eq!(entries[0].embedded_filetype, Some(MH_KEXT_BUNDLE));
    assert_eq!(entries[0].embedded_uuid, None);
}

#[test]
fn rejects_truncated_header_and_wrong_magic() {
    assert_eq!(
        parse_mh_fileset_kc(&[0u8; MACH_HEADER_64_SIZE - 1]),
        Err(FilesetParseError::TruncatedHeader)
    );

    let mut bad_magic = sample_boot_kc();
    bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&bad_magic),
        Err(FilesetParseError::InvalidMagic(0xDEAD_BEEF))
    );
}

#[test]
fn rejects_wrong_filetype() {
    let mut kc = sample_boot_kc();
    kc[12..16].copy_from_slice(&MH_KEXT_BUNDLE.to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&kc),
        Err(FilesetParseError::WrongFiletype(MH_KEXT_BUNDLE))
    );
}

#[test]
fn rejects_sizeofcmds_out_of_bounds_and_truncated_load_command() {
    let mut kc = sample_boot_kc();
    let bad_size = (kc.len() as u32) + 8;
    kc[20..24].copy_from_slice(&bad_size.to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&kc),
        Err(FilesetParseError::SizeOfCmdsOutOfBounds)
    );

    let mut kc2 = sample_boot_kc();
    let sizeofcmds = u32::from_le_bytes([kc2[20], kc2[21], kc2[22], kc2[23]]);
    kc2[20..24].copy_from_slice(&(sizeofcmds - 8).to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&kc2),
        Err(FilesetParseError::TruncatedLoadCommand)
    );
}

#[test]
fn rejects_unaligned_and_undersized_cmdsize() {
    let mut unaligned = sample_boot_kc();
    let orig_cmdsize = u32::from_le_bytes([
        unaligned[MACH_HEADER_64_SIZE + 4],
        unaligned[MACH_HEADER_64_SIZE + 5],
        unaligned[MACH_HEADER_64_SIZE + 6],
        unaligned[MACH_HEADER_64_SIZE + 7],
    ]);
    unaligned[MACH_HEADER_64_SIZE + 4..MACH_HEADER_64_SIZE + 8]
        .copy_from_slice(&(orig_cmdsize + 4).to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&unaligned),
        Err(FilesetParseError::UnalignedCommandSize(orig_cmdsize + 4))
    );

    let mut undersized = sample_boot_kc();
    undersized[MACH_HEADER_64_SIZE + 4..MACH_HEADER_64_SIZE + 8]
        .copy_from_slice(&24u32.to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&undersized),
        Err(FilesetParseError::InvalidCommandSize(24))
    );
}

#[test]
fn rejects_missing_nul_terminator_and_invalid_entry_id_offset() {
    let mut no_nul = sample_boot_kc();
    let cmdsize = u32::from_le_bytes([
        no_nul[MACH_HEADER_64_SIZE + 4],
        no_nul[MACH_HEADER_64_SIZE + 5],
        no_nul[MACH_HEADER_64_SIZE + 6],
        no_nul[MACH_HEADER_64_SIZE + 7],
    ]) as usize;
    let id_start = MACH_HEADER_64_SIZE + FILESET_ENTRY_CMD_MIN_SIZE;
    let cmd_end = MACH_HEADER_64_SIZE + cmdsize;
    for byte in &mut no_nul[id_start..cmd_end] {
        *byte = b'x';
    }
    assert_eq!(
        parse_mh_fileset_kc(&no_nul),
        Err(FilesetParseError::MissingNulTerminator)
    );

    let mut bad_offset = sample_boot_kc();
    bad_offset[MACH_HEADER_64_SIZE + 24..MACH_HEADER_64_SIZE + 28]
        .copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        parse_mh_fileset_kc(&bad_offset),
        Err(FilesetParseError::InvalidEntryIdOffset(16))
    );
}

#[test]
fn handles_out_of_bounds_fileoff_gracefully() {
    let mut kc = sample_boot_kc();
    // Point first entry's fileoff beyond end of image; parser should still succeed with None.
    kc[MACH_HEADER_64_SIZE + 16..MACH_HEADER_64_SIZE + 24]
        .copy_from_slice(&0xDEAD_0000u64.to_le_bytes());
    assert_eq!(MH_MAGIC_64, 0xfeed_facf);
    let (summary, entries) = parse_mh_fileset_kc(&kc).expect("oob fileoff should degrade cleanly");
    assert_eq!(summary.entry_count, 3);
    assert_eq!(entries[0].embedded_filetype, None);
    assert_eq!(entries[0].embedded_uuid, None);
    assert_eq!(entries[1].embedded_uuid, Some(UUID_NVME));
}
