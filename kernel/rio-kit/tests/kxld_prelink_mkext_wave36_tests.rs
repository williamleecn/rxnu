#![forbid(unsafe_code)]

use rio_kit::kxld_prelink_mkext_darwin25::*;

#[test]
fn prelink_constants_and_descriptor_validation_ok() {
    assert_eq!(K_PRELINK_TEXT_SEGMENT, "__PRELINK_TEXT");
    assert_eq!(K_PRELINK_INFO_SEGMENT, "__PRELINK_INFO");
    assert_eq!(K_PRELINK_INFO_SECTION, "__info");
    assert_eq!(K_PRELINK_INFO_DICTIONARY_KEY, "_PrelinkInfoDictionary");
    assert_eq!(K_PRELINK_BUNDLE_PATH_KEY, "_PrelinkBundlePath");
    assert_eq!(K_PRELINK_EXECUTABLE_RELATIVE_PATH_KEY, "_PrelinkExecutableRelativePath");
    assert_eq!(K_PRELINK_EXECUTABLE_LOAD_KEY, "_PrelinkExecutableLoadAddr");
    assert_eq!(K_PRELINK_EXECUTABLE_SOURCE_KEY, "_PrelinkExecutableSourceAddr");
    assert_eq!(K_PRELINK_EXECUTABLE_SIZE_KEY, "_PrelinkExecutableSize");
    assert_eq!(K_PRELINK_KMOD_INFO_KEY, "_PrelinkKmodInfo");
    assert_eq!(K_PRELINK_INTERFACE_UUID_KEY, "_PrelinkInterfaceUUID");

    let descs = vec![
        PrelinkKextDescriptor {
            bundle_path: "/System/Library/Extensions/A.kext".into(),
            executable_relative_path: "Contents/MacOS/A".into(),
            load_addr: 0xFFFF_FE00_0800_0000,
            source_addr: 0xFFFF_FE00_0900_0000,
            executable_size: 0x4000,
            kmod_info_addr: 0xFFFF_FE00_0800_1000,
            interface_uuid: Some([0x11; 16]),
        },
        PrelinkKextDescriptor {
            bundle_path: "/System/Library/Extensions/B.kext".into(),
            executable_relative_path: "Contents/MacOS/B".into(),
            load_addr: 0xFFFF_FE00_0800_4000,
            source_addr: 0xFFFF_FE00_0900_4000,
            executable_size: 0x8000,
            kmod_info_addr: 0,
            interface_uuid: None,
        },
    ];
    assert_eq!(validate_prelink_descriptors(&descs, 0x1000), Ok(()));
}

#[test]
fn prelink_descriptor_rejects_overlap_alignment_and_bounds() {
    let base = PrelinkKextDescriptor {
        bundle_path: "A.kext".into(),
        executable_relative_path: "A".into(),
        load_addr: 0x10_0000,
        source_addr: 0x20_0000,
        executable_size: 0x4000,
        kmod_info_addr: 0x10_0100,
        interface_uuid: None,
    };

    assert_eq!(
        validate_prelink_descriptors(&[base.clone()], 0x3000),
        Err(PrelinkValidationError::NonPowerOfTwoAlignment(0x3000))
    );

    let mut unaligned = base.clone();
    unaligned.load_addr = 0x10_0200;
    unaligned.kmod_info_addr = 0x10_0300;
    assert_eq!(
        validate_prelink_descriptors(&[unaligned], 0x1000),
        Err(PrelinkValidationError::UnalignedLoadAddr {
            index: 0,
            addr: 0x10_0200,
            align: 0x1000,
        })
    );

    let mut bad_kmod = base.clone();
    bad_kmod.kmod_info_addr = 0x10_4000;
    assert_eq!(
        validate_prelink_descriptors(&[bad_kmod], 0x1000),
        Err(PrelinkValidationError::KmodInfoOutOfRange {
            index: 0,
            kmod_info_addr: 0x10_4000,
        })
    );

    let overlap = PrelinkKextDescriptor {
        bundle_path: "B.kext".into(),
        executable_relative_path: "B".into(),
        load_addr: 0x10_2000,
        source_addr: 0x30_0000,
        executable_size: 0x4000,
        kmod_info_addr: 0,
        interface_uuid: None,
    };
    assert_eq!(
        validate_prelink_descriptors(&[base, overlap], 0x1000),
        Err(PrelinkValidationError::OverlappingLoadRange { first: 0, second: 1 })
    );
}

#[test]
fn kxld_flags_enums_and_vtable_patching() {
    assert_eq!(KxldFlags::Default as u32, 0);
    assert_eq!(KxldFlags::IncludeRelocs as u32, 1);
    assert_eq!(KxldAllocateFlags::Writable as u32, 1);
    assert_eq!(KxldLogSubsystem::Patching as u32, 1);
    assert_eq!(KxldLogLevel::Debug as u32, 5);
    assert_eq!(KXLD_USER_OR_STRICT_PATCHING, 1);
    assert_eq!(KXLD_USER_OR_GOT, 0);

    let mut vtables = KxldVtableTable::new();
    vtables
        .register_base_class("IOService", vec![("start", 0x1000), ("stop", 0x1020)])
        .unwrap();
    let count = vtables
        .patch_derived_class("MyDriver", "IOService", &[("start", 0x2000)], true)
        .unwrap();
    assert_eq!(count, 1);
    let slots = vtables.vtable("MyDriver").unwrap();
    assert_eq!(slots[0].target_addr, 0x2000);
    assert!(slots[0].is_patched);
    assert_eq!(slots[1].target_addr, 0x1020);
    assert!(!slots[1].is_patched);

    assert_eq!(
        vtables.patch_derived_class("BadDriver", "IOService", &[("unknown", 0x3000)], true),
        Err(KxldReturnCode::StrictPatchViolation)
    );
    assert_eq!(
        vtables.patch_derived_class("ZeroDriver", "IOService", &[("stop", 0)], true),
        Err(KxldReturnCode::StrictPatchViolation)
    );
    assert_eq!(
        vtables.patch_derived_class("MyDriver", "MyDriver", &[], true),
        Err(KxldReturnCode::CircularInheritance)
    );
    assert!(kxld_validate_copyright_string("Copyright 2027 Example"));
    assert!(!kxld_validate_copyright_string("No notice here"));
}

#[test]
fn mkext_constants_and_adler32_vectors() {
    assert_eq!(MKEXT_MAGIC, 0x4D4B_5854);
    assert_eq!(MKEXT_SIGN, 0x4D4F_5358);
    assert_eq!(MKEXT_EXTN, ".mkext");
    assert_eq!(MKEXT_VERS_1, 0x0100_8000);
    assert_eq!(MKEXT_VERS_2, 0x0200_2001);
    assert_eq!(K_MKEXT_INFO_DICTIONARIES_KEY, "_MKEXTInfoDictionaries");
    assert_eq!(K_MKEXT_LOAD_REQUEST_KEY, "_MKEXTLoadRequest");

    assert_eq!(mkext_adler32(b""), 1);
    assert_eq!(mkext_adler32(b"Wikipedia"), 0x11E6_0398);
    assert_eq!(mkext_adler32(b"abc"), 0x024D_0127);
}

#[test]
fn mkext2_header_pack_verify_and_corruption_detection() {
    let entries = b"\x00\x00\x00\x00\x00\x00\x00\x04ABCD";
    let plist = b"<plist><dict/></plist>\0";
    let archive = Mkext2HeaderWire::pack_archive(
        0x0100_000C, // CPU_TYPE_ARM64
        0,
        1,
        entries,
        plist,
        plist.len() as u32,
        false,
    );
    assert_eq!(archive.len(), MKEXT2_HEADER_SIZE + entries.len() + plist.len());

    let verified = Mkext2HeaderWire::verify_archive(&archive).unwrap();
    assert_eq!(verified.magic, MKEXT_MAGIC);
    assert_eq!(verified.signature, MKEXT_SIGN);
    assert_eq!(verified.version, MKEXT_VERS_2);
    assert_eq!(verified.numkexts, 1);
    assert_eq!(verified.cputype, 0x0100_000C);
    assert_eq!(verified.plist_offset as usize, MKEXT2_HEADER_SIZE + entries.len());
    assert_eq!(verified.plist_compressed_size, 0);
    assert_eq!(verified.plist_full_size, plist.len() as u32);

    let mut bad_crc = archive.clone();
    bad_crc[MKEXT2_HEADER_SIZE + 8] ^= 0x01;
    assert!(matches!(
        Mkext2HeaderWire::verify_archive(&bad_crc),
        Err(MkextError::ChecksumMismatch { .. })
    ));

    let mut bad_magic = archive.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        Mkext2HeaderWire::verify_archive(&bad_magic),
        Err(MkextError::InvalidMagic(_))
    ));

    assert_eq!(
        Mkext2HeaderWire::verify_archive(&archive[..12]),
        Err(MkextError::BufferTooShort)
    );
}

#[test]
fn mkext1_file_entry_roundtrip_and_exists() {
    let empty = Mkext1FileEntry {
        offset: 0,
        compsize: 0,
        realsize: 0,
        modifiedsecs: 0,
    };
    assert!(!empty.exists());

    let entry = Mkext1FileEntry {
        offset: 0x100,
        compsize: 0x40,
        realsize: 0x80,
        modifiedsecs: 1_700_000_000,
    };
    assert!(entry.exists());
    let wire = entry.encode();
    assert_eq!(wire.len(), MKEXT1_FILE_SIZE);
    assert_eq!(Mkext1FileEntry::decode(&wire), Ok(entry));
}
