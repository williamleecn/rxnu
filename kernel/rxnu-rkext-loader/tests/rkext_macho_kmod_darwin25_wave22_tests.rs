use rxnu_rkext_loader::{
    kCFBundleIdentifierKey, kCFBundleVersionKey, kOSBundleDependenciesKey,
    kOSBundleLoadAddressKey, kOSBundleLoadSizeKey, kOSBundleLoadTagKey, kOSBundleUUIDKey,
    kOSBundleWiredSizeKey, kOSKextBundleIDKey, kOSKextDependenciesKey, kOSKextInvalidLoadTag,
    kOSKextLoadAddressKey, kOSKextLoadSizeKey, kOSKextLoadTagKey, kOSKextUUIDKey,
    kOSKextVersionKey, kOSKextWiredSizeKey, KMOD_INFO_VERSION, KMOD_MAX_NAME,
    KOSKextLoadTagInvalid, LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_DYLD_CHAINED_FIXUPS,
    LC_DYLD_EXPORTS_TRIE, LC_DYSYMTAB, LC_FILESET_ENTRY, LC_FUNCTION_STARTS, LC_REQ_DYLD,
    LC_SEGMENT_64, LC_SEGMENT_SPLIT_INFO, LC_SYMTAB, LC_UUID, MH_APP_EXTENSION_SAFE,
    MH_BINDATLOAD, MH_BUNDLE, MH_CIGAM_64, MH_DYLDLINK, MH_DYLIB, MH_DYLINKER, MH_EXECUTE,
    MH_FILESET, MH_FORCE_FLAT, MH_HAS_TLV_DESCRIPTORS, MH_INCRLINK, MH_KEXT_BUNDLE, MH_MAGIC_64,
    MH_NOUNDEFS, MH_NO_HEAP_EXECUTION, MH_OBJECT, MH_PIE, MH_TWOLEVEL, N_ABS, N_EXT, N_INDR,
    N_PBUD, N_PEXT, N_SECT, N_STAB, N_TYPE, N_UNDF, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT,
    X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
    X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};

#[test]
fn mach_header_magic_and_filetypes_match_darwin25() {
    assert_eq!(MH_MAGIC_64, 0xfeed_facf);
    assert_eq!(MH_CIGAM_64, MH_MAGIC_64.swap_bytes());
    assert_eq!(MH_OBJECT, 0x1);
    assert_eq!(MH_EXECUTE, 0x2);
    assert_eq!(MH_DYLIB, 0x6);
    assert_eq!(MH_DYLINKER, 0x7);
    assert_eq!(MH_BUNDLE, 0x8);
    assert_eq!(MH_KEXT_BUNDLE, 0xB);
    assert_eq!(MH_FILESET, 0xC);
}

#[test]
fn mach_header_flags_are_single_distinct_bits() {
    let flags = [
        (MH_NOUNDEFS, 0x1),
        (MH_INCRLINK, 0x2),
        (MH_DYLDLINK, 0x4),
        (MH_BINDATLOAD, 0x8),
        (MH_TWOLEVEL, 0x80),
        (MH_FORCE_FLAT, 0x100),
        (MH_PIE, 0x0020_0000),
        (MH_HAS_TLV_DESCRIPTORS, 0x0080_0000),
        (MH_NO_HEAP_EXECUTION, 0x0100_0000),
        (MH_APP_EXTENSION_SAFE, 0x0200_0000),
    ];
    let mut combined = 0u32;
    for (actual, expected) in flags {
        assert_eq!(actual, expected);
        assert_eq!(actual.count_ones(), 1);
        assert_eq!(combined & actual, 0);
        combined |= actual;
    }
}

#[test]
fn load_command_constants_match_darwin25_loader_h() {
    assert_eq!(LC_REQ_DYLD, 0x8000_0000);
    assert_eq!(LC_SYMTAB, 0x2);
    assert_eq!(LC_DYSYMTAB, 0xB);
    assert_eq!(LC_SEGMENT_64, 0x19);
    assert_eq!(LC_UUID, 0x1B);
    assert_eq!(LC_CODE_SIGNATURE, 0x1D);
    assert_eq!(LC_SEGMENT_SPLIT_INFO, 0x1E);
    assert_eq!(LC_FUNCTION_STARTS, 0x26);
    assert_eq!(LC_BUILD_VERSION, 0x32);
    assert_eq!(LC_DYLD_EXPORTS_TRIE, 0x8000_0033);
    assert_eq!(LC_DYLD_CHAINED_FIXUPS, 0x8000_0034);
    assert_eq!(LC_FILESET_ENTRY, 0x8000_0035);
    assert_ne!(LC_DYLD_EXPORTS_TRIE & LC_REQ_DYLD, 0);
    assert_ne!(LC_DYLD_CHAINED_FIXUPS & LC_REQ_DYLD, 0);
    assert_ne!(LC_FILESET_ENTRY & LC_REQ_DYLD, 0);
}

#[test]
fn nlist64_bitfield_masks_partition_n_type_byte() {
    assert_eq!(N_STAB, 0xe0);
    assert_eq!(N_PEXT, 0x10);
    assert_eq!(N_TYPE, 0x0e);
    assert_eq!(N_EXT, 0x01);
    assert_eq!(N_STAB | N_PEXT | N_TYPE | N_EXT, 0xFF);
    assert_eq!(N_STAB & N_PEXT, 0);
    assert_eq!(N_PEXT & N_TYPE, 0);
    assert_eq!(N_TYPE & N_EXT, 0);

    for val in [N_UNDF, N_ABS, N_SECT, N_PBUD, N_INDR] {
        assert_eq!(val & !N_TYPE, 0);
    }
    assert_eq!(N_UNDF, 0x0);
    assert_eq!(N_ABS, 0x2);
    assert_eq!(N_INDR, 0xa);
    assert_eq!(N_PBUD, 0xc);
    assert_eq!(N_SECT, 0xe);
}

#[test]
fn x86_64_reloc_enum_values_are_contiguous_0_through_9() {
    let relocs = [
        X86_64_RELOC_UNSIGNED,
        X86_64_RELOC_SIGNED,
        X86_64_RELOC_BRANCH,
        X86_64_RELOC_GOT_LOAD,
        X86_64_RELOC_GOT,
        X86_64_RELOC_SUBTRACTOR,
        X86_64_RELOC_SIGNED_1,
        X86_64_RELOC_SIGNED_2,
        X86_64_RELOC_SIGNED_4,
        X86_64_RELOC_TLV,
    ];
    for (idx, val) in relocs.iter().enumerate() {
        assert_eq!(*val, idx as u32);
    }
}

#[test]
fn kmod_and_oskext_constants_and_keys_match_darwin25() {
    assert_eq!(KMOD_MAX_NAME, 64);
    assert_eq!(KMOD_INFO_VERSION, 1);
    assert_eq!(KOSKextLoadTagInvalid, 0);
    assert_eq!(kOSKextInvalidLoadTag, u32::MAX);

    assert_eq!(kOSKextBundleIDKey, kCFBundleIdentifierKey);
    assert_eq!(kOSKextBundleIDKey, "CFBundleIdentifier");
    assert_eq!(kOSKextVersionKey, kCFBundleVersionKey);
    assert_eq!(kOSKextVersionKey, "CFBundleVersion");
    assert_eq!(kOSKextLoadTagKey, kOSBundleLoadTagKey);
    assert_eq!(kOSKextLoadTagKey, "OSBundleLoadTag");
    assert_eq!(kOSKextLoadAddressKey, kOSBundleLoadAddressKey);
    assert_eq!(kOSKextLoadAddressKey, "OSBundleLoadAddress");
    assert_eq!(kOSKextLoadSizeKey, kOSBundleLoadSizeKey);
    assert_eq!(kOSKextLoadSizeKey, "OSBundleLoadSize");
    assert_eq!(kOSKextWiredSizeKey, kOSBundleWiredSizeKey);
    assert_eq!(kOSKextWiredSizeKey, "OSBundleWiredSize");
    assert_eq!(kOSKextUUIDKey, kOSBundleUUIDKey);
    assert_eq!(kOSKextUUIDKey, "OSBundleUUID");
    assert_eq!(kOSKextDependenciesKey, kOSBundleDependenciesKey);
    assert_eq!(kOSKextDependenciesKey, "OSBundleDependencies");
}
