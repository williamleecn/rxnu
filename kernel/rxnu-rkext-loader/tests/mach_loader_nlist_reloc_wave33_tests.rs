#![forbid(unsafe_code)]

//! Wave 33 Track 6 (Phase 214): `mach_loader.h`, `LC_BUILD_VERSION`, `nlist_64`,
//! and `x86_64` `relocation_info` wire codec tests.

use rxnu_rkext_loader::mach_loader_nlist_reloc_darwin25::*;

#[test]
fn mach_loader_return_codes_and_errno_mapping_match_xnu() {
    assert_eq!(LOAD_SUCCESS, 0);
    assert_eq!(LOAD_BADARCH, 1);
    assert_eq!(LOAD_BADMACHO, 2);
    assert_eq!(LOAD_SHLIB, 3);
    assert_eq!(LOAD_FAILURE, 4);
    assert_eq!(LOAD_NOSPACE, 5);
    assert_eq!(LOAD_PROTECT, 6);
    assert_eq!(LOAD_RESOURCE, 7);
    assert_eq!(LOAD_ENOENT, 8);
    assert_eq!(LOAD_IOERROR, 9);
    assert_eq!(LOAD_DECRYPTFAIL, 10);
    assert_eq!(LOAD_BADMACHO_UPX, 11);
    assert_eq!(LOAD_BADARCH_X86, 12);

    assert_eq!(load_return_to_errno(LOAD_SUCCESS), 0);
    assert_eq!(load_return_to_errno(LOAD_BADARCH), 86);
    assert_eq!(load_return_to_errno(LOAD_BADARCH_X86), 86);
    assert_eq!(load_return_to_errno(LOAD_BADMACHO), 88);
    assert_eq!(load_return_to_errno(LOAD_SHLIB), 87);
    assert_eq!(load_return_to_errno(LOAD_NOSPACE), 12);
    assert_eq!(load_return_to_errno(LOAD_PROTECT), 13);
    assert_eq!(load_return_to_errno(LOAD_ENOENT), 2);
    assert_eq!(load_return_to_errno(LOAD_IOERROR), 5);
}

#[test]
fn packed_macos_semver_roundtrips_correctly() {
    let v = PackedMacosSemver::new(15, 3, 2);
    assert_eq!(v.encode(), 0x000F_0302);
    assert_eq!(PackedMacosSemver::decode(0x000F_0302), v);

    let v2 = PackedMacosSemver::new(26, 0, 1);
    assert_eq!(PackedMacosSemver::decode(v2.encode()), v2);
}

#[test]
fn lc_build_version_with_tools_roundtrips_exact_bytes() {
    let tools = [
        BuildToolVersionWire {
            tool: TOOL_CLANG,
            version: PackedMacosSemver::new(16, 0, 0).encode(),
        },
        BuildToolVersionWire {
            tool: TOOL_LD,
            version: PackedMacosSemver::new(1115, 7, 3).encode(),
        },
    ];
    let minos = PackedMacosSemver::new(15, 0, 0);
    let sdk = PackedMacosSemver::new(15, 2, 0);
    let bytes = BuildVersionCommandWire::encode_with_tools(PLATFORM_MACOS, minos, sdk, &tools);
    assert_eq!(bytes.len(), BUILD_VERSION_CMD_SIZE + 2 * BUILD_TOOL_VERSION_SIZE);

    let (cmd, parsed_tools) = BuildVersionCommandWire::parse_with_tools(&bytes).unwrap();
    assert_eq!(cmd.cmd, LC_BUILD_VERSION_CMD);
    assert_eq!(cmd.platform, PLATFORM_MACOS);
    assert_eq!(PackedMacosSemver::decode(cmd.minos), minos);
    assert_eq!(PackedMacosSemver::decode(cmd.sdk), sdk);
    assert_eq!(cmd.ntools, 2);
    assert_eq!(parsed_tools, tools);

    // Reject truncated buffer
    assert!(BuildVersionCommandWire::parse_with_tools(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn nlist_64_wire_roundtrip_and_flag_helpers() {
    let desc = set_library_ordinal(N_WEAK_REF | N_NO_DEAD_STRIP, DYNAMIC_LOOKUP_ORDINAL);
    let sym = Nlist64Wire {
        n_strx: 42,
        n_type: N_SECT | N_EXT | N_PEXT,
        n_sect: 1,
        n_desc: desc,
        n_value: 0xFFFF_FF80_0020_1234,
    };
    let raw = sym.to_le_bytes();
    assert_eq!(raw.len(), NLIST_64_SIZE);
    let parsed = Nlist64Wire::from_le_bytes(&raw).unwrap();
    assert_eq!(parsed, sym);
    assert_eq!(parsed.sym_type(), N_SECT);
    assert!(!parsed.is_stab());
    assert!(parsed.is_external());
    assert!(parsed.is_private_external());
    assert!(parsed.is_weak_ref());
    assert!(!parsed.is_weak_def());
    assert_eq!(parsed.library_ordinal(), DYNAMIC_LOOKUP_ORDINAL);
}

#[test]
fn relocation_info_wire_bitfields_roundtrip_x86_64() {
    let rel = RelocationInfoWire {
        r_address: 0x0012_3456,
        r_symbolnum: 0x00AB_CDEF,
        r_pcrel: true,
        r_length: 2,
        r_extern: true,
        r_type: X86_64_RELOC_BRANCH,
    };
    let raw = rel.to_le_bytes();
    assert_eq!(raw.len(), RELOCATION_INFO_SIZE);
    let parsed = RelocationInfoWire::from_le_bytes(&raw).unwrap();
    assert_eq!(parsed, rel);
    assert!(!parsed.is_scattered_raw());

    let rel_tlv = RelocationInfoWire {
        r_address: -16,
        r_symbolnum: 7,
        r_pcrel: true,
        r_length: 3,
        r_extern: false,
        r_type: X86_64_RELOC_TLV,
    };
    let parsed_tlv = RelocationInfoWire::from_le_bytes(&rel_tlv.to_le_bytes()).unwrap();
    assert_eq!(parsed_tlv, rel_tlv);
    assert!(parsed_tlv.is_scattered_raw());
}
