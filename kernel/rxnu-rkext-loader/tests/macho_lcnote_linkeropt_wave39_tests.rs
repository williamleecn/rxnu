#![forbid(unsafe_code)]

//! Wave 39 Track 6 (Phase 274): `LC_NOTE` / `LC_LINKER_OPTION` / `LC_ATOM_INFO` tests.

use rxnu_rkext_loader::macho_lcnote_linkeropt_atom::*;

#[test]
fn note_command_roundtrip_and_bounds_check() {
    let nc = NoteCommand::new(NOTE_OWNER_MAIN_BIN_SPEC, 16, 40).unwrap();
    let enc = nc.encode();
    assert_eq!(enc.len(), NOTE_COMMAND_SIZE);
    let dec = NoteCommand::decode(&enc).unwrap();
    assert_eq!(dec, nc);
    assert_eq!(dec.owner_str().unwrap(), NOTE_OWNER_MAIN_BIN_SPEC);
    let image = vec![0u8; 64];
    assert_eq!(dec.payload(&image).unwrap().len(), 40);
    assert_eq!(dec.payload(&image[..32]), Err(MachoMetaError::OutOfBounds));
}

#[test]
fn addrable_bits_v3_and_v4_masks() {
    let v3 = AddrBitsNote::V3 { num_bits: 48 };
    let dec3 = AddrBitsNote::decode(&v3.encode()).unwrap();
    assert_eq!(dec3, v3);
    assert_eq!(dec3.lo_mask(), 0x0000_FFFF_FFFF_FFFF);
    assert_eq!(dec3.hi_mask(), 0x0000_FFFF_FFFF_FFFF);

    let v4 = AddrBitsNote::V4 { lo_addr_num_bits: 40, hi_addr_num_bits: 48 };
    let dec4 = AddrBitsNote::decode(&v4.encode()).unwrap();
    assert_eq!(dec4, v4);
    assert_eq!(dec4.lo_mask(), 0x0000_00FF_FFFF_FFFF);
    assert_eq!(dec4.hi_mask(), 0x0000_FFFF_FFFF_FFFF);
}

#[test]
fn all_image_infos_and_main_bin_spec_roundtrip() {
    let info = AllImageInfosNote {
        version: 1,
        entries_fileoff: 0x1000,
        entries: vec![ImageInfoEntry { load_address: 0xFFFF_FF80_0020_0000, uuid: [0xAB; 16] }],
    };
    let dec_info = AllImageInfosNote::decode(&info.encode()).unwrap();
    assert_eq!(dec_info, info);

    let spec = MainBinSpecNote {
        version: 1,
        bin_type: MAIN_BIN_TYPE_KERNEL,
        address: 0xFFFF_FF80_0020_0000,
        slide: 0x0040_0000,
        uuid: [0xCD; 16],
    };
    let dec_spec = MainBinSpecNote::decode(&spec.encode()).unwrap();
    assert_eq!(dec_spec, spec);
}

#[test]
fn linker_option_command_roundtrip_and_alignment_rejection() {
    let enc = encode_linker_option_command(&["-framework", "IOKit", "-lSystem"]);
    assert_eq!(enc.len() % 8, 0);
    let args = decode_linker_option_command(&enc).unwrap();
    assert_eq!(args, vec!["-framework", "IOKit", "-lSystem"]);

    let mut bad = enc.clone();
    bad[4..8].copy_from_slice(&((enc.len() as u32) - 4).to_le_bytes());
    assert_eq!(decode_linker_option_command(&bad), Err(MachoMetaError::UnalignedCmdSize((enc.len() as u32) - 4)));
}

#[test]
fn atom_info_command_bounds_validation() {
    let mut cmd = [0u8; LINKEDIT_DATA_COMMAND_SIZE];
    cmd[0..4].copy_from_slice(&LC_ATOM_INFO.to_le_bytes());
    cmd[4..8].copy_from_slice(&(LINKEDIT_DATA_COMMAND_SIZE as u32).to_le_bytes());
    cmd[8..12].copy_from_slice(&64u32.to_le_bytes());
    cmd[12..16].copy_from_slice(&32u32.to_le_bytes());
    assert_eq!(validate_atom_info_command(&cmd, 128), Ok((64, 32)));
    assert_eq!(validate_atom_info_command(&cmd, 80), Err(MachoMetaError::OutOfBounds));
}
