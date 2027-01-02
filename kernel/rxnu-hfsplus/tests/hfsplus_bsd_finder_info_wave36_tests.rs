#![forbid(unsafe_code)]

use rxnu_hfsplus::finder_info_posix_perm_spec::{
    FinderBsdSpecError, HfsFndrDirInfo32Wire, HfsFndrFileInfo32Wire, HfsPlusBsdInfoPermWire,
    Point2D, Rect16, HARD_LINK_CREATOR, HARD_LINK_FILE_TYPE, HFS_FINDER_DIR_INFO_32_SIZE,
    HFS_FINDER_FILE_INFO_32_SIZE, HFS_PLUS_BSD_INFO_SIZE, K_EXTENDED_FLAGS_ARE_INVALID,
    K_EXTENDED_FLAG_HAS_CUSTOM_BADGE, K_EXTENDED_FLAG_HAS_ROUTING_INFO, K_HAS_BUNDLE,
    K_HAS_CUSTOM_ICON, K_IS_ALIAS, K_IS_INVISIBLE, K_NAME_LOCKED, SF_ARCHIVED, SF_APPEND,
    SF_IMMUTABLE, SYMLINK_CREATOR, SYMLINK_FILE_TYPE, S_IFDIR, S_IFREG, S_ISGID, S_ISUID, S_ISVTX,
    UF_APPEND, UF_COMPRESSED, UF_IMMUTABLE, UF_NODUMP, UF_OPAQUE,
};

#[test]
fn test_bsd_and_finder_flag_constants() {
    assert_eq!(SF_ARCHIVED, 0x01);
    assert_eq!(SF_IMMUTABLE, 0x02);
    assert_eq!(SF_APPEND, 0x04);
    assert_eq!(UF_NODUMP, 0x01);
    assert_eq!(UF_IMMUTABLE, 0x02);
    assert_eq!(UF_APPEND, 0x04);
    assert_eq!(UF_OPAQUE, 0x08);
    assert_eq!(UF_COMPRESSED, 0x20);
    assert_eq!(S_ISUID, 0o004000);
    assert_eq!(S_ISGID, 0o002000);
    assert_eq!(S_ISVTX, 0o001000);
    assert_eq!(K_HAS_CUSTOM_ICON, 0x0400);
    assert_eq!(K_NAME_LOCKED, 0x1000);
    assert_eq!(K_HAS_BUNDLE, 0x2000);
    assert_eq!(K_IS_INVISIBLE, 0x4000);
    assert_eq!(K_IS_ALIAS, 0x8000);
    assert_eq!(K_EXTENDED_FLAGS_ARE_INVALID, 0x8000);
    assert_eq!(K_EXTENDED_FLAG_HAS_CUSTOM_BADGE, 0x0100);
    assert_eq!(K_EXTENDED_FLAG_HAS_ROUTING_INFO, 0x0004);
}

#[test]
fn test_bsd_info_wire_roundtrip_and_truncation() {
    let bsd = HfsPlusBsdInfoPermWire {
        owner_id: 501,
        group_id: 20,
        admin_flags: SF_ARCHIVED,
        owner_flags: UF_COMPRESSED | UF_NODUMP,
        file_mode: S_IFREG | S_ISUID | 0o755,
        special: 3,
    };
    let wire = bsd.encode_be();
    assert_eq!(wire.len(), HFS_PLUS_BSD_INFO_SIZE);
    let dec = HfsPlusBsdInfoPermWire::decode_be(&wire).expect("decode bsd");
    assert_eq!(dec, bsd);
    assert_eq!(dec.file_type_bits(), S_IFREG);
    assert_eq!(
        HfsPlusBsdInfoPermWire::decode_be(&wire[..15]),
        Err(FinderBsdSpecError::Truncated)
    );
}

#[test]
fn test_bsd_info_immutable_write_guard() {
    let mutable = HfsPlusBsdInfoPermWire {
        file_mode: S_IFREG | 0o644,
        ..Default::default()
    };
    assert!(mutable.can_write(501, false));
    assert!(mutable.can_write(0, true));

    let uf_imm = HfsPlusBsdInfoPermWire {
        owner_flags: UF_IMMUTABLE,
        file_mode: S_IFREG | 0o644,
        ..Default::default()
    };
    assert!(!uf_imm.can_write(501, false));
    assert!(uf_imm.can_write(0, true));

    let sf_imm = HfsPlusBsdInfoPermWire {
        admin_flags: SF_IMMUTABLE,
        file_mode: S_IFREG | 0o644,
        ..Default::default()
    };
    assert!(!sf_imm.can_write(501, false));
    assert!(!sf_imm.can_write(0, true));
}

#[test]
fn test_fndr_file_info_32b_roundtrip_and_link_detection() {
    let hlink = HfsFndrFileInfo32Wire {
        file_type: HARD_LINK_FILE_TYPE,
        file_creator: HARD_LINK_CREATOR,
        finder_flags: K_IS_INVISIBLE,
        location: Point2D { v: 10, h: 20 },
        opaque: 0,
        reserved1: [0; 4],
        extended_finder_flags: K_EXTENDED_FLAG_HAS_CUSTOM_BADGE,
        reserved2: 0,
        put_away_folder_id: 2,
    };
    let hw = hlink.encode_be();
    assert_eq!(hw.len(), HFS_FINDER_FILE_INFO_32_SIZE);
    let dh = HfsFndrFileInfo32Wire::decode_be(&hw).expect("decode hlink");
    assert_eq!(dh, hlink);
    assert!(dh.is_hard_link());
    assert!(!dh.is_symlink());

    let slink = HfsFndrFileInfo32Wire {
        file_type: SYMLINK_FILE_TYPE,
        file_creator: SYMLINK_CREATOR,
        ..Default::default()
    };
    assert!(slink.is_symlink());
    assert!(!slink.is_hard_link());
}

#[test]
fn test_fndr_dir_info_32b_roundtrip_and_truncation() {
    let dir = HfsFndrDirInfo32Wire {
        rect: Rect16 {
            top: 40,
            left: 50,
            bottom: 400,
            right: 600,
        },
        finder_flags: K_HAS_BUNDLE | K_NAME_LOCKED,
        location: Point2D { v: 100, h: 200 },
        opaque: 0,
        scroll_position: Point2D { v: 12, h: 34 },
        reserved1: 0,
        extended_finder_flags: K_EXTENDED_FLAG_HAS_ROUTING_INFO,
        reserved2: 0,
        put_away_folder_id: S_IFDIR as u32,
    };
    let wire = dir.encode_be();
    assert_eq!(wire.len(), HFS_FINDER_DIR_INFO_32_SIZE);
    assert_eq!(HfsFndrDirInfo32Wire::decode_be(&wire), Ok(dir));
    assert_eq!(
        HfsFndrDirInfo32Wire::decode_be(&wire[..31]),
        Err(FinderBsdSpecError::Truncated)
    );
}
