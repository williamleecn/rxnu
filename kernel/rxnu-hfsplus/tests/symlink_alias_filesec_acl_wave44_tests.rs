#![forbid(unsafe_code)]

use rxnu_hfsplus::S_IFREG;
use rxnu_hfsplus::symlink_alias_filesec_acl_spec::{
    evaluate_filesec_acl, AclDecision, FinderFlagsView, HfsSymlinkFilesecError, HfsSymlinkRecord,
    KauthAce, KauthAcl, KauthFilesec, PrincipalIdentity, HFS_PATH_MAX, HFS_SYMLINK_CREATOR,
    HFS_SYMLINK_FILE_TYPE, KAUTH_ACE_DENY, KAUTH_ACE_DIRECTORY_INHERIT, KAUTH_ACE_ONLY_INHERIT,
    KAUTH_ACE_PERMIT, KAUTH_FILESEC_MAGIC, KAUTH_FILESEC_NOACL, KAUTH_VNODE_EXECUTE,
    KAUTH_VNODE_READ_DATA, KAUTH_VNODE_WRITE_DATA, K_EXTENDED_FLAGS_ARE_INVALID,
    K_EXTENDED_FLAG_HAS_CUSTOM_BADGE, K_HAS_BUNDLE, K_HAS_CUSTOM_ICON, K_IS_ALIAS, K_IS_INVISIBLE,
    K_IS_ON_DESK, S_IFLNK,
};

#[test]
fn test_hfs_symlink_record_validator() {
    let valid = HfsSymlinkRecord {
        file_mode: S_IFLNK | 0o777,
        fd_type: HFS_SYMLINK_FILE_TYPE,
        fd_creator: HFS_SYMLINK_CREATOR,
        finder_flags: K_IS_ALIAS | K_IS_INVISIBLE,
        extended_finder_flags: 0,
        target_bytes: b"/System/Library/CoreServices".to_vec(),
    };
    assert_eq!(valid.validate().unwrap(), "/System/Library/CoreServices");

    let mut bad_mode = valid.clone();
    bad_mode.file_mode = S_IFREG | 0o644;
    assert_eq!(
        bad_mode.validate(),
        Err(HfsSymlinkFilesecError::NotSymlinkMode(S_IFREG | 0o644))
    );

    let mut bad_type = valid.clone();
    bad_type.fd_type = *b"TEXT";
    assert_eq!(
        bad_type.validate(),
        Err(HfsSymlinkFilesecError::BadSymlinkType(*b"TEXT"))
    );

    let mut bad_creator = valid.clone();
    bad_creator.fd_creator = *b"hfs+";
    assert_eq!(
        bad_creator.validate(),
        Err(HfsSymlinkFilesecError::BadSymlinkCreator(*b"hfs+"))
    );

    let mut too_long = valid.clone();
    too_long.target_bytes = vec![b'a'; HFS_PATH_MAX + 1];
    assert_eq!(
        too_long.validate(),
        Err(HfsSymlinkFilesecError::TargetExceedsPathMax(HFS_PATH_MAX + 1))
    );

    let mut has_nul = valid;
    has_nul.target_bytes = b"foo\0bar".to_vec();
    assert_eq!(
        has_nul.validate(),
        Err(HfsSymlinkFilesecError::TargetContainsNul)
    );
}

#[test]
fn test_extended_finder_flags_view() {
    let view = FinderFlagsView::new(
        K_IS_ON_DESK | K_HAS_CUSTOM_ICON | K_HAS_BUNDLE | K_IS_INVISIBLE | K_IS_ALIAS,
        K_EXTENDED_FLAG_HAS_CUSTOM_BADGE,
    );
    assert!(view.is_on_desk());
    assert!(view.has_custom_icon());
    assert!(view.has_bundle());
    assert!(view.is_invisible());
    assert!(view.is_alias());
    assert!(view.extended_flags_valid());
    assert!(view.has_custom_badge());

    let invalid_ext = FinderFlagsView::new(0, K_EXTENDED_FLAGS_ARE_INVALID | K_EXTENDED_FLAG_HAS_CUSTOM_BADGE);
    assert!(!invalid_ext.extended_flags_valid());
    assert!(!invalid_ext.has_custom_badge());
}

#[test]
fn test_kauth_filesec_noacl_wire_roundtrip_le_and_be() {
    let fs = KauthFilesec {
        owner_guid: [0x11; 16],
        group_guid: [0x22; 16],
        acl: None,
    };
    let le = fs.encode_le().unwrap();
    assert_eq!(le.len(), 40);
    assert_eq!(u32::from_le_bytes([le[0], le[1], le[2], le[3]]), KAUTH_FILESEC_MAGIC);
    assert_eq!(
        u32::from_le_bytes([le[36], le[37], le[38], le[39]]),
        KAUTH_FILESEC_NOACL
    );
    assert_eq!(KauthFilesec::decode_le(&le).unwrap(), fs);

    let be = fs.encode_be().unwrap();
    assert_eq!(u32::from_be_bytes([be[0], be[1], be[2], be[3]]), KAUTH_FILESEC_MAGIC);
    assert_eq!(KauthFilesec::decode_be(&be).unwrap(), fs);
}

#[test]
fn test_kauth_filesec_acl_wire_roundtrip_and_errors() {
    let alice = [0xAA; 16];
    let staff = [0xBB; 16];
    let fs = KauthFilesec {
        owner_guid: alice,
        group_guid: staff,
        acl: Some(KauthAcl {
            acl_flags: 0x0001,
            entries: vec![
                KauthAce {
                    ace_applicable: alice,
                    ace_flags: KAUTH_ACE_PERMIT,
                    ace_rights: KAUTH_VNODE_READ_DATA | KAUTH_VNODE_WRITE_DATA,
                },
                KauthAce {
                    ace_applicable: staff,
                    ace_flags: KAUTH_ACE_DENY | KAUTH_ACE_DIRECTORY_INHERIT,
                    ace_rights: KAUTH_VNODE_WRITE_DATA,
                },
            ],
        }),
    };
    let encoded_le = fs.encode_le().unwrap();
    assert_eq!(encoded_le.len(), 44 + 2 * 24);
    assert_eq!(KauthFilesec::decode_le(&encoded_le).unwrap(), fs);

    let encoded_be = fs.encode_be().unwrap();
    assert_eq!(KauthFilesec::decode_be(&encoded_be).unwrap(), fs);

    let mut bad_magic = encoded_le.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        KauthFilesec::decode_le(&bad_magic),
        Err(HfsSymlinkFilesecError::InvalidFilesecMagic(_))
    ));
}

#[test]
fn test_kauth_acl_permission_evaluation_order_and_inherit_skip() {
    let alice = [0x01; 16];
    let admins = [0x02; 16];
    let bob = [0x03; 16];
    let filesec = KauthFilesec {
        owner_guid: alice,
        group_guid: admins,
        acl: Some(KauthAcl {
            acl_flags: 0,
            entries: vec![
                // ONLY_INHERIT must be ignored during access evaluation
                KauthAce {
                    ace_applicable: alice,
                    ace_flags: KAUTH_ACE_DENY | KAUTH_ACE_ONLY_INHERIT,
                    ace_rights: KAUTH_VNODE_READ_DATA,
                },
                // Alice permitted READ
                KauthAce {
                    ace_applicable: alice,
                    ace_flags: KAUTH_ACE_PERMIT,
                    ace_rights: KAUTH_VNODE_READ_DATA,
                },
                // Admins denied WRITE (and READ, but Alice already granted READ!)
                KauthAce {
                    ace_applicable: admins,
                    ace_flags: KAUTH_ACE_DENY,
                    ace_rights: KAUTH_VNODE_READ_DATA | KAUTH_VNODE_WRITE_DATA,
                },
            ],
        }),
    };

    let alice_id = PrincipalIdentity {
        user_guid: alice,
        group_guids: vec![admins],
    };
    assert_eq!(
        evaluate_filesec_acl(&filesec, &alice_id, KAUTH_VNODE_READ_DATA),
        AclDecision::Allow
    );
    assert_eq!(
        evaluate_filesec_acl(&filesec, &alice_id, KAUTH_VNODE_WRITE_DATA),
        AclDecision::Deny
    );
    assert_eq!(
        evaluate_filesec_acl(&filesec, &alice_id, KAUTH_VNODE_EXECUTE),
        AclDecision::Indeterminate
    );

    let bob_id = PrincipalIdentity {
        user_guid: bob,
        group_guids: vec![],
    };
    assert_eq!(
        evaluate_filesec_acl(&filesec, &bob_id, KAUTH_VNODE_READ_DATA),
        AclDecision::Indeterminate
    );
}
