use rxnu_apfs::crypto_keybag_spec::{
    KbLockerHeader, KeybagEntryHeader, KeybagSpecError, WrappedCryptoStateWire,
    APFS_CP_MAX_WRAPPEDKEYSIZE, APFS_FV_PERSONAL_RECOVERY_KEY_UUID, APFS_KEYBAG_VERSION,
    APFS_VOL_KEYBAG_ENTRY_MAX_SIZE, CP_EFFECTIVE_CLASSMASK, CRYPTO_SW_ID, KB_LOCKER_HEADER_SIZE,
    KB_TAG_RESERVED_1, KB_TAG_RESERVED_F8, KB_TAG_UNKNOWN, KB_TAG_VOLUME_KEY,
    KB_TAG_VOLUME_M_KEY, KB_TAG_VOLUME_PASSPHRASE_HINT, KB_TAG_VOLUME_UNLOCK_RECORDS,
    KB_TAG_WRAPPING_M_KEY, KEYBAG_ENTRY_HEADER_SIZE, PROTECTION_CLASS_A, PROTECTION_CLASS_B,
    PROTECTION_CLASS_C, PROTECTION_CLASS_D, PROTECTION_CLASS_DIR_NONE, PROTECTION_CLASS_F,
    PROTECTION_CLASS_M, WRAPPED_CRYPTO_STATE_HEADER_SIZE,
};

#[test]
fn apfs_keybag_and_protection_class_constants_match_spec() {
    assert_eq!(APFS_KEYBAG_VERSION, 2);
    assert_eq!(APFS_VOL_KEYBAG_ENTRY_MAX_SIZE, 512);
    assert_eq!(KB_TAG_UNKNOWN, 0);
    assert_eq!(KB_TAG_RESERVED_1, 1);
    assert_eq!(KB_TAG_VOLUME_KEY, 2);
    assert_eq!(KB_TAG_VOLUME_UNLOCK_RECORDS, 3);
    assert_eq!(KB_TAG_VOLUME_PASSPHRASE_HINT, 4);
    assert_eq!(KB_TAG_WRAPPING_M_KEY, 5);
    assert_eq!(KB_TAG_VOLUME_M_KEY, 6);
    assert_eq!(KB_TAG_RESERVED_F8, 0xF8);

    assert_eq!(PROTECTION_CLASS_DIR_NONE, 0);
    assert_eq!(PROTECTION_CLASS_A, 1);
    assert_eq!(PROTECTION_CLASS_B, 2);
    assert_eq!(PROTECTION_CLASS_C, 3);
    assert_eq!(PROTECTION_CLASS_D, 4);
    assert_eq!(PROTECTION_CLASS_F, 6);
    assert_eq!(PROTECTION_CLASS_M, 14);
    assert_eq!(CP_EFFECTIVE_CLASSMASK, 0x0000_001F);
    assert_eq!(CRYPTO_SW_ID, 4);
    assert_eq!(APFS_CP_MAX_WRAPPEDKEYSIZE, 128);
    assert_eq!(
        APFS_FV_PERSONAL_RECOVERY_KEY_UUID,
        [0xEB, 0xC6, 0xC0, 0x64, 0x00, 0x00, 0x11, 0xAA, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]
    );
}

#[test]
fn kb_locker_header_le_roundtrip_and_truncation() {
    let hdr = KbLockerHeader {
        kl_version: APFS_KEYBAG_VERSION,
        kl_nkeys: 3,
        kl_nbytes: 192,
    };
    let wire = hdr.encode_le();
    assert_eq!(wire.len(), KB_LOCKER_HEADER_SIZE);
    assert_eq!(&wire[8..16], &[0u8; 8]);
    assert_eq!(KbLockerHeader::decode_le(&wire).unwrap(), hdr);
    assert_eq!(
        KbLockerHeader::decode_le(&wire[..KB_LOCKER_HEADER_SIZE - 1]),
        Err(KeybagSpecError::Truncated)
    );
}

#[test]
fn keybag_entry_header_and_payload_roundtrip() {
    let keydata = vec![0x5Au8; 40];
    let entry = KeybagEntryHeader {
        ke_uuid: APFS_FV_PERSONAL_RECOVERY_KEY_UUID,
        ke_tag: KB_TAG_VOLUME_KEY,
        ke_keylen: keydata.len() as u16,
    };
    let encoded = entry.encode_entry_le(&keydata).unwrap();
    assert_eq!(encoded.len(), KEYBAG_ENTRY_HEADER_SIZE + keydata.len());
    let (decoded, payload) = KeybagEntryHeader::decode_entry_le(&encoded).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(payload, keydata.as_slice());
}

#[test]
fn keybag_entry_rejects_oversized_and_truncated_payloads() {
    let oversized = KeybagEntryHeader {
        ke_uuid: [0x11u8; 16],
        ke_tag: KB_TAG_VOLUME_UNLOCK_RECORDS,
        ke_keylen: (APFS_VOL_KEYBAG_ENTRY_MAX_SIZE + 1) as u16,
    };
    assert_eq!(
        oversized.encode_entry_le(&vec![0u8; APFS_VOL_KEYBAG_ENTRY_MAX_SIZE + 1]),
        Err(KeybagSpecError::EntryKeyTooLarge)
    );
    let hdr_bytes = oversized.encode_le();
    assert_eq!(
        KeybagEntryHeader::decode_le(&hdr_bytes),
        Err(KeybagSpecError::EntryKeyTooLarge)
    );

    let valid = KeybagEntryHeader {
        ke_uuid: [0x22u8; 16],
        ke_tag: KB_TAG_VOLUME_PASSPHRASE_HINT,
        ke_keylen: 16,
    };
    let mut partial = valid.encode_le().to_vec();
    partial.extend_from_slice(&[0u8; 10]);
    assert_eq!(
        KeybagEntryHeader::decode_entry_le(&partial),
        Err(KeybagSpecError::Truncated)
    );
}

#[test]
fn wrapped_crypto_state_wire_roundtrip_and_bounds() {
    let wrapped_key = vec![0xA5u8; 40];
    let state = WrappedCryptoStateWire {
        major_version: 5,
        minor_version: 0,
        cpflags: 0x0000_0001,
        persistent_class: PROTECTION_CLASS_C | 0x0000_0100,
        key_os_version: 0x0015_0200,
        key_revision: 1,
        key_len: wrapped_key.len() as u16,
        wrapped_key: wrapped_key.clone(),
    };
    assert_eq!(state.effective_class(), PROTECTION_CLASS_C);
    let wire = state.encode_le().unwrap();
    assert_eq!(wire.len(), WRAPPED_CRYPTO_STATE_HEADER_SIZE + wrapped_key.len());
    let (decoded, consumed) = WrappedCryptoStateWire::decode_le(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, state);

    let mut bad = state;
    bad.wrapped_key = vec![0u8; APFS_CP_MAX_WRAPPEDKEYSIZE + 1];
    bad.key_len = bad.wrapped_key.len() as u16;
    assert_eq!(bad.encode_le(), Err(KeybagSpecError::WrappedKeyTooLarge));
}
