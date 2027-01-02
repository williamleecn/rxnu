#![forbid(unsafe_code)]

use rxnu_fat32::vfat_lfn_ucs2_shortname_spec::{
    decode_lfn_slots, encode_lfn_slots, generate_basis_short_name, vfat_shortname_checksum,
    VfatLfnError, VFAT_ATTR_LONG_NAME, VFAT_LFN_LAST_ENTRY_MASK,
};

#[test]
fn vfat_checksum_matches_known_value() {
    let short_name = *b"PROGRA~1   ";
    let sum = vfat_shortname_checksum(&short_name);
    let expected = rxnu_fat32::lfn::vfat_short_name_checksum(&short_name);
    assert_eq!(sum, expected);
}

#[test]
fn vfat_lfn_multislot_unicode_cjk_surrogate_roundtrip() {
    let short_11 = *b"TESTFI~1TXT";
    let long_name = "日本語テスト_🚀_LongFilename_Archive.tar.gz";
    let slots = encode_lfn_slots(long_name, &short_11).unwrap();
    assert!(slots.len() >= 3);
    assert_eq!(slots[0][0], VFAT_LFN_LAST_ENTRY_MASK | (slots.len() as u8));
    assert_eq!(slots[slots.len() - 1][0], 1);
    for s in &slots {
        assert_eq!(s[11], VFAT_ATTR_LONG_NAME);
    }
    let decoded = decode_lfn_slots(&slots, &short_11).unwrap();
    assert_eq!(decoded, long_name);
}

#[test]
fn vfat_lfn_exact_13_char_boundary_roundtrip() {
    let short_11 = *b"EXACT1~1BIN";
    let long_name = "1234567890123"; // exactly 1 slot, no trailing NUL needed
    let slots = encode_lfn_slots(long_name, &short_11).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(decode_lfn_slots(&slots, &short_11).unwrap(), long_name);
}

#[test]
fn vfat_lfn_rejects_checksum_mismatch_and_orphans() {
    let short_11 = *b"ORPHAN~1TXT";
    let mut slots = encode_lfn_slots("VeryLongExampleFilename.txt", &short_11).unwrap();
    assert!(slots.len() >= 2);
    // Corrupt checksum on first slot.
    let saved = slots[0][13];
    slots[0][13] ^= 0x55;
    assert!(matches!(
        decode_lfn_slots(&slots, &short_11),
        Err(VfatLfnError::ChecksumMismatch { .. })
    ));
    slots[0][13] = saved;

    // Passing slots missing the `0x40` last-entry header must be rejected as orphan.
    assert_eq!(
        decode_lfn_slots(&slots[1..], &short_11),
        Err(VfatLfnError::OrphanSlots)
    );
}

#[test]
fn vfat_basis_short_name_collisions_and_sanitization() {
    let (plain, needs_lfn) = generate_basis_short_name("README.TXT", &[]);
    assert_eq!(&plain, b"README  TXT");
    assert!(!needs_lfn);

    let (first, lfn1) = generate_basis_short_name(".my illegal name.txt", &[]);
    assert_eq!(&first, b"MYILLE~1TXT");
    assert!(lfn1);

    let (second, lfn2) = generate_basis_short_name(".my illegal name.txt", &[first]);
    assert_eq!(&second, b"MYILLE~2TXT");
    assert!(lfn2);
}
