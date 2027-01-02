#![forbid(unsafe_code)]

use core::cmp::Ordering;
use rxnu_hfsplus::unicode_decomp_keycmp_spec::*;

#[test]
fn test_hangul_jamo_decomposition() {
    // '한' (U+D55C) -> L=0x1112, V=0x1161, T=0x11AB
    // '글' (U+AE00) -> L=0x1100, V=0x1173, T=0x11AF
    let nfd = decompose_utf8_to_hfs_nfd("한글");
    assert_eq!(nfd, vec![0x1112, 0x1161, 0x11AB, 0x1100, 0x1173, 0x11AF]);

    // Syllable without trailing consonant: '가' (U+AC00) -> L=0x1100, V=0x1161
    assert_eq!(decompose_utf8_to_hfs_nfd("가"), vec![0x1100, 0x1161]);
}

#[test]
fn test_latin1_nfc_vs_hfs_nfd_and_ccc_reordering() {
    let nfc = decompose_utf8_to_hfs_nfd("café");
    let nfd = decompose_utf8_to_hfs_nfd("cafe\u{0301}");
    assert_eq!(nfc, nfd);
    assert_eq!(nfc, vec![0x0063, 0x0061, 0x0066, 0x0065, 0x0301]);

    // Combining marks ordered by CCC: 0x0302 (230) before 0x0323 (220) -> swapped to (220, 230)
    let mut seq = vec![0x0065, 0x0302, 0x0323];
    reorder_combining_marks(&mut seq);
    assert_eq!(seq, vec![0x0065, 0x0323, 0x0302]);
    assert_eq!(decompose_utf8_to_hfs_nfd("\u{1EC7}"), seq);
}

#[test]
fn test_apple_excluded_ranges_preserved_verbatim() {
    assert!(is_apple_excluded_decomp_range(0x2126)); // Ohm sign in U+2000..=U+2FFF
    assert!(is_apple_excluded_decomp_range(0xF900)); // CJK Compatibility Ideograph
    assert!(is_apple_excluded_decomp_range(0x2F800)); // CJK Compat Ideograph Supplement
    assert!(!is_apple_excluded_decomp_range(0x00E9));

    let ohm = decompose_utf16_to_hfs_nfd(&[0x2126]);
    assert_eq!(ohm, vec![0x2126]);

    let cjk = decompose_utf16_to_hfs_nfd(&[0xF900]);
    assert_eq!(cjk, vec![0xF900]);

    // Surrogate pair for U+2F800 preserved verbatim
    let supp = decompose_utf16_to_hfs_nfd(&[0xD87E, 0xDC00]);
    assert_eq!(supp, vec![0xD87E, 0xDC00]);
}

#[test]
fn test_hfsunistr255_wire_roundtrip_and_length_cap() {
    let s = HfsUniStr255Wire::from_utf8_hfs_nfd("Café").expect("valid");
    let enc = s.encode_be().expect("encode");
    assert_eq!(HfsUniStr255Wire::decode_be(&enc), Ok(s));

    let too_long = vec![0x0041u16; HFS_UNI_STR_255_MAX_LEN + 1];
    assert_eq!(
        HfsUniStr255Wire::from_units(too_long),
        Err(UnicodeKeyError::NameTooLong(256))
    );
}

#[test]
fn test_catalog_key_compare_case_folding_vs_binary() {
    let upper = decompose_utf8_to_hfs_nfd("Readme.txt");
    let lower = decompose_utf8_to_hfs_nfd("readme.txt");

    // 0xCF case-folding treats "Readme.txt" == "readme.txt"
    assert_eq!(
        compare_catalog_keys(2, &upper, 2, &lower, K_HFS_CASE_FOLDING),
        Ok(Ordering::Equal)
    );
    // 0xBC binary compare orders 'R' (0x52) < 'r' (0x72)
    assert_eq!(
        compare_catalog_keys(2, &upper, 2, &lower, K_HFS_BINARY_COMPARE),
        Ok(Ordering::Less)
    );
    // Parent CNID takes precedence over name
    assert_eq!(
        compare_catalog_keys(1, &lower, 2, &upper, K_HFS_CASE_FOLDING),
        Ok(Ordering::Less)
    );
    // Default-ignorable ZWJ (U+200D) ignored in 0xCF
    let with_zwj = decompose_utf8_to_hfs_nfd("a\u{200D}b");
    let plain = decompose_utf8_to_hfs_nfd("ab");
    assert_eq!(
        compare_catalog_keys(2, &with_zwj, 2, &plain, K_HFS_CASE_FOLDING),
        Ok(Ordering::Equal)
    );
    assert_eq!(
        compare_catalog_keys(2, &upper, 2, &lower, 0x99),
        Err(UnicodeKeyError::InvalidCompareType(0x99))
    );
}
