//! Isolated integration tests for the opt-in cryptographic code-signature verification bypass
//! switch (`set_cs_crypto_verify_disabled` / `--features no-cs-verify`).
//!
//! Kept in its own test binary so toggling the process-global `CS_CRYPTO_VERIFY_DISABLED` atomic
//! never races with parallel strict AMFI/codesign tests.

#![forbid(unsafe_code)]

use rxnu_bsd::codesign::*;
use rxnu_bsd::vfs::RamFs;

fn build_signed_minimal_macho(identity: &str, xml_ent: &[u8], der_ent: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 8192];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    img[8..12].copy_from_slice(&3u32.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes());
    img[16..20].copy_from_slice(&3u32.to_le_bytes());
    img[20..24].copy_from_slice(&(72u32 + 24 + 16).to_le_bytes());

    img[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    img[36..40].copy_from_slice(&72u32.to_le_bytes());
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&8192u64.to_le_bytes());
    img[72..80].copy_from_slice(&0u64.to_le_bytes());
    img[80..88].copy_from_slice(&8192u64.to_le_bytes());
    img[88..92].copy_from_slice(&5u32.to_le_bytes());
    img[92..96].copy_from_slice(&5u32.to_le_bytes());

    img[104..108].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    img[108..112].copy_from_slice(&24u32.to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    img[0x1000] = 0xC3;

    let sig_off = 8192u32;
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&sig_off.to_le_bytes());
    let prov = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    assert_eq!(final_sb.len(), prov.len());
    img.extend_from_slice(&final_sb);
    img
}

#[test]
fn test_cs_crypto_verify_bypass_switch_preserves_entitlements_and_skips_sha256() {
    let xml_ent =
        br#"<?xml version="1.0"?><plist><dict><key>com.apple.private.test</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x0a\x0c\x08test-der";
    let mut tampered = build_signed_minimal_macho("org.rxnu.bypass.test", xml_ent, der_ent);
    tampered[0x1000] ^= 0xFF;

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/bin/m40_bypass_tampered", 0o100755, tampered)
        .unwrap();
    let src = vfs.open_file_page_source("/bin/m40_bypass_tampered").unwrap();

    // Default strict mode must reject tampered Page 1
    assert!(!is_cs_crypto_verify_disabled());
    let strict_cs = MachOCodeSignature::extract_from_source(&src, true).unwrap();
    assert!(strict_cs.verify_all_source_pages(&src).is_err());

    // Toggle bypass ON: preserves identity + XML/DER entitlements, skips SHA-256 hashing & trust-cache rejects
    set_cs_crypto_verify_disabled(true);
    let fast_cs = MachOCodeSignature::verify_page0_and_extract(&src, true)
        .expect("bypass mode must accept tampered binaries without SHA-256");
    assert_eq!(fast_cs.identity, "org.rxnu.bypass.test");
    assert!(fast_cs.xml_entitlements_blob.is_some());
    assert!(fast_cs.der_entitlements_blob.is_some());
    assert!(fast_cs.page_sha256_hashes.is_empty());
    assert_eq!(fast_cs.verify_all_source_pages(&src).unwrap(), 0);
    assert!(fast_cs.verify_code_page_bytes(1, &[0x90; 4096]));
    assert!(rxnu_bsd::amfi::is_cdhash_in_trust_cache(&[0x11; 20]));
    assert!(rxnu_bsd::amfi::verify_and_cache_macho_path(&vfs, "/bin/m40_bypass_tampered").is_ok());

    // Unsigned Mach-O also passes AMFI verification when bypass is active
    vfs.insert_file_with_mode("/bin/m40_unsigned", 0o100755, vec![0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0])
        .unwrap();
    assert!(rxnu_bsd::amfi::verify_and_cache_macho_path(&vfs, "/bin/m40_unsigned").is_ok());

    // Restore strict default cleanly
    set_cs_crypto_verify_disabled(false);
    assert!(!is_cs_crypto_verify_disabled());
}
