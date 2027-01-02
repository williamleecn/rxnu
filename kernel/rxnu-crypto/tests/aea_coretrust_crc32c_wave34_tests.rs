#![forbid(unsafe_code)]

use rxnu_crypto::aea_coretrust_crc32c::{
    classify_coretrust_amfi_tier, crc32_ieee, crc32_ieee_update, crc32c, crc32c_update,
    derive_aea_Symmetric_keys, open_aea_root_header_gcm, seal_aea_root_header_gcm, AeaError,
    AeaPreludeWire, AeaProfile, CoreTrustAmfiTier, CoreTrustDigestType, CoreTrustPolicyFlags,
    AEA_MAGIC, AEA_MAX_AUTH_DATA_LEN, AEA_ROOT_HDR_PRELUDE_LEN, XNU_SUPPORTS_CORETRUST_AMFI,
    XNU_SUPPORTS_CORETRUST_LOCAL_SIGNING, XNU_SUPPORTS_CORETRUST_MULTI_STEP_AMFI,
    XNU_SUPPORTS_CORETRUST_PROVISIONING_PROFILE,
};

#[test]
fn crc32_ieee_and_crc32c_standard_vectors() {
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    assert_eq!(crc32c(b""), 0x0000_0000);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn crc32_streaming_matches_oneshot() {
    let data = b"Apple-APFS-Darwin25-RXNU-Checksum-Payload-0123456789";

    let mut ieee = crc32_ieee_update(0, &data[..7]);
    ieee = crc32_ieee_update(ieee, &data[7..23]);
    ieee = crc32_ieee_update(ieee, &data[23..]);
    assert_eq!(ieee, crc32_ieee(data));

    let mut c = crc32c_update(0, &data[..5]);
    c = crc32c_update(c, &data[5..19]);
    c = crc32c_update(c, &data[19..]);
    assert_eq!(c, crc32c(data));
}

#[test]
fn aea_prelude_wire_encode_decode_and_validation() {
    assert_eq!(AEA_MAGIC, *b"AEA1");
    assert_eq!(AEA_ROOT_HDR_PRELUDE_LEN, 12);

    let profiles = [
        AeaProfile::SignedSha256EcdsaP256,
        AeaProfile::SymmetricHkdfSha256Hmac,
        AeaProfile::SymmetricSigned,
        AeaProfile::AsymmetricEcdheP256,
        AeaProfile::AsymmetricSigned,
        AeaProfile::PasswordScrypt,
    ];
    for (idx, profile) in profiles.iter().enumerate() {
        let p = AeaPreludeWire::new(*profile, 14, 32 + idx as u32);
        let wire = p.encode();
        let decoded = AeaPreludeWire::decode_and_validate(&wire).unwrap();
        assert_eq!(decoded, p);
        assert_eq!(decoded.profile(), Some(*profile));
        assert_eq!(decoded.profile_id(), idx as u32);
        assert_eq!(decoded.scrypt_strength(), 14);
    }

    assert_eq!(
        AeaPreludeWire::decode_and_validate(b"AEA1\x01\x00"),
        Err(AeaError::TruncatedPrelude)
    );
    assert_eq!(
        AeaPreludeWire::decode_and_validate(b"BAD!\x01\x00\x00\x00\x00\x00\x00\x00"),
        Err(AeaError::BadMagic)
    );
    assert_eq!(
        AeaPreludeWire::decode_and_validate(b"AEA1\x06\x00\x00\x00\x00\x00\x00\x00"),
        Err(AeaError::UnsupportedProfile(6))
    );
}

#[test]
fn aea_hkdf_key_derivation_domain_separation() {
    let main_key = [0x11u8; 32];
    let (rk1, ak1, n1) = derive_aea_Symmetric_keys(&main_key, 1);
    let (rk2, ak2, n2) = derive_aea_Symmetric_keys(&main_key, 1 | (14 << 24));
    assert_ne!(rk1, ak1);
    assert_ne!(&rk1[..12], &n1[..]);
    assert_ne!(&ak1[..12], &n1[..]);
    assert_ne!(rk1, rk2);
    assert_ne!(ak1, ak2);
    assert_ne!(n1, n2);
}

#[test]
fn aea_root_header_gcm_seal_open_and_tamper_rejection() {
    let main_key = [0x5Au8; 32];
    let auth_data = b"com.apple.aea.test-auth-blob";
    let prelude = AeaPreludeWire::new(
        AeaProfile::SymmetricHkdfSha256Hmac,
        0,
        auth_data.len() as u32,
    );
    let original = *b"AEA1-root-header-metadata-payload-48bytes-123456";
    let mut buf = original;

    let tag = seal_aea_root_header_gcm(&main_key, &prelude, auth_data, &mut buf).unwrap();
    assert_ne!(buf, original);

    let mut reopened = buf;
    open_aea_root_header_gcm(&main_key, &prelude, auth_data, &mut reopened, &tag).unwrap();
    assert_eq!(reopened, original);

    // Tampered auth_data fails and zeroizes buffer
    let mut bad_auth = *auth_data;
    bad_auth[0] ^= 0x01;
    let mut wiped = buf;
    assert_eq!(
        open_aea_root_header_gcm(&main_key, &prelude, &bad_auth, &mut wiped, &tag),
        Err(AeaError::AuthenticationFailed)
    );
    assert_eq!(wiped, [0u8; 48]);

    // Tampered tag fails and zeroizes buffer
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x80;
    let mut wiped2 = buf;
    assert_eq!(
        open_aea_root_header_gcm(&main_key, &prelude, auth_data, &mut wiped2, &bad_tag),
        Err(AeaError::AuthenticationFailed)
    );
    assert_eq!(wiped2, [0u8; 48]);

    // Size mismatch and oversized auth_data
    let wrong_prelude = AeaPreludeWire::new(AeaProfile::SymmetricHkdfSha256Hmac, 0, 1);
    let mut scratch = original;
    assert_eq!(
        seal_aea_root_header_gcm(&main_key, &wrong_prelude, auth_data, &mut scratch),
        Err(AeaError::AuthDataSizeMismatch)
    );
    let big_auth = [0u8; AEA_MAX_AUTH_DATA_LEN + 1];
    let big_prelude =
        AeaPreludeWire::new(AeaProfile::SymmetricHkdfSha256Hmac, 0, big_auth.len() as u32);
    assert_eq!(
        seal_aea_root_header_gcm(&main_key, &big_prelude, &big_auth, &mut scratch),
        Err(AeaError::AuthDataTooLarge)
    );
}

#[test]
fn coretrust_digest_agility_and_amfi_tier_classification() {
    assert_eq!(XNU_SUPPORTS_CORETRUST_AMFI, 1);
    assert_eq!(XNU_SUPPORTS_CORETRUST_LOCAL_SIGNING, 1);
    assert_eq!(XNU_SUPPORTS_CORETRUST_PROVISIONING_PROFILE, 1);
    assert_eq!(XNU_SUPPORTS_CORETRUST_MULTI_STEP_AMFI, 1);

    assert_eq!(CoreTrustDigestType::strongest_in_mask(0), None);
    assert_eq!(
        CoreTrustDigestType::strongest_in_mask(
            CoreTrustDigestType::Sha1.bit() | CoreTrustDigestType::Sha256.bit()
        ),
        Some(CoreTrustDigestType::Sha256)
    );
    assert_eq!(
        CoreTrustDigestType::strongest_in_mask(
            CoreTrustDigestType::Sha256.bit()
                | CoreTrustDigestType::Sha384.bit()
                | CoreTrustDigestType::Sha512.bit()
        ),
        Some(CoreTrustDigestType::Sha512)
    );
    assert!(!CoreTrustDigestType::Sha1.is_darwin25_strong());
    assert!(!CoreTrustDigestType::Sha224.is_darwin25_strong());
    assert!(CoreTrustDigestType::Sha256.is_darwin25_strong());
    assert!(CoreTrustDigestType::Sha384.is_darwin25_strong());
    assert!(CoreTrustDigestType::Sha512.is_darwin25_strong());

    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::MAC_PLATFORM_G2),
        CoreTrustAmfiTier::Platform
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::IMG4),
        CoreTrustAmfiTier::Platform
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::IPHONE_APP_PROD),
        CoreTrustAmfiTier::AppStore
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::MAC_APP_STORE),
        CoreTrustAmfiTier::AppStore
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::DEVELOPER_ID),
        CoreTrustAmfiTier::DeveloperId
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::IPHONE_DEVELOPER),
        CoreTrustAmfiTier::ProfileValidated
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::PROVISIONING_PROFILE),
        CoreTrustAmfiTier::ProvisioningProfile
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags::BASIC),
        CoreTrustAmfiTier::LocalSigning
    );
    assert_eq!(
        classify_coretrust_amfi_tier(CoreTrustPolicyFlags(0)),
        CoreTrustAmfiTier::Untrusted
    );
    // Precedence check: Platform overrides lower flags
    assert_eq!(
        classify_coretrust_amfi_tier(
            CoreTrustPolicyFlags::MAC_PLATFORM.union(CoreTrustPolicyFlags::DEVELOPER_ID)
        ),
        CoreTrustAmfiTier::Platform
    );
}
