#![forbid(unsafe_code)]

use rxnu_crypto::{
    aes128_cbc_decrypt_in_place, aes128_cbc_encrypt_in_place, aes128_cmac,
    aes256_cbc_decrypt_in_place, aes256_cbc_encrypt_in_place, aes256_cmac,
    hkdf_sha384_expand, hkdf_sha384_extract, hkdf_sha512_expand, hkdf_sha512_extract,
    pbkdf2_hmac_sha256, pbkdf2_hmac_sha512, CryptoKdfError,
};

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit"),
    };
    for i in 0..N {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
    }
    out
}

#[test]
fn pbkdf2_hmac_sha256_vectors_and_errors() {
    let mut dk32 = [0u8; 32];
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut dk32),
        Err(CryptoKdfError::InvalidIterations)
    );

    pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk32).unwrap();
    assert_eq!(
        dk32,
        hex_to_bytes::<32>("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    );

    pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk32).unwrap();
    assert_eq!(
        dk32,
        hex_to_bytes::<32>("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
    );

    pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut dk32).unwrap();
    assert_eq!(
        dk32,
        hex_to_bytes::<32>("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
    );

    let mut dk40 = [0u8; 40];
    pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk40).unwrap();
    assert_eq!(
        dk40,
        hex_to_bytes::<40>(
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b4dbf3a2f3dad3377"
        )
    );

    let mut empty = [];
    assert_eq!(pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut empty), Ok(()));
}

#[test]
fn pbkdf2_hmac_sha512_vectors_and_errors() {
    let mut dk64 = [0u8; 64];
    assert_eq!(
        pbkdf2_hmac_sha512(b"password", b"salt", 0, &mut dk64),
        Err(CryptoKdfError::InvalidIterations)
    );

    pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut dk64).unwrap();
    assert_eq!(
        dk64,
        hex_to_bytes::<64>(
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        )
    );

    pbkdf2_hmac_sha512(b"password", b"salt", 2, &mut dk64).unwrap();
    assert_eq!(
        dk64,
        hex_to_bytes::<64>(
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c\
             f76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"
        )
    );

    let mut dk80 = [0u8; 80];
    pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut dk80).unwrap();
    assert_eq!(
        dk80,
        hex_to_bytes::<80>(
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce\
             7b532e206c2967d4c7d2ffa460539fc4"
        )
    );
}

#[test]
fn hkdf_sha384_and_sha512_vectors_and_bounds() {
    let ikm = hex_to_bytes::<22>("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex_to_bytes::<13>("000102030405060708090a0b0c");
    let info = hex_to_bytes::<10>("f0f1f2f3f4f5f6f7f8f9");

    let prk384 = hkdf_sha384_extract(&salt, &ikm);
    assert_eq!(
        prk384,
        hex_to_bytes::<48>(
            "704b39990779ce1dc548052c7dc39f303570dd13fb39f7ac\
             c564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade"
        )
    );
    let mut okm384 = [0u8; 64];
    hkdf_sha384_expand(&prk384, &info, &mut okm384).unwrap();
    assert_eq!(
        okm384,
        hex_to_bytes::<64>(
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
             48b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6"
        )
    );
    assert_eq!(
        hkdf_sha384_extract(&[], &ikm),
        hkdf_sha384_extract(&[0u8; 48], &ikm)
    );

    let mut too_long_384 = [0u8; 255 * 48 + 1];
    assert_eq!(
        hkdf_sha384_expand(&prk384, &info, &mut too_long_384),
        Err(CryptoKdfError::OutputTooLong)
    );

    let prk512 = hkdf_sha512_extract(&salt, &ikm);
    assert_eq!(
        prk512,
        hex_to_bytes::<64>(
            "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26\
             c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237"
        )
    );
    let mut okm512 = [0u8; 80];
    hkdf_sha512_expand(&prk512, &info, &mut okm512).unwrap();
    assert_eq!(
        okm512,
        hex_to_bytes::<80>(
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793\
             38da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137\
             be3fb62f3cf32b84feba8f1eb1b563e2"
        )
    );
    assert_eq!(
        hkdf_sha512_extract(&[], &ikm),
        hkdf_sha512_extract(&[0u8; 64], &ikm)
    );

    let mut too_long_512 = [0u8; 255 * 64 + 1];
    assert_eq!(
        hkdf_sha512_expand(&prk512, &info, &mut too_long_512),
        Err(CryptoKdfError::OutputTooLong)
    );
}

#[test]
fn aes_cbc_nist_sp800_38a_vectors() {
    let iv = hex_to_bytes::<16>("000102030405060708090a0b0c0d0e0f");
    let pt = hex_to_bytes::<64>(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );

    // AES-128-CBC (NIST SP 800-38A F.2.1 / F.2.2)
    let key128 = hex_to_bytes::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    let expected_ct128 = hex_to_bytes::<64>(
        "7649abac8119b246cee98e9b12e9197d\
         5086cb9b507219ee95db113a917678b2\
         73bed6b8e3c1743b7116e69e22229516\
         3ff1caa1681fac09120eca307586e1a7",
    );
    let mut buf = pt;
    aes128_cbc_encrypt_in_place(&key128, &iv, &mut buf).unwrap();
    assert_eq!(buf, expected_ct128);
    aes128_cbc_decrypt_in_place(&key128, &iv, &mut buf).unwrap();
    assert_eq!(buf, pt);

    let mut bad = [0u8; 15];
    assert_eq!(
        aes128_cbc_encrypt_in_place(&key128, &iv, &mut bad),
        Err(CryptoKdfError::InvalidBlockLength)
    );
    assert_eq!(
        aes128_cbc_decrypt_in_place(&key128, &iv, &mut bad),
        Err(CryptoKdfError::InvalidBlockLength)
    );

    // AES-256-CBC (NIST SP 800-38A F.2.5 / F.2.6)
    let key256 = hex_to_bytes::<32>(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    );
    let expected_ct256 = hex_to_bytes::<64>(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6\
         9cfc4e967edb808d679f777bc6702c7d\
         39f23369a9d9bacfa530e26304231461\
         b2eb05e2c39be9fcda6c19078c6a9d1b",
    );
    let mut buf256 = pt;
    aes256_cbc_encrypt_in_place(&key256, &iv, &mut buf256).unwrap();
    assert_eq!(buf256, expected_ct256);
    aes256_cbc_decrypt_in_place(&key256, &iv, &mut buf256).unwrap();
    assert_eq!(buf256, pt);
}

#[test]
fn aes_cmac_rfc4493_and_sp800_38b_vectors() {
    let msg = hex_to_bytes::<64>(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );

    // RFC 4493 Section 4: AES-128-CMAC
    let key128 = hex_to_bytes::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    assert_eq!(
        aes128_cmac(&key128, &[]),
        hex_to_bytes::<16>("bb1d6929e95937287fa37d129b756746")
    );
    assert_eq!(
        aes128_cmac(&key128, &msg[..16]),
        hex_to_bytes::<16>("070a16b46b4d4144f79bdd9dd04a287c")
    );
    assert_eq!(
        aes128_cmac(&key128, &msg[..40]),
        hex_to_bytes::<16>("dfa66747de9ae63030ca32611497c827")
    );
    assert_eq!(
        aes128_cmac(&key128, &msg[..64]),
        hex_to_bytes::<16>("51f0bebf7e3b9d92fc49741779363cfe")
    );

    // NIST SP 800-38B D.3: AES-256-CMAC
    let key256 = hex_to_bytes::<32>(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    );
    assert_eq!(
        aes256_cmac(&key256, &[]),
        hex_to_bytes::<16>("028962f61b7bf89efc6b551f4667d983")
    );
    assert_eq!(
        aes256_cmac(&key256, &msg[..16]),
        hex_to_bytes::<16>("28a7023f452e8f82bd4bf28d8c37c35c")
    );
    assert_eq!(
        aes256_cmac(&key256, &msg[..40]),
        hex_to_bytes::<16>("aaf3d8f1de5640c232f5b169b9c911e6")
    );
    assert_eq!(
        aes256_cmac(&key256, &msg[..64]),
        hex_to_bytes::<16>("e1992190549f6ed5696a2c056c315410")
    );
}
