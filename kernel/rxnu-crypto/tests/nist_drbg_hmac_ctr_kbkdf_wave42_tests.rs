#![forbid(unsafe_code)]

use rxnu_crypto::nist_drbg_hmac_ctr_kbkdf::{
    CTR_DRBG_AES256_SEEDLEN, CtrDrbgAes256, DEFAULT_RESEED_LIMIT, DrbgError, HmacDrbgSha256,
    HmacDrbgSha512, block_cipher_df_aes256, kbkdf_ctr_cmac_aes128, kbkdf_ctr_cmac_aes256,
    kbkdf_ctr_hmac_sha256,
};
use rxnu_crypto::pbkdf2_hkdf_cmac::{aes128_cmac, aes256_cmac};

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[test]
fn test_hmac_drbg_sha256_vector_and_reseed() {
    let ent: [u8; 32] = (0x00u8..0x20).collect::<Vec<_>>().try_into().unwrap();
    let nonce: [u8; 16] = (0x20u8..0x30).collect::<Vec<_>>().try_into().unwrap();
    let pers = b"RXNU-corecrypto-fipspost";

    let mut drbg = HmacDrbgSha256::instantiate(&ent, &nonce, pers);
    assert_eq!(drbg.reseed_counter(), 1);

    let mut o1 = [0u8; 48];
    drbg.generate(b"add1", &mut o1).expect("generate o1");
    assert_eq!(
        hex_encode(&o1),
        "619d063f252e0d9c548274ebfd92b35b447ad4d6ae457b7349d1a17d305687efee2031bd5c32d001572c313acf8dd626"
    );
    assert_eq!(drbg.reseed_counter(), 2);

    drbg.reseed(&[0xaau8; 32], b"radd");
    assert_eq!(drbg.reseed_counter(), 1);

    let mut o2 = [0u8; 48];
    drbg.generate(b"", &mut o2).expect("generate o2");
    assert_eq!(
        hex_encode(&o2),
        "3b859105ad2cccb131810b2474d83dc3d9bf0162ee392c7b6e491a587c5128bac5641c1e5b5760c68af3438431bc3c84"
    );
}

#[test]
fn test_hmac_drbg_sha512_vector_and_reseed() {
    let ent: [u8; 32] = (0x00u8..0x20).collect::<Vec<_>>().try_into().unwrap();
    let nonce: [u8; 16] = (0x20u8..0x30).collect::<Vec<_>>().try_into().unwrap();
    let pers = b"RXNU-corecrypto-fipspost";

    let mut drbg = HmacDrbgSha512::instantiate(&ent, &nonce, pers);
    let mut o1 = [0u8; 80];
    drbg.generate(b"", &mut o1).expect("generate o1");
    assert_eq!(
        hex_encode(&o1),
        "97a19c0d4789cafab2738fdcc67933916172f06774175bc3c441b69193a34ab2d405af989b23f1c82d71e3b2aa234b6173c2371cd6b39b24dca8f23c3c70cc7d558e66021e0a661542b863667a7ae084"
    );

    drbg.reseed(&[0x55u8; 48], b"");
    let mut o2 = [0u8; 80];
    drbg.generate(b"add2", &mut o2).expect("generate o2");
    assert_eq!(
        hex_encode(&o2),
        "e442140f45fa986c08bd810eb3c4f6dd853480fd20da830abb40fc1193cdd8772d0cdef590a5b6459c9e950edc19b8513017fca1bba9b09b663e7f51fbb84dadfeb8ac06065d617a63dc9e65ab14cd5a"
    );
}

#[test]
fn test_hmac_drbg_reseed_counter_exhaustion_guard() {
    assert_eq!(DEFAULT_RESEED_LIMIT, 10_000);
    let mut drbg = HmacDrbgSha256::instantiate(&[0x11; 32], &[0x22; 16], b"");
    drbg.set_reseed_limit(2);

    let mut out = [0u8; 16];
    assert_eq!(drbg.generate(b"", &mut out), Ok(()));
    assert_eq!(drbg.generate(b"", &mut out), Ok(()));
    assert_eq!(drbg.generate(b"", &mut out), Err(DrbgError::ReseedRequired));

    drbg.reseed(&[0x33; 32], b"");
    assert_eq!(drbg.reseed_counter(), 1);
    assert_eq!(drbg.generate(b"", &mut out), Ok(()));
}

#[test]
fn test_ctr_drbg_aes256_no_df_determinism_and_reseed() {
    assert_eq!(CTR_DRBG_AES256_SEEDLEN, 48);
    let seed: [u8; 48] = (0u8..48).collect::<Vec<_>>().try_into().unwrap();
    let add: [u8; 48] = (0x80u8..0xb0).collect::<Vec<_>>().try_into().unwrap();

    let mut d1 = CtrDrbgAes256::instantiate_no_df(&seed);
    let mut d2 = CtrDrbgAes256::instantiate_no_df(&seed);
    let mut d3 = CtrDrbgAes256::instantiate_no_df(&seed);

    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let mut b3 = [0u8; 64];
    d1.generate_no_df(None, &mut b1).unwrap();
    d2.generate_no_df(None, &mut b2).unwrap();
    d3.generate_no_df(Some(&add), &mut b3).unwrap();

    assert_eq!(b1, b2);
    assert_ne!(b1, b3);

    // Reseed produces fresh stream and resets reseed_counter to 1
    d1.reseed_no_df(&add);
    assert_eq!(d1.reseed_counter(), 1);
    let mut b1_post = [0u8; 64];
    let mut b2_post = [0u8; 64];
    d1.generate_no_df(None, &mut b1_post).unwrap();
    d2.generate_no_df(None, &mut b2_post).unwrap();
    assert_ne!(b1_post, b2_post);
}

#[test]
fn test_ctr_drbg_aes256_block_cipher_df_mode() {
    let df1 = block_cipher_df_aes256(&[b"entropy", b"nonce", b"pers"]);
    let df2 = block_cipher_df_aes256(&[b"entropy", b"nonce", b"pers"]);
    let df3 = block_cipher_df_aes256(&[b"entropy", b"nonce", b"pers2"]);
    assert_eq!(df1, df2);
    assert_ne!(df1, df3);

    let mut d1 = CtrDrbgAes256::instantiate_with_df(b"entropy-bytes-123", b"nonce-456", b"apple");
    let mut d2 = CtrDrbgAes256::instantiate_with_df(b"entropy-bytes-123", b"nonce-456", b"apple");
    let mut o1 = [0u8; 50];
    let mut o2 = [0u8; 50];
    d1.generate_with_df(b"extra-context", &mut o1).unwrap();
    d2.generate_with_df(b"extra-context", &mut o2).unwrap();
    assert_eq!(o1, o2);

    d1.reseed_with_df(b"fresh-entropy", b"more-add");
    assert_eq!(d1.reseed_counter(), 1);
    let mut o3 = [0u8; 50];
    d1.generate_with_df(b"", &mut o3).unwrap();
    assert_ne!(o1, o3);
}

#[test]
fn test_ctr_drbg_aes256_reseed_counter_exhaustion_guard() {
    let mut drbg = CtrDrbgAes256::instantiate_with_df(b"ent", b"non", b"");
    drbg.set_reseed_limit(1);

    let mut out = [0u8; 16];
    assert_eq!(drbg.generate_with_df(b"", &mut out), Ok(()));
    assert_eq!(drbg.generate_with_df(b"", &mut out), Err(DrbgError::ReseedRequired));

    drbg.reseed_with_df(b"ent2", b"");
    assert_eq!(drbg.reseed_counter(), 1);
    assert_eq!(drbg.generate_with_df(b"", &mut out), Ok(()));
}

#[test]
fn test_kbkdf_ctr_hmac_sha256_vector_and_domain_sep() {
    let ki: [u8; 32] = (0x10u8..0x30).collect::<Vec<_>>().try_into().unwrap();
    let label = b"fipspost_post_kdf_ctr";
    let ctx = b"darwin25-rxnu";

    let mut okm = [0u8; 48];
    kbkdf_ctr_hmac_sha256(&ki, label, ctx, &mut okm);
    assert_eq!(
        hex_encode(&okm),
        "869f77becd580c93d3698cdaec860cf611456c8d4a25ca08369131a271a41c179ee407b262593b2075c1dd359e13c245"
    );

    // Changing output length L changes [L]_2 and therefore every derived block
    let mut okm32 = [0u8; 32];
    kbkdf_ctr_hmac_sha256(&ki, label, ctx, &mut okm32);
    assert_ne!(&okm32[..], &okm[..32]);

    // Changing context changes output
    let mut okm_ctx = [0u8; 48];
    kbkdf_ctr_hmac_sha256(&ki, label, b"other-ctx", &mut okm_ctx);
    assert_ne!(okm_ctx, okm);
}

#[test]
fn test_kbkdf_ctr_cmac_aes128_and_aes256_consistency() {
    let ki128: [u8; 16] = (0x01u8..0x11).collect::<Vec<_>>().try_into().unwrap();
    let ki256: [u8; 32] = (0x20u8..0x40).collect::<Vec<_>>().try_into().unwrap();
    let label = b"fipspost_post_kdf_ctr_cmac";
    let ctx = b"rxnu-context";

    // Derive 32 bytes (2 counter blocks) and verify against direct aes{128,256}_cmac
    let mut out128 = [0u8; 32];
    kbkdf_ctr_cmac_aes128(&ki128, label, ctx, &mut out128);
    let mut out256 = [0u8; 32];
    kbkdf_ctr_cmac_aes256(&ki256, label, ctx, &mut out256);

    let l_bits = (32u32 * 8).to_be_bytes();
    for ctr in 1u32..=2 {
        let mut msg = Vec::new();
        msg.extend_from_slice(&ctr.to_be_bytes());
        msg.extend_from_slice(label);
        msg.push(0x00);
        msg.extend_from_slice(ctx);
        msg.extend_from_slice(&l_bits);
        let off = ((ctr - 1) * 16) as usize;
        assert_eq!(&out128[off..off + 16], &aes128_cmac(&ki128, &msg)[..]);
        assert_eq!(&out256[off..off + 16], &aes256_cmac(&ki256, &msg)[..]);
    }
}
