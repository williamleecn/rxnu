use rxnu_crypto::{
    aes128_key_unwrap_rfc3394, aes128_key_wrap_rfc3394, aes256_key_unwrap_rfc3394,
    aes256_key_wrap_rfc3394, AesKwError, RFC3394_DEFAULT_IV,
};

#[test]
fn rfc3394_section_4_1_aes128_wrap_and_unwrap() {
    let kek: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    ];
    let plain: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ];
    let expected: [u8; 24] = [
        0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
        0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
        0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
    ];

    let mut wrapped = [0u8; 24];
    let n = aes128_key_wrap_rfc3394(&kek, &plain, &mut wrapped).unwrap();
    assert_eq!(n, 24);
    assert_eq!(wrapped, expected);

    let mut unwrapped = [0u8; 16];
    let m = aes128_key_unwrap_rfc3394(&kek, &wrapped, &mut unwrapped).unwrap();
    assert_eq!(m, 16);
    assert_eq!(unwrapped, plain);
}

#[test]
fn rfc3394_section_4_6_aes256_wrap_and_unwrap() {
    let kek: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    ];
    let plain: [u8; 32] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    ];
    let expected: [u8; 40] = [
        0x28, 0xC9, 0xF4, 0x04, 0xC4, 0xB8, 0x10, 0xF4,
        0xCB, 0xCC, 0xB3, 0x5C, 0xFB, 0x87, 0xF8, 0x26,
        0x3F, 0x57, 0x86, 0xE2, 0xD8, 0x0E, 0xD3, 0x26,
        0xCB, 0xC7, 0xF0, 0xE7, 0x1A, 0x99, 0xF4, 0x3B,
        0xFB, 0x98, 0x8B, 0x9B, 0x7A, 0x02, 0xDD, 0x21,
    ];

    let mut wrapped = [0u8; 40];
    let n = aes256_key_wrap_rfc3394(&kek, &plain, &mut wrapped).unwrap();
    assert_eq!(n, 40);
    assert_eq!(wrapped, expected);

    let mut unwrapped = [0u8; 32];
    let m = aes256_key_unwrap_rfc3394(&kek, &wrapped, &mut unwrapped).unwrap();
    assert_eq!(m, 32);
    assert_eq!(unwrapped, plain);
}

#[test]
fn tampered_ciphertext_and_wrong_kek_are_rejected() {
    let kek = [0x42u8; 16];
    let wrong_kek = [0x43u8; 16];
    let plain = [0xABu8; 24];
    let mut wrapped = [0u8; 32];
    aes128_key_wrap_rfc3394(&kek, &plain, &mut wrapped).unwrap();

    let mut tampered = wrapped;
    tampered[15] ^= 0x01;
    let mut out = [0u8; 24];
    assert_eq!(
        aes128_key_unwrap_rfc3394(&kek, &tampered, &mut out),
        Err(AesKwError::IntegrityCheckFailed)
    );
    assert_eq!(
        aes128_key_unwrap_rfc3394(&wrong_kek, &wrapped, &mut out),
        Err(AesKwError::IntegrityCheckFailed)
    );
}

#[test]
fn aes256_multi_block_roundtrip_and_default_iv() {
    assert_eq!(RFC3394_DEFAULT_IV, [0xA6; 8]);
    let kek = [0x9Eu8; 32];
    let mut plain = [0u8; 64];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let mut wrapped = [0u8; 72];
    let wlen = aes256_key_wrap_rfc3394(&kek, &plain, &mut wrapped).unwrap();
    assert_eq!(wlen, 72);

    let mut recovered = [0u8; 64];
    let rlen = aes256_key_unwrap_rfc3394(&kek, &wrapped, &mut recovered).unwrap();
    assert_eq!(rlen, 64);
    assert_eq!(recovered, plain);
}

#[test]
fn validates_lengths_and_output_capacity() {
    let kek128 = [0x11u8; 16];
    let kek256 = [0x22u8; 32];
    let mut out = [0u8; 64];

    assert_eq!(
        aes128_key_wrap_rfc3394(&kek128, &[0u8; 8], &mut out),
        Err(AesKwError::InvalidLength)
    );
    assert_eq!(
        aes128_key_wrap_rfc3394(&kek128, &[0u8; 20], &mut out),
        Err(AesKwError::InvalidLength)
    );
    let mut small = [0u8; 23];
    assert_eq!(
        aes128_key_wrap_rfc3394(&kek128, &[0u8; 16], &mut small),
        Err(AesKwError::OutputTooSmall)
    );
    assert_eq!(
        aes256_key_unwrap_rfc3394(&kek256, &[0u8; 16], &mut out),
        Err(AesKwError::InvalidLength)
    );
    let mut small_unwrap = [0u8; 15];
    assert_eq!(
        aes256_key_unwrap_rfc3394(&kek256, &[0u8; 24], &mut small_unwrap),
        Err(AesKwError::OutputTooSmall)
    );
}
