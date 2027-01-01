#![forbid(unsafe_code)]

//! Wave 2 Track 8: IEEE P1619/D16 `AES-128-XTS` & `AES-256-XTS` conformance tests,
//! ciphertext-stealing roundtrips, and APFS 4096-byte multi-block roundtrip.

use rxnu_crypto::{Aes128Xts, Aes256Xts};

fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    for i in 0..N {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hex_to_vec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in 0..s.len() / 2 {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

#[test]
fn test_ieee_p1619_aes128_xts_vector_1_and_2() {
    // IEEE P1619/D16 Vector 1: zero keys, sector 0, 32B zero plaintext.
    let k1 = [0u8; 16];
    let k2 = [0u8; 16];
    let xts1 = Aes128Xts::new(&k1, &k2);
    let mut buf1 = [0u8; 32];
    xts1.encrypt_sector(0, &mut buf1);
    let expected1 = hex_to_bytes::<32>(
        "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",
    );
    assert_eq!(buf1, expected1);
    xts1.decrypt_sector(0, &mut buf1);
    assert_eq!(buf1, [0u8; 32]);

    // IEEE P1619/D16 Vector 2: 0x11*16 || 0x22*16, tweak 0x3333333333 LE.
    let xts2 = Aes128Xts::new(&[0x11; 16], &[0x22; 16]);
    let mut buf2 = [0x44u8; 32];
    xts2.encrypt_sector(0x33_3333_3333, &mut buf2);
    let expected2 = hex_to_bytes::<32>(
        "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
    );
    assert_eq!(buf2, expected2);
    xts2.decrypt_sector(0x33_3333_3333, &mut buf2);
    assert_eq!(buf2, [0x44u8; 32]);
}

#[test]
fn test_ieee_p1619_aes256_xts_vector_10() {
    // IEEE P1619/D16 Vector 10: 512-byte sector `0x00..=0xFF` repeated twice, tweak 0xFF LE.
    let k1 = hex_to_bytes::<32>("2718281828459045235360287471352662497757247093699959574966967627");
    let k2 = hex_to_bytes::<32>("3141592653589793238462643383279502884197169399375105820974944592");
    let xts = Aes256Xts::new(&k1, &k2);
    let orig: Vec<u8> = (0..512usize).map(|i| (i & 0xFF) as u8).collect();
    let mut buf = orig.clone();
    xts.encrypt_sector(0xFF, &mut buf);
    let exp_first32 = hex_to_bytes::<32>(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b",
    );
    let exp_last32 = hex_to_bytes::<32>(
        "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151",
    );
    assert_eq!(&buf[..32], &exp_first32);
    assert_eq!(&buf[480..512], &exp_last32);
    xts.decrypt_sector(0xFF, &mut buf);
    assert_eq!(buf, orig);
}

#[test]
fn test_ieee_p1619_ciphertext_stealing_vectors_15_to_18() {
    let k1 = hex_to_bytes::<16>("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0");
    let k2 = hex_to_bytes::<16>("bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0");
    let xts = Aes128Xts::new(&k1, &k2);
    let sector = 0x12_3456_789Au64;
    let cases = [
        (17usize, "6c1625db4671522d3d7599601de7ca09ed"),
        (18usize, "d069444b7a7e0cab09e24447d24deb1fedbf"),
        (19usize, "e5df1351c0544ba1350b3363cd8ef4beedbf9d"),
        (20usize, "9d84c813f719aa2c7be3f66171c7c5c2edbf9dac"),
    ];
    for (len, exp_hex) in cases {
        let orig: Vec<u8> = (0..len as u8).collect();
        let mut buf = orig.clone();
        xts.encrypt_sector(sector, &mut buf);
        assert_eq!(buf, hex_to_vec(exp_hex), "CTS mismatch at len={len}");
        xts.decrypt_sector(sector, &mut buf);
        assert_eq!(buf, orig, "CTS decrypt mismatch at len={len}");
    }
}

#[test]
fn test_apfs_4096b_multi_block_roundtrip_and_tweak_isolation() {
    let k1 = [0xA5u8; 32];
    let k2 = [0x5Au8; 32];
    let xts = Aes256Xts::new(&k1, &k2);
    let plain: Vec<u8> = (0..4096usize).map(|i| ((i * 37) ^ (i >> 3)) as u8).collect();
    let mut c0 = plain.clone();
    let mut c1 = plain.clone();
    xts.encrypt_sector(0, &mut c0);
    xts.encrypt_sector(1, &mut c1);
    assert_ne!(c0, plain);
    assert_ne!(c0, c1, "different APFS block tweaks must produce distinct ciphertexts");
    xts.decrypt_sector(0, &mut c0);
    xts.decrypt_sector(1, &mut c1);
    assert_eq!(c0, plain);
    assert_eq!(c1, plain);
}
