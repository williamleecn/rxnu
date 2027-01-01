#![forbid(unsafe_code)]

//! Wave 3 Track 8: FIPS 180-4 SHA-384 / SHA-512 and RFC 4231 HMAC-SHA384 / HMAC-SHA512 vectors.

use rxnu_crypto::{hmac_sha384, hmac_sha512, sha384, sha512, Sha384, Sha512};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[test]
fn fips_180_4_sha384_vectors() {
    assert_eq!(
        hex(&sha384(b"")),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        hex(&sha384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    let msg = [b'a'; 130];
    assert_eq!(
        hex(&sha384(&msg)),
        "7056e36c0e04dd99f09bc1195561a8cac3ecf81c242058c62ccfdae252719eab138175a20044f4683a1d79a367b723b4"
    );
    // Streaming update parity
    let mut st = Sha384::new();
    st.update(&msg[..1]);
    st.update(&msg[1..127]);
    st.update(&msg[127..]);
    assert_eq!(st.finalize(), Sha384::digest(&msg));
}

#[test]
fn fips_180_4_sha512_vectors() {
    assert_eq!(
        hex(&sha512(b"")),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    assert_eq!(
        hex(&sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    let msg = [b'a'; 130];
    assert_eq!(
        hex(&sha512(&msg)),
        "b2fc6acdce83feb0b9439433915fe5dc1c73af6f17e962d7badd7ad5dd7c5032bc1744855d0ba09da5e4ab1bb1caca3aad8e4a947faa19c4769e128bacfe6b85"
    );
    let mut st = Sha512::new();
    st.update(&msg[..63]);
    st.update(&msg[63..]);
    assert_eq!(st.finalize(), sha512(&msg));
}

#[test]
fn rfc_4231_hmac_sha384_and_sha512_vectors() {
    // Test Case 2 ("Jefe")
    let k2 = b"Jefe";
    let m2 = b"what do ya want for nothing?";
    assert_eq!(
        hex(&hmac_sha384(k2, m2)),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
    );
    assert_eq!(
        hex(&hmac_sha512(k2, m2)),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
    );
    // Test Case 6 (key > 128-byte block size)
    let k6 = [0xaau8; 131];
    let m6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(
        hex(&hmac_sha384(&k6, m6)),
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
    );
    assert_eq!(
        hex(&hmac_sha512(&k6, m6)),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
    );
}
