#![forbid(unsafe_code)]

extern crate alloc;
use rxnu_crypto::*;

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let raw = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = match raw[i * 2] {
            b'0'..=b'9' => raw[i * 2] - b'0',
            b'a'..=b'f' => raw[i * 2] - b'a' + 10,
            b'A'..=b'F' => raw[i * 2] - b'A' + 10,
            _ => panic!("bad hex"),
        };
        let lo = match raw[i * 2 + 1] {
            b'0'..=b'9' => raw[i * 2 + 1] - b'0',
            b'a'..=b'f' => raw[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => raw[i * 2 + 1] - b'A' + 10,
            _ => panic!("bad hex"),
        };
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn test_fips180_sha256_and_sha512_vectors() {
    assert_eq!(
        sha256(b"abc"),
        hex_to_bytes::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha512(b"abc"),
        hex_to_bytes::<64>(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn test_rfc8439_chacha20_poly1305_aead_vector() {
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
        0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
        0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let pt = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let mut buf = pt;
    let tag = chacha20_poly1305_encrypt_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(tag, hex_to_bytes::<16>("1ae10b594f09e26a7e902ecbd0600691"));
    assert_eq!(&buf[0..8], &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb]);

    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert!(!chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut buf, &bad_tag));
    assert!(chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(buf, pt);
}

#[test]
fn test_rfc7748_x25519_alice_bob_vector() {
    let alice_priv =
        hex_to_bytes::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob_priv =
        hex_to_bytes::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

    let alice_pub = x25519_basepoint(&alice_priv);
    let bob_pub = x25519_basepoint(&bob_priv);
    assert_eq!(
        alice_pub,
        hex_to_bytes::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob_pub,
        hex_to_bytes::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let shared_a = x25519(&alice_priv, &bob_pub);
    let shared_b = x25519(&bob_priv, &alice_pub);
    assert_eq!(shared_a, shared_b);
    assert_eq!(
        shared_a,
        hex_to_bytes::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    );
}

#[test]
fn test_rfc8032_ed25519_official_vectors() {
    // RFC 8032 §7.1 TEST 1 (empty message)
    let seed1 =
        hex_to_bytes::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk1 = ed25519_public_key(&seed1);
    assert_eq!(
        pk1,
        hex_to_bytes::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let sig1 = ed25519_sign(&seed1, b"");
    assert_eq!(
        sig1,
        hex_to_bytes::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );
    assert!(ed25519_verify(&pk1, b"", &sig1));
    assert!(!ed25519_verify(&pk1, b"tampered", &sig1));

    // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    let seed2 =
        hex_to_bytes::<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk2 = ed25519_public_key(&seed2);
    assert_eq!(
        pk2,
        hex_to_bytes::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    );
    let sig2 = ed25519_sign(&seed2, &[0x72]);
    assert_eq!(
        sig2,
        hex_to_bytes::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
    );
    assert!(ed25519_verify(&pk2, &[0x72], &sig2));
}
