#![forbid(unsafe_code)]

use rxnu_crypto::esp_chachapoly_md5::{
    ESP_CHACHAPOLY_ICV_LEN, ESP_CHACHAPOLY_IV_LEN, ESP_CHACHAPOLY_KEYBITS_WITH_SALT,
    ESP_CHACHAPOLY_KEYMAT_LEN, ESP_CHACHAPOLY_PAD_BOUND, EspChaChaPolyKey, EspError,
    MD5_BLOCK_LENGTH, MD5_DIGEST_LENGTH, Md5, chacha20_poly1305_keygen,
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, esp_chachapoly_aad,
    esp_chachapoly_open_in_place, esp_chachapoly_open_packet, esp_chachapoly_seal_in_place,
    esp_chachapoly_seal_packet, hmac_md5, md5_digest, rfc8439_chacha20_block,
    rfc8439_chacha20_xor, rfc8439_poly1305_mac,
};

fn hex_decode(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b':').collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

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
fn test_rfc8439_sec242_chacha20_encryption() {
    let key: [u8; 32] = (0u8..32).collect::<Vec<_>>().try_into().unwrap();
    let nonce = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex_decode(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );
    let mut buf = plaintext.to_vec();
    rfc8439_chacha20_xor(&key, 1, &nonce, &mut buf);
    assert_eq!(buf, expected_ct);

    // Block counter 0 sanity
    let blk0 = rfc8439_chacha20_block(&key, 0, &nonce);
    assert_eq!(blk0.len(), 64);
}

#[test]
fn test_rfc8439_sec252_poly1305_mac() {
    let otk: [u8; 32] = hex_decode(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
    )
    .try_into()
    .unwrap();
    let msg = b"Cryptographic Forum Research Group";
    let expected = hex_decode("a8061dc1305136c6c22b8baf0c0127a9");
    assert_eq!(&rfc8439_poly1305_mac(&otk, msg)[..], &expected[..]);
}

#[test]
fn test_rfc8439_sec282_chacha20_poly1305_aead() {
    let key: [u8; 32] = hex_decode(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    )
    .try_into()
    .unwrap();
    let nonce: [u8; 12] = hex_decode("070000004041424344454647").try_into().unwrap();
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex_decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag: [u8; 16] =
        hex_decode("1ae10b594f09e26a7e902ecbd0600691").try_into().unwrap();

    let mut buf = plaintext.to_vec();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    assert!(chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(&buf[..], &plaintext[..]);

    // Tamper tag -> must fail without mutating ciphertext
    let mut ct_only = expected_ct.clone();
    let mut bad_tag = expected_tag;
    bad_tag[15] ^= 0x01;
    assert!(!chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut ct_only, &bad_tag));
    assert_eq!(ct_only, expected_ct);
}

#[test]
fn test_rfc7634_esp_chachapoly_constants_and_appendix_a() {
    assert_eq!(ESP_CHACHAPOLY_PAD_BOUND, 1);
    assert_eq!(ESP_CHACHAPOLY_IV_LEN, 8);
    assert_eq!(ESP_CHACHAPOLY_ICV_LEN, 16);
    assert_eq!(ESP_CHACHAPOLY_KEYBITS_WITH_SALT, 288);
    assert_eq!(ESP_CHACHAPOLY_KEYMAT_LEN, 36);

    // RFC 7634 Appendix A KEYMAT: 32-byte key (0x80..0x9f) + 4-byte salt (0xa0..0xa3)
    let keymat = hex_decode(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f a0a1a2a3",
    );
    let sa_key = EspChaChaPolyKey::from_keymat(&keymat).expect("valid keymat");
    assert_eq!(EspChaChaPolyKey::from_keymat(&keymat[..32]).err(), Some(EspError::BadKeymatLen));

    let iv: [u8; 8] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
    let nonce = sa_key.nonce(&iv);
    assert_eq!(nonce, [0xa0, 0xa1, 0xa2, 0xa3, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]);

    // Verify RFC 7634 Appendix A Poly1305 one-time key
    let expected_otk = hex_decode(
        "af1f412cc115adce5e4d0e29d5c130bf4631210e0fef7431c0454fe70fd7c2d1",
    );
    assert_eq!(&chacha20_poly1305_keygen(&sa_key.key, &nonce)[..], &expected_otk[..]);

    // Verify AAD layout for non-ESN (8B) and ESN (12B)
    let (aad_std, len_std) = esp_chachapoly_aad(0x0102_0304, 5, false);
    assert_eq!(len_std, 8);
    assert_eq!(&aad_std[..8], &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x05]);

    let (aad_esn, len_esn) = esp_chachapoly_aad(0x0102_0304, 0x0000_0002_0000_0005, true);
    assert_eq!(len_esn, 12);
    assert_eq!(
        &aad_esn[..12],
        &[0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05]
    );
}

#[test]
fn test_rfc7634_esp_packet_seal_open_std_and_esn() {
    let keymat: [u8; 36] = (0u8..36).collect::<Vec<_>>().try_into().unwrap();
    let sa_key = EspChaChaPolyKey::from_keymat(&keymat).unwrap();
    let spi = 0xdead_beef;
    let iv = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
    let payload = b"IPv6-inner-ESP-tunnel-packet-payload-for-rxnu";

    // Standard 32-bit SeqNo
    let mut pkt = vec![0u8; 16 + payload.len() + 16];
    let pkt_len = esp_chachapoly_seal_packet(&sa_key, spi, 42, false, &iv, payload, &mut pkt).unwrap();
    assert_eq!(pkt_len, pkt.len());

    let mut plain = vec![0u8; payload.len()];
    let (got_spi, got_seq, got_len) =
        esp_chachapoly_open_packet(&sa_key, 0, false, &pkt, &mut plain).unwrap();
    assert_eq!((got_spi, got_seq, got_len), (spi, 42, payload.len()));
    assert_eq!(&plain[..got_len], payload);

    // ESN 64-bit SeqNo
    let esn_seq: u64 = 0x0000_0007_0000_002a;
    let mut esn_pkt = vec![0u8; 16 + payload.len() + 16];
    esp_chachapoly_seal_packet(&sa_key, spi, esn_seq, true, &iv, payload, &mut esn_pkt).unwrap();
    let mut esn_plain = vec![0u8; payload.len()];
    let (g_spi, g_seq, g_len) =
        esp_chachapoly_open_packet(&sa_key, 7, true, &esn_pkt, &mut esn_plain).unwrap();
    assert_eq!((g_spi, g_seq, g_len), (spi, esn_seq, payload.len()));
    assert_eq!(&esn_plain[..g_len], payload);

    // Wrong seq_hi must fail authentication and zero out plaintext buffer
    let err = esp_chachapoly_open_packet(&sa_key, 8, true, &esn_pkt, &mut esn_plain);
    assert_eq!(err, Err(EspError::AuthenticationFailed));
    assert!(esn_plain.iter().all(|&b| b == 0));

    // In-place seal/open + tamper rejection
    let mut in_place = payload.to_vec();
    let icv = esp_chachapoly_seal_in_place(&sa_key, spi, 99, false, &iv, &mut in_place);
    assert!(esp_chachapoly_open_in_place(&sa_key, spi, 99, false, &iv, &mut in_place, &icv).is_ok());
    assert_eq!(&in_place[..], payload);

    let mut bad_icv = icv;
    bad_icv[0] ^= 0x80;
    assert_eq!(
        esp_chachapoly_open_in_place(&sa_key, spi, 99, false, &iv, &mut in_place, &bad_icv),
        Err(EspError::AuthenticationFailed)
    );

    // Truncated packet & small buffer
    assert_eq!(
        esp_chachapoly_open_packet(&sa_key, 0, false, &pkt[..10], &mut plain),
        Err(EspError::TruncatedPacket)
    );
    let mut tiny = [0u8; 4];
    assert_eq!(
        esp_chachapoly_seal_packet(&sa_key, spi, 1, false, &iv, payload, &mut tiny),
        Err(EspError::BufferTooSmall)
    );
}

#[test]
fn test_rfc1321_md5_all_7_official_vectors() {
    assert_eq!(MD5_DIGEST_LENGTH, 16);
    assert_eq!(MD5_BLOCK_LENGTH, 64);

    let vectors: [(&[u8], &str); 7] = [
        (b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];

    for (msg, expected_hex) in vectors {
        assert_eq!(hex_encode(&md5_digest(msg)), expected_hex);
        assert_eq!(hex_encode(&Md5::digest(msg)), expected_hex);

        // Streaming chunked equivalence across 64-byte block boundary
        let mut ctx = Md5::new();
        for chunk in msg.chunks(7) {
            ctx.update(chunk);
        }
        assert_eq!(hex_encode(&ctx.finalize()), expected_hex);
    }
}

#[test]
fn test_rfc2104_hmac_md5_vectors() {
    // Test case 1: key = 16x 0x0b, data = "Hi There"
    let k1 = [0x0bu8; 16];
    assert_eq!(hex_encode(&hmac_md5(&k1, b"Hi There")), "9294727a3638bb1c13f48ef8158bfc9d");

    // Test case 2: key = "Jefe", data = "what do ya want for nothing?"
    assert_eq!(
        hex_encode(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
        "750c783e6ab0b503eaa86e310a5db738"
    );

    // Test case 3: key = 16x 0xaa, data = 50x 0xdd
    let k3 = [0xaau8; 16];
    let d3 = [0xddu8; 50];
    assert_eq!(hex_encode(&hmac_md5(&k3, &d3)), "56be34521d144c88dbb8c733f0e8b3f6");

    // Test case 6 (key > 64 bytes): key = 80x 0xaa
    let k6 = [0xaau8; 80];
    assert_eq!(
        hex_encode(&hmac_md5(&k6, b"Test Using Larger Than Block-Size Key - Hash Key First")),
        "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
    );
}
