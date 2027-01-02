#![forbid(unsafe_code)]

use rxnu_crypto::aes_gcm_chunklist::{
    aes128_gcm_decrypt_in_place, aes128_gcm_encrypt_in_place, aes256_gcm_decrypt_in_place,
    aes256_gcm_encrypt_in_place, encode_unsigned_or_signed_chunklist, ghash, ghash_mul_gf128,
    iter_chunklist_chunks, verify_payload_with_chunklist, AesGcmAuthError, ChunklistHdrWire,
    ChunklistVerifyError, CHUNKLIST_CHUNK_METHOD_10, CHUNKLIST_CHUNK_SIZE,
    CHUNKLIST_FILE_VERSION_10, CHUNKLIST_HDR_SIZE, CHUNKLIST_MAGIC, CHUNKLIST_PUBKEY_LEN,
    CHUNKLIST_REV1_SIG_LEN, CHUNKLIST_SIGNATURE_METHOD_REV1,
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
fn aes128_gcm_nist_sp800_38d_tc2() {
    let key = [0u8; 16];
    let nonce = [0u8; 12];
    let mut buf = [0u8; 16];
    let tag = aes128_gcm_encrypt_in_place(&key, &nonce, &[], &mut buf);
    assert_eq!(buf, hex_to_bytes::<16>("0388dace60b6a392f328c2b971b2fe78"));
    assert_eq!(tag, hex_to_bytes::<16>("ab6e47d42cec13bdf53a67b21257bddf"));

    aes128_gcm_decrypt_in_place(&key, &nonce, &[], &mut buf, &tag).unwrap();
    assert_eq!(buf, [0u8; 16]);

    // Identity sanity check for GF(2^128) bit-reflected mul (1 = 0x80 << 120)
    let one = 1u128 << 127;
    let h = u128::from_be_bytes(hex_to_bytes::<16>("66e94bd4ef8a2c3b884cfa59ca342b2e"));
    assert_eq!(ghash_mul_gf128(one, h), h);
    assert_eq!(ghash_mul_gf128(0, h), 0);
    assert_eq!(
        ghash(&hex_to_bytes::<16>("66e94bd4ef8a2c3b884cfa59ca342b2e"), &[], &[]),
        [0u8; 16]
    );
}

#[test]
fn aes128_gcm_nist_sp800_38d_tc4() {
    let key = hex_to_bytes::<16>("feffe9928665731c6d6a8f9467308308");
    let nonce = hex_to_bytes::<12>("cafebabefacedbaddecaf888");
    let aad = hex_to_bytes::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = hex_to_bytes::<60>(
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b39",
    );
    let expected_ct = hex_to_bytes::<60>(
        "42831ec2217774244b7221b784d0d49c\
         e3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa05\
         1ba30b396a0aac973d58e091",
    );
    let expected_tag = hex_to_bytes::<16>("5bc94fbc3221a5db94fae95ae7121a47");

    let mut buf = pt;
    let tag = aes128_gcm_encrypt_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    aes128_gcm_decrypt_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);
}

#[test]
fn aes256_gcm_nist_sp800_38d_tc15_and_tc16() {
    let key = hex_to_bytes::<32>(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    );
    let nonce = hex_to_bytes::<12>("cafebabefacedbaddecaf888");

    // Test Case 15: 64-byte plaintext, empty AAD
    let pt15 = hex_to_bytes::<64>(
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b391aafd255",
    );
    let expected_ct15 = hex_to_bytes::<64>(
        "522dc1f099567d07f47f37a32a84427d\
         643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838\
         c5f61e6393ba7a0abcc9f662898015ad",
    );
    let expected_tag15 = hex_to_bytes::<16>("b094dac5d93471bdec1a502270e3cc6c");

    let mut buf15 = pt15;
    let tag15 = aes256_gcm_encrypt_in_place(&key, &nonce, &[], &mut buf15);
    assert_eq!(buf15, expected_ct15);
    assert_eq!(tag15, expected_tag15);
    aes256_gcm_decrypt_in_place(&key, &nonce, &[], &mut buf15, &tag15).unwrap();
    assert_eq!(buf15, pt15);

    // Test Case 16: 60-byte plaintext, 20-byte AAD
    let aad16 = hex_to_bytes::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let mut buf16 = [0u8; 60];
    buf16.copy_from_slice(&pt15[..60]);
    let tag16 = aes256_gcm_encrypt_in_place(&key, &nonce, &aad16, &mut buf16);
    assert_eq!(
        buf16,
        hex_to_bytes::<60>(
            "522dc1f099567d07f47f37a32a84427d\
             643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838\
             c5f61e6393ba7a0abcc9f662"
        )
    );
    assert_eq!(tag16, hex_to_bytes::<16>("76fc6ece0f4e1768cddf8853bb2d551b"));
    aes256_gcm_decrypt_in_place(&key, &nonce, &aad16, &mut buf16, &tag16).unwrap();
    assert_eq!(buf16, pt15[..60]);
}

#[test]
fn aes_gcm_tamper_rejection_and_zeroization() {
    let key128 = [0x42u8; 16];
    let key256 = [0x24u8; 32];
    let nonce = [0x07u8; 12];
    let aad = b"darwin-apfs-meta";
    let pt = *b"top-secret-kernel-payload-123456";

    let mut ct128 = pt;
    let tag128 = aes128_gcm_encrypt_in_place(&key128, &nonce, aad, &mut ct128);

    // Flip ciphertext byte -> error + zeroed buffer
    let mut bad_ct = ct128;
    bad_ct[5] ^= 0x01;
    assert_eq!(
        aes128_gcm_decrypt_in_place(&key128, &nonce, aad, &mut bad_ct, &tag128),
        Err(AesGcmAuthError::AuthenticationFailed)
    );
    assert_eq!(bad_ct, [0u8; 32]);

    // Flip AAD byte -> error + zeroed buffer
    let mut bad_aad = *aad;
    bad_aad[0] ^= 0x80;
    let mut buf = ct128;
    assert_eq!(
        aes128_gcm_decrypt_in_place(&key128, &nonce, &bad_aad, &mut buf, &tag128),
        Err(AesGcmAuthError::AuthenticationFailed)
    );
    assert_eq!(buf, [0u8; 32]);

    // Flip tag byte on AES-256-GCM -> error + zeroed buffer
    let mut ct256 = pt;
    let mut tag256 = aes256_gcm_encrypt_in_place(&key256, &nonce, aad, &mut ct256);
    tag256[15] ^= 0x01;
    assert_eq!(
        aes256_gcm_decrypt_in_place(&key256, &nonce, aad, &mut ct256, &tag256),
        Err(AesGcmAuthError::AuthenticationFailed)
    );
    assert_eq!(ct256, [0u8; 32]);
}

#[test]
fn chunklist_encode_parse_and_verify_multi_chunk() {
    assert_eq!(CHUNKLIST_MAGIC, 0x4C4B_4E43);
    assert_eq!(CHUNKLIST_HDR_SIZE, 36);
    assert_eq!(CHUNKLIST_CHUNK_SIZE, 36);
    assert_eq!(CHUNKLIST_PUBKEY_LEN, 256);

    let mut payload = [0u8; 150];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }

    // Unsigned 3-chunk chunklist (64 + 64 + 22 bytes)
    let mut cl_unsigned = [0u8; 512];
    let n_u = encode_unsigned_or_signed_chunklist(&payload, 64, None, &mut cl_unsigned).unwrap();
    assert_eq!(n_u, CHUNKLIST_HDR_SIZE + 3 * CHUNKLIST_CHUNK_SIZE);
    let hdr = ChunklistHdrWire::decode_and_validate(&cl_unsigned[..n_u]).unwrap();
    assert_eq!(hdr.cl_file_ver, CHUNKLIST_FILE_VERSION_10);
    assert_eq!(hdr.cl_chunk_method, CHUNKLIST_CHUNK_METHOD_10);
    assert_eq!(hdr.cl_sig_method, 0);
    assert_eq!(hdr.cl_chunk_count, 3);
    assert_eq!(iter_chunklist_chunks(&cl_unsigned[..n_u]).unwrap().count(), 3);
    assert_eq!(verify_payload_with_chunklist(&cl_unsigned[..n_u], &payload), Ok(3));

    // REV1-signed 3-chunk chunklist
    let sig = [0xA5u8; CHUNKLIST_REV1_SIG_LEN];
    let mut cl_signed = [0u8; 512];
    let n_s =
        encode_unsigned_or_signed_chunklist(&payload, 64, Some(&sig), &mut cl_signed).unwrap();
    assert_eq!(
        n_s,
        CHUNKLIST_HDR_SIZE + 3 * CHUNKLIST_CHUNK_SIZE + CHUNKLIST_REV1_SIG_LEN
    );
    let hdr_s = ChunklistHdrWire::decode_and_validate(&cl_signed[..n_s]).unwrap();
    assert_eq!(hdr_s.cl_sig_method, CHUNKLIST_SIGNATURE_METHOD_REV1);
    assert_eq!(verify_payload_with_chunklist(&cl_signed[..n_s], &payload), Ok(3));
}

#[test]
fn chunklist_rejects_corruption_and_invalid_bounds() {
    let payload = [0x5Au8; 130];
    let sig = [0x33u8; CHUNKLIST_REV1_SIG_LEN];
    let mut cl = [0u8; 512];
    let n = encode_unsigned_or_signed_chunklist(&payload, 64, Some(&sig), &mut cl).unwrap();

    // Single-bit corruption in chunk 1 (offset 70)
    let mut corrupt = payload;
    corrupt[70] ^= 0x04;
    assert_eq!(
        verify_payload_with_chunklist(&cl[..n], &corrupt),
        Err(ChunklistVerifyError::ChunkDigestMismatch(1))
    );

    // Payload too short / too long
    assert_eq!(
        verify_payload_with_chunklist(&cl[..n], &payload[..129]),
        Err(ChunklistVerifyError::PayloadTooShort)
    );
    let mut longer = [0x5Au8; 131];
    longer[..130].copy_from_slice(&payload);
    assert_eq!(
        verify_payload_with_chunklist(&cl[..n], &longer),
        Err(ChunklistVerifyError::PayloadTooLong)
    );

    // Truncated REV1 signature rejected by header validator
    assert_eq!(
        ChunklistHdrWire::decode_and_validate(&cl[..n - 1]),
        Err(ChunklistVerifyError::InvalidBounds)
    );

    // Bad magic rejected
    let mut bad_magic = cl;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        ChunklistHdrWire::decode_and_validate(&bad_magic[..n]),
        Err(ChunklistVerifyError::BadMagic)
    );

    // Truncated header & short output buffer
    assert_eq!(
        ChunklistHdrWire::decode_and_validate(&cl[..10]),
        Err(ChunklistVerifyError::TruncatedHeader)
    );
    let mut tiny = [0u8; 16];
    assert_eq!(
        encode_unsigned_or_signed_chunklist(&payload, 64, None, &mut tiny),
        Err(ChunklistVerifyError::OutputTooSmall)
    );
}
