#![forbid(unsafe_code)]

use rxnu_net::ipsec_esp_ah_droptap_darwin25::*;

#[test]
fn test_esp_encap_decap_padding_and_corrupt_pad_reject() {
    let spi = 0x1122_3344;
    let seq = 7;
    let iv = [0xaau8; 8];
    let payload = b"hello"; // 5 bytes; +2 trailer = 7 -> align 16 requires 9 pad bytes
    let icv = [0xeeu8; 12];

    let frame = encapsulate_esp_plaintext_frame(spi, seq, &iv, payload, 6, 16, &icv)
        .expect("encapsulate esp");
    assert_eq!(
        frame.len(),
        EspHeaderWire::WIRE_LEN + iv.len() + payload.len() + 9 + EspTrailerWire::WIRE_LEN + icv.len()
    );

    let view = decapsulate_esp_plaintext_frame(&frame, iv.len(), icv.len()).expect("decap esp");
    assert_eq!(view.header, EspHeaderWire { spi, seq });
    assert_eq!(view.iv, &iv);
    assert_eq!(view.payload, payload);
    assert_eq!(
        view.trailer,
        EspTrailerWire {
            pad_len: 9,
            next_header: 6,
        }
    );
    assert_eq!(view.icv, &icv);

    // Corrupt a monotonic padding byte and verify rejection
    let mut bad = frame.clone();
    let pad_byte_idx = frame.len() - icv.len() - EspTrailerWire::WIRE_LEN - 1;
    bad[pad_byte_idx] ^= 0x01;
    assert_eq!(decapsulate_esp_plaintext_frame(&bad, iv.len(), icv.len()), None);
}

#[test]
fn test_esp_zero_padding_when_already_aligned() {
    let payload = [0x42u8; 14]; // 14 + 2 trailer = 16 -> 0 pad bytes for align 16
    let frame = encapsulate_esp_plaintext_frame(1, 2, &[], &payload, 17, 16, &[])
        .expect("encapsulate aligned");
    let view = decapsulate_esp_plaintext_frame(&frame, 0, 0).expect("decap aligned");
    assert_eq!(view.trailer.pad_len, 0);
    assert_eq!(view.trailer.next_header, 17);
    assert_eq!(view.payload, &payload);
    assert_eq!(
        encapsulate_esp_plaintext_frame(1, 2, &[], &payload, 17, 0, &[]),
        None
    );
}

#[test]
fn test_ah_wire_encode_decode_and_alignment() {
    assert_eq!(IPPROTO_ESP, 50);
    assert_eq!(IPPROTO_AH, 51);
    let icv = [0x99u8; 12]; // 12 + 12 = 24 bytes = 6 words -> len field = 4
    let hdr = AhHeaderWire::from_icv_len(6, 0xdead_beef, 42, icv.len()).expect("ah hdr");
    assert_eq!(hdr.payload_len_words_minus_2, 4);
    assert_eq!(hdr.total_len(), 24);
    let wire = hdr.encode_with_icv(&icv).expect("encode ah");
    let (dec, dec_icv) = AhHeaderWire::decode_with_icv(&wire).expect("decode ah");
    assert_eq!(dec, hdr);
    assert_eq!(dec_icv, &icv);
    assert_eq!(AhHeaderWire::from_icv_len(6, 1, 1, 10), None);
}

#[test]
fn test_ah_zero_ipv4_and_ipv6_mutable_fields() {
    let mut ip4 = [0x45u8; 20];
    ip4[1] = 0xb8; // TOS
    ip4[6] = 0x40; // DF flag
    ip4[7] = 0x10; // frag offset
    ip4[8] = 64; // TTL
    ip4[10] = 0xab; // checksum
    ip4[11] = 0xcd;
    assert!(zero_ipv4_mutable_fields_for_ah(&mut ip4));
    assert_eq!(ip4[1], 0);
    assert_eq!(ip4[6], 0);
    assert_eq!(ip4[7], 0);
    assert_eq!(ip4[8], 0);
    assert_eq!(ip4[10], 0);
    assert_eq!(ip4[11], 0);
    assert_eq!(ip4[0], 0x45);

    let mut ip6 = [0xffu8; 40];
    ip6[0] = 0x6f; // version 6 + TC high nibble
    ip6[1] = 0xf5; // TC low + flow label
    ip6[2] = 0xaa;
    ip6[3] = 0xbb;
    ip6[7] = 64; // hop limit
    assert!(zero_ipv6_mutable_fields_for_ah(&mut ip6));
    assert_eq!(ip6[0], 0x60);
    assert_eq!(ip6[1], 0);
    assert_eq!(ip6[2], 0);
    assert_eq!(ip6[3], 0);
    assert_eq!(ip6[7], 0);
    assert_eq!(ip6[6], 0xff); // next header preserved
    assert!(!zero_ipv4_mutable_fields_for_ah(&mut [0u8; 10]));
    assert!(!zero_ipv6_mutable_fields_for_ah(&mut [0u8; 20]));
}

#[test]
fn test_ipsec_replay_window_64_and_128_and_preauth_check_only() {
    let mut w = IpsecReplayWindow128::new(128).expect("win 128");
    assert_eq!(w.check_only(0), Err(ReplayError::ZeroSequence));

    // Pre-auth check_only must NOT advance the window
    assert_eq!(w.check_only(10), Ok(()));
    assert_eq!(w.highest_seq, 0);
    assert_eq!(w.bitmap, 0);

    w.commit_authenticated(10);
    assert_eq!(w.check_only(10), Err(ReplayError::Duplicate));
    assert_eq!(w.check_only(1), Ok(()));
    w.commit_authenticated(1);
    assert_eq!(w.check_only(1), Err(ReplayError::Duplicate));

    // Jump forward by 128 -> seq 1 becomes TooOld
    w.commit_authenticated(129);
    assert_eq!(w.check_only(1), Err(ReplayError::TooOld));
    assert_eq!(w.check_only(2), Ok(()));
    w.commit_authenticated(2);
    assert_eq!(w.check_only(2), Err(ReplayError::Duplicate));

    // 64-packet window
    let mut w64 = IpsecReplayWindow128::new(64).expect("win 64");
    w64.commit_authenticated(100);
    assert_eq!(w64.check_only(36), Err(ReplayError::TooOld));
    assert_eq!(w64.check_only(37), Ok(()));
    assert_eq!(IpsecReplayWindow128::new(48), None);
}

#[test]
fn test_iptap_and_droptap_wire_roundtrip() {
    assert_eq!(IPTAP_IFNAME, "iptap");
    assert_eq!(DROPTAP_IFNAME, "droptap");
    assert_eq!(DROPTAP_DROPFUNC_MAXLEN, 64);
    assert_eq!(DROPTAP_FLAG_DIR_IN, 0x0001);
    assert_eq!(DROPTAP_FLAG_DIR_OUT, 0x0002);
    assert_eq!(DROPTAP_FLAG_L2_MISSING, 0x0004);
    assert_eq!(DROP_REASON_IPSEC_REJECT, (2 << 24) | (6 << 16) | 1);

    let dt = DroptapHeaderWire::new(DROP_REASON_IPSEC_REJECT, 412, b"esp4_input").expect("dt");
    let wire = dt.encode().expect("encode dt");
    assert_eq!(wire.len(), DroptapHeaderWire::FIXED_LEN + b"esp4_input".len());
    let dec = DroptapHeaderWire::decode(&wire).expect("decode dt");
    assert_eq!(dec, dt);
    assert_eq!(DroptapHeaderWire::decode(&wire[..4]), None);
    assert_eq!(DroptapHeaderWire::new(0, 1, &[b'x'; 65]), None);
}
