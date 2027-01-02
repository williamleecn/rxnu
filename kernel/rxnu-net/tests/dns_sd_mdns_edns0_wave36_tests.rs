#![forbid(unsafe_code)]

use rxnu_net::dns_sd_mdns_edns0_darwin25::*;

#[test]
fn test_bonjour_mdns_constants_parity() {
    assert_eq!(MDNS_PORT, 5353);
    assert_eq!(DNS_PORT, 53);
    assert_eq!(MDNS_IPV4_MCAST, [224, 0, 0, 251]);
    assert_eq!(
        MDNS_IPV6_MCAST,
        [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb]
    );
    assert_eq!(MDNS_QCLASS_UNICAST_RESPONSE, 0x8000);
    assert_eq!(MDNS_RRCLASS_CACHE_FLUSH, 0x8000);
    assert_eq!(DNS_TYPE_A, 1);
    assert_eq!(DNS_TYPE_NS, 2);
    assert_eq!(DNS_TYPE_CNAME, 5);
    assert_eq!(DNS_TYPE_SOA, 6);
    assert_eq!(DNS_TYPE_PTR, 12);
    assert_eq!(DNS_TYPE_TXT, 16);
    assert_eq!(DNS_TYPE_AAAA, 28);
    assert_eq!(DNS_TYPE_SRV, 33);
    assert_eq!(DNS_TYPE_OPT, 41);
    assert_eq!(DNS_TYPE_NSEC, 47);
    assert_eq!(DNS_TYPE_ANY, 255);
    assert_eq!(DNS_RCODE_NOERROR, 0);
    assert_eq!(DNS_RCODE_FORMERR, 1);
    assert_eq!(DNS_RCODE_SERVFAIL, 2);
    assert_eq!(DNS_RCODE_NXDOMAIN, 3);
    assert_eq!(DNS_RCODE_NOTIMP, 4);
    assert_eq!(DNS_RCODE_REFUSED, 5);
}

#[test]
fn test_bonjour_airplay_compressed_announcement_roundtrip() {
    let svc = "_airplay._tcp.local";
    let inst = "LivingRoom._airplay._tcp.local";
    let host = "LivingRoom.local";
    let ipv4 = [192, 168, 1, 42];
    let ipv6 = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55,
    ];
    let txt_entries = vec![
        b"deviceid=AA:BB:CC:DD:EE:FF".to_vec(),
        b"model=AppleTV14,1".to_vec(),
        b"features=0x5A7FFFF7".to_vec(),
        b"flagonly".to_vec(),
        Vec::new(),
    ];

    let msg = DnsMessageWire {
        header: DnsHeaderWire {
            id: 0,
            flags: DNS_FLAG_QR | DNS_FLAG_AA,
            ..Default::default()
        },
        questions: vec![],
        answers: vec![DnsRecordWire::new(
            svc,
            DNS_CLASS_IN,
            4500,
            DnsRdataWire::Ptr(inst.into()),
        )],
        authorities: vec![],
        additionals: vec![
            DnsRecordWire::new_mdns(
                inst,
                DNS_CLASS_IN,
                true,
                120,
                DnsRdataWire::Srv {
                    priority: 0,
                    weight: 0,
                    port: 7000,
                    target: host.into(),
                },
            ),
            DnsRecordWire::new_mdns(inst, DNS_CLASS_IN, true, 4500, DnsRdataWire::Txt(txt_entries.clone())),
            DnsRecordWire::new_mdns(host, DNS_CLASS_IN, true, 120, DnsRdataWire::A(ipv4)),
            DnsRecordWire::new_mdns(host, DNS_CLASS_IN, true, 120, DnsRdataWire::AAAA(ipv6)),
        ],
    };

    let wire = msg.encode().expect("encode airplay announcement");
    // Uncompressed names alone across 5 owner names + PTR/SRV targets total:
    // (21+31) + (31+18) + 31 + 18 + 18 = 168 bytes (+ 12B hdr + 50B RR hdrs + 6B SRV + ~78B TXT + 20B A/AAAA = 334B).
    assert!(wire.len() < 260, "expected substantial 0xC0 compression savings, got {} bytes", wire.len());
    assert!(wire.windows(2).any(|w| (w[0] & 0xC0) == 0xC0));

    let decoded = DnsMessageWire::decode(&wire).expect("decode airplay announcement");
    assert!(decoded.header.is_response());
    assert!(decoded.header.is_authoritative());
    assert_eq!(decoded.header.rcode(), DNS_RCODE_NOERROR);
    assert_eq!(decoded.answers.len(), 1);
    assert_eq!(decoded.additionals.len(), 4);
    assert_eq!(decoded.answers[0].name, svc);
    assert_eq!(decoded.answers[0].rdata, DnsRdataWire::Ptr(inst.into()));

    assert_eq!(decoded.additionals[0].name, inst);
    assert!(decoded.additionals[0].cache_flush);
    assert_eq!(
        decoded.additionals[0].rdata,
        DnsRdataWire::Srv {
            priority: 0,
            weight: 0,
            port: 7000,
            target: host.into(),
        }
    );

    match &decoded.additionals[1].rdata {
        DnsRdataWire::Txt(entries) => {
            let kv = parse_dns_sd_txt_kv(entries);
            assert_eq!(kv.len(), 4);
            assert_eq!(kv[0], (b"deviceid".as_slice(), Some(b"AA:BB:CC:DD:EE:FF".as_slice())));
            assert_eq!(kv[1], (b"model".as_slice(), Some(b"AppleTV14,1".as_slice())));
            assert_eq!(kv[2], (b"features".as_slice(), Some(b"0x5A7FFFF7".as_slice())));
            assert_eq!(kv[3], (b"flagonly".as_slice(), None));
        }
        other => panic!("expected TXT rdata, got {other:?}"),
    }

    assert_eq!(decoded.additionals[2].rdata, DnsRdataWire::A(ipv4));
    assert_eq!(decoded.additionals[3].rdata, DnsRdataWire::AAAA(ipv6));
}

#[test]
fn test_mdns_qu_and_cache_flush_bits_preserved() {
    let msg = DnsMessageWire {
        header: DnsHeaderWire {
            id: 0,
            flags: 0,
            ..Default::default()
        },
        questions: vec![
            DnsQuestionWire {
                qname: "_http._tcp.local".into(),
                qtype: DNS_TYPE_PTR,
                qclass: DNS_CLASS_IN,
                unicast_response: true,
            },
            DnsQuestionWire {
                qname: "_ssh._tcp.local".into(),
                qtype: DNS_TYPE_PTR,
                qclass: DNS_CLASS_IN,
                unicast_response: false,
            },
        ],
        answers: vec![
            DnsRecordWire::new_mdns(
                "mac.local",
                DNS_CLASS_IN,
                true,
                120,
                DnsRdataWire::A([10, 0, 0, 5]),
            ),
            DnsRecordWire::new_mdns(
                "_http._tcp.local",
                DNS_CLASS_IN,
                false,
                4500,
                DnsRdataWire::Cname("web.local".into()),
            ),
        ],
        authorities: vec![],
        additionals: vec![],
    };

    let wire = msg.encode().unwrap();
    let decoded = DnsMessageWire::decode(&wire).unwrap();
    assert_eq!(decoded.questions[0].qclass, DNS_CLASS_IN);
    assert!(decoded.questions[0].unicast_response);
    assert_eq!(decoded.questions[1].qclass, DNS_CLASS_IN);
    assert!(!decoded.questions[1].unicast_response);
    assert_eq!(decoded.answers[0].rclass, DNS_CLASS_IN);
    assert!(decoded.answers[0].cache_flush);
    assert_eq!(decoded.answers[1].rclass, DNS_CLASS_IN);
    assert!(!decoded.answers[1].cache_flush);
}

#[test]
fn test_edns0_opt_do_bit_and_tlv_roundtrip() {
    let opts = vec![
        (10u16, vec![1, 2, 3, 4, 5, 6, 7, 8]), // COOKIE
        (8u16, vec![0, 1, 24, 0, 192, 0, 2]),  // ECS
    ];
    let msg = DnsMessageWire {
        header: DnsHeaderWire {
            id: 0x1234,
            flags: DNS_FLAG_RD | DNS_FLAG_AD,
            ..Default::default()
        },
        questions: vec![DnsQuestionWire {
            qname: "apple.com".into(),
            qtype: DNS_TYPE_A,
            qclass: DNS_CLASS_IN,
            unicast_response: false,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![DnsRecordWire::new_edns0(4096, 0x01, 0, true, opts.clone())],
    };

    let wire = msg.encode().unwrap();
    let decoded = DnsMessageWire::decode(&wire).unwrap();
    assert_eq!(decoded.header.id, 0x1234);
    assert_eq!(decoded.additionals.len(), 1);
    assert_eq!(decoded.additionals[0].name, "");
    assert_eq!(
        decoded.additionals[0].rdata,
        DnsRdataWire::Edns0Opt {
            udp_payload_size: 4096,
            ext_rcode: 0x01,
            version: 0,
            dnssec_ok: true,
            options: opts,
        }
    );
}

#[test]
fn test_0xc0_pointer_compression_bombs_rejected() {
    // Self-pointing compression pointer at offset 12 -> target 12.
    let mut self_loop = vec![0u8; 12];
    self_loop.extend_from_slice(&[0xC0, 0x0C]);
    assert_eq!(
        decode_dns_name_checked(&self_loop, 12),
        Err(DnsWireError::ForwardPointer)
    );

    // Forward pointer at offset 12 -> target 14.
    let mut fwd = vec![0u8; 12];
    fwd.extend_from_slice(&[0xC0, 0x0E, 0x00]);
    assert_eq!(
        decode_dns_name_checked(&fwd, 12),
        Err(DnsWireError::ForwardPointer)
    );

    // Chain of 17 backward pointers exceeds MAX_DNS_PTR_JUMPS (16).
    let mut chain = vec![0u8; 12];
    chain.extend_from_slice(&[1, b'a', 0]); // root name at 12..15
    let mut prev = 12u16;
    for _ in 0..=MAX_DNS_PTR_JUMPS {
        let cur = chain.len() as u16;
        chain.extend_from_slice(&(0xC000u16 | prev).to_be_bytes());
        prev = cur;
    }
    assert_eq!(
        decode_dns_name_checked(&chain, prev as usize),
        Err(DnsWireError::PointerLoopLimit)
    );

    // Truncated pointer byte.
    let trunc = [0u8; 13];
    let mut trunc_vec = trunc.to_vec();
    trunc_vec[12] = 0xC0;
    assert_eq!(
        decode_dns_name_checked(&trunc_vec, 12),
        Err(DnsWireError::Truncated)
    );
}

#[test]
fn test_label_limits_and_raw_rdata_roundtrip() {
    // Label > 63 bytes rejected.
    let mut long_label = vec![0u8; 12];
    long_label.push(64);
    long_label.extend(core::iter::repeat_n(b'x', 64));
    long_label.push(0);
    assert_eq!(
        decode_dns_name_checked(&long_label, 12),
        Err(DnsWireError::InvalidLabelLen)
    );

    // Reserved label prefix 0x40 rejected.
    let mut reserved = vec![0u8; 12];
    reserved.push(0x40);
    assert_eq!(
        decode_dns_name_checked(&reserved, 12),
        Err(DnsWireError::InvalidLabelLen)
    );

    // Total decoded name > 253 bytes rejected.
    let mut too_long = vec![0u8; 12];
    for _ in 0..5 {
        too_long.push(51);
        too_long.extend(core::iter::repeat_n(b'a', 51));
    }
    too_long.push(0);
    assert_eq!(
        decode_dns_name_checked(&too_long, 12),
        Err(DnsWireError::NameTooLong)
    );

    // Raw RDATA (NSEC = 47) roundtrip.
    let raw_msg = DnsMessageWire {
        header: DnsHeaderWire {
            id: 9,
            flags: DNS_FLAG_QR | DNS_FLAG_AA,
            ..Default::default()
        },
        questions: vec![],
        answers: vec![DnsRecordWire::new_mdns(
            "host.local",
            DNS_CLASS_IN,
            true,
            120,
            DnsRdataWire::Raw(DNS_TYPE_NSEC, vec![0x00, 0x04, 0x40, 0x00, 0x00, 0x08]),
        )],
        authorities: vec![],
        additionals: vec![],
    };
    let wire = raw_msg.encode().unwrap();
    let decoded = DnsMessageWire::decode(&wire).unwrap();
    assert_eq!(decoded.answers[0].rdata, raw_msg.answers[0].rdata);
}
