#![forbid(unsafe_code)]

use rxnu_net::nd6_mld6_igmp_darwin25::*;

#[test]
fn in6_iff_flags_and_prefix_origins_match_darwin25() {
    assert_eq!(IN6_CGA_MODIFIER_LENGTH, 16);
    assert_eq!(IN6_CGA_KEY_MAXSIZE, 2048);

    assert_eq!(PR_ORIG_RA, 0);
    assert_eq!(PR_ORIG_RR, 1);
    assert_eq!(PR_ORIG_STATIC, 2);
    assert_eq!(PR_ORIG_KERNEL, 3);

    assert_eq!(IN6_IFF_ANYCAST, 0x0001);
    assert_eq!(IN6_IFF_TENTATIVE, 0x0002);
    assert_eq!(IN6_IFF_DUPLICATED, 0x0004);
    assert_eq!(IN6_IFF_DETACHED, 0x0008);
    assert_eq!(IN6_IFF_DEPRECATED, 0x0010);
    assert_eq!(IN6_IFF_NODAD, 0x0020);
    assert_eq!(IN6_IFF_AUTOCONF, 0x0040);
    assert_eq!(IN6_IFF_TEMPORARY, 0x0080);
    assert_eq!(IN6_IFF_DYNAMIC, 0x0100);
    assert_eq!(IN6_IFF_OPTIMISTIC, 0x0200);
    assert_eq!(IN6_IFF_SECURED, 0x0400);
    assert_eq!(IN6_IFF_SWIFTDAD, 0x0800);
    assert_eq!(IN6_IFF_CLAT46, 0x1000);
    assert_eq!(IN6_IFF_NOPFX, 0x8000);

    assert_eq!(IN6_IFF_NOTREADY, IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED);
    assert_eq!(IN6_IFF_DADPROGRESS, IN6_IFF_TENTATIVE | IN6_IFF_OPTIMISTIC);
    assert_eq!(IN6_IFF_NOTMANUAL, IN6_IFF_AUTOCONF | IN6_IFF_DYNAMIC);

    assert!(in6_iff_is_ready(IN6_IFF_AUTOCONF | IN6_IFF_TEMPORARY));
    assert!(!in6_iff_is_ready(IN6_IFF_TENTATIVE));
    assert!(!in6_iff_is_ready(IN6_IFF_DUPLICATED));
}

#[test]
fn nd6_nud_states_flags_timers_and_options_match_darwin25() {
    assert_eq!(ND6_LLINFO_PURGE, -3);
    assert_eq!(ND6_LLINFO_NOSTATE, -2);
    assert_eq!(ND6_LLINFO_INCOMPLETE, 0);
    assert_eq!(ND6_LLINFO_REACHABLE, 1);
    assert_eq!(ND6_LLINFO_STALE, 2);
    assert_eq!(ND6_LLINFO_DELAY, 3);
    assert_eq!(ND6_LLINFO_PROBE, 4);

    assert_eq!(ND6_IFF_PERFORMNUD, 0x0001);
    assert_eq!(ND6_IFF_ACCEPT_RTADV, 0x0002);
    assert_eq!(ND6_IFF_PREFER_SOURCE, 0x0004);
    assert_eq!(ND6_IFF_IFDISABLED, 0x0008);
    assert_eq!(ND6_IFF_DONT_SET_IFROUTE, 0x0010);
    assert_eq!(ND6_IFF_PROXY_PREFIXES, 0x0020);
    assert_eq!(ND6_IFF_IGNORE_NA, 0x0040);
    assert_eq!(ND6_IFF_INSECURE, 0x0080);
    assert_eq!(ND6_IFF_REPLICATED, 0x0100);
    assert_eq!(ND6_IFF_DAD, 0x0200);

    assert_eq!(REACHABLE_TIME, 30_000);
    assert_eq!(RETRANS_TIMER, 1_000);
    assert_eq!(MAX_RTR_SOLICITATION_DELAY, 1);
    assert_eq!(RTR_SOLICITATION_INTERVAL, 4);
    assert_eq!(MAX_RTR_SOLICITATIONS, 3);
    assert_eq!(ND_INFINITE_LIFETIME, 0xffff_ffff);
    assert_eq!(ND6_INFINITE_LIFETIME, ND_INFINITE_LIFETIME);

    assert_eq!(ND_OPT_SOURCE_LINKADDR, 1);
    assert_eq!(ND_OPT_TARGET_LINKADDR, 2);
    assert_eq!(ND_OPT_PREFIX_INFORMATION, 3);
    assert_eq!(ND_OPT_REDIRECTED_HEADER, 4);
    assert_eq!(ND_OPT_MTU, 5);
    assert_eq!(ND_OPT_RDNSS, 25);
    assert_eq!(ND_OPT_DNSSL, 31);
    assert_eq!(ND_OPT_PREF64, 38);
    assert_eq!(ND_OPT_DNR, 144);
}

#[test]
fn mld_constants_and_igmp_constants_match_darwin25() {
    assert_eq!(MLD_MINLEN, 24);
    assert_eq!(MLD_V2_QUERY_MINLEN, 28);
    assert_eq!(MLD_V2_REPORT_MAXRECS, 65535);
    assert_eq!(MLD_DO_NOTHING, 0);
    assert_eq!(MLD_MODE_IS_INCLUDE, 1);
    assert_eq!(MLD_MODE_IS_EXCLUDE, 2);
    assert_eq!(MLD_CHANGE_TO_INCLUDE_MODE, 3);
    assert_eq!(MLD_CHANGE_TO_EXCLUDE_MODE, 4);
    assert_eq!(MLD_ALLOW_NEW_SOURCES, 5);
    assert_eq!(MLD_BLOCK_OLD_SOURCES, 6);
    assert_eq!(MLD_LISTENER_QUERY, 130);
    assert_eq!(MLDV2_LISTENER_REPORT, 143);

    assert_eq!(IGMP_MINLEN, 8);
    assert_eq!(IGMP_V3_QUERY_MINLEN, 12);
    assert_eq!(IGMP_GRPREC_HDRLEN, 8);
    assert_eq!(IGMP_V3_REPORT_MINLEN, 8);
    assert_eq!(IGMP_HOST_MEMBERSHIP_QUERY, 0x11);
    assert_eq!(IGMP_V1_HOST_MEMBERSHIP_REPORT, 0x12);
    assert_eq!(IGMP_DVMRP, 0x13);
    assert_eq!(IGMP_PIM, 0x14);
    assert_eq!(IGMP_V2_HOST_MEMBERSHIP_REPORT, 0x16);
    assert_eq!(IGMP_HOST_LEAVE_MESSAGE, 0x17);
    assert_eq!(IGMP_MTRACE_REPLY, 0x1e);
    assert_eq!(IGMP_MTRACE_QUERY, 0x1f);
    assert_eq!(IGMP_V3_HOST_MEMBERSHIP_REPORT, 0x22);
    assert_eq!(IGMP_DO_NOTHING, 0);
    assert_eq!(IGMP_BLOCK_OLD_SOURCES, 6);
    assert_eq!(IGMP_MAX_HOST_REPORT_DELAY, 10);
    assert_eq!(IGMP_TIMER_SCALE, 10);
    assert_eq!(IP_MAX_MEMBERSHIPS, 4095);
}

#[test]
fn rfc3376_igmpv3_max_resp_code_decoding() {
    assert_eq!(igmpv3_decode_max_resp_code(0), 0);
    assert_eq!(igmpv3_decode_max_resp_code(100), 100);
    assert_eq!(igmpv3_decode_max_resp_code(127), 127);
    assert_eq!(igmpv3_decode_max_resp_code(0x80), 128);
    assert_eq!(igmpv3_decode_max_resp_code(0x8f), 248);
    assert_eq!(igmpv3_decode_max_resp_code(0xff), 31_744);
}

#[test]
fn rfc3810_mldv2_max_resp_code_and_qqic_decoding() {
    assert_eq!(mldv2_decode_max_resp_code(0), 0);
    assert_eq!(mldv2_decode_max_resp_code(10_000), 10_000);
    assert_eq!(mldv2_decode_max_resp_code(32_767), 32_767);
    assert_eq!(mldv2_decode_max_resp_code(0x8000), 32_768);
    assert_eq!(mldv2_decode_max_resp_code(0xffff), 8_387_584);
    assert_eq!(mldv2_decode_qqic(125), 125);
    assert_eq!(mldv2_decode_qqic(0x80), 128);
}

#[test]
fn mld_v1_and_v2_query_wire_roundtrips() {
    let mld1 = MldV1HeaderWire {
        mld_type: MLD_LISTENER_REPORT,
        mld_code: 0,
        mld_cksum: 0x1234,
        mld_maxdelay: 0,
        mld_reserved: 0,
        mld_addr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
    };
    let raw1 = mld1.encode();
    assert_eq!(raw1.len(), 24);
    assert_eq!(MldV1HeaderWire::decode(&raw1), Some(mld1));
    assert_eq!(MldV1HeaderWire::decode(&raw1[..23]), None);

    let mld2 = MldV2QueryHeaderWire {
        mld_type: MLD_LISTENER_QUERY,
        mld_code: 0,
        mld_cksum: 0xabcd,
        mld_maxdelay: 0x8000,
        mld_reserved: 0,
        mld_addr: [0u8; 16],
        mld_misc: 0x08 | 0x02, // S=1, QRV=2
        mld_qqi: 125,
        mld_numsrc: 3,
    };
    let raw2 = mld2.encode();
    assert_eq!(raw2.len(), 28);
    let dec2 = MldV2QueryHeaderWire::decode(&raw2).expect("decode mldv2 query");
    assert_eq!(dec2, mld2);
    assert!(dec2.suppress_router_processing());
    assert_eq!(dec2.robustness_var(), 2);
    assert_eq!(dec2.max_resp_delay_ms(), 32_768);
    assert_eq!(MldV2QueryHeaderWire::decode(&raw2[..27]), None);
}

#[test]
fn igmp_header_wire_checksum_and_roundtrip() {
    let hdr = IgmpHeaderWire {
        igmp_type: IGMP_V2_HOST_MEMBERSHIP_REPORT,
        igmp_code: 0,
        igmp_cksum: 0,
        igmp_group: [224, 0, 0, 251],
    };
    let mut wire = hdr.encode_with_checksum();
    assert_eq!(wire.len(), 8);
    assert!(IgmpHeaderWire::verify_checksum(&wire));

    let decoded = IgmpHeaderWire::decode_verified(&wire).expect("valid checksum");
    assert_eq!(decoded.igmp_type, IGMP_V2_HOST_MEMBERSHIP_REPORT);
    assert_eq!(decoded.igmp_group, [224, 0, 0, 251]);
    assert_ne!(decoded.igmp_cksum, 0);

    wire[7] ^= 0x01;
    assert!(!IgmpHeaderWire::verify_checksum(&wire));
    assert_eq!(IgmpHeaderWire::decode_verified(&wire), None);
    assert_eq!(IgmpHeaderWire::decode(&wire[..7]), None);
}
