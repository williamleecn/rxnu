#![forbid(unsafe_code)]

//! Stage M167 (`v32.2.0`, Phase XXXIV) — External Host Integration Tests (Part 1: `01..06`) for
//! Darwin `CLAT46` / `NAT64` Stateless Dual-Stack IPv4/IPv6 Packet & ICMP Translator (`RFC 6052 /
//! 6145 / 6877 / 8781`, `64:ff9b::/96` Well-Known Prefix, `192.0.0.4` CLAT IPv4 Address, `L4S ECT(1)`
//! / `CE` Preservation, and `/dev/clat46` `40B` / `48B` Wire Codecs).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_clat46_nat64::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn configure_default_wkp(sub: &NetClat46Nat64Subsystem, pid: u32, if_index: u32) {
    let cfg = Clat46PrefixConfigWire::new_set(
        if_index,
        96,
        CLAT46_DEFAULT_IPV4,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        CLAT46_SYNTH_V6_HI64_DEFAULT,
        CLAT46_SYNTH_V6_LO64_DEFAULT,
    );
    let mut buf = cfg.encode();
    assert_eq!(
        sub.ioctl(pid, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut buf),
        Ok(CLAT46_PREFIX_CONFIG_WIRE_LEN)
    );
}

#[test]
fn test_m167_01_clat46_nat64_constants_and_ioctl_codes() {
    assert_eq!(DEV_CLAT46_PATH, "/dev/clat46");
    assert_eq!(KERN_NET_CLAT46_NAT64_SUMMARY_OID, 248);
    assert_eq!(CTL_KERN_NET_CLAT46_NAT64_SUMMARY, 248);
    assert_eq!(KERN_NET_CLAT46_NAT64_SUMMARY_NAME, "kern.net_clat46_nat64_summary");
    assert_eq!(NAT64_WELL_KNOWN_PREFIX_HI64, 0x0064_FF9B_0000_0000);
    assert_eq!(CLAT46_DEFAULT_IPV4, 0xC000_0004);
    assert_eq!(CLAT46_SYNTH_V6_HI64_DEFAULT, 0x2001_0DB8_0046_0046);
    assert_eq!(CLAT46_SYNTH_V6_LO64_DEFAULT, 0x0000_0000_C000_0004);
    assert_eq!(CLAT46_MAX_IFACES, 32);
    assert_eq!((XLAT_DIR_V4_TO_V6, XLAT_DIR_V6_TO_V4), (1, 2));
    assert_eq!(
        (IPPROTO_ICMP_V4, IPPROTO_TCP_DARWIN, IPPROTO_UDP_DARWIN, IPPROTO_ICMPV6_DARWIN),
        (1, 6, 17, 58)
    );
    assert_eq!(
        (ICMPV4_ECHO_REPLY, ICMPV4_DEST_UNREACH, ICMPV4_ECHO_REQUEST, ICMPV4_TIME_EXCEEDED),
        (0, 3, 8, 11)
    );
    assert_eq!(
        (ICMPV6_DEST_UNREACH, ICMPV6_TIME_EXCEEDED, ICMPV6_ECHO_REQUEST, ICMPV6_ECHO_REPLY),
        (1, 3, 128, 129)
    );
    assert_eq!((CLAT46_OP_SET_PREFIX, CLAT46_OP_GET_PREFIX, CLAT46_OP_CLEAR_PREFIX), (1, 2, 3));
    assert_eq!((CLAT46_PREFIX_CONFIG_WIRE_LEN, CLAT46_XLAT_PROBE_WIRE_LEN), (40, 48));
    assert_eq!((CLAT46_IOC_CONFIG_PREFIX, CLAT46_IOC_XLAT_PACKET), (0xC028_4301, 0xC030_4302));
    assert!(GLOBAL_NET_CLAT46_NAT64.format_sysctl_summary().contains("active_ifaces="));
}

#[test]
fn test_m167_02_prefix_config_40b_and_xlat_probe_48b_wire_codecs() {
    assert_eq!(
        (Clat46PrefixConfigWire::SIZE, core::mem::size_of::<Clat46PrefixConfigWire>()),
        (40, 40)
    );
    assert_eq!(
        (Clat46XlatProbeWire::SIZE, core::mem::size_of::<Clat46XlatProbeWire>()),
        (48, 48)
    );

    let cfg = Clat46PrefixConfigWire::new_set(
        2,
        96,
        CLAT46_DEFAULT_IPV4,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        CLAT46_SYNTH_V6_HI64_DEFAULT,
        CLAT46_SYNTH_V6_LO64_DEFAULT,
    );
    let cfg_raw = cfg.encode();
    assert_eq!(&cfg_raw[0..4], &CLAT46_OP_SET_PREFIX.to_le_bytes());
    assert_eq!(&cfg_raw[4..8], &2u32.to_le_bytes());
    assert_eq!(&cfg_raw[8..12], &96u32.to_le_bytes());
    assert_eq!(&cfg_raw[12..16], &CLAT46_DEFAULT_IPV4.to_le_bytes());
    assert_eq!(&cfg_raw[16..24], &NAT64_WELL_KNOWN_PREFIX_HI64.to_le_bytes());
    assert_eq!(&cfg_raw[24..32], &CLAT46_SYNTH_V6_HI64_DEFAULT.to_le_bytes());
    assert_eq!(&cfg_raw[32..40], &CLAT46_SYNTH_V6_LO64_DEFAULT.to_le_bytes());
    assert_eq!(Clat46PrefixConfigWire::decode(&cfg_raw), Some(cfg));
    assert_eq!(Clat46PrefixConfigWire::decode(&cfg_raw[..39]), None);

    let mut probe = Clat46XlatProbeWire::new_v4_to_v6(
        2,
        IPPROTO_ICMP_V4,
        0x28 | CLAT46_ECN_ECT1,
        ICMPV4_ECHO_REQUEST,
        0x0808_0808,
        64,
    );
    probe.out_xlat_v6_hi64 = NAT64_WELL_KNOWN_PREFIX_HI64;
    probe.out_xlat_v4_or_lo32 = 0x0808_0808;
    probe.out_proto = IPPROTO_ICMPV6_DARWIN;
    probe.out_tos_tclass = 0x29;
    probe.out_icmp_type = ICMPV6_ECHO_REQUEST;
    probe.out_l4s_preserved = 1;

    let probe_raw = probe.encode();
    assert_eq!(&probe_raw[0..4], &2u32.to_le_bytes());
    assert_eq!(
        (probe_raw[4], probe_raw[5], probe_raw[6], probe_raw[7]),
        (XLAT_DIR_V4_TO_V6, IPPROTO_ICMP_V4, 0x29, ICMPV4_ECHO_REQUEST)
    );
    assert_eq!(&probe_raw[8..12], &0x0808_0808u32.to_le_bytes());
    assert_eq!(&probe_raw[12..16], &64u32.to_le_bytes());
    assert_eq!(&probe_raw[32..40], &NAT64_WELL_KNOWN_PREFIX_HI64.to_le_bytes());
    assert_eq!(&probe_raw[40..44], &0x0808_0808u32.to_le_bytes());
    assert_eq!(
        (probe_raw[44], probe_raw[45], probe_raw[46], probe_raw[47]),
        (IPPROTO_ICMPV6_DARWIN, 0x29, ICMPV6_ECHO_REQUEST, 1)
    );
    assert_eq!(Clat46XlatProbeWire::decode(&probe_raw), Some(probe));
    assert_eq!(Clat46XlatProbeWire::decode(&probe_raw[..47]), None);
}

#[test]
fn test_m167_03_well_known_64_ff9b_96_tcp_udp_v4_v6_round_trip() {
    let sub = NetClat46Nat64Subsystem::new();
    configure_default_wkp(&sub, 16703, 1);

    let remote_v4: u32 = 0xC633_642A;
    let v4_req = Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0x20, 0, remote_v4, 1400);
    let mut buf = v4_req.encode();
    assert_eq!(
        sub.ioctl(16703, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut buf),
        Ok(CLAT46_XLAT_PROBE_WIRE_LEN)
    );
    let v4_out = Clat46XlatProbeWire::decode(&buf).unwrap();
    assert_eq!(v4_out.out_xlat_v6_hi64, NAT64_WELL_KNOWN_PREFIX_HI64);
    assert_eq!(v4_out.out_xlat_v4_or_lo32, remote_v4);
    assert_eq!(v4_out.out_proto, IPPROTO_TCP_DARWIN);
    assert_eq!(v4_out.out_tos_tclass, 0x20);
    assert_eq!(v4_out.out_icmp_type, 0);
    assert_eq!(v4_out.out_l4s_preserved, 0);

    let v6_req = Clat46XlatProbeWire::new_v6_to_v4(
        1,
        IPPROTO_UDP_DARWIN,
        0x20,
        0,
        v4_out.out_xlat_v6_hi64,
        u64::from(v4_out.out_xlat_v4_or_lo32),
        512,
    );
    let mut buf6 = v6_req.encode();
    assert_eq!(
        sub.ioctl(16703, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut buf6),
        Ok(CLAT46_XLAT_PROBE_WIRE_LEN)
    );
    let v6_out = Clat46XlatProbeWire::decode(&buf6).unwrap();
    assert_eq!(v6_out.out_xlat_v6_hi64, CLAT46_SYNTH_V6_HI64_DEFAULT);
    assert_eq!(v6_out.out_xlat_v4_or_lo32, remote_v4);
    assert_eq!(v6_out.out_proto, IPPROTO_UDP_DARWIN);
    assert_eq!(v6_out.out_icmp_type, 0);
    assert_eq!(
        (sub.v4_to_v6_pkts_count(), sub.v6_to_v4_pkts_count(), sub.xlat_drops_count()),
        (1, 1, 0)
    );
}

#[test]
fn test_m167_04_rfc6145_icmpv4_echo_8_and_errors_bidirectional_translation() {
    let sub = NetClat46Nat64Subsystem::new();
    configure_default_wkp(&sub, 16704, 1);

    let mappings = [
        (ICMPV4_ECHO_REQUEST, ICMPV6_ECHO_REQUEST),
        (ICMPV4_ECHO_REPLY, ICMPV6_ECHO_REPLY),
        (ICMPV4_DEST_UNREACH, ICMPV6_DEST_UNREACH),
        (ICMPV4_TIME_EXCEEDED, ICMPV6_TIME_EXCEEDED),
    ];

    for (icmp4, icmp6) in mappings {
        let mut p46 =
            Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_ICMP_V4, 0x00, icmp4, 0x0808_0808, 64)
                .encode();
        assert_eq!(sub.ioctl(16704, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut p46), Ok(48));
        let out46 = Clat46XlatProbeWire::decode(&p46).unwrap();
        assert_eq!((out46.out_proto, out46.out_icmp_type), (IPPROTO_ICMPV6_DARWIN, icmp6));

        let mut p64 = Clat46XlatProbeWire::new_v6_to_v4(
            1,
            IPPROTO_ICMPV6_DARWIN,
            0x00,
            icmp6,
            NAT64_WELL_KNOWN_PREFIX_HI64,
            0x0808_0808,
            64,
        )
        .encode();
        assert_eq!(sub.ioctl(16704, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut p64), Ok(48));
        let out64 = Clat46XlatProbeWire::decode(&p64).unwrap();
        assert_eq!((out64.out_proto, out64.out_icmp_type), (IPPROTO_ICMP_V4, icmp4));
    }

    assert_eq!((sub.v4_to_v6_pkts_count(), sub.v6_to_v4_pkts_count()), (4, 4));
}

#[test]
fn test_m167_05_l4s_ect1_and_ce_preservation_vs_classic_ecn_accounting() {
    let sub = NetClat46Nat64Subsystem::new();
    configure_default_wkp(&sub, 16705, 1);

    let mut ect1_46 = Clat46XlatProbeWire::new_v4_to_v6(
        1,
        IPPROTO_UDP_DARWIN,
        0xB8 | CLAT46_ECN_ECT1,
        0,
        0x0101_0101,
        1200,
    )
    .encode();
    sub.ioctl(16705, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut ect1_46).unwrap();
    let d1 = Clat46XlatProbeWire::decode(&ect1_46).unwrap();
    assert_eq!((d1.out_tos_tclass, d1.out_l4s_preserved), (0xB9, 1));

    let mut ce_64 = Clat46XlatProbeWire::new_v6_to_v4(
        1,
        IPPROTO_TCP_DARWIN,
        0x88 | CLAT46_ECN_CE,
        0,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        0x0101_0101,
        1200,
    )
    .encode();
    sub.ioctl(16705, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut ce_64).unwrap();
    let d2 = Clat46XlatProbeWire::decode(&ce_64).unwrap();
    assert_eq!((d2.out_tos_tclass, d2.out_l4s_preserved), (0x8B, 1));

    let mut ect0_46 = Clat46XlatProbeWire::new_v4_to_v6(
        1,
        IPPROTO_TCP_DARWIN,
        0x20 | CLAT46_ECN_ECT0,
        0,
        0x0101_0101,
        1200,
    )
    .encode();
    sub.ioctl(16705, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut ect0_46).unwrap();
    let d3 = Clat46XlatProbeWire::decode(&ect0_46).unwrap();
    assert_eq!((d3.out_tos_tclass, d3.out_l4s_preserved), (0x22, 0));
    assert_eq!(sub.l4s_ect1_preserved_count(), 2);
}

#[test]
fn test_m167_06_config_prefix_unprivileged_eperm_and_clear_lifecycle() {
    let sub = NetClat46Nat64Subsystem::new();

    let set_req = Clat46PrefixConfigWire::new_set(
        3,
        96,
        CLAT46_DEFAULT_IPV4,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        CLAT46_SYNTH_V6_HI64_DEFAULT,
        CLAT46_SYNTH_V6_LO64_DEFAULT,
    );
    let mut buf = set_req.encode();
    assert_eq!(
        sub.ioctl(16706, NON_ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut buf),
        Err(Errno::Eperm)
    );

    let mut get_buf = Clat46PrefixConfigWire::new_get(3).encode();
    assert_eq!(
        sub.ioctl(16706, NON_ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut get_buf),
        Err(Errno::Enoent)
    );

    assert_eq!(sub.ioctl(16706, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut buf), Ok(40));
    let mut query_buf = Clat46PrefixConfigWire::new_get(3).encode();
    assert_eq!(
        sub.ioctl(16706, NON_ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut query_buf),
        Ok(40)
    );
    let got = Clat46PrefixConfigWire::decode(&query_buf).unwrap();
    assert_eq!(
        (got.prefix_len, got.clat_v4_addr, got.nat64_prefix_hi64, got.clat_v6_hi64, got.clat_v6_lo64),
        (
            96,
            CLAT46_DEFAULT_IPV4,
            NAT64_WELL_KNOWN_PREFIX_HI64,
            CLAT46_SYNTH_V6_HI64_DEFAULT,
            CLAT46_SYNTH_V6_LO64_DEFAULT
        )
    );

    let mut clr_buf = Clat46PrefixConfigWire::new_clear(3).encode();
    assert_eq!(
        sub.ioctl(16706, NON_ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut clr_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.ioctl(16706, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut clr_buf), Ok(40));
    assert_eq!(
        sub.ioctl(16706, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut clr_buf),
        Err(Errno::Enoent)
    );
}
