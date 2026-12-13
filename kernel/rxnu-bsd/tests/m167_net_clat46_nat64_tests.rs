//! Stage M167 (`v32.2.0`, Phase XXXIV) — External Host Integration Tests for Darwin `CLAT46` /
//! `NAT64` Stateless Dual-Stack IPv4/IPv6 Packet & ICMP Translator (`RFC 6052 / 6145 / 6877 / 8781`,
//! `64:ff9b::/96` Well-Known Prefix, `192.0.0.4` RFC 7335 CLAT IPv4 Service Continuity Address,
//! `L4S ECT(1)` / `CE` Preservation, `/dev/clat46` `Clat46PrefixConfigWire` `40B` &
//! `Clat46XlatProbeWire` `48B` Codecs, `on_process_exit`, and `sysctl [1, 248]`
//! `kern.net_clat46_nat64_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_clat46_nat64::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

    // 1) IPv4 -> IPv6 TCP packet to 198.51.100.42 (`0xC633_642A`) over `64:ff9b::/96`.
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

    // 2) Return IPv6 -> IPv4 UDP packet from `64:ff9b::198.51.100.42` back to CLAT interface.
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

    // `DSCP EF (46 << 2 = 0xB8)` + `ECT(1) (0x01)` = `0xB9` in V4_TO_V6.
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

    // `DSCP AF41 (34 << 2 = 0x88)` + `CE (0x03)` = `0x8B` in V6_TO_V4.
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

    // Classic `ECT(0)` (`0b10`) preserves `TOS/TClass` byte verbatim without incrementing L4S counter.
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

    // Unprivileged `SET_PREFIX` fails with `Eperm`.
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

    // `GET_PREFIX` on unconfigured `if_index=3` returns `Enoent`.
    let mut get_buf = Clat46PrefixConfigWire::new_get(3).encode();
    assert_eq!(
        sub.ioctl(16706, NON_ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut get_buf),
        Err(Errno::Enoent)
    );

    // Root `SET_PREFIX` succeeds; non-root `GET_PREFIX` reads `[8..40]` cleanly.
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

    // Unprivileged `CLEAR_PREFIX` returns `Eperm`; root `CLEAR_PREFIX` removes entry (`Enoent` on repeat).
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

#[test]
fn test_m167_07_invalid_prefix_len_loopback_multicast_ipv4_and_xlat_drops_einval() {
    let sub = NetClat46Nat64Subsystem::new();

    for (if_idx, plen, v4, hi64) in [
        (0u32, 96u32, CLAT46_DEFAULT_IPV4, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 60, CLAT46_DEFAULT_IPV4, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 128, CLAT46_DEFAULT_IPV4, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 96, 0x0000_0000, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 96, 0x7F00_0001, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 96, 0xE000_00FB, NAT64_WELL_KNOWN_PREFIX_HI64),
        (1, 96, CLAT46_DEFAULT_IPV4, 0),
    ] {
        let mut raw =
            Clat46PrefixConfigWire::new_set(if_idx, plen, v4, hi64, 1, 1).encode();
        assert_eq!(
            sub.ioctl(16707, ROOT_EUID, CLAT46_IOC_CONFIG_PREFIX, &mut raw),
            Err(Errno::Einval)
        );
    }

    // Translating on unconfigured `if_index=9` returns `Enoent` without incrementing `xlat_drops`.
    let mut unconf =
        Clat46XlatProbeWire::new_v4_to_v6(9, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 64).encode();
    assert_eq!(
        sub.ioctl(16707, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut unconf),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.xlat_drops_count(), 0);

    configure_default_wkp(&sub, 16707, 1);

    // Invalid probes on configured `if_index=1` return `Einval` and increment `xlat_drops`.
    let bad_probes = [
        // Loopback IPv4 destination (`127.0.0.1`).
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x7F00_0001, 64),
        // Multicast IPv4 destination (`224.0.0.1`).
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_UDP_DARWIN, 0, 0, 0xE000_0001, 64),
        // Zero payload length.
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 0),
        //Payload > 65535.
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 70_000),
        // Unknown IP protocol (`47 = GRE`).
        Clat46XlatProbeWire::new_v4_to_v6(1, 47, 0, 0, 0x0808_0808, 64),
        // Mismatched NAT64 IPv6 prefix in `V6_TO_V4`.
        Clat46XlatProbeWire::new_v6_to_v4(1, IPPROTO_TCP_DARWIN, 0, 0, 0x2001_0DB8_9999_0000, 0x0808_0808, 64),
        // Multicast embedded IPv4 in `V6_TO_V4`.
        Clat46XlatProbeWire::new_v6_to_v4(1, IPPROTO_TCP_DARWIN, 0, 0, NAT64_WELL_KNOWN_PREFIX_HI64, 0xEFFF_FFFA, 64),
    ];
    for p in bad_probes {
        let mut raw = p.encode();
        assert_eq!(
            sub.ioctl(16707, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut raw),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.xlat_drops_count(), 7);
}

#[test]
fn test_m167_08_rfc6052_short_prefixes_32_40_48_56_64_synthesis_and_v6_to_v4_match() {
    let sub = NetClat46Nat64Subsystem::new();
    let remote_v4: u32 = 0xCB00_7107; // 203.0.113.7

    for (idx, plen) in [(1u32, 32u32), (2, 40), (3, 48), (4, 56), (5, 64)] {
        sub.set_prefix_raw(
            16708,
            ROOT_EUID,
            idx,
            plen,
            CLAT46_DEFAULT_IPV4,
            0x2001_0DB8_0000_0000,
            CLAT46_SYNTH_V6_HI64_DEFAULT,
            CLAT46_SYNTH_V6_LO64_DEFAULT,
        )
        .unwrap();

        let mut p46 = Clat46XlatProbeWire::new_v4_to_v6(idx, IPPROTO_UDP_DARWIN, 0x01, 0, remote_v4, 128);
        sub.translate_packet_probe(&mut p46).unwrap();

        let mut p64 = Clat46XlatProbeWire::new_v6_to_v4(
            idx,
            IPPROTO_UDP_DARWIN,
            p46.out_tos_tclass,
            0,
            p46.out_xlat_v6_hi64,
            u64::from(p46.out_xlat_v4_or_lo32),
            128,
        );
        sub.translate_packet_probe(&mut p64).unwrap();
        assert_eq!(p64.out_xlat_v4_or_lo32, remote_v4);
        assert_eq!(p64.out_l4s_preserved, 1);
    }
    assert_eq!((sub.active_ifaces_count(), sub.v4_to_v6_pkts_count(), sub.v6_to_v4_pkts_count()), (5, 5, 5));
}

#[test]
fn test_m167_09_on_process_exit_transient_binding_cleanup_and_max_ifaces_table() {
    let sub = NetClat46Nat64Subsystem::new();

    // Fill all `CLAT46_MAX_IFACES` (`32`) slots across PID 200 (16 slots) and PID 201 (16 slots).
    for i in 1..=(CLAT46_MAX_IFACES as u32) {
        let owner = if i <= 16 { 200 } else { 201 };
        configure_default_wkp(&sub, owner, i);
    }
    assert_eq!(sub.active_ifaces_count(), CLAT46_MAX_IFACES);

    // 33rd distinct interface fails with `Enospc`, while updating existing `if_index=1` succeeds.
    assert_eq!(
        sub.set_prefix_raw(200, ROOT_EUID, 33, 96, CLAT46_DEFAULT_IPV4, NAT64_WELL_KNOWN_PREFIX_HI64, 1, 1),
        Err(Errno::Enospc)
    );
    assert_eq!(
        sub.set_prefix_raw(200, ROOT_EUID, 1, 96, CLAT46_DEFAULT_IPV4, NAT64_WELL_KNOWN_PREFIX_HI64, 2, 2),
        Ok(())
    );

    // `on_process_exit(0)` is a no-op; `on_process_exit(200)` reaps only PID 200's 16 bindings.
    sub.on_process_exit(0);
    assert_eq!(sub.active_ifaces_count(), 32);
    sub.on_process_exit(200);
    assert_eq!(sub.active_ifaces_count(), 16);
    assert_eq!(sub.get_prefix_raw(1), Err(Errno::Enoent));
    assert!(sub.get_prefix_raw(17).is_ok());

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_ifaces=0 v4_to_v6_pkts=0 v6_to_v4_pkts=0 l4s_ect1_preserved=0 xlat_drops=0"
    );
}

#[test]
fn test_m167_10_ioctl_dev_clat46_user_vm_read_at_and_sysctl_248_summary_format() {
    let sub = NetClat46Nat64Subsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(16710, ROOT_EUID, Arc::clone(&vfs), false);
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_clat46(CLAT46_IOC_CONFIG_PREFIX, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_clat46(0xDEAD_BEEF, va, &root_proc), Err(Errno::Enotty));

    let cfg = Clat46PrefixConfigWire::new_set(
        1,
        96,
        CLAT46_DEFAULT_IPV4,
        NAT64_WELL_KNOWN_PREFIX_HI64,
        CLAT46_SYNTH_V6_HI64_DEFAULT,
        CLAT46_SYNTH_V6_LO64_DEFAULT,
    );
    root_proc.task.vm.lock().write_user_bytes(va, &cfg.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clat46(CLAT46_IOC_CONFIG_PREFIX, va, &root_proc), Ok(0));

    let xlat46 = Clat46XlatProbeWire::new_v4_to_v6(
        1,
        IPPROTO_ICMP_V4,
        CLAT46_ECN_ECT1,
        ICMPV4_ECHO_REQUEST,
        0x0808_0808,
        64,
    );
    root_proc.task.vm.lock().write_user_bytes(va + 0x80, &xlat46.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_clat46(CLAT46_IOC_XLAT_PACKET, va + 0x80, &root_proc), Ok(0));
    let out46 = Clat46XlatProbeWire::decode(
        &root_proc.task.vm.lock().read_user_bytes(va + 0x80, 48).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (out46.out_proto, out46.out_icmp_type, out46.out_l4s_preserved),
        (IPPROTO_ICMPV6_DARWIN, ICMPV6_ECHO_REQUEST, 1)
    );

    let expected_summary =
        "active_ifaces=1 v4_to_v6_pkts=1 v6_to_v4_pkts=0 l4s_ect1_preserved=1 xlat_drops=0";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("clat46_nat64 {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], expected_status.as_bytes());
    assert_eq!(sub.read_at(n, &mut rbuf), Ok(0));
}
