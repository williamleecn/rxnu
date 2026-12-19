#![forbid(unsafe_code)]

//! Stage M167 (`v32.2.0`, Phase XXXIV) — External Host Integration Tests (Part 2: `07..10`) for
//! Darwin `CLAT46` / `NAT64` Input Validation, RFC 6052 Short Prefixes (`/32..=/64`),
//! `on_process_exit` Reaping, `/dev/clat46` User VM `ioctl`, and `sysctl [1, 248]`.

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

    let mut unconf =
        Clat46XlatProbeWire::new_v4_to_v6(9, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 64).encode();
    assert_eq!(
        sub.ioctl(16707, NON_ROOT_EUID, CLAT46_IOC_XLAT_PACKET, &mut unconf),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.xlat_drops_count(), 0);

    configure_default_wkp(&sub, 16707, 1);

    let bad_probes = [
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x7F00_0001, 64),
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_UDP_DARWIN, 0, 0, 0xE000_0001, 64),
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 0),
        Clat46XlatProbeWire::new_v4_to_v6(1, IPPROTO_TCP_DARWIN, 0, 0, 0x0808_0808, 70_000),
        Clat46XlatProbeWire::new_v4_to_v6(1, 47, 0, 0, 0x0808_0808, 64),
        Clat46XlatProbeWire::new_v6_to_v4(
            1,
            IPPROTO_TCP_DARWIN,
            0,
            0,
            0x2001_0DB8_9999_0000,
            0x0808_0808,
            64,
        ),
        Clat46XlatProbeWire::new_v6_to_v4(
            1,
            IPPROTO_TCP_DARWIN,
            0,
            0,
            NAT64_WELL_KNOWN_PREFIX_HI64,
            0xEFFF_FFFA,
            64,
        ),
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
    let remote_v4: u32 = 0xCB00_7107;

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

        let mut p46 =
            Clat46XlatProbeWire::new_v4_to_v6(idx, IPPROTO_UDP_DARWIN, 0x01, 0, remote_v4, 128);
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
    assert_eq!(
        (sub.active_ifaces_count(), sub.v4_to_v6_pkts_count(), sub.v6_to_v4_pkts_count()),
        (5, 5, 5)
    );
}

#[test]
fn test_m167_09_on_process_exit_transient_binding_cleanup_and_max_ifaces_table() {
    let sub = NetClat46Nat64Subsystem::new();

    for i in 1..=(CLAT46_MAX_IFACES as u32) {
        let owner = if i <= 16 { 200 } else { 201 };
        configure_default_wkp(&sub, owner, i);
    }
    assert_eq!(sub.active_ifaces_count(), CLAT46_MAX_IFACES);

    assert_eq!(
        sub.set_prefix_raw(
            200,
            ROOT_EUID,
            33,
            96,
            CLAT46_DEFAULT_IPV4,
            NAT64_WELL_KNOWN_PREFIX_HI64,
            1,
            1
        ),
        Err(Errno::Enospc)
    );
    assert_eq!(
        sub.set_prefix_raw(
            200,
            ROOT_EUID,
            1,
            96,
            CLAT46_DEFAULT_IPV4,
            NAT64_WELL_KNOWN_PREFIX_HI64,
            2,
            2
        ),
        Ok(())
    );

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
