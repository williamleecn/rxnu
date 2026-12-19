#![forbid(unsafe_code)]

//! Stage M167 (`v32.2.0`, Phase XXXIV) — Darwin `CLAT46` / `NAT64` Stateless Dual-Stack
//! IPv4/IPv6 Packet & ICMP Translator (`RFC 6052 / 6145 / 6877 / 8781`, `64:ff9b::/96`
//! Well-Known Prefix, `192.0.0.4` RFC 7335 CLAT IPv4 Service Continuity Address, `L4S`
//! `ECT(1)` / `CE` ECN Preservation, `/dev/clat46` Character Device `ioctl` Wire Codecs,
//! and `sysctl kern.net_clat46_nat64_summary` `[1, 248]`).

#[path = "net_clat46_nat64_consts_p64.rs"]
mod net_clat46_nat64_consts_p64;
pub use self::net_clat46_nat64_consts_p64::*;

/// Canonical Darwin `CLAT46` / `NAT64` stateless translator device path (`/dev/clat46`).
pub const DEV_CLAT46_PATH: &str = "/dev/clat46";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_clat46_nat64_summary` (`[1, 248]`).
pub const KERN_NET_CLAT46_NAT64_SUMMARY_OID: i32 = 248;

/// Alias for `KERN_NET_CLAT46_NAT64_SUMMARY_OID` (`248`).
pub const CTL_KERN_NET_CLAT46_NAT64_SUMMARY: i32 = KERN_NET_CLAT46_NAT64_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M167 (`"kern.net_clat46_nat64_summary"`).
pub const KERN_NET_CLAT46_NAT64_SUMMARY_NAME: &str = "kern.net_clat46_nat64_summary";

/// RFC 6052 Section 2.1 `NAT64` Well-Known Prefix upper 64 bits (`64:ff9b::/96`).
pub const NAT64_WELL_KNOWN_PREFIX_HI64: u64 = 0x0064_FF9B_0000_0000;

/// RFC 7335 default `464XLAT` CLAT local IPv4 service continuity address (`192.0.0.4`).
pub const CLAT46_DEFAULT_IPV4: u32 = 0xC000_0004;

/// Default synthesized local CLAT IPv6 address upper 64 bits (`2001:db8:46:46::/64`).
pub const CLAT46_SYNTH_V6_HI64_DEFAULT: u64 = 0x2001_0DB8_0046_0046;

/// Default synthesized local CLAT IPv6 interface identifier lower 64 bits (`::192.0.0.4`).
pub const CLAT46_SYNTH_V6_LO64_DEFAULT: u64 = 0x0000_0000_C000_0004;

/// Maximum concurrently configured `CLAT46` / `NAT64` network interfaces (`32`).
pub const CLAT46_MAX_IFACES: usize = 32;

/// Translation direction selector (`1`): IPv4 -> IPv6 (`CLAT46` Customer-Side XLAT).
pub const XLAT_DIR_V4_TO_V6: u8 = 1;

/// Translation direction selector (`2`): IPv6 -> IPv4 (`NAT64` / `CLAT46` Return XLAT).
pub const XLAT_DIR_V6_TO_V4: u8 = 2;

/// IANA / Darwin IPv4 ICMP protocol number (`IPPROTO_ICMP = 1`).
pub const IPPROTO_ICMP_V4: u8 = 1;

/// IANA / Darwin TCP protocol number (`IPPROTO_TCP = 6`).
pub const IPPROTO_TCP_DARWIN: u8 = 6;

/// IANA / Darwin UDP protocol number (`IPPROTO_UDP = 17`).
pub const IPPROTO_UDP_DARWIN: u8 = 17;

/// IANA / Darwin ICMPv6 protocol number (`IPPROTO_ICMPV6 = 58`).
pub const IPPROTO_ICMPV6_DARWIN: u8 = 58;

/// RFC 792 / RFC 6145 ICMPv4 Echo Reply type (`0`).
pub const ICMPV4_ECHO_REPLY: u8 = 0;

/// RFC 792 / RFC 6145 ICMPv4 Destination Unreachable type (`3`).
pub const ICMPV4_DEST_UNREACH: u8 = 3;

/// RFC 792 / RFC 6145 ICMPv4 Echo Request type (`8`).
pub const ICMPV4_ECHO_REQUEST: u8 = 8;

/// RFC 792 / RFC 6145 ICMPv4 Time Exceeded type (`11`).
pub const ICMPV4_TIME_EXCEEDED: u8 = 11;

/// RFC 4443 / RFC 6145 ICMPv6 Destination Unreachable type (`1`).
pub const ICMPV6_DEST_UNREACH: u8 = 1;

/// RFC 4443 / RFC 6145 ICMPv6 Time Exceeded type (`3`).
pub const ICMPV6_TIME_EXCEEDED: u8 = 3;

/// RFC 4443 / RFC 6145 ICMPv6 Echo Request type (`128`).
pub const ICMPV6_ECHO_REQUEST: u8 = 128;

/// RFC 4443 / RFC 6145 ICMPv6 Echo Reply type (`129`).
pub const ICMPV6_ECHO_REPLY: u8 = 129;

/// 2-bit IP `TOS` / IPv6 `Traffic Class` ECN field mask (`0b11`).
pub const CLAT46_ECN_MASK: u8 = 0x03;

/// ECN `Not-ECT` codepoint (`0b00`).
pub const CLAT46_ECN_NOT_ECT: u8 = 0x00;

/// RFC 9331 `L4S` scalable congestion control `ECT(1)` codepoint (`0b01`).
pub const CLAT46_ECN_ECT1: u8 = 0x01;

/// RFC 3168 Classic `ECT(0)` codepoint (`0b10`).
pub const CLAT46_ECN_ECT0: u8 = 0x02;

/// RFC 3168 / RFC 9331 Congestion Experienced `CE` codepoint (`0b11`).
pub const CLAT46_ECN_CE: u8 = 0x03;

/// Minimum valid L4/ICMP payload length (`1` byte) for `CLAT46_IOC_XLAT_PACKET`.
pub const CLAT46_MIN_PAYLOAD_LEN: u32 = 1;

/// Maximum valid IPv4/IPv6 unfragmented payload length (`65535` bytes) for `CLAT46_IOC_XLAT_PACKET`.
pub const CLAT46_MAX_PAYLOAD_LEN: u32 = 65_535;

/// `Clat46PrefixConfigWire::op` (`1`): configure or update an interface's `CLAT46` / `NAT64` prefix.
pub const CLAT46_OP_SET_PREFIX: u32 = 1;

/// `Clat46PrefixConfigWire::op` (`2`): query an interface's active `CLAT46` / `NAT64` prefix.
pub const CLAT46_OP_GET_PREFIX: u32 = 2;

/// `Clat46PrefixConfigWire::op` (`3`): remove an interface's `CLAT46` / `NAT64` prefix binding.
pub const CLAT46_OP_CLEAR_PREFIX: u32 = 3;

/// Serialized wire length (`40` bytes) of `Clat46PrefixConfigWire`.
pub const CLAT46_PREFIX_CONFIG_WIRE_LEN: usize = 40;

/// Serialized wire length (`48` bytes) of `Clat46XlatProbeWire`.
pub const CLAT46_XLAT_PROBE_WIRE_LEN: usize = 48;

/// `/dev/clat46` `_IOWR('C', 1, Clat46PrefixConfigWire)` (`0xC028_4301`, `40` bytes):
/// set, get, or clear per-interface RFC 6052 / RFC 8781 `PREF64` / `CLAT46` prefix configuration.
pub const CLAT46_IOC_CONFIG_PREFIX: u64 = 0xC028_4301;

/// `/dev/clat46` `_IOWR('C', 2, Clat46XlatProbeWire)` (`0xC030_4302`, `48` bytes):
/// perform stateless RFC 6145 / RFC 6877 IPv4<->IPv6 packet, ICMP, and `L4S` `ECT(1)` translation.
pub const CLAT46_IOC_XLAT_PACKET: u64 = 0xC030_4302;

/// Returns `true` iff `prefix_len` is a valid RFC 6052 Section 2.2 `NAT64` prefix length
/// (`32`, `40`, `48`, `56`, `64`, or `96`).
#[inline]
pub const fn is_valid_nat64_prefix_len(prefix_len: u32) -> bool {
    matches!(prefix_len, 32 | 40 | 48 | 56 | 64 | 96)
}

/// Returns the upper-64-bit prefix mask corresponding to a valid RFC 6052 `prefix_len`
/// (`0` if `prefix_len` is invalid).
#[inline]
pub const fn nat64_prefix_hi64_mask(prefix_len: u32) -> u64 {
    match prefix_len {
        32 => 0xFFFF_FFFF_0000_0000,
        40 => 0xFFFF_FFFF_FF00_0000,
        48 => 0xFFFF_FFFF_FFFF_0000,
        56 => 0xFFFF_FFFF_FFFF_FF00,
        64 | 96 => u64::MAX,
        _ => 0,
    }
}

/// Returns `true` iff `v4` (host-order `u32`, e.g. `0xC000_0004` = `192.0.0.4`) is a valid
/// non-zero, non-loopback (`127.0.0.0/8`), non-multicast (`224.0.0.0/4`), non-reserved/broadcast
/// (`240.0.0.0/4`) unicast IPv4 address.
#[inline]
pub const fn is_valid_unicast_ipv4(v4: u32) -> bool {
    v4 != 0 && (v4 >> 24) != 127 && (v4 >> 28) != 0xE && (v4 >> 28) != 0xF
}

/// RFC 6145 Section 4.2 stateless `ICMPv4 -> ICMPv6` message type translation.
#[inline]
pub const fn translate_icmpv4_to_icmpv6(icmp4_type: u8) -> Option<u8> {
    match icmp4_type {
        ICMPV4_ECHO_REQUEST => Some(ICMPV6_ECHO_REQUEST),
        ICMPV4_ECHO_REPLY => Some(ICMPV6_ECHO_REPLY),
        ICMPV4_DEST_UNREACH => Some(ICMPV6_DEST_UNREACH),
        ICMPV4_TIME_EXCEEDED => Some(ICMPV6_TIME_EXCEEDED),
        _ => None,
    }
}

/// RFC 6145 Section 5.2 stateless `ICMPv6 -> ICMPv4` message type translation.
#[inline]
pub const fn translate_icmpv6_to_icmpv4(icmp6_type: u8) -> Option<u8> {
    match icmp6_type {
        ICMPV6_ECHO_REQUEST => Some(ICMPV4_ECHO_REQUEST),
        ICMPV6_ECHO_REPLY => Some(ICMPV4_ECHO_REPLY),
        ICMPV6_DEST_UNREACH => Some(ICMPV4_DEST_UNREACH),
        ICMPV6_TIME_EXCEEDED => Some(ICMPV4_TIME_EXCEEDED),
        _ => None,
    }
}

/// Returns `true` iff the 2-bit ECN field of `tos_tclass` carries an `L4S` packet marker
/// (`ECT(1) = 0b01` or `CE = 0b11`).
#[inline]
pub const fn is_l4s_ecn_codepoint(tos_tclass: u8) -> bool {
    let ecn = tos_tclass & CLAT46_ECN_MASK;
    ecn == CLAT46_ECN_ECT1 || ecn == CLAT46_ECN_CE
}
