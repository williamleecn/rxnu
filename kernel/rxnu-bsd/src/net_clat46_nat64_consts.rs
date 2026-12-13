#![forbid(unsafe_code)]

//! Stage M167 (`v32.2.0`, Phase XXXIV) — Darwin `CLAT46` / `NAT64` Stateless Dual-Stack
//! IPv4/IPv6 Packet & ICMP Translator (`RFC 6052 / 6145 / 6877 / 8781`, `64:ff9b::/96`
//! Well-Known Prefix, `192.0.0.4` RFC 7335 CLAT IPv4 Service Continuity Address, `L4S`
//! `ECT(1)` / `CE` ECN Preservation, `/dev/clat46` Character Device `ioctl` Wire Codecs,
//! and `sysctl kern.net_clat46_nat64_summary` `[1, 248]`).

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

/// 40-byte `/dev/clat46` `CLAT46_IOC_CONFIG_PREFIX` (`0xC028_4301`) wire payload:
/// - `[0..4]`   `op: u32`                (`1 = SET_PREFIX`, `2 = GET_PREFIX`, `3 = CLEAR_PREFIX`)
/// - `[4..8]`   `if_index: u32`          (Darwin interface index `>= 1`)
/// - `[8..12]`  `prefix_len: u32`        (RFC 6052 prefix length in `{32, 40, 48, 56, 64, 96}`)
/// - `[12..16]` `clat_v4_addr: u32`      (local CLAT IPv4 unicast address, e.g. `0xC000_0004`)
/// - `[16..24]` `nat64_prefix_hi64: u64` (NAT64 `PREF64` upper 64 bits, e.g. `0x0064_FF9B_0000_0000`)
/// - `[24..32]` `clat_v6_hi64: u64`      (local synthesized CLAT IPv6 upper 64 bits)
/// - `[32..40]` `clat_v6_lo64: u64`      (local synthesized CLAT IPv6 lower 64 bits)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Clat46PrefixConfigWire {
    pub op: u32,
    pub if_index: u32,
    pub prefix_len: u32,
    pub clat_v4_addr: u32,
    pub nat64_prefix_hi64: u64,
    pub clat_v6_hi64: u64,
    pub clat_v6_lo64: u64,
}

const _: () =
    assert!(core::mem::size_of::<Clat46PrefixConfigWire>() == CLAT46_PREFIX_CONFIG_WIRE_LEN);

impl Clat46PrefixConfigWire {
    /// Serialized wire size of `Clat46PrefixConfigWire` (`40` bytes).
    pub const SIZE: usize = CLAT46_PREFIX_CONFIG_WIRE_LEN;

    /// Returns a zero-initialized `Clat46PrefixConfigWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            if_index: 0,
            prefix_len: 0,
            clat_v4_addr: 0,
            nat64_prefix_hi64: 0,
            clat_v6_hi64: 0,
            clat_v6_lo64: 0,
        }
    }

    /// Constructs a `Clat46PrefixConfigWire` with explicit fields.
    #[inline]
    pub const fn new(
        op: u32,
        if_index: u32,
        prefix_len: u32,
        clat_v4_addr: u32,
        nat64_prefix_hi64: u64,
        clat_v6_hi64: u64,
        clat_v6_lo64: u64,
    ) -> Self {
        Self {
            op,
            if_index,
            prefix_len,
            clat_v4_addr,
            nat64_prefix_hi64,
            clat_v6_hi64,
            clat_v6_lo64,
        }
    }

    /// Constructs a `CLAT46_OP_SET_PREFIX` request for `if_index`.
    #[inline]
    pub const fn new_set(
        if_index: u32,
        prefix_len: u32,
        clat_v4_addr: u32,
        nat64_prefix_hi64: u64,
        clat_v6_hi64: u64,
        clat_v6_lo64: u64,
    ) -> Self {
        Self::new(
            CLAT46_OP_SET_PREFIX,
            if_index,
            prefix_len,
            clat_v4_addr,
            nat64_prefix_hi64,
            clat_v6_hi64,
            clat_v6_lo64,
        )
    }

    /// Constructs a `CLAT46_OP_GET_PREFIX` query for `if_index`.
    #[inline]
    pub const fn new_get(if_index: u32) -> Self {
        Self::new(CLAT46_OP_GET_PREFIX, if_index, 0, 0, 0, 0, 0)
    }

    /// Constructs a `CLAT46_OP_CLEAR_PREFIX` command for `if_index`.
    #[inline]
    pub const fn new_clear(if_index: u32) -> Self {
        Self::new(CLAT46_OP_CLEAR_PREFIX, if_index, 0, 0, 0, 0, 0)
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; CLAT46_PREFIX_CONFIG_WIRE_LEN] {
        let mut out = [0u8; CLAT46_PREFIX_CONFIG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.if_index.to_le_bytes());
        out[8..12].copy_from_slice(&self.prefix_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.clat_v4_addr.to_le_bytes());
        out[16..24].copy_from_slice(&self.nat64_prefix_hi64.to_le_bytes());
        out[24..32].copy_from_slice(&self.clat_v6_hi64.to_le_bytes());
        out[32..40].copy_from_slice(&self.clat_v6_lo64.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `Clat46PrefixConfigWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CLAT46_PREFIX_CONFIG_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            if_index: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            prefix_len: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            clat_v4_addr: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            nat64_prefix_hi64: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            clat_v6_hi64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            clat_v6_lo64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 48-byte `/dev/clat46` `CLAT46_IOC_XLAT_PACKET` (`0xC030_4302`) wire payload:
/// - `[0..4]`   `if_index: u32`
/// - `[4]`      `direction: u8`           (`XLAT_DIR_V4_TO_V6 = 1` or `XLAT_DIR_V6_TO_V4 = 2`)
/// - `[5]`      `in_proto: u8`            (`IPPROTO_ICMP_V4`, `TCP`, `UDP`, or `IPPROTO_ICMPV6_DARWIN`)
/// - `[6]`      `in_tos_tclass: u8`       (IPv4 `TOS` / IPv6 `Traffic Class`: 6-bit DSCP + 2-bit ECN)
/// - `[7]`      `in_icmp_type: u8`        (input ICMPv4 or ICMPv6 type when `in_proto` is ICMP)
/// - `[8..12]`  `in_v4_dst_or_src: u32`   (remote IPv4 address for `V4_TO_V6`)
/// - `[12..16]` `payload_len: u32`        (transport/ICMP payload length `1..=65535`)
/// - `[16..24]` `in_v6_remote_hi64: u64`  (remote NAT64 IPv6 upper 64 bits for `V6_TO_V4`)
/// - `[24..32]` `in_v6_remote_lo64: u64`  (remote NAT64 IPv6 lower 64 bits for `V6_TO_V4`)
/// - `[32..40]` `out_xlat_v6_hi64: u64`   (translated IPv6 upper 64 bits)
/// - `[40..44]` `out_xlat_v4_or_lo32: u32`(translated remote IPv6 low32 or extracted IPv4 `u32`)
/// - `[44]`     `out_proto: u8`           (translated IP protocol number)
/// - `[45]`     `out_tos_tclass: u8`      (preserved DSCP + ECN byte)
/// - `[46]`     `out_icmp_type: u8`       (translated RFC 6145 ICMP type, or `0` for TCP/UDP)
/// - `[47]`     `out_l4s_preserved: u8`   (`1` if `ECT(1)` or `CE` was preserved, else `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Clat46XlatProbeWire {
    pub if_index: u32,
    pub direction: u8,
    pub in_proto: u8,
    pub in_tos_tclass: u8,
    pub in_icmp_type: u8,
    pub in_v4_dst_or_src: u32,
    pub payload_len: u32,
    pub in_v6_remote_hi64: u64,
    pub in_v6_remote_lo64: u64,
    pub out_xlat_v6_hi64: u64,
    pub out_xlat_v4_or_lo32: u32,
    pub out_proto: u8,
    pub out_tos_tclass: u8,
    pub out_icmp_type: u8,
    pub out_l4s_preserved: u8,
}

const _: () = assert!(core::mem::size_of::<Clat46XlatProbeWire>() == CLAT46_XLAT_PROBE_WIRE_LEN);

impl Clat46XlatProbeWire {
    /// Serialized wire size of `Clat46XlatProbeWire` (`48` bytes).
    pub const SIZE: usize = CLAT46_XLAT_PROBE_WIRE_LEN;

    /// Returns a zero-initialized `Clat46XlatProbeWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            if_index: 0,
            direction: 0,
            in_proto: 0,
            in_tos_tclass: 0,
            in_icmp_type: 0,
            in_v4_dst_or_src: 0,
            payload_len: 0,
            in_v6_remote_hi64: 0,
            in_v6_remote_lo64: 0,
            out_xlat_v6_hi64: 0,
            out_xlat_v4_or_lo32: 0,
            out_proto: 0,
            out_tos_tclass: 0,
            out_icmp_type: 0,
            out_l4s_preserved: 0,
        }
    }

    /// Constructs an `XLAT_DIR_V4_TO_V6` (`1`) packet translation probe descriptor.
    #[inline]
    pub const fn new_v4_to_v6(
        if_index: u32,
        in_proto: u8,
        in_tos_tclass: u8,
        in_icmp_type: u8,
        in_v4_dst_or_src: u32,
        payload_len: u32,
    ) -> Self {
        Self {
            if_index,
            direction: XLAT_DIR_V4_TO_V6,
            in_proto,
            in_tos_tclass,
            in_icmp_type,
            in_v4_dst_or_src,
            payload_len,
            ..Self::zeroed()
        }
    }

    /// Constructs an `XLAT_DIR_V6_TO_V4` (`2`) packet translation probe descriptor.
    #[inline]
    pub const fn new_v6_to_v4(
        if_index: u32,
        in_proto: u8,
        in_tos_tclass: u8,
        in_icmp_type: u8,
        in_v6_remote_hi64: u64,
        in_v6_remote_lo64: u64,
        payload_len: u32,
    ) -> Self {
        Self {
            if_index,
            direction: XLAT_DIR_V6_TO_V4,
            in_proto,
            in_tos_tclass,
            in_icmp_type,
            payload_len,
            in_v6_remote_hi64,
            in_v6_remote_lo64,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; CLAT46_XLAT_PROBE_WIRE_LEN] {
        let mut out = [0u8; CLAT46_XLAT_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.if_index.to_le_bytes());
        out[4] = self.direction;
        out[5] = self.in_proto;
        out[6] = self.in_tos_tclass;
        out[7] = self.in_icmp_type;
        out[8..12].copy_from_slice(&self.in_v4_dst_or_src.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.in_v6_remote_hi64.to_le_bytes());
        out[24..32].copy_from_slice(&self.in_v6_remote_lo64.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_xlat_v6_hi64.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_xlat_v4_or_lo32.to_le_bytes());
        out[44] = self.out_proto;
        out[45] = self.out_tos_tclass;
        out[46] = self.out_icmp_type;
        out[47] = self.out_l4s_preserved;
        out
    }

    /// Decodes a 48-byte little-endian `Clat46XlatProbeWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CLAT46_XLAT_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            if_index: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            direction: raw[4],
            in_proto: raw[5],
            in_tos_tclass: raw[6],
            in_icmp_type: raw[7],
            in_v4_dst_or_src: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            payload_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            in_v6_remote_hi64: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            in_v6_remote_lo64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_xlat_v6_hi64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_xlat_v4_or_lo32: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_proto: raw[44],
            out_tos_tclass: raw[45],
            out_icmp_type: raw[46],
            out_l4s_preserved: raw[47],
        })
    }
}
