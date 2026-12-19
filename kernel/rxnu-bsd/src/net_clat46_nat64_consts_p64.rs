#![forbid(unsafe_code)]

//! `/dev/clat46` `40B` `Clat46PrefixConfigWire` & `48B` `Clat46XlatProbeWire` codecs.

use super::*;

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
