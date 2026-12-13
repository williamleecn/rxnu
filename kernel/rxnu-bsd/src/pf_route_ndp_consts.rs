#![forbid(unsafe_code)]

//! Stage M147 (`v28.2.0`, Phase XXX) — Darwin `PF_ROUTE` (`AF_ROUTE = 17`, `RTM_VERSION = 5`,
//! `xnu/bsd/net/route.h`), `RTF_IFSCOPE` (`0x0100_0000`) Interface-Scoped Longest-Prefix-Match
//! (LPM) Forwarding Information Base (FIB), Dual-Stack ARP / IPv6 `NDP` (RFC 4861 Neighbor
//! Unreachability Detection `NUD` & Duplicate Address Detection `DAD`), `/dev/pfroute` Character
//! Device `ioctl` Wire Codecs, & `sysctl kern.pf_route_ndp_summary` (`[1, 228]`).

/// Canonical Darwin routing & IPv6 NDP control character device path (`/dev/pfroute`).
pub const DEV_PFROUTE_PATH: &str = "/dev/pfroute";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.pf_route_ndp_summary` (`[1, 228]`).
pub const KERN_PF_ROUTE_NDP_SUMMARY_OID: i32 = 228;

/// Darwin `AF_ROUTE` kernel routing table socket address family (`AF_ROUTE = 17`, `xnu/bsd/sys/socket.h`).
pub const AF_ROUTE_DARWIN: i32 = 17;

/// Darwin `PF_ROUTE` protocol family alias (`PF_ROUTE = AF_ROUTE = 17`).
pub const PF_ROUTE_DARWIN: i32 = AF_ROUTE_DARWIN;

/// Darwin `PF_ROUTE` routing message protocol version (`RTM_VERSION = 5`, `xnu/bsd/net/route.h`).
pub const RTM_VERSION_DARWIN: u8 = 5;

/// `PF_ROUTE` `RTM_ADD` (`0x1`): add a scoped or unscoped route entry to the kernel FIB.
pub const RTM_ADD: u8 = 0x1;

/// `PF_ROUTE` `RTM_DELETE` (`0x2`): remove an existing route entry from the kernel FIB.
pub const RTM_DELETE: u8 = 0x2;

/// `PF_ROUTE` `RTM_GET` (`0x4`): resolve a destination via Longest-Prefix-Match (LPM) FIB lookup.
pub const RTM_GET: u8 = 0x4;

/// Darwin route flag `RTF_UP` (`0x1`): route is usable and active.
pub const RTF_UP: u32 = 0x1;

/// Darwin route flag `RTF_GATEWAY` (`0x2`): destination is reached via an indirect next-hop gateway.
pub const RTF_GATEWAY: u32 = 0x2;

/// Darwin route flag `RTF_IFSCOPE` (`0x0100_0000`): route is bound to a specific interface scope.
pub const RTF_IFSCOPE: u32 = 0x0100_0000;

/// RFC 4861 IPv6 NDP Neighbor Unreachability Detection state `INCOMPLETE` (`1`).
pub const NDP_NUD_INCOMPLETE: u8 = 1;

/// RFC 4861 IPv6 NDP Neighbor Unreachability Detection state `REACHABLE` (`2`).
pub const NDP_NUD_REACHABLE: u8 = 2;

/// RFC 4861 IPv6 NDP Neighbor Unreachability Detection state `STALE` (`3`).
pub const NDP_NUD_STALE: u8 = 3;

/// RFC 4861 IPv6 NDP Neighbor Unreachability Detection state `PROBE` (`4`).
pub const NDP_NUD_PROBE: u8 = 4;

/// `PfRouteNdpWire::op` (`1`): insert or update an IPv6 NDP Neighbor Advertisement cache entry.
pub const NDP_WIRE_OP_UPSERT_NA: u8 = 1;

/// `PfRouteNdpWire::op` (`2`): check RFC 4861 Duplicate Address Detection (`DAD`) conflict.
pub const NDP_WIRE_OP_DAD_CHECK: u8 = 2;

/// `PfRouteNdpWire::op` (`3`): delete an IPv6 NDP neighbor cache entry on `(if_index, ipv6_addr)`.
pub const NDP_WIRE_OP_DELETE: u8 = 3;

/// Serialized wire length of `PfRouteCmdWire` (`24` bytes).
pub const PFROUTE_CMD_WIRE_LEN: usize = 24;

/// Serialized wire length of `PfRouteNdpWire` (`32` bytes).
pub const PFROUTE_NDP_WIRE_LEN: usize = 32;

/// `/dev/pfroute` `_IOWR('R', 1, PfRouteCmdWire)` (`0xC018_5201`): `RTM_ADD` / `RTM_DELETE` / `RTM_GET`.
pub const PFROUTE_IOC_RTM_CMD: u64 = 0xC018_5201;

/// `/dev/pfroute` `_IOWR('R', 2, PfRouteNdpWire)` (`0xC020_5202`): IPv6 NDP NUD cache & DAD check.
pub const PFROUTE_IOC_NDP_NEIGHBOR: u64 = 0xC020_5202;

/// 24-byte `/dev/pfroute` `PFROUTE_IOC_RTM_CMD` (`0xC018_5201`) wire payload:
/// - `[0]`      `rtm_type: u8`        (`RTM_ADD = 0x1`, `RTM_DELETE = 0x2`, `RTM_GET = 0x4`)
/// - `[1]`      `prefix_len: u8`      (IPv4 CIDR prefix length `0..=32`)
/// - `[2..4]`   `pad: u16`            (reserved alignment padding)
/// - `[4..8]`   `rtf_flags: u32`      (`RTF_UP`, `RTF_GATEWAY`, `RTF_IFSCOPE`)
/// - `[8..12]`  `dst_ipv4: [u8; 4]`   (network-order IPv4 destination prefix or lookup target)
/// - `[12..16]` `gw_ipv4: [u8; 4]`    (network-order IPv4 next-hop gateway)
/// - `[16..20]` `ifscope_idx: u32`    (interface index `>= 1`, or `0` for unscoped `RTM_GET`)
/// - `[20..24]` `out_matched_if: u32` (resolved egress interface index written on `RTM_GET`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PfRouteCmdWire {
    pub rtm_type: u8,
    pub prefix_len: u8,
    pub pad: u16,
    pub rtf_flags: u32,
    pub dst_ipv4: [u8; 4],
    pub gw_ipv4: [u8; 4],
    pub ifscope_idx: u32,
    pub out_matched_if: u32,
}

const _: () = assert!(core::mem::size_of::<PfRouteCmdWire>() == PFROUTE_CMD_WIRE_LEN);

impl PfRouteCmdWire {
    /// Serialized wire size of `PfRouteCmdWire` (`24` bytes).
    pub const SIZE: usize = PFROUTE_CMD_WIRE_LEN;

    /// Constructs a `PfRouteCmdWire` `PF_ROUTE` command descriptor.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        rtm_type: u8,
        prefix_len: u8,
        pad: u16,
        rtf_flags: u32,
        dst_ipv4: [u8; 4],
        gw_ipv4: [u8; 4],
        ifscope_idx: u32,
        out_matched_if: u32,
    ) -> Self {
        Self {
            rtm_type,
            prefix_len,
            pad,
            rtf_flags,
            dst_ipv4,
            gw_ipv4,
            ifscope_idx,
            out_matched_if,
        }
    }

    /// Encodes `self` into a 24-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; PFROUTE_CMD_WIRE_LEN] {
        let mut out = [0u8; PFROUTE_CMD_WIRE_LEN];
        out[0] = self.rtm_type;
        out[1] = self.prefix_len;
        out[2..4].copy_from_slice(&self.pad.to_le_bytes());
        out[4..8].copy_from_slice(&self.rtf_flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.dst_ipv4);
        out[12..16].copy_from_slice(&self.gw_ipv4);
        out[16..20].copy_from_slice(&self.ifscope_idx.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_matched_if.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `PfRouteCmdWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PFROUTE_CMD_WIRE_LEN {
            return None;
        }
        Some(Self {
            rtm_type: raw[0],
            prefix_len: raw[1],
            pad: u16::from_le_bytes([raw[2], raw[3]]),
            rtf_flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            dst_ipv4: [raw[8], raw[9], raw[10], raw[11]],
            gw_ipv4: [raw[12], raw[13], raw[14], raw[15]],
            ifscope_idx: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_matched_if: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 32-byte `/dev/pfroute` `PFROUTE_IOC_NDP_NEIGHBOR` (`0xC020_5202`) wire payload:
/// - `[0]`      `op: u8`               (`1 = upsert_na`, `2 = dad_check`, `3 = delete`)
/// - `[1]`      `nud_state: u8`        (`NDP_NUD_INCOMPLETE = 1` .. `NDP_NUD_PROBE = 4`)
/// - `[2..8]`   `mac: [u8; 6]`         (IEEE 802.3 link-layer Ethernet MAC address)
/// - `[8..24]`  `ipv6_addr: [u8; 16]`  (128-bit network-order IPv6 neighbor / tentative address)
/// - `[24..28]` `if_index: u32`        (link scope interface index `>= 1`)
/// - `[28..32]` `out_dad_conflict: u32` (`1` if RFC 4861 DAD conflict detected on `op == 2`, else `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PfRouteNdpWire {
    pub op: u8,
    pub nud_state: u8,
    pub mac: [u8; 6],
    pub ipv6_addr: [u8; 16],
    pub if_index: u32,
    pub out_dad_conflict: u32,
}

const _: () = assert!(core::mem::size_of::<PfRouteNdpWire>() == PFROUTE_NDP_WIRE_LEN);

impl PfRouteNdpWire {
    /// Serialized wire size of `PfRouteNdpWire` (`32` bytes).
    pub const SIZE: usize = PFROUTE_NDP_WIRE_LEN;

    /// Constructs a `PfRouteNdpWire` IPv6 NDP neighbor / DAD request descriptor.
    #[inline]
    pub const fn new(
        op: u8,
        nud_state: u8,
        mac: [u8; 6],
        ipv6_addr: [u8; 16],
        if_index: u32,
        out_dad_conflict: u32,
    ) -> Self {
        Self {
            op,
            nud_state,
            mac,
            ipv6_addr,
            if_index,
            out_dad_conflict,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; PFROUTE_NDP_WIRE_LEN] {
        let mut out = [0u8; PFROUTE_NDP_WIRE_LEN];
        out[0] = self.op;
        out[1] = self.nud_state;
        out[2..8].copy_from_slice(&self.mac);
        out[8..24].copy_from_slice(&self.ipv6_addr);
        out[24..28].copy_from_slice(&self.if_index.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_dad_conflict.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `PfRouteNdpWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PFROUTE_NDP_WIRE_LEN {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&raw[2..8]);
        let mut ipv6_addr = [0u8; 16];
        ipv6_addr.copy_from_slice(&raw[8..24]);
        Some(Self {
            op: raw[0],
            nud_state: raw[1],
            mac,
            ipv6_addr,
            if_index: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_dad_conflict: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
