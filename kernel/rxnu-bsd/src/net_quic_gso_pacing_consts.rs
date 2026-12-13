#![forbid(unsafe_code)]

//! Stage M177 (`v34.2.0`, Phase XXXVI) — Darwin 24.2 `Network.framework` QUIC / UDP Generic
//! Segmentation & Receive Offload (`UDP_GSO` / `UDP_GRO` 64-Segment Batching) & `EDT`
//! Earliest-Departure-Time Pacing Engine (`/dev/quicpace` Character Device `ioctl` Wire Codecs
//! and `sysctl kern.net_quic_gso_pacing_summary` `[1, 258]`).

/// Canonical Darwin QUIC `UDP_GSO` / `UDP_GRO` & `EDT` pacing character device path (`/dev/quicpace`).
pub const DEV_QUICPACE_PATH: &str = "/dev/quicpace";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_quic_gso_pacing_summary` (`[1, 258]`).
pub const KERN_NET_QUIC_GSO_PACING_SUMMARY_OID: i32 = 258;

/// Compatibility alias for `KERN_NET_QUIC_GSO_PACING_SUMMARY_OID` (`258`).
pub const CTL_KERN_NET_QUIC_GSO_PACING_SUMMARY: i32 = KERN_NET_QUIC_GSO_PACING_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M177 (`"kern.net_quic_gso_pacing_summary"`).
pub const KERN_NET_QUIC_GSO_PACING_SUMMARY_NAME: &str = "kern.net_quic_gso_pacing_summary";

/// Compatibility alias for `KERN_NET_QUIC_GSO_PACING_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_QUIC_GSO_PACING_SUMMARY_NAME: &str = KERN_NET_QUIC_GSO_PACING_SUMMARY_NAME;

/// Maximum super-datagram payload size in bytes for `UDP_GSO` / `UDP_GRO` and `EDT` (`65535`).
pub const QUIC_GSO_MAX_SUPER_BYTES: u32 = 65535;

/// Maximum segments permitted in a single `UDP_GSO` / `UDP_GRO` super-datagram batch (`64`).
pub const QUIC_GSO_MAX_SEGMENTS: u32 = 64;

/// Minimum QUIC UDP segment size (`gso_segment_size`) in bytes (`512`).
pub const QUIC_GSO_MIN_MSS: u32 = 512;

/// Maximum QUIC UDP segment size (`gso_segment_size`) in bytes (`1472`, IPv4 1500 MTU - 20 IP - 8 UDP).
pub const QUIC_GSO_MAX_MSS: u32 = 1472;

/// `QuicUdpGsoBatchWire::op` (`1`): segment an outbound super-datagram into `<= 64` wire UDP packets (`UDP_GSO`).
pub const QUIC_OP_GSO_SEGMENT: u32 = 1;

/// `QuicUdpGsoBatchWire::op` (`2`): coalesce inbound wire segments into `1` userspace super-datagram (`UDP_GRO`).
pub const QUIC_OP_GRO_COALESCE: u32 = 2;

/// `EdtPacingScheduleWire::op` (`1`): configure or reconfigure a per-flow `EDT` pacing state entry.
pub const EDT_OP_CONFIGURE_FLOW: u32 = 1;

/// `EdtPacingScheduleWire::op` (`2`): compute and reserve an Earliest-Departure-Time (`EDT`) slot for a packet.
pub const EDT_OP_SCHEDULE_PKT: u32 = 2;

/// Minimum allowed `EDT` pacing rate in bits per second (`1_000_000` = `1 Mbps`).
pub const EDT_MIN_RATE_BPS: u64 = 1_000_000;

/// Maximum unprivileged (`euid != 0`) `EDT` pacing rate in bits per second (`10_000_000_000` = `10 Gbps`).
pub const EDT_UNPRIV_MAX_RATE_BPS: u64 = 10_000_000_000;

/// Default `EDT` departure horizon lookahead window in nanoseconds (`50_000_000` = `50 ms`) when `horizon_ns == 0`.
pub const EDT_DEFAULT_HORIZON_NS: u64 = 50_000_000;

/// Maximum concurrently active per-flow `EDT` pacing state entries (`64`).
pub const QUIC_MAX_FLOWS: usize = 64;

/// Serialized wire length (`40` bytes) of `QuicUdpGsoBatchWire`.
pub const QUIC_UDP_GSO_BATCH_WIRE_LEN: usize = 40;

/// Serialized wire length (`48` bytes) of `EdtPacingScheduleWire`.
pub const EDT_PACING_WIRE_LEN: usize = 48;

/// `/dev/quicpace` `_IOWR('Q', 1, QuicUdpGsoBatchWire)` (`0xC028_5101`, `40` bytes):
/// perform `UDP_GSO` 64-segment outbound segmentation or `UDP_GRO` inbound super-datagram coalescing.
pub const QPACE_IOC_GSO_GRO: u64 = 0xC028_5101;

/// `/dev/quicpace` `_IOWR('Q', 2, EdtPacingScheduleWire)` (`0xC030_5102`, `48` bytes):
/// configure per-flow `EDT` rate/horizon parameters or schedule a packet departure timestamp.
pub const QPACE_IOC_EDT_PACE: u64 = 0xC030_5102;

/// Returns `true` iff the low 2 ECN bits of `tos_tclass` encode L4S `ECT(1)` (`0x01`) or `CE` (`0x03`).
#[inline]
pub const fn is_l4s_ect1_or_ce(tos_tclass: u8) -> bool {
    let ecn = tos_tclass & 0x03;
    ecn == 0x01 || ecn == 0x03
}

/// 40-byte `/dev/quicpace` `QPACE_IOC_GSO_GRO` (`0xC028_5101`) wire payload:
/// - `[0..4]`   `op: u32`                     (`1 = QUIC_OP_GSO_SEGMENT`, `2 = QUIC_OP_GRO_COALESCE`)
/// - `[4..8]`   `flow_id: u32`                (non-zero QUIC flow identifier)
/// - `[8..12]`  `total_payload_bytes: u32`    (`1..=65535`)
/// - `[12..16]` `gso_segment_size: u32`       (`512..=1472`)
/// - `[16]`     `in_tos_tclass: u8`           (IPv4 TOS / IPv6 Traffic Class byte including ECN bits)
/// - `[17..20]` `reserved: [u8; 3]`           (zero/reserved padding)
/// - `[20..24]` `out_segment_count: u32`      (`1..=64` segmented/coalesced datagram count)
/// - `[24..28]` `out_tail_segment_bytes: u32` (byte length of final segment)
/// - `[28..32]` `out_wire_packets: u32`       (`seg_cnt` for `GSO_SEGMENT`, `1` for `GRO_COALESCE`)
/// - `[32]`     `out_tos_tclass: u8`          (preserved `in_tos_tclass`)
/// - `[33]`     `out_l4s_ect1: u8`            (`1` if ECN bits are `ECT(1)` `0x01` or `CE` `0x03`, else `0`)
/// - `[34..40]` `reserved2: [u8; 6]`          (zero/reserved padding)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicUdpGsoBatchWire {
    pub op: u32,
    pub flow_id: u32,
    pub total_payload_bytes: u32,
    pub gso_segment_size: u32,
    pub in_tos_tclass: u8,
    pub reserved: [u8; 3],
    pub out_segment_count: u32,
    pub out_tail_segment_bytes: u32,
    pub out_wire_packets: u32,
    pub out_tos_tclass: u8,
    pub out_l4s_ect1: u8,
    pub reserved2: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<QuicUdpGsoBatchWire>() == QUIC_UDP_GSO_BATCH_WIRE_LEN);

impl Default for QuicUdpGsoBatchWire {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl QuicUdpGsoBatchWire {
    /// Serialized wire size of `QuicUdpGsoBatchWire` (`40` bytes).
    pub const SIZE: usize = QUIC_UDP_GSO_BATCH_WIRE_LEN;

    /// Returns a zero-initialized `QuicUdpGsoBatchWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            flow_id: 0,
            total_payload_bytes: 0,
            gso_segment_size: 0,
            in_tos_tclass: 0,
            reserved: [0u8; 3],
            out_segment_count: 0,
            out_tail_segment_bytes: 0,
            out_wire_packets: 0,
            out_tos_tclass: 0,
            out_l4s_ect1: 0,
            reserved2: [0u8; 6],
        }
    }

    /// Constructs a `QUIC_OP_GSO_SEGMENT` (`1`) outbound segmentation request.
    #[inline]
    pub const fn new_gso_segment(
        flow_id: u32,
        total_payload_bytes: u32,
        gso_segment_size: u32,
        in_tos_tclass: u8,
    ) -> Self {
        Self {
            op: QUIC_OP_GSO_SEGMENT,
            flow_id,
            total_payload_bytes,
            gso_segment_size,
            in_tos_tclass,
            ..Self::zeroed()
        }
    }

    /// Constructs a `QUIC_OP_GRO_COALESCE` (`2`) inbound coalescing request.
    #[inline]
    pub const fn new_gro_coalesce(
        flow_id: u32,
        total_payload_bytes: u32,
        gso_segment_size: u32,
        in_tos_tclass: u8,
    ) -> Self {
        Self {
            op: QUIC_OP_GRO_COALESCE,
            flow_id,
            total_payload_bytes,
            gso_segment_size,
            in_tos_tclass,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; QUIC_UDP_GSO_BATCH_WIRE_LEN] {
        let mut out = [0u8; QUIC_UDP_GSO_BATCH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.flow_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.total_payload_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.gso_segment_size.to_le_bytes());
        out[16] = self.in_tos_tclass;
        out[17..20].copy_from_slice(&self.reserved);
        out[20..24].copy_from_slice(&self.out_segment_count.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_tail_segment_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_wire_packets.to_le_bytes());
        out[32] = self.out_tos_tclass;
        out[33] = self.out_l4s_ect1;
        out[34..40].copy_from_slice(&self.reserved2);
        out
    }

    /// Decodes a 40-byte little-endian `QuicUdpGsoBatchWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < QUIC_UDP_GSO_BATCH_WIRE_LEN {
            return None;
        }
        let mut reserved = [0u8; 3];
        reserved.copy_from_slice(&raw[17..20]);
        let mut reserved2 = [0u8; 6];
        reserved2.copy_from_slice(&raw[34..40]);
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flow_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            total_payload_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            gso_segment_size: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            in_tos_tclass: raw[16],
            reserved,
            out_segment_count: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_tail_segment_bytes: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_wire_packets: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_tos_tclass: raw[32],
            out_l4s_ect1: raw[33],
            reserved2,
        })
    }
}

/// 48-byte `/dev/quicpace` `QPACE_IOC_EDT_PACE` (`0xC030_5102`) wire payload:
/// - `[0..4]`   `op: u32`               (`1 = EDT_OP_CONFIGURE_FLOW`, `2 = EDT_OP_SCHEDULE_PKT`)
/// - `[4..8]`   `flow_id: u32`          (non-zero QUIC flow identifier)
/// - `[8..16]`  `rate_bps: u64`         (pacing rate in bits/sec; `>= 1_000_000`, `> 10_000_000_000` requires root)
/// - `[16..24]` `now_ns: u64`           (monotonic current timestamp in nanoseconds)
/// - `[24..32]` `horizon_ns: u64`       (max departure lookahead in ns; `0` -> `50_000_000` ns)
/// - `[32..36]` `pkt_bytes: u32`        (`1..=65535` packet size for `EDT_OP_SCHEDULE_PKT`)
/// - `[36..40]` `out_paced_pkts: u32`   (per-flow cumulative scheduled packets)
/// - `[40..48]` `out_departure_ns: u64` (computed Earliest-Departure-Time timestamp in nanoseconds)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EdtPacingScheduleWire {
    pub op: u32,
    pub flow_id: u32,
    pub rate_bps: u64,
    pub now_ns: u64,
    pub horizon_ns: u64,
    pub pkt_bytes: u32,
    pub out_paced_pkts: u32,
    pub out_departure_ns: u64,
}

const _: () = assert!(core::mem::size_of::<EdtPacingScheduleWire>() == EDT_PACING_WIRE_LEN);

impl EdtPacingScheduleWire {
    /// Serialized wire size of `EdtPacingScheduleWire` (`48` bytes).
    pub const SIZE: usize = EDT_PACING_WIRE_LEN;

    /// Returns a zero-initialized `EdtPacingScheduleWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            flow_id: 0,
            rate_bps: 0,
            now_ns: 0,
            horizon_ns: 0,
            pkt_bytes: 0,
            out_paced_pkts: 0,
            out_departure_ns: 0,
        }
    }

    /// Constructs an `EDT_OP_CONFIGURE_FLOW` (`1`) request.
    #[inline]
    pub const fn new_configure_flow(
        flow_id: u32,
        rate_bps: u64,
        now_ns: u64,
        horizon_ns: u64,
    ) -> Self {
        Self {
            op: EDT_OP_CONFIGURE_FLOW,
            flow_id,
            rate_bps,
            now_ns,
            horizon_ns,
            ..Self::zeroed()
        }
    }

    /// Constructs an `EDT_OP_SCHEDULE_PKT` (`2`) packet scheduling request.
    #[inline]
    pub const fn new_schedule_pkt(flow_id: u32, now_ns: u64, pkt_bytes: u32) -> Self {
        Self {
            op: EDT_OP_SCHEDULE_PKT,
            flow_id,
            now_ns,
            pkt_bytes,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; EDT_PACING_WIRE_LEN] {
        let mut out = [0u8; EDT_PACING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.flow_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.rate_bps.to_le_bytes());
        out[16..24].copy_from_slice(&self.now_ns.to_le_bytes());
        out[24..32].copy_from_slice(&self.horizon_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.pkt_bytes.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_paced_pkts.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_departure_ns.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `EdtPacingScheduleWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EDT_PACING_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flow_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            rate_bps: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            now_ns: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            horizon_ns: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            pkt_bytes: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_paced_pkts: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_departure_ns: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}
