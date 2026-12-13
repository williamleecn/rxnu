#![forbid(unsafe_code)]

//! Stage M162 (`v31.2.0`, Phase XXXIII) — Darwin `L4S` Dual-Queue Coupled AQM (RFC 9330 /
//! RFC 9331 `DualQ Coupled AQM` `ECT(1)` `1 ms` Shallow Sojourn Threshold & `AccECN` CEP
//! Counter), `PF_SYSTEM` `SYSPROTO_EVENT` (`KEV_NETWORK_CLASS` Kernel Network Event Bus
//! `/dev/l4skev`) `ioctl` Wire Codecs, & `sysctl kern.l4s_kev_net_summary` (`[1, 243]`).

/// Canonical Darwin `L4S` DualQ Coupled AQM & `KEV_NETWORK_CLASS` event bus device (`/dev/l4skev`).
pub const DEV_L4SKEV_PATH: &str = "/dev/l4skev";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.l4s_kev_net_summary` (`[1, 243]`).
pub const KERN_L4S_KEV_NET_SUMMARY_OID: i32 = 243;

/// IPv4 / IPv6 `ECN` codepoint `0b00`: `Not-ECT` (non-ECN-capable transport, Classic C-queue).
pub const L4S_ECN_NOT_ECT: u8 = 0b00;

/// IPv4 / IPv6 `ECN` codepoint `0b01`: `ECT(1)` (RFC 9331 L4S scalable congestion control identifier).
pub const L4S_ECN_ECT1: u8 = 0b01;

/// IPv4 / IPv6 `ECN` codepoint `0b10`: `ECT(0)` (RFC 3168 Classic ECN-capable transport, C-queue).
pub const L4S_ECN_ECT0: u8 = 0b10;

/// IPv4 / IPv6 `ECN` codepoint `0b11`: `CE` (Congestion Experienced).
pub const L4S_ECN_CE: u8 = 0b11;

/// 2-bit IP header `ECN` field mask (`0b11`).
pub const L4S_ECN_MASK: u8 = 0b11;

/// RFC 9330 / RFC 9331 `L4S` L-queue shallow sojourn marking threshold (`1 ms` = `1_000_000 ns`).
pub const L4S_SHALLOW_THRESHOLD_NS: u64 = 1_000_000;

/// Alias for RFC 9330 `L4S` L-queue target sojourn threshold (`1 ms` = `1_000_000 ns`).
pub const L4S_TARGET_SOJOURN_NS: u64 = L4S_SHALLOW_THRESHOLD_NS;

/// RFC 9330 Classic C-queue sojourn marking/dropping target threshold (`15 ms` = `15_000_000 ns`).
pub const CLASSIC_TARGET_THRESHOLD_NS: u64 = 15_000_000;

/// Alias for RFC 9330 Classic C-queue target sojourn threshold (`15 ms` = `15_000_000 ns`).
pub const CLASSIC_TARGET_SOJOURN_NS: u64 = CLASSIC_TARGET_THRESHOLD_NS;

/// RFC 9330 `DualQ Coupled AQM` Classic Queue (`C-queue`) selector (`1`).
pub const DUALQ_QUEUE_CLASSIC: u8 = 1;

/// RFC 9330 `DualQ Coupled AQM` Low-Latency Low-Loss Scalable (`L4S` `L-queue`) selector (`2`).
pub const DUALQ_QUEUE_L4S: u8 = 2;

/// Darwin `AF_SYSTEM` / `PF_SYSTEM` (`32`, `xnu/bsd/sys/socket.h`) kernel control/event domain.
pub const PF_SYSTEM_DARWIN: u16 = 32;

/// Darwin `PF_SYSTEM` protocol `SYSPROTO_EVENT` (`1`, `xnu/bsd/sys/sys_domain.h`).
pub const SYSPROTO_EVENT_DARWIN: u32 = 1;

/// Darwin `PF_SYSTEM` `SYSPROTO_EVENT` `KEV_NETWORK_CLASS` (`1`, `xnu/bsd/sys/kern_event.h`).
pub const KEV_NETWORK_CLASS: u32 = 1;

/// Darwin `KEV_NETWORK_CLASS` IPv4/INET event subclass `KEV_INET_SUBCLASS` (`1`).
pub const KEV_INET_SUBCLASS: u32 = 1;

/// Darwin `KEV_NETWORK_CLASS` Data-Link (`DLIL`) event subclass `KEV_DL_SUBCLASS` (`2`).
pub const KEV_DL_SUBCLASS: u32 = 2;

/// Darwin `KEV_DL_SUBCLASS` link-up event code `KEV_DL_LINK_ON` (`13`).
pub const KEV_DL_LINK_ON: u32 = 13;

/// Darwin `KEV_INET_SUBCLASS` new IPv4 address event code `KEV_INET_NEW_ADDR` (`1`).
pub const KEV_INET_NEW_ADDR: u32 = 1;

/// Bounded FIFO event ring capacity (`64` events) for `PF_SYSTEM` `SYSPROTO_EVENT` `/dev/l4skev`.
pub const KEV_NETWORK_RING_CAPACITY: usize = 64;

/// `KevNetEventWire::op` (`1`): post a `KEV_NETWORK_CLASS` kernel event into `/dev/l4skev`.
pub const KEV_NET_OP_POST_EVENT: u32 = 1;

/// `KevNetEventWire::op` (`2`): dequeue the oldest `KEV_NETWORK_CLASS` event from `/dev/l4skev`.
pub const KEV_NET_OP_DEQUEUE_EVENT: u32 = 2;

/// Serialized wire size of `L4sDualQPacketWire` (`32` bytes).
pub const L4S_DUALQ_PACKET_WIRE_LEN: usize = 32;

/// Serialized wire size of `KevNetEventWire` (`24` bytes).
pub const KEV_NET_EVENT_WIRE_LEN: usize = 24;

/// `/dev/l4skev` `_IOWR('N', 1, L4sDualQPacketWire)` (`0xC020_4E01`): evaluate RFC 9330 DualQ AQM.
pub const L4S_IOC_EVAL_DUALQ: u64 = 0xC020_4E01;

/// `/dev/l4skev` `_IOWR('N', 2, KevNetEventWire)` (`0xC018_4E02`): post/dequeue `KEV_NETWORK_CLASS`.
pub const L4S_IOC_KEV_EVENT: u64 = 0xC018_4E02;

/// 32-byte `/dev/l4skev` `L4S_IOC_EVAL_DUALQ` (`0xC020_4E01`) wire payload:
/// - `[0..4]`   `flow_hash: u32`       (5-tuple flow hash key)
/// - `[4..8]`   `pkt_bytes: u32`       (packet byte length `> 0`)
/// - `[8..16]`  `sojourn_ns: u64`      (measured queue sojourn delay in nanoseconds)
/// - `[16]`     `ecn_in: u8`           (`L4S_ECN_NOT_ECT..=L4S_ECN_CE`)
/// - `[17]`     `out_queue_sel: u8`    (`DUALQ_QUEUE_CLASSIC = 1` or `DUALQ_QUEUE_L4S = 2`)
/// - `[18]`     `out_ecn: u8`          (resulting outgoing `ECN` codepoint `0b00..=0b11`)
/// - `[19]`     `out_dropped: u8`      (`1` if dropped by Classic AQM, `0` if forwarded)
/// - `[20..24]` `out_accecn_cep: u32`  (cumulative RFC 9768 `AccECN` `CEP` CE-packet counter)
/// - `[24..32]` `pad: [u8; 8]`         (reserved zero padding for 32-byte alignment)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct L4sDualQPacketWire {
    pub flow_hash: u32,
    pub pkt_bytes: u32,
    pub sojourn_ns: u64,
    pub ecn_in: u8,
    pub out_queue_sel: u8,
    pub out_ecn: u8,
    pub out_dropped: u8,
    pub out_accecn_cep: u32,
    pub pad: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<L4sDualQPacketWire>() == L4S_DUALQ_PACKET_WIRE_LEN);

impl L4sDualQPacketWire {
    /// Serialized wire length of `L4sDualQPacketWire` (`32` bytes).
    pub const SIZE: usize = L4S_DUALQ_PACKET_WIRE_LEN;

    /// Constructs an `L4sDualQPacketWire` `/dev/l4skev` DualQ AQM evaluation descriptor.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        flow_hash: u32,
        pkt_bytes: u32,
        sojourn_ns: u64,
        ecn_in: u8,
        out_queue_sel: u8,
        out_ecn: u8,
        out_dropped: u8,
        out_accecn_cep: u32,
        pad: [u8; 8],
    ) -> Self {
        Self {
            flow_hash,
            pkt_bytes,
            sojourn_ns,
            ecn_in,
            out_queue_sel,
            out_ecn,
            out_dropped,
            out_accecn_cep,
            pad,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; L4S_DUALQ_PACKET_WIRE_LEN] {
        let mut out = [0u8; L4S_DUALQ_PACKET_WIRE_LEN];
        out[0..4].copy_from_slice(&self.flow_hash.to_le_bytes());
        out[4..8].copy_from_slice(&self.pkt_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.sojourn_ns.to_le_bytes());
        out[16] = self.ecn_in;
        out[17] = self.out_queue_sel;
        out[18] = self.out_ecn;
        out[19] = self.out_dropped;
        out[20..24].copy_from_slice(&self.out_accecn_cep.to_le_bytes());
        out[24..32].copy_from_slice(&self.pad);
        out
    }

    /// Decodes a 32-byte little-endian `L4sDualQPacketWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < L4S_DUALQ_PACKET_WIRE_LEN {
            return None;
        }
        let mut pad = [0u8; 8];
        pad.copy_from_slice(&raw[24..32]);
        Some(Self {
            flow_hash: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pkt_bytes: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            sojourn_ns: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            ecn_in: raw[16],
            out_queue_sel: raw[17],
            out_ecn: raw[18],
            out_dropped: raw[19],
            out_accecn_cep: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            pad,
        })
    }
}

/// 24-byte `/dev/l4skev` `L4S_IOC_KEV_EVENT` (`0xC018_4E02`) wire payload:
/// - `[0..4]`   `op: u32`           (`1 = post_event`, `2 = dequeue_event`)
/// - `[4..8]`   `kev_class: u32`    (`KEV_NETWORK_CLASS = 1`)
/// - `[8..12]`  `kev_subclass: u32` (`KEV_INET_SUBCLASS = 1`, `KEV_DL_SUBCLASS = 2`, etc.)
/// - `[12..16]` `event_code: u32`   (`KEV_DL_LINK_ON = 13`, `KEV_INET_NEW_ADDR = 1`, etc.)
/// - `[16..20]` `if_unit: u32`      (Darwin network interface unit number, e.g., `en0 -> 0`)
/// - `[20..24]` `out_queued: u32`   (current queued `KEV_NETWORK_CLASS` ring depth after op)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KevNetEventWire {
    pub op: u32,
    pub kev_class: u32,
    pub kev_subclass: u32,
    pub event_code: u32,
    pub if_unit: u32,
    pub out_queued: u32,
}

const _: () = assert!(core::mem::size_of::<KevNetEventWire>() == KEV_NET_EVENT_WIRE_LEN);

impl KevNetEventWire {
    /// Serialized wire length of `KevNetEventWire` (`24` bytes).
    pub const SIZE: usize = KEV_NET_EVENT_WIRE_LEN;

    /// Constructs a `KevNetEventWire` `PF_SYSTEM` `SYSPROTO_EVENT` command descriptor.
    #[inline]
    pub const fn new(
        op: u32,
        kev_class: u32,
        kev_subclass: u32,
        event_code: u32,
        if_unit: u32,
        out_queued: u32,
    ) -> Self {
        Self {
            op,
            kev_class,
            kev_subclass,
            event_code,
            if_unit,
            out_queued,
        }
    }

    /// Encodes `self` into a 24-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; KEV_NET_EVENT_WIRE_LEN] {
        let mut out = [0u8; KEV_NET_EVENT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.kev_class.to_le_bytes());
        out[8..12].copy_from_slice(&self.kev_subclass.to_le_bytes());
        out[12..16].copy_from_slice(&self.event_code.to_le_bytes());
        out[16..20].copy_from_slice(&self.if_unit.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_queued.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `KevNetEventWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KEV_NET_EVENT_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            kev_class: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            kev_subclass: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            event_code: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            if_unit: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_queued: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
