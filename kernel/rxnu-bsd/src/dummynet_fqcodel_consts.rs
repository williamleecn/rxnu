#![forbid(unsafe_code)]

//! Stage M152 (`v29.2.0`, Phase XXXI) — Darwin `IFCQ` 10-Class `FQ-CoDel` (RFC 8290 Fair-Queue
//! Controlled Delay Active Queue Management & RFC 3168 `ECN` `CE` In-Place Congestion Marking),
//! `dummynet` (`/dev/dummynet` Token-Bucket Bandwidth/Delay Shaper Pipe) `ioctl` Wire Codecs,
//! & `sysctl kern.dummynet_fqcodel_summary` (`[1, 233]`).

/// Canonical Darwin `dummynet` & `IFCQ` `FQ-CoDel` control character device path (`/dev/dummynet`).
pub const DEV_DUMMYNET_PATH: &str = "/dev/dummynet";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.dummynet_fqcodel_summary` (`[1, 233]`).
pub const KERN_DUMMYNET_FQCODEL_SUMMARY_OID: i32 = 233;

/// Maximum Darwin `IFCQ` (`if_classq`) traffic service classes (`10`, `xnu/bsd/net/pktsched`).
pub const IFCQ_SC_MAX_CLASSES: usize = 10;

/// Darwin `IFCQ` service class `0`: Background System-Initiated (`SCIDX_BK_SYS`).
pub const IFCQ_SC_BK_SYS: u8 = 0;

/// Darwin `IFCQ` service class `1`: Background (`SCIDX_BK`).
pub const IFCQ_SC_BK: u8 = 1;

/// Darwin `IFCQ` service class `2`: Best Effort (`SCIDX_BE`).
pub const IFCQ_SC_BE: u8 = 2;

/// Darwin `IFCQ` service class `3`: Responsive Data (`SCIDX_RD`).
pub const IFCQ_SC_RD: u8 = 3;

/// Darwin `IFCQ` service class `4`: Operations, Administration, and Management (`SCIDX_OAM`).
pub const IFCQ_SC_OAM: u8 = 4;

/// Darwin `IFCQ` service class `5`: Multimedia Audio/Video Streaming (`SCIDX_AV`).
pub const IFCQ_SC_AV: u8 = 5;

/// Darwin `IFCQ` service class `6`: Responsive Multimedia Audio/Video (`SCIDX_RV`).
pub const IFCQ_SC_RV: u8 = 6;

/// Darwin `IFCQ` service class `7`: Interactive Video (`SCIDX_VI`).
pub const IFCQ_SC_VI: u8 = 7;

/// Darwin `IFCQ` service class `8`: Interactive Voice (`SCIDX_VO`).
pub const IFCQ_SC_VO: u8 = 8;

/// Darwin `IFCQ` service class `9`: Network Control (`SCIDX_CTL`).
pub const IFCQ_SC_CTL: u8 = 9;

/// Per-class `FQ-CoDel` sub-queue hash bucket count (`16` fair-queue flow buckets per service class).
pub const FQCODEL_FLOW_BUCKETS: usize = 16;

/// RFC 8290 `FQ-CoDel` target queue sojourn delay threshold (`5ms` = `5_000_000` ns).
pub const FQCODEL_TARGET_SOJOURN_NS: u64 = 5_000_000;

/// RFC 8290 `FQ-CoDel` hard drop / interval sojourn threshold (`100ms` = `100_000_000` ns).
pub const FQCODEL_DROP_SOJOURN_NS: u64 = 100_000_000;

/// RFC 3168 IPv4/IPv6 `ECN` 2-bit field mask (`0b11`).
pub const IP_ECN_MASK: u8 = 0b11;

/// RFC 3168 `Not-ECT` (`0b00`): packet is not ECN-capable.
pub const IP_ECN_NOT_ECT: u8 = 0b00;

/// RFC 3168 `ECT(1)` (`0b01`): ECN-Capable Transport codepoint 1 (also L4S `ECT(1)`).
pub const IP_ECN_ECT1: u8 = 0b01;

/// RFC 3168 `ECT(0)` (`0b10`): ECN-Capable Transport codepoint 0.
pub const IP_ECN_ECT0: u8 = 0b10;

/// RFC 3168 `CE` (`0b11`): Congestion Experienced in-place AQM mark.
pub const IP_ECN_CE: u8 = 0b11;

/// `FQ-CoDel` AQM verdict `1`: packet dequeued normally without congestion marking or drop.
pub const FQCODEL_ACTION_PASS: u8 = 1;

/// `FQ-CoDel` AQM verdict `2`: ECN-capable packet marked `IP_ECN_CE` (`0b11`) in-place and passed.
pub const FQCODEL_ACTION_ECN_CE_MARKED: u8 = 2;

/// `FQ-CoDel` AQM verdict `3`: packet dropped by `FQ-CoDel` controlled-delay AQM.
pub const FQCODEL_ACTION_AQM_DROPPED: u8 = 3;

/// `DummynetPipeWire::op` (`1`): configure or update a `dummynet` bandwidth/delay shaper pipe.
pub const DNET_PIPE_OP_CFG: u32 = 1;

/// `DummynetPipeWire::op` (`2`): delete an active `dummynet` bandwidth/delay shaper pipe.
pub const DNET_PIPE_OP_DEL: u32 = 2;

/// Serialized wire length of `DummynetPipeWire` (`24` bytes).
pub const DNET_PIPE_WIRE_LEN: usize = 24;

/// Serialized wire length of `FqCodelPacketWire` (`32` bytes).
pub const FQCODEL_PACKET_WIRE_LEN: usize = 32;

/// `/dev/dummynet` `_IOWR('D', 1, DummynetPipeWire)` (`0xC018_4401`): configure or delete pipe.
pub const DNET_IOC_CFG_PIPE: u64 = 0xC018_4401;

/// `/dev/dummynet` `_IOWR('D', 2, FqCodelPacketWire)` (`0xC020_4402`): `IFCQ` `FQ-CoDel` AQM + ECN.
pub const DNET_IOC_ENQ_DEQ_FQCODEL: u64 = 0xC020_4402;

/// 24-byte `/dev/dummynet` `DNET_IOC_CFG_PIPE` (`0xC018_4401`) wire payload:
/// - `[0..4]`   `op: u32`               (`1 = cfg_pipe`, `2 = del_pipe`)
/// - `[4..8]`   `pipe_id: u32`          (non-zero `dummynet` shaper pipe identifier)
/// - `[8..12]`  `bw_kbps: u32`          (token-bucket bandwidth rate in kilobits/sec)
/// - `[12..16]` `delay_ms: u32`         (simulated propagation delay in milliseconds)
/// - `[16..20]` `queue_limit_pkts: u32` (maximum tail/pipe queue depth in packets)
/// - `[20..24]` `out_active_pipes: u32` (active kernel `dummynet` pipes count after operation)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DummynetPipeWire {
    pub op: u32,
    pub pipe_id: u32,
    pub bw_kbps: u32,
    pub delay_ms: u32,
    pub queue_limit_pkts: u32,
    pub out_active_pipes: u32,
}

const _: () = assert!(core::mem::size_of::<DummynetPipeWire>() == DNET_PIPE_WIRE_LEN);

impl DummynetPipeWire {
    /// Serialized wire size of `DummynetPipeWire` (`24` bytes).
    pub const SIZE: usize = DNET_PIPE_WIRE_LEN;

    /// Constructs a `DummynetPipeWire` `/dev/dummynet` pipe command descriptor.
    #[inline]
    pub const fn new(
        op: u32,
        pipe_id: u32,
        bw_kbps: u32,
        delay_ms: u32,
        queue_limit_pkts: u32,
        out_active_pipes: u32,
    ) -> Self {
        Self {
            op,
            pipe_id,
            bw_kbps,
            delay_ms,
            queue_limit_pkts,
            out_active_pipes,
        }
    }

    /// Encodes `self` into a 24-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; DNET_PIPE_WIRE_LEN] {
        let mut out = [0u8; DNET_PIPE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.pipe_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.bw_kbps.to_le_bytes());
        out[12..16].copy_from_slice(&self.delay_ms.to_le_bytes());
        out[16..20].copy_from_slice(&self.queue_limit_pkts.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_active_pipes.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `DummynetPipeWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DNET_PIPE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pipe_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            bw_kbps: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            delay_ms: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            queue_limit_pkts: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_active_pipes: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 32-byte `/dev/dummynet` `DNET_IOC_ENQ_DEQ_FQCODEL` (`0xC020_4402`) wire payload:
/// - `[0..4]`   `flow_hash: u32`    (5-tuple fair-queue flow hash key)
/// - `[4]`      `svc_class: u8`     (Darwin `IFCQ` traffic service class `0..10`)
/// - `[5]`      `ecn_bits: u8`      (2-bit RFC 3168 IP ECN field `0b00..=0b11`)
/// - `[6]`      `out_action: u8`    (`FQCODEL_ACTION_PASS = 1`, `ECN_CE_MARKED = 2`, `AQM_DROPPED = 3`)
/// - `[7]`      `pad: u8`           (reserved alignment padding)
/// - `[8..12]`  `pkt_bytes: u32`    (packet byte length `> 0`)
/// - `[12..16]` `pad2: u32`         (reserved 64-bit alignment padding)
/// - `[16..24]` `sojourn_ns: u64`   (measured queue sojourn delay in nanoseconds)
/// - `[24..32]` `out_ecn_bits: u64` (resulting 2-bit IP ECN codepoint after `FQ-CoDel` evaluation)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FqCodelPacketWire {
    pub flow_hash: u32,
    pub svc_class: u8,
    pub ecn_bits: u8,
    pub out_action: u8,
    pub pad: u8,
    pub pkt_bytes: u32,
    pub pad2: u32,
    pub sojourn_ns: u64,
    pub out_ecn_bits: u64,
}

const _: () = assert!(core::mem::size_of::<FqCodelPacketWire>() == FQCODEL_PACKET_WIRE_LEN);

impl FqCodelPacketWire {
    /// Serialized wire size of `FqCodelPacketWire` (`32` bytes).
    pub const SIZE: usize = FQCODEL_PACKET_WIRE_LEN;

    /// Constructs an `FqCodelPacketWire` `IFCQ` `FQ-CoDel` enqueue/dequeue evaluation descriptor.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        flow_hash: u32,
        svc_class: u8,
        ecn_bits: u8,
        out_action: u8,
        pad: u8,
        pkt_bytes: u32,
        pad2: u32,
        sojourn_ns: u64,
        out_ecn_bits: u64,
    ) -> Self {
        Self {
            flow_hash,
            svc_class,
            ecn_bits,
            out_action,
            pad,
            pkt_bytes,
            pad2,
            sojourn_ns,
            out_ecn_bits,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; FQCODEL_PACKET_WIRE_LEN] {
        let mut out = [0u8; FQCODEL_PACKET_WIRE_LEN];
        out[0..4].copy_from_slice(&self.flow_hash.to_le_bytes());
        out[4] = self.svc_class;
        out[5] = self.ecn_bits;
        out[6] = self.out_action;
        out[7] = self.pad;
        out[8..12].copy_from_slice(&self.pkt_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad2.to_le_bytes());
        out[16..24].copy_from_slice(&self.sojourn_ns.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_ecn_bits.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `FqCodelPacketWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < FQCODEL_PACKET_WIRE_LEN {
            return None;
        }
        Some(Self {
            flow_hash: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            svc_class: raw[4],
            ecn_bits: raw[5],
            out_action: raw[6],
            pad: raw[7],
            pkt_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad2: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            sojourn_ns: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_ecn_bits: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}
