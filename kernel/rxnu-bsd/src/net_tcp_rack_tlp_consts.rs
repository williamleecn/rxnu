#![forbid(unsafe_code)]

//! Stage M187 (`v36.2.0`, Phase XXXVIII) — Darwin 24.2 / IETF RFC 8985 TCP `RACK-TLP`
//! Microsecond Time-Based Loss Detection, `PTO` Tail Loss Probe & `DSACK` Reordering Window
//! Engine (`/dev/tcprack` Character Device `ioctl` Wire Codecs and
//! `sysctl kern.net_tcp_rack_tlp_summary` `[1, 268]`).

/// Canonical Darwin TCP `RACK-TLP` loss detection & `PTO` probe character device path.
pub const DEV_TCPRACK_PATH: &str = "/dev/tcprack";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_tcp_rack_tlp_summary` (`[1, 268]`).
pub const KERN_NET_TCP_RACK_TLP_SUMMARY_OID: i32 = 268;

/// Compatibility alias for `KERN_NET_TCP_RACK_TLP_SUMMARY_OID` (`268`).
pub const CTL_KERN_NET_TCP_RACK_TLP_SUMMARY: i32 = KERN_NET_TCP_RACK_TLP_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M187 (`"kern.net_tcp_rack_tlp_summary"`).
pub const KERN_NET_TCP_RACK_TLP_SUMMARY_NAME: &str = "kern.net_tcp_rack_tlp_summary";

/// Compatibility alias for `KERN_NET_TCP_RACK_TLP_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_TCP_RACK_TLP_SUMMARY_NAME: &str = KERN_NET_TCP_RACK_TLP_SUMMARY_NAME;

/// Maximum concurrently tracked TCP `RACK-TLP` flow state entries (`32`).
pub const TRACK_MAX_FLOWS: usize = 32;

/// Maximum tracked segment transmission slots per TCP `RACK-TLP` flow (`32`).
pub const TRACK_MAX_SEGS_PER_FLOW: usize = 32;

/// Default minimum RFC 8985 §7.2 `PTO` Tail Loss Probe floor in microseconds (`10_000` us = `10 ms`).
pub const TRACK_DEFAULT_MIN_PTO_US: u32 = 10_000;

/// Minimum allowed global `min_pto_us` configured via `TRACK_OP_SET_GLOBAL_MIN_PTO` (`1_000` us = `1 ms`).
pub const TRACK_MIN_PTO_LOWER_BOUND_US: u32 = 1_000;

/// Maximum allowed global `min_pto_us` configured via `TRACK_OP_SET_GLOBAL_MIN_PTO` (`1_000_000` us = `1 s`).
pub const TRACK_MIN_PTO_UPPER_BOUND_US: u32 = 1_000_000;

/// Minimum initial RFC 8985 §6.2 reordering window floor (`1_000` us = `1 ms`).
pub const TRACK_MIN_INITIAL_REO_WND_US: u32 = 1_000;

/// RFC 8985 §6.2 default initial reordering window divisor (`min_rtt_us / 4`).
pub const TRACK_REO_WND_RTT_DIVISOR: u32 = 4;

/// RFC 8985 §7.2 smoothed RTT multiplier for Tail Loss Probe `PTO` (`2 * SRTT`).
pub const TRACK_TLP_SRTT_MULTIPLIER: u64 = 2;

/// `TcpRackSegmentAckWire::flags` bit `0` (`0x01`): incoming ACK carries RFC 2883 / RFC 8985 §6.2 `DSACK`.
pub const TRACK_FLAG_IS_DSACK: u32 = 1 << 0;

/// `TcpRackSegmentAckWire::op` (`1`): transmit/retransmit segment `seq_idx` and record `xmit_us`.
pub const TRACK_OP_SEND_SEG: u32 = 1;

/// `TcpRackSegmentAckWire::op` (`2`): process `SACK` / `DSACK` arrival and run RACK time-based loss scan.
pub const TRACK_OP_PROCESS_SACK_DSACK: u32 = 2;

/// `TcpRackSegmentAckWire::op` (`3`): root-only update of global `min_pto_us` (`1_000..=1_000_000` us).
pub const TRACK_OP_SET_GLOBAL_MIN_PTO: u32 = 3;

/// Serialized wire length (`48` bytes) of `TcpRackSegmentAckWire`.
pub const TCP_RACK_ACK_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `TcpTlpProbeEvalWire`.
pub const TCP_TLP_EVAL_WIRE_LEN: usize = 40;

/// `/dev/tcprack` `_IOWR('R', 1, TcpRackSegmentAckWire)` (`0xC030_5201`, `48` bytes):
/// record segment transmission, process `SACK`/`DSACK` RACK loss detection, or update global `min_pto_us`.
pub const TRACK_IOC_RECORD_ACK: u64 = 0xC030_5201;

/// `/dev/tcprack` `_IOWR('R', 2, TcpTlpProbeEvalWire)` (`0xC028_5202`, `40` bytes):
/// evaluate RFC 8985 §7.2 `PTO` Tail Loss Probe timeout and fire probe when `elapsed_idle_us >= pto_us`.
pub const TRACK_IOC_EVAL_TLP: u64 = 0xC028_5202;

/// Computes the RFC 8985 §6.2 default initial reordering window `(min_rtt_us / 4).max(1_000)` when
/// `min_rtt_us > 0`, or `0` when no `min_rtt_us` sample is available yet.
#[inline]
pub const fn compute_initial_reo_wnd_us(min_rtt_us: u32) -> u32 {
    if min_rtt_us == 0 {
        0
    } else {
        let quarter = min_rtt_us / TRACK_REO_WND_RTT_DIVISOR;
        if quarter < TRACK_MIN_INITIAL_REO_WND_US {
            TRACK_MIN_INITIAL_REO_WND_US
        } else {
            quarter
        }
    }
}

/// Returns `true` iff `min_pto_us` lies within `1_000..=1_000_000` microseconds.
#[inline]
pub const fn is_valid_min_pto_us(min_pto_us: u32) -> bool {
    min_pto_us >= TRACK_MIN_PTO_LOWER_BOUND_US && min_pto_us <= TRACK_MIN_PTO_UPPER_BOUND_US
}

/// Computes RFC 8985 §7.2 Tail Loss Probe `PTO` duration in microseconds:
/// `((2 * srtt_us) + if flight_segs == 1 { wc_delack_us } else { 0 }).max(min_pto_us)`.
#[inline]
pub const fn compute_rfc8985_pto_us(
    flight_segs: u32,
    srtt_us: u32,
    wc_delack_us: u32,
    min_pto_us: u32,
) -> u64 {
    let delack_us = if flight_segs == 1 {
        wc_delack_us as u64
    } else {
        0
    };
    let raw_pto = (TRACK_TLP_SRTT_MULTIPLIER * (srtt_us as u64)).saturating_add(delack_us);
    let floor = min_pto_us as u64;
    if raw_pto < floor { floor } else { raw_pto }
}

/// 48-byte `/dev/tcprack` `TRACK_IOC_RECORD_ACK` (`0xC030_5201`) wire payload:
/// - `[0..4]`   `op: u32`                  (`1 = SEND_SEG`, `2 = PROCESS_SACK_DSACK`, `3 = SET_GLOBAL_MIN_PTO`)
/// - `[4..8]`   `flow_id: u32`             (non-zero TCP flow identifier for ops `1, 2`)
/// - `[8..12]`  `seq_idx: u32`             (segment slot index `< 32`)
/// - `[12..16]` `flags: u32`               (`TRACK_FLAG_IS_DSACK = 1 << 0`)
/// - `[16..24]` `xmit_or_now_us: u64`      (segment transmit timestamp for `SEND_SEG`, or current clock for `PROCESS_SACK_DSACK`)
/// - `[24..28]` `min_rtt_us: u32`          (flow minimum RTT in us, or new `min_pto_us` for `SET_GLOBAL_MIN_PTO`)
/// - `[28..32]` `rack_rtt_us: u32`         (latest RACK RTT sample in us for `PROCESS_SACK_DSACK`)
/// - `[32..36]` `out_reo_wnd_us: u32`      (effective flow RACK reordering window in us)
/// - `[36..40]` `out_newly_lost_segs: u32` (segments newly transitioned from `InFlight` to `LostMarked`)
/// - `[40..44]` `out_loss_recoveries: u32` (cumulative RACK loss recovery episodes)
/// - `[44..48]` `out_dsack_adaptations: u32` (cumulative RFC 8985 §6.2 `DSACK` reordering window adaptations)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpRackSegmentAckWire {
    pub op: u32,
    pub flow_id: u32,
    pub seq_idx: u32,
    pub flags: u32,
    pub xmit_or_now_us: u64,
    pub min_rtt_us: u32,
    pub rack_rtt_us: u32,
    pub out_reo_wnd_us: u32,
    pub out_newly_lost_segs: u32,
    pub out_loss_recoveries: u32,
    pub out_dsack_adaptations: u32,
}

const _: () = assert!(core::mem::size_of::<TcpRackSegmentAckWire>() == TCP_RACK_ACK_WIRE_LEN);

impl TcpRackSegmentAckWire {
    /// Serialized wire size of `TcpRackSegmentAckWire` (`48` bytes).
    pub const SIZE: usize = TCP_RACK_ACK_WIRE_LEN;

    /// Returns a zero-initialized `TcpRackSegmentAckWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            flow_id: 0,
            seq_idx: 0,
            flags: 0,
            xmit_or_now_us: 0,
            min_rtt_us: 0,
            rack_rtt_us: 0,
            out_reo_wnd_us: 0,
            out_newly_lost_segs: 0,
            out_loss_recoveries: 0,
            out_dsack_adaptations: 0,
        }
    }

    /// Constructs a `TRACK_OP_SEND_SEG` (`1`) request recording `seg[seq_idx]` at `xmit_us`.
    #[inline]
    pub const fn new_send_seg(flow_id: u32, seq_idx: u32, xmit_us: u64, min_rtt_us: u32) -> Self {
        Self {
            op: TRACK_OP_SEND_SEG,
            flow_id,
            seq_idx,
            xmit_or_now_us: xmit_us,
            min_rtt_us,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TRACK_OP_PROCESS_SACK_DSACK` (`2`) request at `now_us`.
    #[inline]
    pub const fn new_process_sack_dsack(
        flow_id: u32,
        seq_idx: u32,
        flags: u32,
        now_us: u64,
        min_rtt_us: u32,
        rack_rtt_us: u32,
    ) -> Self {
        Self {
            op: TRACK_OP_PROCESS_SACK_DSACK,
            flow_id,
            seq_idx,
            flags,
            xmit_or_now_us: now_us,
            min_rtt_us,
            rack_rtt_us,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TRACK_OP_SET_GLOBAL_MIN_PTO` (`3`) request (`min_rtt_us` carries `new_min_pto_us`).
    #[inline]
    pub const fn new_set_global_min_pto(new_min_pto_us: u32) -> Self {
        Self {
            op: TRACK_OP_SET_GLOBAL_MIN_PTO,
            min_rtt_us: new_min_pto_us,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCP_RACK_ACK_WIRE_LEN] {
        let mut out = [0u8; TCP_RACK_ACK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.flow_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq_idx.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.xmit_or_now_us.to_le_bytes());
        out[24..28].copy_from_slice(&self.min_rtt_us.to_le_bytes());
        out[28..32].copy_from_slice(&self.rack_rtt_us.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_reo_wnd_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_newly_lost_segs.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_loss_recoveries.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_dsack_adaptations.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `TcpRackSegmentAckWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCP_RACK_ACK_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flow_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            seq_idx: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            xmit_or_now_us: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            min_rtt_us: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            rack_rtt_us: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_reo_wnd_us: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_newly_lost_segs: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_loss_recoveries: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_dsack_adaptations: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte `/dev/tcprack` `TRACK_IOC_EVAL_TLP` (`0xC028_5202`) wire payload:
/// - `[0..4]`   `flow_id: u32`              (non-zero TCP flow identifier)
/// - `[4..8]`   `flight_segs: u32`          (current segments in flight)
/// - `[8..12]`  `srtt_us: u32`              (smoothed RTT in microseconds, `> 0`)
/// - `[12..16]` `wc_delack_us: u32`         (worst-case delayed ACK timer in microseconds, added iff `flight_segs == 1`)
/// - `[16..24]` `elapsed_idle_us: u64`      (microseconds elapsed since most recent transmission/progress)
/// - `[24..32]` `out_pto_us: u64`           (computed RFC 8985 §7.2 `PTO` timeout in microseconds)
/// - `[32..36]` `out_tlp_fired: u32`        (`1` iff `flight_segs >= 1 && elapsed_idle_us >= out_pto_us`, else `0`)
/// - `[36..40]` `out_tlp_probes_total: u32` (cumulative Tail Loss Probes fired by subsystem)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpTlpProbeEvalWire {
    pub flow_id: u32,
    pub flight_segs: u32,
    pub srtt_us: u32,
    pub wc_delack_us: u32,
    pub elapsed_idle_us: u64,
    pub out_pto_us: u64,
    pub out_tlp_fired: u32,
    pub out_tlp_probes_total: u32,
}

const _: () = assert!(core::mem::size_of::<TcpTlpProbeEvalWire>() == TCP_TLP_EVAL_WIRE_LEN);

impl TcpTlpProbeEvalWire {
    /// Serialized wire size of `TcpTlpProbeEvalWire` (`40` bytes).
    pub const SIZE: usize = TCP_TLP_EVAL_WIRE_LEN;

    /// Returns a zero-initialized `TcpTlpProbeEvalWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            flow_id: 0,
            flight_segs: 0,
            srtt_us: 0,
            wc_delack_us: 0,
            elapsed_idle_us: 0,
            out_pto_us: 0,
            out_tlp_fired: 0,
            out_tlp_probes_total: 0,
        }
    }

    /// Constructs a `TRACK_IOC_EVAL_TLP` request with zeroed output fields.
    #[inline]
    pub const fn new_eval(
        flow_id: u32,
        flight_segs: u32,
        srtt_us: u32,
        wc_delack_us: u32,
        elapsed_idle_us: u64,
    ) -> Self {
        Self {
            flow_id,
            flight_segs,
            srtt_us,
            wc_delack_us,
            elapsed_idle_us,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCP_TLP_EVAL_WIRE_LEN] {
        let mut out = [0u8; TCP_TLP_EVAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.flow_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.flight_segs.to_le_bytes());
        out[8..12].copy_from_slice(&self.srtt_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.wc_delack_us.to_le_bytes());
        out[16..24].copy_from_slice(&self.elapsed_idle_us.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_pto_us.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_tlp_fired.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_tlp_probes_total.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `TcpTlpProbeEvalWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCP_TLP_EVAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            flow_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flight_segs: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            srtt_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            wc_delack_us: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            elapsed_idle_us: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_pto_us: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_tlp_fired: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_tlp_probes_total: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
