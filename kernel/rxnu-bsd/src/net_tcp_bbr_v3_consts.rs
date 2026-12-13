#![forbid(unsafe_code)]

//! Stage M192 (`v37.2.0`, Phase XXXIX) — Darwin 24.2 / IETF TCP `BBRv3`
//! `Startup / Drain / ProbeBW / ProbeRTT` State Machine, `BtlBw` Windowed Max-Filter &
//! `ECN/L4S` Headroom Pacing Engine (`/dev/bbrpace` Character Device `ioctl` Wire Codecs
//! and `sysctl kern.net_tcp_bbr_v3_summary` `[1, 273]`).

/// Canonical Darwin TCP `BBRv3` congestion control & `ECN/L4S` headroom pacing device path.
pub const DEV_BBRPACE_PATH: &str = "/dev/bbrpace";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_tcp_bbr_v3_summary` (`[1, 273]`).
pub const KERN_NET_TCP_BBR_V3_SUMMARY_OID: i32 = 273;

/// Compatibility alias for `KERN_NET_TCP_BBR_V3_SUMMARY_OID` (`273`).
pub const CTL_KERN_NET_TCP_BBR_V3_SUMMARY: i32 = KERN_NET_TCP_BBR_V3_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M192 (`"kern.net_tcp_bbr_v3_summary"`).
pub const KERN_NET_TCP_BBR_V3_SUMMARY_NAME: &str = "kern.net_tcp_bbr_v3_summary";

/// Compatibility alias for `KERN_NET_TCP_BBR_V3_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_TCP_BBR_V3_SUMMARY_NAME: &str = KERN_NET_TCP_BBR_V3_SUMMARY_NAME;

/// BBRv3 phase `1`: exponential bandwidth search (`2.77x` pacing gain).
pub const BBR_PHASE_STARTUP: u32 = 1;

/// BBRv3 phase `2`: post-Startup queue drain (`0.36x` pacing gain).
pub const BBR_PHASE_DRAIN: u32 = 2;

/// BBRv3 phase `3`: steady-state bandwidth/inflight cruising & probing (`1.00x` base gain).
pub const BBR_PHASE_PROBE_BW: u32 = 3;

/// BBRv3 phase `4`: minimum RTT refresh excursion (`0.50x` pacing gain, `4 * 1460` B cwnd).
pub const BBR_PHASE_PROBE_RTT: u32 = 4;

/// `TcpBbrRateSampleWire::sample_flags` bit `0` (`0x01`): delivery sample was application-limited.
pub const BBR_SAMPLE_FLAG_APP_LIMITED: u32 = 1 << 0;

/// `TcpBbrRateSampleWire::sample_flags` bit `1` (`0x02`): Startup `BtlBw` plateau detected (pipe full).
pub const BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU: u32 = 1 << 1;

/// `TcpBbrRateSampleWire::sample_flags` bit `2` (`0x04`): `min_rtt` window expired (`ProbeRTT` due).
pub const BBR_SAMPLE_FLAG_PROBE_RTT_DUE: u32 = 1 << 2;

/// Maximum concurrently tracked TCP `BBRv3` flow entries (`32`).
pub const BBR_MAX_FLOWS: usize = 32;

/// BBRv3 packet loss threshold in basis points (`200` bp = `2.00%`) triggering `0.85x` headroom cut.
pub const BBR_LOSS_THRESH_BP: u32 = 200;

/// BBRv3 `ECN/L4S` `CE` marking threshold in basis points (`2_000` bp = `20.00%`) triggering `0.85x` headroom cut.
pub const BBR_ECN_CE_THRESH_BP: u32 = 2_000;

/// Maximum valid percentage in basis points (`10_000` bp = `100.00%`).
pub const BBR_MAX_BASIS_POINTS: u32 = 10_000;

/// Minimum allowed kernel-wide `global_max_rate_bps` configured via `BBR_OP_SET_GLOBAL_MAX_RATE` (`1_000_000` bps = `1 Mbps`).
pub const BBR_MIN_GLOBAL_MAX_RATE_BPS: u64 = 1_000_000;

/// Default uncapped kernel-wide `global_max_rate_bps` (`u64::MAX`).
pub const BBR_DEFAULT_GLOBAL_MAX_RATE_BPS: u64 = u64::MAX;

/// BBRv3 `Startup` pacing gain numerator in percent (`277` = `2.77x`).
pub const BBR_STARTUP_PACING_GAIN_PCT: u64 = 277;

/// BBRv3 `Drain` pacing gain numerator in percent (`36` = `0.36x`).
pub const BBR_DRAIN_PACING_GAIN_PCT: u64 = 36;

/// BBRv3 `ProbeRTT` pacing rate divisor (`2` = `0.50x`).
pub const BBR_PROBE_RTT_PACING_DIVISOR: u64 = 2;

/// BBRv3 `ECN/L4S` & loss inflight/pacing headroom factor numerator in percent (`85` = `0.85x`).
pub const BBR_HEADROOM_GAIN_PCT: u64 = 85;

/// Percentage denominator for BBRv3 pacing and headroom gain arithmetic (`100`).
pub const BBR_GAIN_SCALE_PCT: u64 = 100;

/// Standard Ethernet IPv4/TCP Maximum Segment Size in bytes (`1_460`).
pub const BBR_DEFAULT_MSS_BYTES: u64 = 1_460;

/// Minimum BBRv3 non-`ProbeRTT` BDP congestion window floor (`14_600` bytes = `10 * 1460`).
pub const BBR_MIN_BDP_CWND_BYTES: u64 = 14_600;

/// BBRv3 `ProbeRTT` target congestion window (`4 * 1460` = `5_840` bytes).
pub const BBR_PROBE_RTT_CWND_BYTES: u64 = 4 * BBR_DEFAULT_MSS_BYTES;

/// Bits per byte (`8`).
pub const BBR_BITS_PER_BYTE: u64 = 8;

/// Microseconds per second (`1_000_000`).
pub const BBR_USEC_PER_SEC: u64 = 1_000_000;

/// `TcpBbrRateSampleWire::op` (`1`): ingest a rate/RTT/loss/ECN sample and advance BBRv3 state machine.
pub const BBR_OP_INGEST_SAMPLE: u32 = 1;

/// `TcpBbrRateSampleWire::op` (`2`): root-only update of kernel-wide `global_max_rate_bps` (`>= 1_000_000`).
pub const BBR_OP_SET_GLOBAL_MAX_RATE: u32 = 2;

/// Serialized wire length (`48` bytes) of `TcpBbrRateSampleWire`.
pub const TCP_BBR_SAMPLE_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `TcpBbrPacingQueryWire`.
pub const TCP_BBR_QUERY_WIRE_LEN: usize = 40;

/// `/dev/bbrpace` `_IOWR('B', 1, TcpBbrRateSampleWire)` (`0xC030_4201`, `48` bytes):
/// ingest a BBRv3 delivery rate/RTT/ECN/loss sample or update kernel-wide `global_max_rate_bps`.
pub const BBR_IOC_INGEST_SAMPLE: u64 = 0xC030_4201;

/// `/dev/bbrpace` `_IOR('B', 2, TcpBbrPacingQueryWire)` (`0x4028_4202`, `40` bytes):
/// query a tracked BBRv3 flow's current phase, `BtlBw`, pacing rate, `cwnd` target, `min_rtt`, and headroom cuts.
pub const BBR_IOC_QUERY_PACING: u64 = 0x4028_4202;

/// Returns `true` iff `loss_pct_bp >= 200` (`2.00%`) or `ecn_ce_pct_bp >= 2_000` (`20.00%`).
#[inline]
pub const fn should_activate_headroom(loss_pct_bp: u32, ecn_ce_pct_bp: u32) -> bool {
    loss_pct_bp >= BBR_LOSS_THRESH_BP || ecn_ce_pct_bp >= BBR_ECN_CE_THRESH_BP
}

/// Computes the BBRv3 target pacing rate in bits per second for `(phase, btl_bw_bps, headroom_active)`:
/// - `BBR_PHASE_STARTUP` (`1`) => `btl_bw_bps * 277 / 100`
/// - `BBR_PHASE_DRAIN` (`2`) => `btl_bw_bps * 36 / 100`
/// - `BBR_PHASE_PROBE_BW` (`3`) => `btl_bw_bps`
/// - `BBR_PHASE_PROBE_RTT` (`4`) => `btl_bw_bps / 2`
/// scaled by `0.85x` (`* 85 / 100`) when `headroom_active` is `true`.
#[inline]
pub const fn compute_bbr_pacing_rate_bps(
    phase: u32,
    btl_bw_bps: u64,
    headroom_active: bool,
) -> u64 {
    let btl = btl_bw_bps as u128;
    let base = match phase {
        BBR_PHASE_STARTUP => {
            (btl * (BBR_STARTUP_PACING_GAIN_PCT as u128)) / (BBR_GAIN_SCALE_PCT as u128)
        }
        BBR_PHASE_DRAIN => {
            (btl * (BBR_DRAIN_PACING_GAIN_PCT as u128)) / (BBR_GAIN_SCALE_PCT as u128)
        }
        BBR_PHASE_PROBE_RTT => btl / (BBR_PROBE_RTT_PACING_DIVISOR as u128),
        _ => btl,
    };
    let paced = if headroom_active {
        (base * (BBR_HEADROOM_GAIN_PCT as u128)) / (BBR_GAIN_SCALE_PCT as u128)
    } else {
        base
    };
    if paced > (u64::MAX as u128) {
        u64::MAX
    } else {
        paced as u64
    }
}

/// Computes the BBRv3 target congestion window (`cwnd`) in bytes:
/// - `BBR_PHASE_PROBE_RTT` (`4`): `4 * 1460` (`5_840` bytes).
/// - Other phases: `bdp_bytes = ((btl_bw_bps / 8) * (min_rtt_us as u64) / 1_000_000).max(14_600)`,
///   scaled by `0.85x` (`* 85 / 100`) when `headroom_active` is `true`.
#[inline]
pub const fn compute_bbr_cwnd_target_bytes(
    phase: u32,
    btl_bw_bps: u64,
    min_rtt_us: u32,
    headroom_active: bool,
) -> u64 {
    if phase == BBR_PHASE_PROBE_RTT {
        return BBR_PROBE_RTT_CWND_BYTES;
    }
    let bytes_per_sec = (btl_bw_bps / BBR_BITS_PER_BYTE) as u128;
    let raw_bdp = (bytes_per_sec * (min_rtt_us as u128)) / (BBR_USEC_PER_SEC as u128);
    let bdp_bytes = if raw_bdp < (BBR_MIN_BDP_CWND_BYTES as u128) {
        BBR_MIN_BDP_CWND_BYTES as u128
    } else {
        raw_bdp
    };
    let target = if headroom_active {
        (bdp_bytes * (BBR_HEADROOM_GAIN_PCT as u128)) / (BBR_GAIN_SCALE_PCT as u128)
    } else {
        bdp_bytes
    };
    if target > (u64::MAX as u128) {
        u64::MAX
    } else {
        target as u64
    }
}

/// 48-byte `/dev/bbrpace` `BBR_IOC_INGEST_SAMPLE` (`0xC030_4201`) wire payload:
/// - `[0..4]`   `op: u32`                (`1 = INGEST_SAMPLE`, `2 = SET_GLOBAL_MAX_RATE`)
/// - `[4..8]`   `flow_id: u32`           (non-zero TCP flow identifier for `INGEST_SAMPLE`)
/// - `[8..12]`  `rtt_us: u32`            (latest RTT sample in microseconds, `> 0`)
/// - `[12..16]` `loss_pct_bp: u32`       (round packet loss ratio in basis points `0..=10_000`)
/// - `[16..20]` `ecn_ce_pct_bp: u32`     (round `ECN/L4S` `CE` ratio in basis points `0..=10_000`)
/// - `[20..24]` `sample_flags: u32`      (`BBR_SAMPLE_FLAG_*` bitmask)
/// - `[24..32]` `delivered_bps: u64`     (measured delivery rate in bps, or new `global_max_rate_bps`)
/// - `[32..36]` `out_phase: u32`         (resulting `BBR_PHASE_*` state `1..=4`)
/// - `[36..40]` `out_headroom_cuts: u32` (cumulative `ECN/L4S` & loss headroom cuts for the flow)
/// - `[40..48]` `out_btl_bw_bps: u64`    (filtered & capped `BtlBw` estimate in bits/sec)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpBbrRateSampleWire {
    pub op: u32,
    pub flow_id: u32,
    pub rtt_us: u32,
    pub loss_pct_bp: u32,
    pub ecn_ce_pct_bp: u32,
    pub sample_flags: u32,
    pub delivered_bps: u64,
    pub out_phase: u32,
    pub out_headroom_cuts: u32,
    pub out_btl_bw_bps: u64,
}

const _: () = assert!(core::mem::size_of::<TcpBbrRateSampleWire>() == TCP_BBR_SAMPLE_WIRE_LEN);

impl TcpBbrRateSampleWire {
    /// Serialized wire size of `TcpBbrRateSampleWire` (`48` bytes).
    pub const SIZE: usize = TCP_BBR_SAMPLE_WIRE_LEN;

    /// Returns a zero-initialized `TcpBbrRateSampleWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            flow_id: 0,
            rtt_us: 0,
            loss_pct_bp: 0,
            ecn_ce_pct_bp: 0,
            sample_flags: 0,
            delivered_bps: 0,
            out_phase: 0,
            out_headroom_cuts: 0,
            out_btl_bw_bps: 0,
        }
    }

    /// Constructs a `BBR_OP_INGEST_SAMPLE` (`1`) request with zeroed output fields.
    #[inline]
    pub const fn new_ingest_sample(
        flow_id: u32,
        rtt_us: u32,
        loss_pct_bp: u32,
        ecn_ce_pct_bp: u32,
        sample_flags: u32,
        delivered_bps: u64,
    ) -> Self {
        Self {
            op: BBR_OP_INGEST_SAMPLE,
            flow_id,
            rtt_us,
            loss_pct_bp,
            ecn_ce_pct_bp,
            sample_flags,
            delivered_bps,
            ..Self::zeroed()
        }
    }

    /// Constructs a `BBR_OP_SET_GLOBAL_MAX_RATE` (`2`) request (`delivered_bps` carries `max_rate_bps`).
    #[inline]
    pub const fn new_set_global_max_rate(max_rate_bps: u64) -> Self {
        Self {
            op: BBR_OP_SET_GLOBAL_MAX_RATE,
            delivered_bps: max_rate_bps,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCP_BBR_SAMPLE_WIRE_LEN] {
        let mut out = [0u8; TCP_BBR_SAMPLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.flow_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.rtt_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.loss_pct_bp.to_le_bytes());
        out[16..20].copy_from_slice(&self.ecn_ce_pct_bp.to_le_bytes());
        out[20..24].copy_from_slice(&self.sample_flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.delivered_bps.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_phase.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_headroom_cuts.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_btl_bw_bps.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `TcpBbrRateSampleWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCP_BBR_SAMPLE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flow_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            rtt_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            loss_pct_bp: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ecn_ce_pct_bp: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            sample_flags: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            delivered_bps: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_phase: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_headroom_cuts: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_btl_bw_bps: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte `/dev/bbrpace` `BBR_IOC_QUERY_PACING` (`0x4028_4202`) wire payload:
/// - `[0..4]`   `flow_id: u32`               (tracked TCP `BBRv3` flow identifier)
/// - `[4..8]`   `out_phase: u32`             (current `BBR_PHASE_*` `1..=4`)
/// - `[8..16]`  `out_btl_bw_bps: u64`        (windowed max-filtered `BtlBw` in bits/sec)
/// - `[16..24]` `out_pacing_rate_bps: u64`   (effective phase & headroom-adjusted pacing rate in bps)
/// - `[24..32]` `out_cwnd_target_bytes: u64` (effective BDP / `ProbeRTT` / headroom target `cwnd` in bytes)
/// - `[32..36]` `out_min_rtt_us: u32`        (tracked minimum RTT in microseconds)
/// - `[36..40]` `out_headroom_cuts: u32`     (cumulative `ECN/L4S` & loss headroom cuts on the flow)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpBbrPacingQueryWire {
    pub flow_id: u32,
    pub out_phase: u32,
    pub out_btl_bw_bps: u64,
    pub out_pacing_rate_bps: u64,
    pub out_cwnd_target_bytes: u64,
    pub out_min_rtt_us: u32,
    pub out_headroom_cuts: u32,
}

const _: () = assert!(core::mem::size_of::<TcpBbrPacingQueryWire>() == TCP_BBR_QUERY_WIRE_LEN);

impl TcpBbrPacingQueryWire {
    /// Serialized wire size of `TcpBbrPacingQueryWire` (`40` bytes).
    pub const SIZE: usize = TCP_BBR_QUERY_WIRE_LEN;

    /// Returns a zero-initialized `TcpBbrPacingQueryWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            flow_id: 0,
            out_phase: 0,
            out_btl_bw_bps: 0,
            out_pacing_rate_bps: 0,
            out_cwnd_target_bytes: 0,
            out_min_rtt_us: 0,
            out_headroom_cuts: 0,
        }
    }

    /// Constructs a `BBR_IOC_QUERY_PACING` request for `flow_id` with zeroed output fields.
    #[inline]
    pub const fn new_query(flow_id: u32) -> Self {
        Self {
            flow_id,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCP_BBR_QUERY_WIRE_LEN] {
        let mut out = [0u8; TCP_BBR_QUERY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.flow_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_phase.to_le_bytes());
        out[8..16].copy_from_slice(&self.out_btl_bw_bps.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_pacing_rate_bps.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_cwnd_target_bytes.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_min_rtt_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_headroom_cuts.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `TcpBbrPacingQueryWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCP_BBR_QUERY_WIRE_LEN {
            return None;
        }
        Some(Self {
            flow_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            out_phase: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_btl_bw_bps: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_pacing_rate_bps: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_cwnd_target_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_min_rtt_us: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_headroom_cuts: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
