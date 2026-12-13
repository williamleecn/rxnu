#![forbid(unsafe_code)]

//! Stage M182 (`v35.2.0`, Phase XXXVII) — Darwin 24.2 `AF_MULTIPATH` `MPTCP` RFC 8684 `BLEST` /
//! `minRTT` HoL-Blocking-Aware Subflow Scheduler & `ADD_ADDR` / `MP_PRIO` `HMAC-SHA256` Failover
//! Engine (`/dev/mptcpsched` Character Device `ioctl` Wire Codecs and
//! `sysctl kern.net_mptcp_blest_summary` `[1, 263]`).

/// Canonical Darwin `AF_MULTIPATH` `MPTCP` `BLEST` scheduler & failover character device path.
pub const DEV_MPTCPSCHED_PATH: &str = "/dev/mptcpsched";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_mptcp_blest_summary` (`[1, 263]`).
pub const KERN_NET_MPTCP_BLEST_SUMMARY_OID: i32 = 263;

/// Compatibility alias for `KERN_NET_MPTCP_BLEST_SUMMARY_OID` (`263`).
pub const CTL_KERN_NET_MPTCP_BLEST_SUMMARY: i32 = KERN_NET_MPTCP_BLEST_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M182 (`"kern.net_mptcp_blest_summary"`).
pub const KERN_NET_MPTCP_BLEST_SUMMARY_NAME: &str = "kern.net_mptcp_blest_summary";

/// Compatibility alias for `KERN_NET_MPTCP_BLEST_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_MPTCP_BLEST_SUMMARY_NAME: &str = KERN_NET_MPTCP_BLEST_SUMMARY_NAME;

/// `MPTCP` subflow scheduler policy `1`: classic `minRTT` greedy spillover scheduler.
pub const MPTCP_SCHED_MIN_RTT: u32 = 1;

/// `MPTCP` subflow scheduler policy `2`: `BLEST` Blocking Estimation HoL-avoidance scheduler.
pub const MPTCP_SCHED_BLEST: u32 = 2;

/// `MPTCP` subflow scheduler policy `3`: active-active redundant dual-subflow duplication.
pub const MPTCP_SCHED_REDUNDANT: u32 = 3;

/// Subflow availability bit `0` (`0x01`): primary fast subflow (e.g. Wi-Fi) link is up.
pub const SUBFLOW_FLAG_FAST_UP: u32 = 1 << 0;

/// Subflow availability bit `1` (`0x02`): secondary slow/backup subflow (e.g. Cellular) link is up.
pub const SUBFLOW_FLAG_SLOW_UP: u32 = 1 << 1;

/// Subflow ECN capability bit `2` (`0x04`): L4S `ECT(1)` low-latency congestion marking active.
pub const SUBFLOW_FLAG_L4S_ECT1: u32 = 1 << 2;

/// Mask of link-up subflow availability flags (`SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP`).
pub const SUBFLOW_FLAGS_ANY_UP_MASK: u32 = SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP;

/// Scheduler decision `1`: transmit immediately on the primary fast subflow.
pub const CHOSEN_SUBFLOW_FAST: u32 = 1;

/// Scheduler decision `2`: transmit on the secondary slow/backup subflow.
pub const CHOSEN_SUBFLOW_SLOW: u32 = 2;

/// Scheduler decision `3`: `BLEST` wait for the fast subflow rather than HoL-blocking the send window.
pub const CHOSEN_SUBFLOW_WAIT_FAST_BLEST: u32 = 3;

/// Scheduler decision `4`: duplicate payload redundantly across both fast and slow subflows.
pub const CHOSEN_SUBFLOW_BOTH_REDUNDANT: u32 = 4;

/// Maximum concurrently tracked `AF_MULTIPATH` `MPTCP` `ADD_ADDR` / `MP_PRIO` sessions (`32`).
pub const MPSCHED_MAX_SESSIONS: usize = 32;

/// Maximum valid `MPTCP` data-level segment payload size in bytes (`65535`).
pub const MPTCP_MAX_PAYLOAD_BYTES: u32 = 65535;

/// `MptcpAddrHmacSwitchWire::op` (`1`): register/update session and issue `ADD_ADDR` 64-bit HMAC tag.
pub const MPSCHED_OP_ISSUE_ADD_ADDR_HMAC: u32 = 1;

/// `MptcpAddrHmacSwitchWire::op` (`2`): verify `ADD_ADDR` HMAC tag and apply `MP_PRIO` priority/failover.
pub const MPSCHED_OP_VERIFY_AND_PRIO: u32 = 2;

/// `MptcpAddrHmacSwitchWire::op` (`3`): root-only update of global default `MPTCP` scheduler policy.
pub const MPSCHED_OP_SET_GLOBAL_POLICY: u32 = 3;

/// `MP_PRIO` `backup_prio` (`0`): primary fast path remains preferred active subflow.
pub const MPTCP_BACKUP_PRIO_PRIMARY: u32 = 0;

/// `MP_PRIO` `backup_prio` (`1`): primary demoted to backup, triggering failover to `CHOSEN_SUBFLOW_SLOW`.
pub const MPTCP_BACKUP_PRIO_DEMOTED: u32 = 1;

/// Serialized wire length (`48` bytes) of `MptcpSubflowScheduleWire`.
pub const MPTCP_SUBFLOW_SCHED_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `MptcpAddrHmacSwitchWire`.
pub const MPTCP_ADDR_HMAC_WIRE_LEN: usize = 40;

/// `/dev/mptcpsched` `_IOWR('M', 1, MptcpSubflowScheduleWire)` (`0xC030_4D01`, `48` bytes):
/// select subflow via `minRTT`, `BLEST` HoL-blocking estimator, or `REDUNDANT` policy.
pub const MPSCHED_IOC_SELECT_SEND: u64 = 0xC030_4D01;

/// `/dev/mptcpsched` `_IOWR('M', 2, MptcpAddrHmacSwitchWire)` (`0xC028_4D02`, `40` bytes):
/// issue/verify RFC 8684 `ADD_ADDR` keyed `HMAC-64`, process `MP_PRIO` failover, or set global policy.
pub const MPSCHED_IOC_ADDR_PRIO: u64 = 0xC028_4D02;

/// Default deterministic kernel boot secret key half `k0` for `ADD_ADDR` `SipHash-2-4` / `HMAC-64`.
pub(crate) const MPTCP_BOOT_SECRET_K0: u64 = 0x9E37_79B9_7F4A_7C15;

/// Default deterministic kernel boot secret key half `k1` for `ADD_ADDR` `SipHash-2-4` / `HMAC-64`.
pub(crate) const MPTCP_BOOT_SECRET_K1: u64 = 0xD1B5_4A32_D192_ED03;

const SIP_V0_INIT: u64 = 0x736F_6D65_7073_6575;
const SIP_V1_INIT: u64 = 0x646F_7261_6E64_6F6D;
const SIP_V2_INIT: u64 = 0x6C79_6765_6E65_7261;
const SIP_V3_INIT: u64 = 0x7465_6462_7974_6573;
const SIP_LEN16_FINAL: u64 = 16u64 << 56;

#[inline]
const fn sip_round(mut v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64, u64, u64) {
    v0 = v0.wrapping_add(v1);
    v1 = v1.rotate_left(13) ^ v0;
    v0 = v0.rotate_left(32);
    v2 = v2.wrapping_add(v3);
    v3 = v3.rotate_left(16) ^ v2;
    v0 = v0.wrapping_add(v3);
    v3 = v3.rotate_left(21) ^ v0;
    v2 = v2.wrapping_add(v1);
    v1 = v1.rotate_left(17) ^ v2;
    v2 = v2.rotate_left(32);
    (v0, v1, v2, v3)
}

/// Computes a deterministic non-zero keyed `SipHash-2-4` / `HMAC-64` tag over
/// `(boot_secret, session_id, addr_id, addr_v6_hash)` per RFC 8684 `ADD_ADDR` authentication.
#[inline]
pub(crate) const fn compute_add_addr_hmac64(
    secret_k0: u64,
    secret_k1: u64,
    session_id: u32,
    addr_id: u32,
    addr_v6_hash: u64,
) -> u64 {
    let m0 = (addr_id as u64) << 32 | (session_id as u64);
    let m1 = addr_v6_hash;

    let mut v0 = SIP_V0_INIT ^ secret_k0;
    let mut v1 = SIP_V1_INIT ^ secret_k1;
    let mut v2 = SIP_V2_INIT ^ secret_k0;
    let mut v3 = SIP_V3_INIT ^ secret_k1;

    v3 ^= m0;
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    v0 ^= m0;

    v3 ^= m1;
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    v0 ^= m1;

    v3 ^= SIP_LEN16_FINAL;
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    v0 ^= SIP_LEN16_FINAL;

    v2 ^= 0xFF;
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sip_round(v0, v1, v2, v3);

    let tag = v0 ^ v1 ^ v2 ^ v3;
    if tag == 0 { 1 } else { tag }
}

/// Returns `true` iff `policy` is a valid `MPTCP` scheduler policy (`1..=3`).
#[inline]
pub const fn is_valid_mptcp_policy(policy: u32) -> bool {
    policy >= MPTCP_SCHED_MIN_RTT && policy <= MPTCP_SCHED_REDUNDANT
}

/// 48-byte `/dev/mptcpsched` `MPSCHED_IOC_SELECT_SEND` (`0xC030_4D01`) wire payload:
/// - `[0..4]`   `policy: u32`                (`1 = MIN_RTT`, `2 = BLEST`, `3 = REDUNDANT`)
/// - `[4..8]`   `fast_rtt_us: u32`           (primary fast subflow smoothed RTT in microseconds)
/// - `[8..12]`  `slow_rtt_us: u32`           (secondary slow subflow smoothed RTT in microseconds)
/// - `[12..16]` `fast_cwnd_free_bytes: u32`  (available cwnd headroom on primary fast subflow)
/// - `[16..20]` `slow_cwnd_free_bytes: u32`  (available cwnd headroom on secondary slow subflow)
/// - `[20..24]` `send_window_free_bytes: u32`(remaining connection-level send window in bytes)
/// - `[24..28]` `payload_bytes: u32`         (`1..=65535` segment payload bytes)
/// - `[28..32]` `subflow_flags: u32`         (`SUBFLOW_FLAG_FAST_UP`, `SLOW_UP`, `L4S_ECT1`)
/// - `[32..36]` `out_chosen_subflow: u32`    (`1 = FAST`, `2 = SLOW`, `3 = WAIT_FAST_BLEST`, `4 = BOTH_REDUNDANT`)
/// - `[36..40]` `out_hol_avoided: u32`       (`1` when `BLEST` prevented slow-path HoL blocking, else `0`)
/// - `[40..44]` `out_est_delivery_us: u32`   (estimated one-RTT delivery latency in microseconds)
/// - `[44..48]` `out_ect1_preserved: u32`    (`1` iff `SUBFLOW_FLAG_L4S_ECT1` is set, else `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MptcpSubflowScheduleWire {
    pub policy: u32,
    pub fast_rtt_us: u32,
    pub slow_rtt_us: u32,
    pub fast_cwnd_free_bytes: u32,
    pub slow_cwnd_free_bytes: u32,
    pub send_window_free_bytes: u32,
    pub payload_bytes: u32,
    pub subflow_flags: u32,
    pub out_chosen_subflow: u32,
    pub out_hol_avoided: u32,
    pub out_est_delivery_us: u32,
    pub out_ect1_preserved: u32,
}

const _: () =
    assert!(core::mem::size_of::<MptcpSubflowScheduleWire>() == MPTCP_SUBFLOW_SCHED_WIRE_LEN);

impl MptcpSubflowScheduleWire {
    /// Serialized wire size of `MptcpSubflowScheduleWire` (`48` bytes).
    pub const SIZE: usize = MPTCP_SUBFLOW_SCHED_WIRE_LEN;

    /// Returns a zero-initialized `MptcpSubflowScheduleWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            policy: 0,
            fast_rtt_us: 0,
            slow_rtt_us: 0,
            fast_cwnd_free_bytes: 0,
            slow_cwnd_free_bytes: 0,
            send_window_free_bytes: 0,
            payload_bytes: 0,
            subflow_flags: 0,
            out_chosen_subflow: 0,
            out_hol_avoided: 0,
            out_est_delivery_us: 0,
            out_ect1_preserved: 0,
        }
    }

    /// Constructs a subflow scheduling request with zeroed output fields.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_select(
        policy: u32,
        fast_rtt_us: u32,
        slow_rtt_us: u32,
        fast_cwnd_free_bytes: u32,
        slow_cwnd_free_bytes: u32,
        send_window_free_bytes: u32,
        payload_bytes: u32,
        subflow_flags: u32,
    ) -> Self {
        Self {
            policy,
            fast_rtt_us,
            slow_rtt_us,
            fast_cwnd_free_bytes,
            slow_cwnd_free_bytes,
            send_window_free_bytes,
            payload_bytes,
            subflow_flags,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MPTCP_SUBFLOW_SCHED_WIRE_LEN] {
        let mut out = [0u8; MPTCP_SUBFLOW_SCHED_WIRE_LEN];
        out[0..4].copy_from_slice(&self.policy.to_le_bytes());
        out[4..8].copy_from_slice(&self.fast_rtt_us.to_le_bytes());
        out[8..12].copy_from_slice(&self.slow_rtt_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.fast_cwnd_free_bytes.to_le_bytes());
        out[16..20].copy_from_slice(&self.slow_cwnd_free_bytes.to_le_bytes());
        out[20..24].copy_from_slice(&self.send_window_free_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.subflow_flags.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_chosen_subflow.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_hol_avoided.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_est_delivery_us.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_ect1_preserved.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `MptcpSubflowScheduleWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MPTCP_SUBFLOW_SCHED_WIRE_LEN {
            return None;
        }
        Some(Self {
            policy: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            fast_rtt_us: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            slow_rtt_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            fast_cwnd_free_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            slow_cwnd_free_bytes: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            send_window_free_bytes: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            payload_bytes: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            subflow_flags: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_chosen_subflow: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_hol_avoided: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_est_delivery_us: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_ect1_preserved: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte `/dev/mptcpsched` `MPSCHED_IOC_ADDR_PRIO` (`0xC028_4D02`) wire payload:
/// - `[0..4]`   `op: u32`                 (`1 = ISSUE_ADD_ADDR_HMAC`, `2 = VERIFY_AND_PRIO`, `3 = SET_GLOBAL_POLICY`)
/// - `[4..8]`   `session_id: u32`         (non-zero `MPTCP` connection session ID)
/// - `[8..12]`  `addr_id: u32`            (RFC 8684 `ADD_ADDR` / `MP_PRIO` Address ID)
/// - `[12..16]` `backup_prio: u32`        (`0/1` `MP_PRIO` backup bit, or `1..=3` policy for `SET_GLOBAL_POLICY`)
/// - `[16..24]` `addr_v6_hash: u64`       (folded 64-bit IPv6/IPv4 endpoint digest for `ADD_ADDR` HMAC)
/// - `[24..32]` `hmac_tag: u64`           (non-zero 64-bit `SipHash-2-4` / `HMAC-64` authentication tag)
/// - `[32..36]` `out_active_subflow: u32` (current active primary subflow `1 = FAST` / `2 = SLOW`)
/// - `[36..40]` `out_failovers: u32`      (cumulative per-session `MP_PRIO` backup failovers)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MptcpAddrHmacSwitchWire {
    pub op: u32,
    pub session_id: u32,
    pub addr_id: u32,
    pub backup_prio: u32,
    pub addr_v6_hash: u64,
    pub hmac_tag: u64,
    pub out_active_subflow: u32,
    pub out_failovers: u32,
}

const _: () = assert!(core::mem::size_of::<MptcpAddrHmacSwitchWire>() == MPTCP_ADDR_HMAC_WIRE_LEN);

impl MptcpAddrHmacSwitchWire {
    /// Serialized wire size of `MptcpAddrHmacSwitchWire` (`40` bytes).
    pub const SIZE: usize = MPTCP_ADDR_HMAC_WIRE_LEN;

    /// Returns a zero-initialized `MptcpAddrHmacSwitchWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            session_id: 0,
            addr_id: 0,
            backup_prio: 0,
            addr_v6_hash: 0,
            hmac_tag: 0,
            out_active_subflow: 0,
            out_failovers: 0,
        }
    }

    /// Constructs an `MPSCHED_OP_ISSUE_ADD_ADDR_HMAC` (`1`) request.
    #[inline]
    pub const fn new_issue_hmac(session_id: u32, addr_id: u32, addr_v6_hash: u64) -> Self {
        Self {
            op: MPSCHED_OP_ISSUE_ADD_ADDR_HMAC,
            session_id,
            addr_id,
            addr_v6_hash,
            ..Self::zeroed()
        }
    }

    /// Constructs an `MPSCHED_OP_VERIFY_AND_PRIO` (`2`) request.
    #[inline]
    pub const fn new_verify_and_prio(
        session_id: u32,
        addr_id: u32,
        backup_prio: u32,
        addr_v6_hash: u64,
        hmac_tag: u64,
    ) -> Self {
        Self {
            op: MPSCHED_OP_VERIFY_AND_PRIO,
            session_id,
            addr_id,
            backup_prio,
            addr_v6_hash,
            hmac_tag,
            ..Self::zeroed()
        }
    }

    /// Constructs an `MPSCHED_OP_SET_GLOBAL_POLICY` (`3`) request (`backup_prio` carries policy `1..=3`).
    #[inline]
    pub const fn new_set_global_policy(new_policy: u32) -> Self {
        Self {
            op: MPSCHED_OP_SET_GLOBAL_POLICY,
            backup_prio: new_policy,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MPTCP_ADDR_HMAC_WIRE_LEN] {
        let mut out = [0u8; MPTCP_ADDR_HMAC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.session_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.addr_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.backup_prio.to_le_bytes());
        out[16..24].copy_from_slice(&self.addr_v6_hash.to_le_bytes());
        out[24..32].copy_from_slice(&self.hmac_tag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_active_subflow.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_failovers.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `MptcpAddrHmacSwitchWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MPTCP_ADDR_HMAC_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            session_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            addr_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            backup_prio: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            addr_v6_hash: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            hmac_tag: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_active_subflow: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_failovers: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
