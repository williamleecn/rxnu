#![forbid(unsafe_code)]

//! Stage M137 (`v26.2.0`, Phase XXVIII) — Darwin `PF_SYSTEM` `com.apple.network.statistics`
//! (`NSTAT` Flow Telemetry, `xnu/bsd/net/ntstat.h`), `AF_MULTIPATH` (`PF_MULTIPATH = 39`
//! RFC 8684 `MPTCP` Multi-Subflow Aggregation & Lossy Subflow Failover), `gif0..gif3`
//! IP-in-IP Tunnels, `/dev/nstat` `NSTAT_IOC_*` Character Device `ioctl` Wire Codecs, &
//! `sysctl kern.nstat_mptcp_summary` (`[1, 218]`).

/// Canonical Darwin NSTAT & MPTCP character device control node (`/dev/nstat`).
pub const DEV_NSTAT_PATH: &str = "/dev/nstat";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.nstat_mptcp_summary` (`[1, 218]`).
pub const KERN_NSTAT_MPTCP_SUMMARY_OID: i32 = 218;

/// Darwin `PF_SYSTEM` `kern_control` bundle identifier for Network Statistics (`NSTAT`).
pub const NSTAT_CONTROL_NAME: &str = "com.apple.network.statistics";

/// Darwin Multipath TCP address family (`AF_MULTIPATH = 39`, `xnu/bsd/sys/socket.h`).
pub const AF_MULTIPATH_DARWIN: i32 = 39;

/// Darwin Multipath TCP protocol family alias (`PF_MULTIPATH = AF_MULTIPATH = 39`).
pub const PF_MULTIPATH_DARWIN: i32 = AF_MULTIPATH_DARWIN;

/// `NSTAT` kernel TCP flow telemetry provider (`NSTAT_PROVIDER_TCP_KERNEL = 2`).
pub const NSTAT_PROVIDER_TCP_KERNEL: u32 = 2;

/// `NSTAT` kernel UDP flow telemetry provider (`NSTAT_PROVIDER_UDP_KERNEL = 4`).
pub const NSTAT_PROVIDER_UDP_KERNEL: u32 = 4;

/// `NSTAT` network interface telemetry provider (`NSTAT_PROVIDER_IFNET = 6`).
pub const NSTAT_PROVIDER_IFNET: u32 = 6;

/// Baseline packet count seeded upon `NSTAT` source registration (`1` packet).
pub const NSTAT_BASELINE_SEED_PACKETS: u64 = 1;

/// Baseline byte count seeded upon `NSTAT` source registration (`64` bytes).
pub const NSTAT_BASELINE_SEED_BYTES: u64 = 64;

/// Maximum RFC 8684 `MPTCP` member subflows joined per multipath session (`4`).
pub const MAX_MPTCP_SUBFLOWS_PER_SESSION: usize = 4;

/// Maximum `gif` generic IPv4-in-IPv4 tunnel interfaces (`gif0..gif3`).
pub const MAX_GIF_TUNNELS: usize = 4;

/// Default per-interface RTT step (`1_000` microseconds) used when `MptcpSubflowWire` joins via `ioctl` with `payload_bytes == 0`.
pub const MPTCP_DEFAULT_SUBFLOW_RTT_STEP_US: u32 = 1_000;

/// Serialized wire length of `NstatSrcAddWire` (`16` bytes).
pub const NSTAT_SRC_ADD_WIRE_LEN: usize = 16;

/// Serialized wire length of `NstatCountsWire` (`32` bytes).
pub const NSTAT_COUNTS_WIRE_LEN: usize = 32;

/// Serialized wire length of `MptcpSubflowWire` (`24` bytes).
pub const MPTCP_SUBFLOW_WIRE_LEN: usize = 24;

/// `/dev/nstat` `_IOWR('N', 1, NstatSrcAddWire)` (`0xC010_4E01`): register an `NSTAT` flow/ifnet telemetry source.
pub const NSTAT_IOC_ADD_SRC: u64 = 0xC010_4E01;

/// `/dev/nstat` `_IOWR('N', 2, NstatCountsWire)` (`0xC020_4E02`): query `NSTAT` packet/byte counters for `src_ref`.
pub const NSTAT_IOC_QUERY_COUNTS: u64 = 0xC020_4E02;

/// `/dev/nstat` `_IOWR('N', 3, MptcpSubflowWire)` (`0xC018_4E03`): create/join/failover-send/close `AF_MULTIPATH` (`39`) sessions.
pub const NSTAT_IOC_MPTCP_SUBFLOW: u64 = 0xC018_4E03;

/// `MptcpSubflowWire::op` code `1`: create a new `AF_MULTIPATH` (`39`) MPTCP session.
pub const MPTCP_OP_CREATE_SESSION: u32 = 1;

/// `MptcpSubflowWire::op` code `2`: join subflow interface `subflow_if_idx` onto `session_id`.
pub const MPTCP_OP_JOIN_SUBFLOW: u32 = 2;

/// `MptcpSubflowWire::op` code `3`: optionally mark `subflow_if_idx` lossy (`!= 0`) and schedule failover send.
pub const MPTCP_OP_FAILOVER_SEND: u32 = 3;

/// `MptcpSubflowWire::op` code `4`: close `AF_MULTIPATH` (`39`) MPTCP `session_id`.
pub const MPTCP_OP_CLOSE: u32 = 4;

/// 16-byte `/dev/nstat` `NSTAT_IOC_ADD_SRC` (`0xC010_4E01`) wire payload:
/// - `[0..4]`  `provider_id: u32` (`2 = TCP_KERNEL`, `4 = UDP_KERNEL`, `6 = IFNET`)
/// - `[4..8]`  `if_index: u32`    (bound interface index; `0` = unscoped/any)
/// - `[8..16]` `out_src_ref: u64` (populated with allocated monotonic `src_ref >= 1` on return)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NstatSrcAddWire {
    pub provider_id: u32,
    pub if_index: u32,
    pub out_src_ref: u64,
}

const _: () = assert!(core::mem::size_of::<NstatSrcAddWire>() == NSTAT_SRC_ADD_WIRE_LEN);

impl NstatSrcAddWire {
    /// Serialized wire size of `NstatSrcAddWire` (`16` bytes).
    pub const SIZE: usize = NSTAT_SRC_ADD_WIRE_LEN;

    /// Constructs an `NstatSrcAddWire` request/response descriptor.
    #[inline]
    pub const fn new(provider_id: u32, if_index: u32, out_src_ref: u64) -> Self {
        Self {
            provider_id,
            if_index,
            out_src_ref,
        }
    }

    /// Encodes `self` into a 16-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; NSTAT_SRC_ADD_WIRE_LEN] {
        let mut out = [0u8; NSTAT_SRC_ADD_WIRE_LEN];
        out[0..4].copy_from_slice(&self.provider_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.if_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.out_src_ref.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `NstatSrcAddWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < NSTAT_SRC_ADD_WIRE_LEN {
            return None;
        }
        Some(Self {
            provider_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            if_index: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_src_ref: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// 32-byte `/dev/nstat` `NSTAT_IOC_QUERY_COUNTS` (`0xC020_4E02`) wire payload:
/// - `[0..8]`   `src_ref: u64`    (registered `NSTAT` source handle)
/// - `[8..16]`  `rx_packets: u64` (cumulative received packets)
/// - `[16..24]` `rx_bytes: u64`   (cumulative received bytes)
/// - `[24..32]` `tx_packets: u64` (cumulative transmitted packets)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NstatCountsWire {
    pub src_ref: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
}

const _: () = assert!(core::mem::size_of::<NstatCountsWire>() == NSTAT_COUNTS_WIRE_LEN);

impl NstatCountsWire {
    /// Serialized wire size of `NstatCountsWire` (`32` bytes).
    pub const SIZE: usize = NSTAT_COUNTS_WIRE_LEN;

    /// Constructs an `NstatCountsWire` counter snapshot descriptor.
    #[inline]
    pub const fn new(src_ref: u64, rx_packets: u64, rx_bytes: u64, tx_packets: u64) -> Self {
        Self {
            src_ref,
            rx_packets,
            rx_bytes,
            tx_packets,
        }
    }

    /// Encodes `self` into a 32-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; NSTAT_COUNTS_WIRE_LEN] {
        let mut out = [0u8; NSTAT_COUNTS_WIRE_LEN];
        out[0..8].copy_from_slice(&self.src_ref.to_le_bytes());
        out[8..16].copy_from_slice(&self.rx_packets.to_le_bytes());
        out[16..24].copy_from_slice(&self.rx_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.tx_packets.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `NstatCountsWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < NSTAT_COUNTS_WIRE_LEN {
            return None;
        }
        Some(Self {
            src_ref: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            rx_packets: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            rx_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            tx_packets: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 24-byte `/dev/nstat` `NSTAT_IOC_MPTCP_SUBFLOW` (`0xC018_4E03`) wire payload:
/// - `[0..4]`   `session_id: u32`          (MPTCP session handle; populated on `op == 1`)
/// - `[4..8]`   `op: u32`                  (`1=create_session`, `2=join_subflow`, `3=failover_send`, `4=close`)
/// - `[8..12]`  `subflow_if_idx: u32`      (subflow interface index to join or mark lossy)
/// - `[12..16]` `payload_bytes: u32`       (optional RTT us hint on `op == 2`; TX bytes on `op == 3`)
/// - `[16..20]` `out_active_subflows: u32` (active subflow count after `op == 2` / `op == 3`)
/// - `[20..24]` `out_selected_if: u32`     (lowest-RTT healthy `if_index` selected on `op == 3`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MptcpSubflowWire {
    pub session_id: u32,
    pub op: u32,
    pub subflow_if_idx: u32,
    pub payload_bytes: u32,
    pub out_active_subflows: u32,
    pub out_selected_if: u32,
}

const _: () = assert!(core::mem::size_of::<MptcpSubflowWire>() == MPTCP_SUBFLOW_WIRE_LEN);

impl MptcpSubflowWire {
    /// Serialized wire size of `MptcpSubflowWire` (`24` bytes).
    pub const SIZE: usize = MPTCP_SUBFLOW_WIRE_LEN;

    /// Constructs an `MptcpSubflowWire` request/response descriptor.
    #[inline]
    pub const fn new(
        session_id: u32,
        op: u32,
        subflow_if_idx: u32,
        payload_bytes: u32,
        out_active_subflows: u32,
        out_selected_if: u32,
    ) -> Self {
        Self {
            session_id,
            op,
            subflow_if_idx,
            payload_bytes,
            out_active_subflows,
            out_selected_if,
        }
    }

    /// Encodes `self` into a 24-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MPTCP_SUBFLOW_WIRE_LEN] {
        let mut out = [0u8; MPTCP_SUBFLOW_WIRE_LEN];
        out[0..4].copy_from_slice(&self.session_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.subflow_if_idx.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_active_subflows.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_selected_if.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `MptcpSubflowWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MPTCP_SUBFLOW_WIRE_LEN {
            return None;
        }
        Some(Self {
            session_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            op: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            subflow_if_idx: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            payload_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_active_subflows: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_selected_if: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
