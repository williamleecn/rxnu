#![forbid(unsafe_code)]

//! Stage M157 (`v30.2.0`, Phase XXXII) — Darwin `pktap` (`DLT_PKTAP = 258` Process /
//! Effective-PID / UUID / `IFCQ` Traffic-Class BPF Packet Attribution Tap), Dual-Stack
//! `IGMPv3` / `MLDv2` (RFC 3376 / RFC 3810 `MCAST_INCLUDE` / `MCAST_EXCLUDE` Source-Specific
//! Multicast `SSM` Filter Engine `/dev/pktap`) `ioctl` Wire Codecs, &
//! `sysctl kern.pktap_mcast_summary` (`[1, 238]`).

/// Canonical Darwin `pktap` & Dual-Stack `IGMPv3` / `MLDv2` `SSM` control device (`/dev/pktap`).
pub const DEV_PKTAP_PATH: &str = "/dev/pktap";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.pktap_mcast_summary` (`[1, 238]`).
pub const KERN_PKTAP_MCAST_SUMMARY_OID: i32 = 238;

/// Darwin BPF link-layer header type `DLT_PKTAP` (`258`, `xnu/bsd/net/pktap.h`).
pub const DLT_PKTAP: u32 = 258;

/// Canonical Darwin `struct pktap_header` v2 fixed header length (`108` bytes).
pub const PKTAP_HDR_LEN_V2: u32 = 108;

/// Alias for canonical Darwin `pktap` v2 header byte length (`108` bytes).
pub const PKTAP_HDR_LEN: u32 = PKTAP_HDR_LEN_V2;

/// `pktap` packet flow direction `1`: inbound (`PTH_FLAG_DIR_IN`).
pub const PKTAP_DIR_IN: u8 = 1;

/// `pktap` packet flow direction `2`: outbound (`PTH_FLAG_DIR_OUT`).
pub const PKTAP_DIR_OUT: u8 = 2;

/// RFC 3376 (`IGMPv3`) / RFC 3810 (`MLDv2`) `MCAST_INCLUDE` (`1`) source filter mode.
pub const MCAST_INCLUDE: u8 = 1;

/// RFC 3376 (`IGMPv3`) / RFC 3810 (`MLDv2`) `MCAST_EXCLUDE` (`2`) source filter mode.
pub const MCAST_EXCLUDE: u8 = 2;

/// Darwin `AF_INET` (`2`) IPv4 (`IGMPv3`) address family constant.
pub const AF_INET_DARWIN: u16 = 2;

/// Darwin `AF_INET6` (`30`) IPv6 (`MLDv2`) address family constant.
pub const AF_INET6_DARWIN: u16 = 30;

/// `McastSsmFilterWire::op` (`1`): join or update `(if_index, group_key)` `SSM` source filter.
pub const SSM_OP_SET_SOURCE: u8 = 1;

/// `McastSsmFilterWire::op` (`2`): evaluate `(if_index, group_key, source_key)` `SSM` delivery.
pub const SSM_OP_CHECK_DELIVER: u8 = 2;

/// `McastSsmFilterWire::op` (`3`): leave `(if_index, group_key)` multicast group membership.
pub const SSM_OP_LEAVE_GROUP: u8 = 3;

/// Serialized wire length of `PktapCaptureWire` (`32` bytes).
pub const PKTAP_CAPTURE_WIRE_LEN: usize = 32;

/// Serialized wire length of `McastSsmFilterWire` (`32` bytes).
pub const MCAST_SSM_FILTER_WIRE_LEN: usize = 32;

/// `/dev/pktap` `_IOWR('P', 1, PktapCaptureWire)` (`0xC020_5001`): tap `DLT_PKTAP` attributed packet.
pub const PKTAP_IOC_TAP_PACKET: u64 = 0xC020_5001;

/// `/dev/pktap` `_IOWR('P', 2, McastSsmFilterWire)` (`0xC020_5002`): `IGMPv3` / `MLDv2` `SSM` filter op.
pub const PKTAP_IOC_SSM_GROUP: u64 = 0xC020_5002;

/// 32-byte `/dev/pktap` `PKTAP_IOC_TAP_PACKET` (`0xC020_5001`) wire payload:
/// - `[0..2]`   `if_index: u16`           (non-zero Darwin network interface index)
/// - `[2]`      `protocol_family: u8`     (`AF_INET = 2` / `AF_INET6 = 30` protocol family tag)
/// - `[3]`      `direction: u8`           (`PKTAP_DIR_IN = 1` or `PKTAP_DIR_OUT = 2`)
/// - `[4..8]`   `effective_pid: u32`      (attributed effective process identifier, `pth_epid`)
/// - `[8..12]`  `svc_class: u32`          (Darwin `IFCQ` / `SO_TRAFFIC_CLASS` service class, `pth_svc`)
/// - `[12..16]` `payload_len: u32`        (captured packet payload byte length `> 0`)
/// - `[16..24]` `proc_uuid_prefix: [u8; 8]` (64-bit prefix of attributed Mach-O `LC_UUID`, `pth_euuid`)
/// - `[24..28]` `out_hdr_len: u32`        (returned `PKTAP_HDR_LEN_V2 = 108`)
/// - `[28..32]` `out_dlt: u32`            (returned `DLT_PKTAP = 258`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PktapCaptureWire {
    pub if_index: u16,
    pub protocol_family: u8,
    pub direction: u8,
    pub effective_pid: u32,
    pub svc_class: u32,
    pub payload_len: u32,
    pub proc_uuid_prefix: [u8; 8],
    pub out_hdr_len: u32,
    pub out_dlt: u32,
}

const _: () = assert!(core::mem::size_of::<PktapCaptureWire>() == PKTAP_CAPTURE_WIRE_LEN);

impl PktapCaptureWire {
    /// Serialized wire size of `PktapCaptureWire` (`32` bytes).
    pub const SIZE: usize = PKTAP_CAPTURE_WIRE_LEN;

    /// Constructs a `PktapCaptureWire` `/dev/pktap` packet attribution tap descriptor.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        if_index: u16,
        protocol_family: u8,
        direction: u8,
        effective_pid: u32,
        svc_class: u32,
        payload_len: u32,
        proc_uuid_prefix: [u8; 8],
        out_hdr_len: u32,
        out_dlt: u32,
    ) -> Self {
        Self {
            if_index,
            protocol_family,
            direction,
            effective_pid,
            svc_class,
            payload_len,
            proc_uuid_prefix,
            out_hdr_len,
            out_dlt,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; PKTAP_CAPTURE_WIRE_LEN] {
        let mut out = [0u8; PKTAP_CAPTURE_WIRE_LEN];
        out[0..2].copy_from_slice(&self.if_index.to_le_bytes());
        out[2] = self.protocol_family;
        out[3] = self.direction;
        out[4..8].copy_from_slice(&self.effective_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.svc_class.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.proc_uuid_prefix);
        out[24..28].copy_from_slice(&self.out_hdr_len.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_dlt.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `PktapCaptureWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PKTAP_CAPTURE_WIRE_LEN {
            return None;
        }
        let mut proc_uuid_prefix = [0u8; 8];
        proc_uuid_prefix.copy_from_slice(&raw[16..24]);
        Some(Self {
            if_index: u16::from_le_bytes([raw[0], raw[1]]),
            protocol_family: raw[2],
            direction: raw[3],
            effective_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            svc_class: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            payload_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            proc_uuid_prefix,
            out_hdr_len: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_dlt: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 32-byte `/dev/pktap` `PKTAP_IOC_SSM_GROUP` (`0xC020_5002`) wire payload:
/// - `[0]`      `op: u8`                (`SSM_OP_SET_SOURCE = 1`, `CHECK_DELIVER = 2`, `LEAVE_GROUP = 3`)
/// - `[1]`      `filter_mode: u8`       (`MCAST_INCLUDE = 1` or `MCAST_EXCLUDE = 2`)
/// - `[2..4]`   `addr_family: u16`      (`AF_INET_DARWIN = 2` or `AF_INET6_DARWIN = 30`)
/// - `[4..8]`   `if_index: u32`         (non-zero multicast network interface index)
/// - `[8..16]`  `group_key: [u8; 8]`    (64-bit multicast group address key)
/// - `[16..24]` `source_key: [u8; 8]`   (64-bit unicast multicast-source address key)
/// - `[24..28]` `out_allowed: u32`      (`1` if packet delivery allowed by SSM filter, `0` if filtered)
/// - `[28..32]` `out_active_groups: u32` (active SSM multicast group memberships after operation)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McastSsmFilterWire {
    pub op: u8,
    pub filter_mode: u8,
    pub addr_family: u16,
    pub if_index: u32,
    pub group_key: [u8; 8],
    pub source_key: [u8; 8],
    pub out_allowed: u32,
    pub out_active_groups: u32,
}

const _: () = assert!(core::mem::size_of::<McastSsmFilterWire>() == MCAST_SSM_FILTER_WIRE_LEN);

impl McastSsmFilterWire {
    /// Serialized wire size of `McastSsmFilterWire` (`32` bytes).
    pub const SIZE: usize = MCAST_SSM_FILTER_WIRE_LEN;

    /// Constructs an `McastSsmFilterWire` `IGMPv3` / `MLDv2` `SSM` source filter command.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        op: u8,
        filter_mode: u8,
        addr_family: u16,
        if_index: u32,
        group_key: [u8; 8],
        source_key: [u8; 8],
        out_allowed: u32,
        out_active_groups: u32,
    ) -> Self {
        Self {
            op,
            filter_mode,
            addr_family,
            if_index,
            group_key,
            source_key,
            out_allowed,
            out_active_groups,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MCAST_SSM_FILTER_WIRE_LEN] {
        let mut out = [0u8; MCAST_SSM_FILTER_WIRE_LEN];
        out[0] = self.op;
        out[1] = self.filter_mode;
        out[2..4].copy_from_slice(&self.addr_family.to_le_bytes());
        out[4..8].copy_from_slice(&self.if_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.group_key);
        out[16..24].copy_from_slice(&self.source_key);
        out[24..28].copy_from_slice(&self.out_allowed.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_active_groups.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `McastSsmFilterWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MCAST_SSM_FILTER_WIRE_LEN {
            return None;
        }
        let mut group_key = [0u8; 8];
        group_key.copy_from_slice(&raw[8..16]);
        let mut source_key = [0u8; 8];
        source_key.copy_from_slice(&raw[16..24]);
        Some(Self {
            op: raw[0],
            filter_mode: raw[1],
            addr_family: u16::from_le_bytes([raw[2], raw[3]]),
            if_index: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            group_key,
            source_key,
            out_allowed: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_active_groups: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
