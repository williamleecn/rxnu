#![forbid(unsafe_code)]

//! Stage M142 (`v27.2.0`, Phase XXIX) — Darwin `if_bond` (`bond0..bond3` IEEE `802.3ad` LACP
//! Link Aggregator, `xnu/bsd/net/if_bond_var.h`), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2` RFC 2367
//! `SADB` Security Association Database, `xnu/bsd/net/pfkeyv2.h`), `IPsec ESP` (`IPPROTO_ESP = 50`
//! RFC 4303 64-bit Sliding Anti-Replay Window & AEAD Frame Validator), `/dev/ipsec` Character
//! Device `ioctl` Wire Codecs, & `sysctl kern.bond_ipsec_esp_summary` (`[1, 223]`).

/// Canonical Darwin IPsec & LACP bond control character device path (`/dev/ipsec`).
pub const DEV_IPSEC_PATH: &str = "/dev/ipsec";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.bond_ipsec_esp_summary` (`[1, 223]`).
pub const KERN_BOND_IPSEC_ESP_SUMMARY_OID: i32 = 223;

/// Darwin `AF_KEY` Key Management socket address family (`AF_KEY = 29`, `xnu/bsd/sys/socket.h`).
pub const AF_KEY_DARWIN: i32 = 29;

/// Darwin `PF_KEY` Key Management protocol family alias (`PF_KEY = AF_KEY = 29`).
pub const PF_KEY_DARWIN: i32 = AF_KEY_DARWIN;

/// RFC 2367 `PF_KEY_V2` protocol version (`2`, `xnu/bsd/net/pfkeyv2.h`).
pub const PF_KEY_V2: u8 = 2;

/// Darwin / IANA IPv4 & IPv6 Encapsulating Security Payload protocol number (`IPPROTO_ESP = 50`).
pub const IPPROTO_ESP_DARWIN: u8 = 50;

/// Alias for `IPPROTO_ESP_DARWIN` (`50`, RFC 4303 Encapsulating Security Payload).
pub const IPPROTO_ESP: u8 = IPPROTO_ESP_DARWIN;

/// `PF_KEY_V2` `SADB_ADD` message type (`3`): insert a mature Security Association into SADB.
pub const SADB_ADD: u8 = 3;

/// `PF_KEY_V2` `SADB_DELETE` message type (`4`): delete an existing Security Association by SPI.
pub const SADB_DELETE: u8 = 4;

/// `PF_KEY_V2` `SADB_GET` message type (`5`): retrieve a Security Association from SADB.
pub const SADB_GET: u8 = 5;

/// `PF_KEY_V2` authentication algorithm identifier for `HMAC-SHA-256-128` (`5`).
pub const SADB_AALG_SHA256HMAC: u8 = 5;

/// `PF_KEY_V2` AEAD encryption algorithm identifier for `AES-GCM` with 16-byte ICV (`20`).
pub const SADB_EALG_AES_GCM16: u8 = 20;

/// Maximum Darwin `if_bond` link aggregation interfaces (`bond0..bond3`).
pub const MAX_BOND_UNITS: usize = 4;

/// `if_bond` IEEE `802.3ad` dynamic LACP link aggregation mode (`1`).
pub const BOND_MODE_LACP: u32 = 1;

/// `if_bond` static round-robin / hash link aggregation mode (`2`).
pub const BOND_MODE_STATIC: u32 = 2;

/// Minimum non-reserved RFC 4303 Security Parameter Index (`SPI >= 256`; `0..=255` reserved by IANA).
pub const ESP_MIN_VALID_SPI: u32 = 256;

/// RFC 4303 sliding anti-replay window width in sequence numbers (`64` bits).
pub const ESP_ANTI_REPLAY_WINDOW_BITS: u64 = 64;

/// `BondLacpCfgWire::op` (`1`): create `bond{bond_unit}` in IEEE `802.3ad` LACP (or static) mode.
pub const BOND_OP_CREATE_LACP: u32 = 1;

/// `BondLacpCfgWire::op` (`2`): add a distributing member port (`port_id >= 1`) to `bond{bond_unit}`.
pub const BOND_OP_ADD_PORT: u32 = 2;

/// `BondLacpCfgWire::op` (`3`): deterministically select an egress member port via LACP flow hash.
pub const BOND_OP_HASH_SELECT: u32 = 3;

/// `BondLacpCfgWire::op` (`4`): tear down and destroy `bond{bond_unit}`.
pub const BOND_OP_DESTROY: u32 = 4;

/// `IpsecSadbWire::op` (`1`): add an `IPPROTO_ESP` (`50`) Security Association to the kernel SADB.
pub const SADB_WIRE_OP_ADD: u32 = 1;

/// `IpsecSadbWire::op` (`2`): delete an `IPPROTO_ESP` (`50`) Security Association by `spi_be`.
pub const SADB_WIRE_OP_DELETE: u32 = 2;

/// Serialized wire length of `BondLacpCfgWire` (`16` bytes).
pub const BOND_LACP_CFG_WIRE_LEN: usize = 16;

/// Serialized wire length of `IpsecSadbWire` (`24` bytes).
pub const IPSEC_SADB_WIRE_LEN: usize = 24;

/// Serialized wire length of `IpsecEspSeqWire` (`16` bytes).
pub const IPSEC_ESP_SEQ_WIRE_LEN: usize = 16;

/// `/dev/ipsec` `_IOWR('S', 1, BondLacpCfgWire)` (`0xC010_5301`): configure/query `bond0..bond3` LACP.
pub const IPSEC_IOC_BOND_CFG: u64 = 0xC010_5301;

/// `/dev/ipsec` `_IOWR('S', 2, IpsecSadbWire)` (`0xC018_5302`): add/delete `PF_KEY_V2` SADB ESP SAs.
pub const IPSEC_IOC_SADB_SA: u64 = 0xC018_5302;

/// `/dev/ipsec` `_IOWR('S', 3, IpsecEspSeqWire)` (`0xC010_5303`): verify & advance RFC 4303 ESP replay window.
pub const IPSEC_IOC_ESP_VERIFY_SEQ: u64 = 0xC010_5303;

/// 16-byte `/dev/ipsec` `IPSEC_IOC_BOND_CFG` (`0xC010_5301`) wire payload:
/// - `[0..4]`   `bond_unit: u32`         (`0..=3` for `bond0..bond3`)
/// - `[4..8]`   `op: u32`                (`1=create_lacp`, `2=add_port`, `3=hash_select`, `4=destroy`)
/// - `[8..12]`  `port_or_flow_hash: u32` (mode on `op==1`, `port_id` on `op==2`, `flow_hash` on `op==3`)
/// - `[12..16]` `out_selected_port: u32` (active port count on `op==2`, selected port ID on `op==3`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BondLacpCfgWire {
    pub bond_unit: u32,
    pub op: u32,
    pub port_or_flow_hash: u32,
    pub out_selected_port: u32,
}

const _: () = assert!(core::mem::size_of::<BondLacpCfgWire>() == BOND_LACP_CFG_WIRE_LEN);

impl BondLacpCfgWire {
    /// Serialized wire size of `BondLacpCfgWire` (`16` bytes).
    pub const SIZE: usize = BOND_LACP_CFG_WIRE_LEN;

    /// Constructs a `BondLacpCfgWire` request/response descriptor.
    #[inline]
    pub const fn new(
        bond_unit: u32,
        op: u32,
        port_or_flow_hash: u32,
        out_selected_port: u32,
    ) -> Self {
        Self {
            bond_unit,
            op,
            port_or_flow_hash,
            out_selected_port,
        }
    }

    /// Encodes `self` into a 16-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; BOND_LACP_CFG_WIRE_LEN] {
        let mut out = [0u8; BOND_LACP_CFG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bond_unit.to_le_bytes());
        out[4..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.port_or_flow_hash.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_selected_port.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `BondLacpCfgWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < BOND_LACP_CFG_WIRE_LEN {
            return None;
        }
        Some(Self {
            bond_unit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            op: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            port_or_flow_hash: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_selected_port: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 24-byte `/dev/ipsec` `IPSEC_IOC_SADB_SA` (`0xC018_5302`) wire payload:
/// - `[0..4]`   `op: u32`         (`1 = add`, `2 = delete`)
/// - `[4..8]`   `spi_be: u32`     (ESP Security Parameter Index `>= 256`)
/// - `[8..12]`  `dst_ipv4: [u8; 4]` (peer destination IPv4 address; non-zero on `op == 1`)
/// - `[12]`     `ealg: u8`        (PF_KEY_V2 encryption algorithm, e.g. `SADB_EALG_AES_GCM16 = 20`)
/// - `[13]`     `aalg: u8`        (PF_KEY_V2 auth algorithm, e.g. `SADB_AALG_SHA256HMAC = 5`)
/// - `[14..16]` `replay_win: u16` (sliding anti-replay window size hint, e.g. `64`)
/// - `[16..24]` `key_tag: u64`    (non-zero AEAD key material identifier tag)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpsecSadbWire {
    pub op: u32,
    pub spi_be: u32,
    pub dst_ipv4: [u8; 4],
    pub ealg: u8,
    pub aalg: u8,
    pub replay_win: u16,
    pub key_tag: u64,
}

const _: () = assert!(core::mem::size_of::<IpsecSadbWire>() == IPSEC_SADB_WIRE_LEN);

impl IpsecSadbWire {
    /// Serialized wire size of `IpsecSadbWire` (`24` bytes).
    pub const SIZE: usize = IPSEC_SADB_WIRE_LEN;

    /// Constructs an `IpsecSadbWire` SADB mutation descriptor.
    #[inline]
    pub const fn new(
        op: u32,
        spi_be: u32,
        dst_ipv4: [u8; 4],
        ealg: u8,
        aalg: u8,
        replay_win: u16,
        key_tag: u64,
    ) -> Self {
        Self {
            op,
            spi_be,
            dst_ipv4,
            ealg,
            aalg,
            replay_win,
            key_tag,
        }
    }

    /// Encodes `self` into a 24-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; IPSEC_SADB_WIRE_LEN] {
        let mut out = [0u8; IPSEC_SADB_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.spi_be.to_le_bytes());
        out[8..12].copy_from_slice(&self.dst_ipv4);
        out[12] = self.ealg;
        out[13] = self.aalg;
        out[14..16].copy_from_slice(&self.replay_win.to_le_bytes());
        out[16..24].copy_from_slice(&self.key_tag.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `IpsecSadbWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IPSEC_SADB_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            spi_be: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            dst_ipv4: [raw[8], raw[9], raw[10], raw[11]],
            ealg: raw[12],
            aalg: raw[13],
            replay_win: u16::from_le_bytes([raw[14], raw[15]]),
            key_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 16-byte `/dev/ipsec` `IPSEC_IOC_ESP_VERIFY_SEQ` (`0xC010_5303`) wire payload:
/// - `[0..4]`   `spi_be: u32`        (target ESP Security Parameter Index)
/// - `[4..12]`  `seq_no: u64`        (64-bit Extended Sequence Number `>= 1`)
/// - `[12..16]` `payload_bytes: u32` (authenticated AEAD ESP payload byte count)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpsecEspSeqWire {
    pub spi_be: u32,
    pub seq_no: u64,
    pub payload_bytes: u32,
}

impl IpsecEspSeqWire {
    /// Serialized wire size of `IpsecEspSeqWire` (`16` bytes).
    pub const SIZE: usize = IPSEC_ESP_SEQ_WIRE_LEN;

    /// Constructs an `IpsecEspSeqWire` sequence verification descriptor.
    #[inline]
    pub const fn new(spi_be: u32, seq_no: u64, payload_bytes: u32) -> Self {
        Self {
            spi_be,
            seq_no,
            payload_bytes,
        }
    }

    /// Encodes `self` into a 16-byte little-endian buffer (`[0..4] spi_be`, `[4..12] seq_no`, `[12..16] payload_bytes`).
    #[inline]
    pub fn encode(&self) -> [u8; IPSEC_ESP_SEQ_WIRE_LEN] {
        let mut out = [0u8; IPSEC_ESP_SEQ_WIRE_LEN];
        out[0..4].copy_from_slice(&self.spi_be.to_le_bytes());
        out[4..12].copy_from_slice(&self.seq_no.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `IpsecEspSeqWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IPSEC_ESP_SEQ_WIRE_LEN {
            return None;
        }
        Some(Self {
            spi_be: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            seq_no: u64::from_le_bytes([
                raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
            ]),
            payload_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

// --- Wave 28 Track 7 (Phase 174): Apple XNU xnu-12377.121.6 if_bond_var.h / lacp.h ---

// `if_bond_req.ibr_op` operations (`xnu/bsd/net/if_bond_var.h`).
pub const IF_BOND_OP_ADD_INTERFACE: u32 = 1;
pub const IF_BOND_OP_REMOVE_INTERFACE: u32 = 2;
pub const IF_BOND_OP_GET_STATUS: u32 = 3;
pub const IF_BOND_OP_SET_VERBOSE: u32 = 4;
pub const IF_BOND_OP_SET_MODE: u32 = 5;

// `if_bond` aggregation modes (`xnu/bsd/net/if_bond_var.h`).
pub const IF_BOND_MODE_LACP: u8 = 0;
pub const IF_BOND_MODE_STATIC: u8 = 1;

// `if_bond_status.ibs_selected_state` values (`xnu/bsd/net/if_bond_var.h`).
pub const IF_BOND_STATUS_SELECTED_STATE_UNSELECTED: u8 = 0;
pub const IF_BOND_STATUS_SELECTED_STATE_SELECTED: u8 = 1;
pub const IF_BOND_STATUS_SELECTED_STATE_STANDBY: u8 = 2;

// `if_bond_status_req.ibsr_version` (`xnu/bsd/net/if_bond_var.h`).
pub const IF_BOND_STATUS_REQ_VERSION: i32 = 1;

// IEEE 802.3ad LACPDU header & TLV constants (`xnu/bsd/net/lacp.h`).
pub const LACPDU_VERSION_1: u8 = 1;
pub const LACPDU_TLV_TYPE_TERMINATOR: u8 = 0x00;
pub const LACPDU_TLV_TYPE_ACTOR: u8 = 0x01;
pub const LACPDU_TLV_TYPE_PARTNER: u8 = 0x02;
pub const LACPDU_TLV_TYPE_COLLECTOR: u8 = 0x03;
pub const LACPDU_ACTOR_TLV_LENGTH: u8 = 20;
pub const LACPDU_PARTNER_TLV_LENGTH: u8 = 20;
pub const LACPDU_COLLECTOR_TLV_LENGTH: u8 = 16;

// IEEE 802.3ad LACP actor/partner state bits (`xnu/bsd/net/lacp.h`).
pub const LACP_ACTOR_PARTNER_STATE_LACP_ACTIVITY: u8 = 0x01;
pub const LACP_ACTOR_PARTNER_STATE_LACP_TIMEOUT: u8 = 0x02;
pub const LACP_ACTOR_PARTNER_STATE_AGGREGATION: u8 = 0x04;
pub const LACP_ACTOR_PARTNER_STATE_SYNCHRONIZATION: u8 = 0x08;
pub const LACP_ACTOR_PARTNER_STATE_COLLECTING: u8 = 0x10;
pub const LACP_ACTOR_PARTNER_STATE_DISTRIBUTING: u8 = 0x20;
pub const LACP_ACTOR_PARTNER_STATE_DEFAULTED: u8 = 0x40;
pub const LACP_ACTOR_PARTNER_STATE_EXPIRED: u8 = 0x80;

/// Returns `true` when an LACP port is in sync, collecting, and distributing.
#[inline]
pub const fn lacp_state_is_forwarding(state: u8) -> bool {
    const MASK: u8 = LACP_ACTOR_PARTNER_STATE_SYNCHRONIZATION
        | LACP_ACTOR_PARTNER_STATE_COLLECTING
        | LACP_ACTOR_PARTNER_STATE_DISTRIBUTING;
    (state & MASK) == MASK
}
