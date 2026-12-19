#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `net_mptcp_blest_consts.rs`.

use super::{
    MPSCHED_OP_ISSUE_ADD_ADDR_HMAC,
    MPSCHED_OP_SET_GLOBAL_POLICY,
    MPSCHED_OP_VERIFY_AND_PRIO,
    MPTCP_ADDR_HMAC_WIRE_LEN,
};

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
