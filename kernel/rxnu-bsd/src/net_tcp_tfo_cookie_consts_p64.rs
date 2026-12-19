#![forbid(unsafe_code)]

//! Fixed-width `48B` / `40B` `/dev/tcptfo` little-endian wire codecs
//! (`TcpTfoCookieIssueWire` & `TcpTfoZeroRttVerifyWire`).

use super::*;

/// 48-byte `/dev/tcptfo` `TCPTFO_IOC_ISSUE_ROTATE` (`0xC030_5401`) wire payload:
/// - `[0..4]`   `op: u32`               (`1 = ISSUE_COOKIE`, `2 = ROTATE_EPOCH_KEY`, `3 = SET_GLOBAL_STRICT`)
/// - `[4..8]`   `listener_id: u32`      (non-zero TFO listener identifier for `ISSUE_COOKIE` / `ROTATE_EPOCH_KEY`)
/// - `[8..10]`  `server_port: u16`      (local TCP listener port bound into the TFO cookie)
/// - `[10..12]` `flags: u16`            (request flags / strict enable flag for `SET_GLOBAL_STRICT`)
/// - `[12..16]` `reserved0: u32`        (reserved alignment padding)
/// - `[16..24]` `client_net_hash: u64`  (canonicalized client IP/prefix network hash)
/// - `[24..32]` `key_material_xor: u64` (caller entropy / key rotation XOR material)
/// - `[32..40]` `out_cookie64: u64`     (issued non-zero 64-bit `SipHash-2-4` TFO cookie)
/// - `[40..44]` `out_active_epoch: u32` (listener's current active key epoch)
/// - `[44..48]` `out_key_rotations: u32`(cumulative dual-epoch rolling key rotations)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpTfoCookieIssueWire {
    pub op: u32,
    pub listener_id: u32,
    pub server_port: u16,
    pub flags: u16,
    pub reserved0: u32,
    pub client_net_hash: u64,
    pub key_material_xor: u64,
    pub out_cookie64: u64,
    pub out_active_epoch: u32,
    pub out_key_rotations: u32,
}

const _: () = assert!(core::mem::size_of::<TcpTfoCookieIssueWire>() == TCPTFO_ISSUE_WIRE_LEN);

impl TcpTfoCookieIssueWire {
    /// Serialized wire size of `TcpTfoCookieIssueWire` (`48` bytes).
    pub const SIZE: usize = TCPTFO_ISSUE_WIRE_LEN;

    /// Returns a zero-initialized `TcpTfoCookieIssueWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            listener_id: 0,
            server_port: 0,
            flags: 0,
            reserved0: 0,
            client_net_hash: 0,
            key_material_xor: 0,
            out_cookie64: 0,
            out_active_epoch: 0,
            out_key_rotations: 0,
        }
    }

    /// Constructs a `TCPTFO_OP_ISSUE_COOKIE` (`1`) request.
    #[inline]
    pub const fn new_issue_cookie(
        listener_id: u32,
        server_port: u16,
        client_net_hash: u64,
        key_material_xor: u64,
    ) -> Self {
        Self {
            op: TCPTFO_OP_ISSUE_COOKIE,
            listener_id,
            server_port,
            client_net_hash,
            key_material_xor,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TCPTFO_OP_ROTATE_EPOCH_KEY` (`2`) request.
    #[inline]
    pub const fn new_rotate_epoch_key(
        listener_id: u32,
        server_port: u16,
        client_net_hash: u64,
        key_material_xor: u64,
    ) -> Self {
        Self {
            op: TCPTFO_OP_ROTATE_EPOCH_KEY,
            listener_id,
            server_port,
            client_net_hash,
            key_material_xor,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TCPTFO_OP_SET_GLOBAL_STRICT` (`3`) root-only policy request.
    #[inline]
    pub const fn new_set_global_strict(strict_enabled: bool) -> Self {
        Self {
            op: TCPTFO_OP_SET_GLOBAL_STRICT,
            flags: if strict_enabled { 1 } else { 0 },
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCPTFO_ISSUE_WIRE_LEN] {
        let mut out = [0u8; TCPTFO_ISSUE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.listener_id.to_le_bytes());
        out[8..10].copy_from_slice(&self.server_port.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved0.to_le_bytes());
        out[16..24].copy_from_slice(&self.client_net_hash.to_le_bytes());
        out[24..32].copy_from_slice(&self.key_material_xor.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_cookie64.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_active_epoch.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_key_rotations.to_le_bytes());
        out
    }

    /// Writes `self` in little-endian format into the leading `48` bytes of `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..TCPTFO_ISSUE_WIRE_LEN].copy_from_slice(&self.encode());
    }

    /// Decodes a 48-byte little-endian `TcpTfoCookieIssueWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCPTFO_ISSUE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            listener_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            server_port: u16::from_le_bytes([raw[8], raw[9]]),
            flags: u16::from_le_bytes([raw[10], raw[11]]),
            reserved0: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            client_net_hash: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            key_material_xor: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_cookie64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_active_epoch: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_key_rotations: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte `/dev/tcptfo` `TCPTFO_IOC_VERIFY_0RTT` (`0xC028_5402`) wire payload:
/// - `[0..4]`   `listener_id: u32`     (target `TCP Fast Open` listener identifier)
/// - `[4..8]`   `syn_isn: u32`         (inbound `SYN` Initial Sequence Number `SEG.SEQ`)
/// - `[8..12]`  `ts_val: u32`          (inbound `SYN` RFC 7323 TCP Timestamp `TSval`)
/// - `[12..14]` `server_port: u16`     (target local TCP listener port)
/// - `[14..16]` `payload_len: u16`     (`0-RTT` `SYN` data payload length, `<= 1_460` bytes)
/// - `[16..24]` `client_net_hash: u64` (canonicalized client IP/prefix network hash)
/// - `[24..32]` `cookie64: u64`        (presented 64-bit `TCP Fast Open` option `Kind = 34` cookie)
/// - `[32..36]` `out_verdict: u32`     (`1 = CURRENT_KEY`, `2 = PREV_KEY_REFRESH`, `0` on drop)
/// - `[36..40]` `out_replay_drops: u32`(cumulative `0-RTT` `(cookie64, syn_isn, ts_val)` replay drops)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpTfoZeroRttVerifyWire {
    pub listener_id: u32,
    pub syn_isn: u32,
    pub ts_val: u32,
    pub server_port: u16,
    pub payload_len: u16,
    pub client_net_hash: u64,
    pub cookie64: u64,
    pub out_verdict: u32,
    pub out_replay_drops: u32,
}

const _: () = assert!(core::mem::size_of::<TcpTfoZeroRttVerifyWire>() == TCPTFO_VERIFY_WIRE_LEN);

impl TcpTfoZeroRttVerifyWire {
    /// Serialized wire size of `TcpTfoZeroRttVerifyWire` (`40` bytes).
    pub const SIZE: usize = TCPTFO_VERIFY_WIRE_LEN;

    /// Returns a zero-initialized `TcpTfoZeroRttVerifyWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            listener_id: 0,
            syn_isn: 0,
            ts_val: 0,
            server_port: 0,
            payload_len: 0,
            client_net_hash: 0,
            cookie64: 0,
            out_verdict: 0,
            out_replay_drops: 0,
        }
    }

    /// Constructs a `TCPTFO_IOC_VERIFY_0RTT` request with zeroed output fields.
    #[inline]
    pub const fn new_verify(
        listener_id: u32,
        syn_isn: u32,
        ts_val: u32,
        server_port: u16,
        payload_len: u16,
        client_net_hash: u64,
        cookie64: u64,
    ) -> Self {
        Self {
            listener_id,
            syn_isn,
            ts_val,
            server_port,
            payload_len,
            client_net_hash,
            cookie64,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCPTFO_VERIFY_WIRE_LEN] {
        let mut out = [0u8; TCPTFO_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.listener_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.syn_isn.to_le_bytes());
        out[8..12].copy_from_slice(&self.ts_val.to_le_bytes());
        out[12..14].copy_from_slice(&self.server_port.to_le_bytes());
        out[14..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.client_net_hash.to_le_bytes());
        out[24..32].copy_from_slice(&self.cookie64.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_verdict.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_replay_drops.to_le_bytes());
        out
    }

    /// Writes `self` in little-endian format into the leading `40` bytes of `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..TCPTFO_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
    }

    /// Decodes a 40-byte little-endian `TcpTfoZeroRttVerifyWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCPTFO_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            listener_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            syn_isn: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ts_val: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            server_port: u16::from_le_bytes([raw[12], raw[13]]),
            payload_len: u16::from_le_bytes([raw[14], raw[15]]),
            client_net_hash: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            cookie64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_verdict: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_replay_drops: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
