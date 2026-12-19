#![forbid(unsafe_code)]

//! 40-byte `/dev/tcpao` `TCPAO_IOC_VERIFY_SEGMENT` (`0xC028_4102`) wire codec (`TcpAoSegmentVerifyWire`).

use super::TCPAO_VERIFY_WIRE_LEN;

/// 40-byte `/dev/tcpao` `TCPAO_IOC_VERIFY_SEGMENT` (`0xC028_4102`) wire payload:
/// - `[0..4]`   `conn_id: u32`            (protected TCP connection identifier)
/// - `[4..8]`   `tcp_seq: u32`            (segment 32-bit TCP `SEG.SEQ`)
/// - `[8..12]`  `ts_val: u32`             (RFC 7323 TCP Timestamps option `TSval`)
/// - `[12]`     `key_id: u8`              (RFC 5925 `TCP-AO` option `KeyID`)
/// - `[13]`     `seg_flags: u8`           (TCP header control flags, e.g., `TCP_FLAG_RST = 0x04`)
/// - `[14..16]` `reserved: u16`           (reserved alignment padding)
/// - `[16..24]` `mac64: u64`              (inbound 64-bit `TCP-AO` authentication tag)
/// - `[24..28]` `rcv_nxt: u32`            (receiver expected next sequence number `RCV.NXT`)
/// - `[28..32]` `out_accepted: u32`       (`1` if segment passed MAC + PAWS + RST guards, else `0`)
/// - `[32..36]` `out_mac_drops: u32`      (cumulative `TCP-AO` MAC / `KeyID` verification drops)
/// - `[36..40]` `out_paws_rst_drops: u32` (cumulative RFC 7323 `PAWS` & RFC 5961 blind `RST` drops)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpAoSegmentVerifyWire {
    pub conn_id: u32,
    pub tcp_seq: u32,
    pub ts_val: u32,
    pub key_id: u8,
    pub seg_flags: u8,
    pub reserved: u16,
    pub mac64: u64,
    pub rcv_nxt: u32,
    pub out_accepted: u32,
    pub out_mac_drops: u32,
    pub out_paws_rst_drops: u32,
}

const _: () = assert!(core::mem::size_of::<TcpAoSegmentVerifyWire>() == TCPAO_VERIFY_WIRE_LEN);

impl TcpAoSegmentVerifyWire {
    /// Serialized wire size of `TcpAoSegmentVerifyWire` (`40` bytes).
    pub const SIZE: usize = TCPAO_VERIFY_WIRE_LEN;

    /// Returns a zero-initialized `TcpAoSegmentVerifyWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            conn_id: 0,
            tcp_seq: 0,
            ts_val: 0,
            key_id: 0,
            seg_flags: 0,
            reserved: 0,
            mac64: 0,
            rcv_nxt: 0,
            out_accepted: 0,
            out_mac_drops: 0,
            out_paws_rst_drops: 0,
        }
    }

    /// Constructs a `TCPAO_IOC_VERIFY_SEGMENT` request with zeroed output fields.
    #[inline]
    pub const fn new_verify(
        conn_id: u32,
        tcp_seq: u32,
        ts_val: u32,
        key_id: u8,
        seg_flags: u8,
        mac64: u64,
        rcv_nxt: u32,
    ) -> Self {
        Self {
            conn_id,
            tcp_seq,
            ts_val,
            key_id,
            seg_flags,
            mac64,
            rcv_nxt,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCPAO_VERIFY_WIRE_LEN] {
        let mut out = [0u8; TCPAO_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.conn_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.tcp_seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.ts_val.to_le_bytes());
        out[12] = self.key_id;
        out[13] = self.seg_flags;
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..24].copy_from_slice(&self.mac64.to_le_bytes());
        out[24..28].copy_from_slice(&self.rcv_nxt.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_accepted.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_mac_drops.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_paws_rst_drops.to_le_bytes());
        out
    }

    /// Writes `self` in little-endian format into the leading `40` bytes of `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..TCPAO_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
    }

    /// Decodes a 40-byte little-endian `TcpAoSegmentVerifyWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCPAO_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            conn_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tcp_seq: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ts_val: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            key_id: raw[12],
            seg_flags: raw[13],
            reserved: u16::from_le_bytes([raw[14], raw[15]]),
            mac64: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            rcv_nxt: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_accepted: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_mac_drops: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_paws_rst_drops: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
