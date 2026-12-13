#![forbid(unsafe_code)]

//! Stage M197 (`v38.2.0`, RXNU Bicentennial Phase XL) — Darwin 24.2 / IETF RFC 5925
//! `TCP-AO` (`Kind = 29`, `HMAC-SHA256-96` Zero-Downtime `MKT` Rotation & `SNE`) +
//! RFC 7323 `PAWS-TSopt` & RFC 5961 Blind `RST` Spoof Guard (`/dev/tcpao` Character
//! Device `ioctl` Wire Codecs, Keyed MAC Helpers, and `sysctl [1, 278]`
//! `kern.net_tcp_ao_paws_summary`).

/// Canonical Darwin 24.2 / RFC 5925 `TCP-AO` & `PAWS` character device path.
pub const DEV_TCPAO_PATH: &str = "/dev/tcpao";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_tcp_ao_paws_summary` (`[1, 278]`).
pub const KERN_NET_TCP_AO_PAWS_SUMMARY_OID: i32 = 278;

/// Compatibility alias for `KERN_NET_TCP_AO_PAWS_SUMMARY_OID` (`278`).
pub const CTL_KERN_NET_TCP_AO_PAWS_SUMMARY: i32 = KERN_NET_TCP_AO_PAWS_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M197 (`"kern.net_tcp_ao_paws_summary"`).
pub const KERN_NET_TCP_AO_PAWS_SUMMARY_NAME: &str = "kern.net_tcp_ao_paws_summary";

/// Compatibility alias for `KERN_NET_TCP_AO_PAWS_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_TCP_AO_PAWS_SUMMARY_NAME: &str = KERN_NET_TCP_AO_PAWS_SUMMARY_NAME;

/// IETF RFC 5925 TCP Authentication Option (`TCP-AO`) TCP header option kind (`29`).
pub const TCPAO_KIND_OPT: u8 = 29;

/// Maximum concurrently tracked `TCP-AO` + `PAWS` protected connections (`32`).
pub const TCPAO_MAX_CONNS: usize = 32;

/// TCP header `FIN` control flag (`0x01`).
pub const TCP_FLAG_FIN: u8 = 0x01;

/// TCP header `SYN` control flag (`0x02`).
pub const TCP_FLAG_SYN: u8 = 0x02;

/// TCP header `RST` control flag (`0x04`) audited by the RFC 5961 exact-sequence blind `RST` guard.
pub const TCP_FLAG_RST: u8 = 0x04;

/// TCP header `PSH` control flag (`0x08`).
pub const TCP_FLAG_PSH: u8 = 0x08;

/// TCP header `ACK` control flag (`0x10`).
pub const TCP_FLAG_ACK: u8 = 0x10;

/// `TcpAoMktControlWire::op` (`1`): install or update a connection's primary Master Key Tuple (`MKT`).
pub const TCPAO_OP_INSTALL_MKT: u32 = 1;

/// `TcpAoMktControlWire::op` (`2`): zero-downtime `RNextKeyID` rotation preserving previous `MKT` in backup slot.
pub const TCPAO_OP_ROTATE_RNEXT: u32 = 2;

/// `TcpAoMktControlWire::op` (`3`): root-only global `TCP-AO` strict policy toggle (`caller_euid == 0`).
pub const TCPAO_OP_SET_GLOBAL_STRICT: u32 = 3;

/// Canonical sample `tcp_seq` (`1_000`) used to compute `TcpAoMktControlWire::out_sample_mac64`.
pub const TCPAO_SAMPLE_TCP_SEQ: u32 = 1_000;

/// Canonical sample RFC 7323 `TSval` (`5_000`) used to compute `TcpAoMktControlWire::out_sample_mac64`.
pub const TCPAO_SAMPLE_TS_VAL: u32 = 5_000;

/// Serialized wire length (`48` bytes) of `TcpAoMktControlWire`.
pub const TCPAO_MKT_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `TcpAoSegmentVerifyWire`.
pub const TCPAO_VERIFY_WIRE_LEN: usize = 40;

/// `/dev/tcpao` `_IOWR('A', 1, TcpAoMktControlWire)` (`0xC030_4101`, `48` bytes):
/// install primary `MKT`, perform zero-downtime `RNextKeyID` rotation, or configure global strict mode.
pub const TCPAO_IOC_MKT_CONTROL: u64 = 0xC030_4101;

/// `/dev/tcpao` `_IOWR('A', 2, TcpAoSegmentVerifyWire)` (`0xC028_4102`, `40` bytes):
/// authenticate an inbound `TCP-AO` segment and enforce RFC 7323 `PAWS` + RFC 5961 blind `RST` guards.
pub const TCPAO_IOC_VERIFY_SEGMENT: u64 = 0xC028_4102;

/// SHA-256 initial fractional square-root mixing constant `H0..H1` (`0x6a09e667bb67ae85`) for domain separation.
const SHA256_MIX_C0: u64 = 0x6a09_e667_bb67_ae85;

/// SHA-256 initial fractional square-root mixing constant `H2..H3` (`0x3c6ef372a54ff53a`) for domain separation.
const SHA256_MIX_C1: u64 = 0x3c6e_f372_a54f_f53a;

/// Constant-time 64-bit equality comparison using bitwise XOR (`(a ^ b) == 0`).
#[inline]
pub const fn constant_time_u64_eq(a: u64, b: u64) -> bool {
    (a ^ b) == 0
}

/// Constant-time 8-bit equality comparison using bitwise XOR (`(a ^ b) == 0`).
#[inline]
pub const fn constant_time_u8_eq(a: u8, b: u8) -> bool {
    (a ^ b) == 0
}

#[inline]
const fn sipround(mut v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64, u64, u64) {
    v0 = v0.wrapping_add(v1);
    v1 = v1.rotate_left(13);
    v1 ^= v0;
    v0 = v0.rotate_left(32);

    v2 = v2.wrapping_add(v3);
    v3 = v3.rotate_left(16);
    v3 ^= v2;

    v0 = v0.wrapping_add(v3);
    v3 = v3.rotate_left(21);
    v3 ^= v0;

    v2 = v2.wrapping_add(v1);
    v1 = v1.rotate_left(17);
    v1 ^= v2;
    v2 = v2.rotate_left(32);

    (v0, v1, v2, v3)
}

/// Pure-safe-Rust **SipHash-2-4** 64-bit keyed pseudorandom function (Aumasson & Bernstein).
pub const fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let len = msg.len();
    let full_end = len & !7;
    let mut offset = 0usize;

    while offset < full_end {
        let m = (msg[offset] as u64)
            | ((msg[offset + 1] as u64) << 8)
            | ((msg[offset + 2] as u64) << 16)
            | ((msg[offset + 3] as u64) << 24)
            | ((msg[offset + 4] as u64) << 32)
            | ((msg[offset + 5] as u64) << 40)
            | ((msg[offset + 6] as u64) << 48)
            | ((msg[offset + 7] as u64) << 56);
        v3 ^= m;
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        v0 ^= m;
        offset += 8;
    }

    let mut b = ((len & 0xff) as u64) << 56;
    let rem = len - full_end;
    let mut idx = 0usize;
    while idx < rem {
        b |= (msg[full_end + idx] as u64) << (idx * 8);
        idx += 1;
    }

    v3 ^= b;
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xff;
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Pure-safe-Rust deterministic RFC 5925 `TCP-AO` (`Kind = 29`, `HMAC-SHA256-96` truncated 64-bit
/// wire tag) MAC generator over `(secret_lo, secret_hi, conn_id, sne_epoch, key_id, tcp_seq, ts_val, seg_flags)`.
///
/// Uses double-round `SipHash-2-4` + SHA-256 IV domain-separated mixing over the canonical 19-byte
/// `TCP-AO` pseudo-header + `SNE` + `TSval` + flags frame, guaranteeing a non-zero 64-bit tag.
#[allow(clippy::too_many_arguments)]
pub const fn compute_tcpao_mac64(
    secret_lo: u64,
    secret_hi: u64,
    conn_id: u32,
    sne_epoch: u32,
    key_id: u8,
    tcp_seq: u32,
    ts_val: u32,
    seg_flags: u8,
) -> u64 {
    let cid = conn_id.to_le_bytes();
    let sne = sne_epoch.to_le_bytes();
    let seq = tcp_seq.to_le_bytes();
    let tsv = ts_val.to_le_bytes();

    let frame: [u8; 19] = [
        TCPAO_KIND_OPT,
        key_id,
        seg_flags,
        cid[0],
        cid[1],
        cid[2],
        cid[3],
        sne[0],
        sne[1],
        sne[2],
        sne[3],
        seq[0],
        seq[1],
        seq[2],
        seq[3],
        tsv[0],
        tsv[1],
        tsv[2],
        tsv[3],
    ];

    let inner = siphash24(secret_lo, secret_hi, &frame);
    let outer_k0 = secret_hi.wrapping_add(SHA256_MIX_C0) ^ inner.rotate_left(17);
    let outer_k1 = secret_lo.wrapping_add(SHA256_MIX_C1) ^ inner;
    let p = inner.to_le_bytes();
    let outer_frame: [u8; 27] = [
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], frame[0], frame[1], frame[2], frame[3],
        frame[4], frame[5], frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18],
    ];
    let tag = siphash24(outer_k0, outer_k1, &outer_frame);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 48-byte `/dev/tcpao` `TCPAO_IOC_MKT_CONTROL` (`0xC030_4101`) wire payload:
/// - `[0..4]`   `op: u32`                (`1 = INSTALL_MKT`, `2 = ROTATE_RNEXT`, `3 = SET_GLOBAL_STRICT`)
/// - `[4..8]`   `conn_id: u32`           (non-zero TCP connection identifier for `INSTALL_MKT` / `ROTATE_RNEXT`)
/// - `[8]`      `send_key_id: u8`        (outbound RFC 5925 `KeyID`)
/// - `[9]`      `rnext_key_id: u8`       (advertised RFC 5925 `RNextKeyID`)
/// - `[10..12]` `sample_seg_flags: u16`  (low byte used for `out_sample_mac64` at `tcp_seq = 1000, ts_val = 5000`)
/// - `[12..16]` `sne_epoch: u32`         (32-bit Sequence Number Extension rollover epoch)
/// - `[16..24]` `mkt_secret_lo: u64`     (lower 64 bits of 128-bit traffic key / MKT secret)
/// - `[24..32]` `mkt_secret_hi: u64`     (upper 64 bits of 128-bit traffic key / MKT secret)
/// - `[32..40]` `out_sample_mac64: u64`  (computed 64-bit MAC for `(tcp_seq = 1000, ts_val = 5000, sample_seg_flags as u8)`)
/// - `[40..44]` `out_active_conns: u32`  (currently active `TCP-AO` connections)
/// - `[44..48]` `out_mkt_rotations: u32` (cumulative zero-downtime `MKT` rotations)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpAoMktControlWire {
    pub op: u32,
    pub conn_id: u32,
    pub send_key_id: u8,
    pub rnext_key_id: u8,
    pub sample_seg_flags: u16,
    pub sne_epoch: u32,
    pub mkt_secret_lo: u64,
    pub mkt_secret_hi: u64,
    pub out_sample_mac64: u64,
    pub out_active_conns: u32,
    pub out_mkt_rotations: u32,
}

const _: () = assert!(core::mem::size_of::<TcpAoMktControlWire>() == TCPAO_MKT_WIRE_LEN);

impl TcpAoMktControlWire {
    /// Serialized wire size of `TcpAoMktControlWire` (`48` bytes).
    pub const SIZE: usize = TCPAO_MKT_WIRE_LEN;

    /// Returns a zero-initialized `TcpAoMktControlWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            conn_id: 0,
            send_key_id: 0,
            rnext_key_id: 0,
            sample_seg_flags: 0,
            sne_epoch: 0,
            mkt_secret_lo: 0,
            mkt_secret_hi: 0,
            out_sample_mac64: 0,
            out_active_conns: 0,
            out_mkt_rotations: 0,
        }
    }

    /// Constructs a `TCPAO_OP_INSTALL_MKT` (`1`) request with zeroed output fields.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_install_mkt(
        conn_id: u32,
        send_key_id: u8,
        rnext_key_id: u8,
        sample_seg_flags: u16,
        sne_epoch: u32,
        mkt_secret_lo: u64,
        mkt_secret_hi: u64,
    ) -> Self {
        Self {
            op: TCPAO_OP_INSTALL_MKT,
            conn_id,
            send_key_id,
            rnext_key_id,
            sample_seg_flags,
            sne_epoch,
            mkt_secret_lo,
            mkt_secret_hi,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TCPAO_OP_ROTATE_RNEXT` (`2`) zero-downtime MKT rotation request.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_rotate_rnext(
        conn_id: u32,
        send_key_id: u8,
        rnext_key_id: u8,
        sample_seg_flags: u16,
        sne_epoch: u32,
        mkt_secret_lo: u64,
        mkt_secret_hi: u64,
    ) -> Self {
        Self {
            op: TCPAO_OP_ROTATE_RNEXT,
            conn_id,
            send_key_id,
            rnext_key_id,
            sample_seg_flags,
            sne_epoch,
            mkt_secret_lo,
            mkt_secret_hi,
            ..Self::zeroed()
        }
    }

    /// Constructs a `TCPAO_OP_SET_GLOBAL_STRICT` (`3`) root-only policy request.
    #[inline]
    pub const fn new_set_global_strict(strict_enabled: bool) -> Self {
        Self {
            op: TCPAO_OP_SET_GLOBAL_STRICT,
            sample_seg_flags: if strict_enabled { 1 } else { 0 },
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCPAO_MKT_WIRE_LEN] {
        let mut out = [0u8; TCPAO_MKT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.conn_id.to_le_bytes());
        out[8] = self.send_key_id;
        out[9] = self.rnext_key_id;
        out[10..12].copy_from_slice(&self.sample_seg_flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.sne_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.mkt_secret_lo.to_le_bytes());
        out[24..32].copy_from_slice(&self.mkt_secret_hi.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_sample_mac64.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_active_conns.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_mkt_rotations.to_le_bytes());
        out
    }

    /// Writes `self` in little-endian format into the leading `48` bytes of `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..TCPAO_MKT_WIRE_LEN].copy_from_slice(&self.encode());
    }

    /// Decodes a 48-byte little-endian `TcpAoMktControlWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCPAO_MKT_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            conn_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            send_key_id: raw[8],
            rnext_key_id: raw[9],
            sample_seg_flags: u16::from_le_bytes([raw[10], raw[11]]),
            sne_epoch: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mkt_secret_lo: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            mkt_secret_hi: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_sample_mac64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_active_conns: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_mkt_rotations: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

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
