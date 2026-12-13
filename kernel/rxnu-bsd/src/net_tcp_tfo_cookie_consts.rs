#![forbid(unsafe_code)]

//! Stage M202 (`v39.2.0`, Phase XLI) — Darwin 24.2 / IETF RFC 7413 `TCP Fast Open`
//! (`SipHash-2-4` Dual-Epoch Rolling `SYN` Cookie Issuer, `0-RTT` Idempotent Replay
//! Filter & Amplification Guard `/dev/tcptfo`, `sysctl [1, 283]`
//! `kern.net_tcp_tfo_cookie_summary`) Constants, `SipHash-2-4` Cookie Helpers, and
//! Fixed-Width `48B` / `40B` Little-Endian Wire Codecs.

/// Canonical Darwin 24.2 / IETF RFC 7413 `TCP Fast Open` character device path.
pub const DEV_TCPTFO_PATH: &str = "/dev/tcptfo";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_tcp_tfo_cookie_summary` (`[1, 283]`).
pub const KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID: i32 = 283;

/// Compatibility alias for `KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID` (`283`).
pub const CTL_KERN_NET_TCP_TFO_COOKIE_SUMMARY: i32 = KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M202 (`"kern.net_tcp_tfo_cookie_summary"`).
pub const KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME: &str = "kern.net_tcp_tfo_cookie_summary";

/// Compatibility alias for `KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME: &str = KERN_NET_TCP_TFO_COOKIE_SUMMARY_NAME;

/// IETF RFC 7413 `TCP Fast Open` TCP header option kind (`34`).
pub const TCPOPT_FASTOPEN_KIND: u8 = 34;

/// Standard 64-bit (`8`-byte) RFC 7413 `TCP Fast Open` cookie length.
pub const TFO_COOKIE_LEN: usize = 8;

/// Maximum allowed unverified `0-RTT` `SYN` payload budget in bytes (`1_460`, 1 Ethernet MSS).
pub const TFO_MAX_ZERO_RTT_PAYLOAD: u16 = 1_460;

/// Maximum concurrently bound `TCP Fast Open` listener entries (`32`).
pub const TFO_MAX_LISTENERS: usize = 32;

/// Per-listener sliding anti-replay ring capacity for `(cookie64, syn_isn, ts_val)` tuples (`64`).
pub const TFO_REPLAY_RING_CAPACITY: usize = 64;

/// Initial key epoch assigned when a `TCP Fast Open` listener is first bound (`1`).
pub const TFO_INITIAL_EPOCH: u32 = 1;

/// Default per-boot `SipHash-2-4` secret key half `k0` (`"RXNU39TF"`).
pub const TFO_DEFAULT_SECRET_K0: u64 = 0x5258_4E55_3339_5446;

/// Default per-boot `SipHash-2-4` secret key half `k1` (`"FASTOPEN"`).
pub const TFO_DEFAULT_SECRET_K1: u64 = 0x4641_5354_4F50_454E;

/// `TcpTfoCookieIssueWire::op` (`1`): bind/update listener and issue deterministic 64-bit `SipHash-2-4` TFO cookie.
pub const TCPTFO_OP_ISSUE_COOKIE: u32 = 1;

/// `TcpTfoCookieIssueWire::op` (`2`): roll `prev_key = active_key`, derive `active_epoch + 1` key, and issue fresh cookie.
pub const TCPTFO_OP_ROTATE_EPOCH_KEY: u32 = 2;

/// `TcpTfoCookieIssueWire::op` (`3`): root-only (`caller_euid == 0`) global `TCP Fast Open` strict mode toggle.
pub const TCPTFO_OP_SET_GLOBAL_STRICT: u32 = 3;

/// `TcpTfoZeroRttVerifyWire::out_verdict` (`1`): `0-RTT` accepted under current `active_key` (`active_epoch`).
pub const TFO_VERDICT_0RTT_CURRENT_KEY: u32 = 1;

/// `TcpTfoZeroRttVerifyWire::out_verdict` (`2`): `0-RTT` accepted seamlessly under grace-window `prev_key` (`active_epoch - 1`).
pub const TFO_VERDICT_0RTT_PREV_KEY_REFRESH: u32 = 2;

/// Serialized wire length (`48` bytes) of `TcpTfoCookieIssueWire`.
pub const TCPTFO_ISSUE_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `TcpTfoZeroRttVerifyWire`.
pub const TCPTFO_VERIFY_WIRE_LEN: usize = 40;

/// `/dev/tcptfo` `_IOWR('T', 1, TcpTfoCookieIssueWire)` (`0xC030_5401`, `48` bytes):
/// issue an RFC 7413 `SYN` cookie, rotate dual-epoch rolling keys, or toggle global strict policy.
pub const TCPTFO_IOC_ISSUE_ROTATE: u64 = 0xC030_5401;

/// `/dev/tcptfo` `_IOWR('T', 2, TcpTfoZeroRttVerifyWire)` (`0xC028_5402`, `40` bytes):
/// verify an inbound `0-RTT` `SYN+Data` cookie against dual epochs, replay ring, and amplification budget.
pub const TCPTFO_IOC_VERIFY_0RTT: u64 = 0xC028_5402;

/// Constant-time 64-bit equality comparison using bitwise XOR (`(a ^ b) == 0`).
#[inline]
pub const fn constant_time_u64_eq(a: u64, b: u64) -> bool {
    (a ^ b) == 0
}

/// Constant-time 32-bit equality comparison using bitwise XOR (`(a ^ b) == 0`).
#[inline]
pub const fn constant_time_u32_eq(a: u32, b: u32) -> bool {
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

/// Derives the initial 128-bit `SipHash-2-4` epoch-1 listener secret `(key_lo, key_hi)`
/// from `(listener_id, key_material_xor)`.
#[inline]
pub const fn derive_initial_tfo_key(listener_id: u32, key_material_xor: u64) -> (u64, u64) {
    let lid_mix = (listener_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let key_lo = TFO_DEFAULT_SECRET_K0 ^ lid_mix ^ key_material_xor;
    let key_hi = TFO_DEFAULT_SECRET_K1 ^ lid_mix.rotate_left(32) ^ key_material_xor.rotate_left(17);
    (key_lo, key_hi)
}

/// Derives the rotated 128-bit `SipHash-2-4` key `(next_key_lo, next_key_hi)` for `next_epoch`
/// from the previous active key and `key_material_xor`.
#[inline]
pub const fn derive_rotated_tfo_key(
    cur_key_lo: u64,
    cur_key_hi: u64,
    next_epoch: u32,
    key_material_xor: u64,
) -> (u64, u64) {
    let ep_mix = (next_epoch as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mat = if key_material_xor == 0 {
        0x6A09_E667_F3BC_C908
    } else {
        key_material_xor
    };
    let next_lo = cur_key_lo.rotate_left(13).wrapping_add(ep_mix) ^ mat;
    let next_hi = cur_key_hi.rotate_left(29) ^ ep_mix ^ mat.rotate_left(31);
    (next_lo, next_hi)
}

/// Computes a deterministic non-zero 64-bit RFC 7413 `SipHash-2-4` `TCP Fast Open` cookie over
/// `(key_lo, key_hi, client_net_hash, server_port, epoch)` tagged with `TCPOPT_FASTOPEN_KIND = 34`.
#[inline]
pub const fn compute_tfo_cookie64(
    key_lo: u64,
    key_hi: u64,
    client_net_hash: u64,
    server_port: u16,
    epoch: u32,
) -> u64 {
    let c = client_net_hash.to_le_bytes();
    let p = server_port.to_le_bytes();
    let e = epoch.to_le_bytes();
    let frame: [u8; 15] = [
        TCPOPT_FASTOPEN_KIND,
        c[0],
        c[1],
        c[2],
        c[3],
        c[4],
        c[5],
        c[6],
        c[7],
        p[0],
        p[1],
        e[0],
        e[1],
        e[2],
        e[3],
    ];
    let tag = siphash24(key_lo, key_hi, &frame);
    if tag == 0 {
        1
    } else {
        tag
    }
}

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
