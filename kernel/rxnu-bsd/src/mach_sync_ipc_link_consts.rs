#![forbid(unsafe_code)]

//! Stage M186 (`v36.1.0`, Phase XXXVIII) — Darwin 24.2 Mach `TH_OPT_IPC_HANDOFF`
//! Cycle-Safe Synchronous IPC Chain & `thread_handoff_try` Direct Context Handoff
//! (`/dev/machsynclink`, `sysctl [1, 267]` `kern.mach_sync_ipc_link_summary`) Constants,
//! Pure-Safe-Rust `SipHash-2-4` `SEND_ONCE` Token Helpers, Validation Predicates, and
//! Fixed-Size `48B` / `40B` Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach synchronous IPC handoff (`/dev/machsynclink`).
pub const DEV_MACHSYNCLINK_PATH: &str = "/dev/machsynclink";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_sync_ipc_link_summary` (`[1, 267]`).
pub const KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID: i32 = 267;

/// Alias for `KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID` (`267`).
pub const CTL_KERN_MACH_SYNC_IPC_LINK_SUMMARY: i32 = KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID;

/// Canonical `sysctl` name for `sysctl [1, 267]` (`kern.mach_sync_ipc_link_summary`).
pub const KERN_MACH_SYNC_IPC_LINK_SUMMARY_NAME: &str = "kern.mach_sync_ipc_link_summary";

/// Compatibility alias for `KERN_MACH_SYNC_IPC_LINK_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_SYNC_IPC_LINK_SUMMARY_NAME: &str =
    KERN_MACH_SYNC_IPC_LINK_SUMMARY_NAME;

/// Maximum concurrent active synchronous Mach IPC wait edges (`32`).
pub const MSYNC_MAX_EDGES: usize = 32;

/// Maximum synchronous Mach IPC wait chain depth (`8`).
pub const MSYNC_MAX_CHAIN_DEPTH: usize = 8;

/// Bounded FIFO tombstone ring capacity (`64`) for consumed `SEND_ONCE` reply tokens.
pub const MSYNC_TOMBSTONE_RING_CAP: usize = 64;

/// Maximum valid Darwin Mach thread QoS / scheduling priority (`63`).
pub const MSYNC_QOS_MAX: u32 = 63;

/// Privileged real-time floor QoS (`47`) enforced when `MSYNC_FLAG_FORCE_RT_FLOOR` is set.
pub const MSYNC_RT_FLOOR_QOS: u32 = 47;

/// Minimum valid donated thread quantum in microseconds (`1`).
pub const MSYNC_QUANTUM_US_MIN: u32 = 1;

/// Maximum valid donated thread quantum in microseconds (`50_000`).
pub const MSYNC_QUANTUM_US_MAX: u32 = 50_000;

///Privileged (`euid == 0`) flag forcing effective server QoS floor to at least `47` (`1 << 0`).
pub const MSYNC_FLAG_FORCE_RT_FLOOR: u32 = 1 << 0;

/// Union mask of all valid `MachSyncHandoffChainWire::flags` bits.
pub const MSYNC_FLAG_MASK_ALL: u32 = MSYNC_FLAG_FORCE_RT_FLOOR;

/// `MachSyncHandoffChainWire::op` selector to bind or update a cycle-safe wait edge (`1`).
pub const MSYNC_OP_BIND_WAIT_EDGE: u32 = 1;

/// `MachSyncHandoffChainWire::op` selector to redeem a single-use `SEND_ONCE` reply token (`2`).
pub const MSYNC_OP_COMPLETE_REPLY_ONCE: u32 = 2;

/// `MachSyncHandoffChainWire::op` selector to unlink an active wait edge for `client_tid` (`3`).
pub const MSYNC_OP_UNLINK_EDGE: u32 = 3;

/// Fixed wire payload byte length (`48` bytes) for `MSYNC_IOC_CHAIN_CONTROL`.
pub const MACH_SYNC_CHAIN_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `MSYNC_IOC_DIRECT_HANDOFF`.
pub const MACH_SYNC_DIRECT_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('S', 1, MachSyncHandoffChainWire)` (`48` bytes): cycle-safe wait-edge
/// binding, `SEND_ONCE` single-reply completion with tombstone replay guard, and edge unlink.
pub const MSYNC_IOC_CHAIN_CONTROL: u64 = 0xC030_5301;

/// Darwin `ioctl` `_IOWR('S', 2, MachSyncDirectHandoffWire)` (`40` bytes): `thread_handoff_try`
/// zero-runqueue direct context & quantum handoff to a waiting server thread.
pub const MSYNC_IOC_DIRECT_HANDOFF: u64 = 0xC028_5302;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `SEND_ONCE` token derivation.
pub const MSYNC_DEFAULT_BOOT_K0: u64 = 0x4D41_4348_5359_4E43;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `SEND_ONCE` token derivation.
pub const MSYNC_DEFAULT_BOOT_K1: u64 = 0x5448_4841_4E44_3336;

/// Non-zero fallback sentinel if SipHash-2-4 output ever collides with `0`.
pub const MSYNC_NONZERO_TOKEN_FALLBACK: u64 = 0x9E37_79B9_7F4A_7C15;

/// Returns `true` when `qos` lies within valid Darwin Mach thread priority bounds (`0..=63`).
#[inline]
pub const fn is_valid_msync_qos(qos: u32) -> bool {
    qos <= MSYNC_QOS_MAX
}

/// Returns `true` when `flags` contains only supported `MSYNC_FLAG_*` bits.
#[inline]
pub const fn is_valid_msync_flags(flags: u32) -> bool {
    (flags & !MSYNC_FLAG_MASK_ALL) == 0
}

/// Returns `true` when `quantum_us` lies within valid donated quantum bounds (`1..=50_000`).
#[inline]
pub const fn is_valid_donated_quantum_us(quantum_us: u32) -> bool {
    quantum_us >= MSYNC_QUANTUM_US_MIN && quantum_us <= MSYNC_QUANTUM_US_MAX
}

/// Returns `true` when `server_waiting` is a valid boolean wire value (`0` or `1`).
#[inline]
pub const fn is_valid_server_waiting_flag(server_waiting: u32) -> bool {
    server_waiting <= 1
}

/// Constant-time 64-bit `SEND_ONCE` capability token equality check.
#[inline]
pub const fn constant_time_token_eq(expected: u64, provided: u64) -> bool {
    expected != 0 && ((expected ^ provided) == 0)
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

/// Computes a deterministic non-zero 64-bit `SipHash-2-4` `SEND_ONCE` capability token over
/// `(boot_k0, boot_k1, owner_pid, client_tid, server_tid, flags, epoch)`.
pub const fn siphash24_send_once_token(
    boot_k0: u64,
    boot_k1: u64,
    owner_pid: u32,
    client_tid: u32,
    server_tid: u32,
    flags: u32,
    epoch: u64,
) -> u64 {
    let p = owner_pid.to_le_bytes();
    let c = client_tid.to_le_bytes();
    let s = server_tid.to_le_bytes();
    let f = flags.to_le_bytes();
    let e = epoch.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], c[0], c[1], c[2], c[3], s[0], s[1], s[2], s[3], f[0], f[1], f[2],
        f[3], e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7],
    ];
    let digest = siphash24(boot_k0, boot_k1, &msg);
    if digest == 0 {
        MSYNC_NONZERO_TOKEN_FALLBACK
    } else {
        digest
    }
}

/// 48-byte little-endian wire payload for `MSYNC_IOC_CHAIN_CONTROL` (`0xC030_5301`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32` (`MSYNC_OP_BIND_WAIT_EDGE = 1`, `MSYNC_OP_COMPLETE_REPLY_ONCE = 2`,
///              `MSYNC_OP_UNLINK_EDGE = 3`)
/// - `[4..8]`   `client_tid: u32`
/// - `[8..12]`  `server_tid: u32`
/// - `[12..16]` `client_qos: u32`
/// - `[16..20]` `server_base_qos: u32`
/// - `[20..24]` `flags: u32`
/// - `[24..32]` `send_once_token: u64`
/// - `[32..36]` `out_chain_depth: u32`
/// - `[36..40]` `out_effective_server_qos: u32`
/// - `[40..44]` `out_deadlocks_prevented: u32`
/// - `[44..48]` `out_reply_replays_blocked: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachSyncHandoffChainWire {
    pub op: u32,
    pub client_tid: u32,
    pub server_tid: u32,
    pub client_qos: u32,
    pub server_base_qos: u32,
    pub flags: u32,
    pub send_once_token: u64,
    pub out_chain_depth: u32,
    pub out_effective_server_qos: u32,
    pub out_deadlocks_prevented: u32,
    pub out_reply_replays_blocked: u32,
}

impl MachSyncHandoffChainWire {
    pub const SIZE: usize = MACH_SYNC_CHAIN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            client_tid: 0,
            server_tid: 0,
            client_qos: 0,
            server_base_qos: 0,
            flags: 0,
            send_once_token: 0,
            out_chain_depth: 0,
            out_effective_server_qos: 0,
            out_deadlocks_prevented: 0,
            out_reply_replays_blocked: 0,
        }
    }

    #[inline]
    pub const fn new_bind(
        client_tid: u32,
        server_tid: u32,
        client_qos: u32,
        server_base_qos: u32,
        flags: u32,
    ) -> Self {
        Self {
            op: MSYNC_OP_BIND_WAIT_EDGE,
            client_tid,
            server_tid,
            client_qos,
            server_base_qos,
            flags,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_complete_reply_once(send_once_token: u64) -> Self {
        Self {
            op: MSYNC_OP_COMPLETE_REPLY_ONCE,
            send_once_token,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_unlink(client_tid: u32) -> Self {
        Self {
            op: MSYNC_OP_UNLINK_EDGE,
            client_tid,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_SYNC_CHAIN_WIRE_LEN] {
        let mut out = [0u8; MACH_SYNC_CHAIN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.client_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.server_tid.to_le_bytes());
        out[12..16].copy_from_slice(&self.client_qos.to_le_bytes());
        out[16..20].copy_from_slice(&self.server_base_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.send_once_token.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_chain_depth.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_effective_server_qos.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_deadlocks_prevented.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_reply_replays_blocked.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..MACH_SYNC_CHAIN_WIRE_LEN].copy_from_slice(&self.encode());
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_SYNC_CHAIN_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            client_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            server_tid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            client_qos: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            server_base_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            flags: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            send_once_token: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_chain_depth: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_effective_server_qos: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_deadlocks_prevented: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_reply_replays_blocked: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte little-endian wire payload for `MSYNC_IOC_DIRECT_HANDOFF` (`0xC028_5302`).
///
/// Exact byte layout:
/// - `[0..4]`   `client_tid: u32`
/// - `[4..8]`   `server_tid: u32`
/// - `[8..12]`  `donated_quantum_us: u32` (`1..=50_000`)
/// - `[12..16]` `server_waiting: u32` (`0` or `1`)
/// - `[16..24]` `send_once_token: u64`
/// - `[24..28]` `out_direct_handoff_ok: u32`
/// - `[28..32]` `out_effective_qos: u32`
/// - `[32..36]` `out_granted_quantum_us: u32`
/// - `[36..40]` `out_direct_handoffs_total: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachSyncDirectHandoffWire {
    pub client_tid: u32,
    pub server_tid: u32,
    pub donated_quantum_us: u32,
    pub server_waiting: u32,
    pub send_once_token: u64,
    pub out_direct_handoff_ok: u32,
    pub out_effective_qos: u32,
    pub out_granted_quantum_us: u32,
    pub out_direct_handoffs_total: u32,
}

impl MachSyncDirectHandoffWire {
    pub const SIZE: usize = MACH_SYNC_DIRECT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            client_tid: 0,
            server_tid: 0,
            donated_quantum_us: 0,
            server_waiting: 0,
            send_once_token: 0,
            out_direct_handoff_ok: 0,
            out_effective_qos: 0,
            out_granted_quantum_us: 0,
            out_direct_handoffs_total: 0,
        }
    }

    #[inline]
    pub const fn new_handoff(
        client_tid: u32,
        server_tid: u32,
        donated_quantum_us: u32,
        server_waiting: u32,
        send_once_token: u64,
    ) -> Self {
        Self {
            client_tid,
            server_tid,
            donated_quantum_us,
            server_waiting,
            send_once_token,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_SYNC_DIRECT_WIRE_LEN] {
        let mut out = [0u8; MACH_SYNC_DIRECT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.client_tid.to_le_bytes());
        out[4..8].copy_from_slice(&self.server_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.donated_quantum_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.server_waiting.to_le_bytes());
        out[16..24].copy_from_slice(&self.send_once_token.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_direct_handoff_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_granted_quantum_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_direct_handoffs_total.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..MACH_SYNC_DIRECT_WIRE_LEN].copy_from_slice(&self.encode());
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_SYNC_DIRECT_WIRE_LEN {
            return None;
        }
        Some(Self {
            client_tid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            server_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            donated_quantum_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            server_waiting: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            send_once_token: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_direct_handoff_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_effective_qos: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_granted_quantum_us: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_direct_handoffs_total: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
