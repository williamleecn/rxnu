#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — Darwin 24.2 Mach
//! `ipc_kmsg_ikm_signature` `SipHash-2-4` In-Queue Header/Port/OOL Descriptor
//! Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter
//! (`/dev/machkmsgsig`, `sysctl [1, 277]` `kern.mach_kmsg_sig_guard_summary`)
//! Constants, Bounds Predicates, Pure-Safe-Rust Keyed `SipHash-2-4` MAC
//! Signature Helpers, Constant-Time Verifiers, and Fixed-Size Little-Endian
//! `48B` / `40B` `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach `ipc_kmsg_ikm_signature` Tamper Guard (`/dev/machkmsgsig`).
pub const DEV_MACHKMSGSIG_PATH: &str = "/dev/machkmsgsig";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_kmsg_sig_guard_summary` (`[1, 277]`).
pub const KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID: i32 = 277;

/// Compatibility alias for `KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID` (`277`).
pub const CTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY: i32 = KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `sysctl [1, 277]` (`kern.mach_kmsg_sig_guard_summary`).
pub const KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME: &str = "kern.mach_kmsg_sig_guard_summary";

/// Compatibility alias for `KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME: &str =
    KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME;

/// Maximum concurrent in-queue signed Mach `ipc_kmsg` descriptors across `/dev/machkmsgsig` (`64`).
pub const MKMSG_MAX_QUEUED: usize = 64;

/// Maximum out-of-line (`MACH_MSG_OOL_DESCRIPTOR`) descriptors permitted per `ipc_kmsg` (`16`).
pub const MKMSG_MAX_OOL_DESCS: u32 = 16;

/// Minimum valid Mach `ipc_kmsg` message header + body byte length (`sizeof(mach_msg_header_t) == 24`).
pub const MKMSG_BODY_BYTES_MIN: u32 = 24;

/// Maximum valid Mach `ipc_kmsg` message body byte length (`65_536`).
pub const MKMSG_BODY_BYTES_MAX: u32 = 65_536;

/// Maximum valid Darwin Mach thread / Turnstile scheduling QoS priority (`63`).
pub const MKMSG_QOS_MAX: u32 = 63;

/// Minimum valid `MACH_MSG_PRIORITY_RELPRI` relative deadline QoS adjustment (`-16`).
pub const MKMSG_RELPRI_DELTA_MIN: i32 = -16;

/// Maximum valid `MACH_MSG_PRIORITY_RELPRI` relative deadline QoS adjustment (`+16`).
pub const MKMSG_RELPRI_DELTA_MAX: i32 = 16;

/// `MachKmsgVerifyDequeueWire::consume_flag` value for non-destructive in-queue verification (`0`).
pub const MKMSG_CONSUME_PEEK: u32 = 0;

/// `MachKmsgVerifyDequeueWire::consume_flag` value for destructive verify-and-dequeue (`1`).
pub const MKMSG_CONSUME_DEQUEUE: u32 = 1;

/// Fixed wire payload byte length (`48` bytes) for `MKMSG_IOC_ENQUEUE_SIGN`.
pub const MACH_KMSG_SIGN_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `MKMSG_IOC_VERIFY_DEQUEUE`.
pub const MACH_KMSG_VERIFY_WIRE_LEN: usize = 40;

/// Compatibility size alias for `MACH_KMSG_SIGN_WIRE_LEN` (`48` bytes).
pub const MACH_KMSG_SIGN_WIRE_SIZE: usize = MACH_KMSG_SIGN_WIRE_LEN;

/// Compatibility size alias for `MACH_KMSG_VERIFY_WIRE_LEN` (`40` bytes).
pub const MACH_KMSG_VERIFY_WIRE_SIZE: usize = MACH_KMSG_VERIFY_WIRE_LEN;

/// Darwin `ioctl` `_IOWR('M', 0x01, MachKmsgEnqueueSignWire)` (`48` bytes):
/// arbitrate `MACH_MSG_PRIORITY_RELPRI` effective QoS, allocate `kmsg_handle`, and sign `ipc_kmsg`.
pub const MKMSG_IOC_ENQUEUE_SIGN: u64 = 0xC030_4D01;

/// Darwin `ioctl` `_IOWR('M', 0x02, MachKmsgVerifyDequeueWire)` (`40` bytes):
/// verify `ipc_kmsg_ikm_signature` & body/header integrity in constant time and optionally dequeue.
pub const MKMSG_IOC_VERIFY_DEQUEUE: u64 = 0xC028_4D02;

/// Deterministic `v38.1.0` Mach `ipc_kmsg` handle magic prefix (`"KM\x00\x39"` in upper 32 bits).
pub const MKMSG_HANDLE_MAGIC_BASE: u64 = 0x4B4D_0039_0000_0000;

/// Default per-boot 128-bit `SipHash-2-4` secret key half `k0` for `/dev/machkmsgsig`.
pub const MKMSG_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3338_4B4D;

/// Default per-boot 128-bit `SipHash-2-4` secret key half `k1` for `/dev/machkmsgsig`.
pub const MKMSG_DEFAULT_BOOT_K1: u64 = 0x494B_4D53_4947_3234;

/// Returns `true` when `body_bytes` lies within `24..=65_536`.
#[inline]
pub const fn is_valid_mkmsg_body_bytes(body_bytes: u32) -> bool {
    body_bytes >= MKMSG_BODY_BYTES_MIN && body_bytes <= MKMSG_BODY_BYTES_MAX
}

/// Returns `true` when `ool_desc_count` is `<= MKMSG_MAX_OOL_DESCS` (`16`).
#[inline]
pub const fn is_valid_mkmsg_ool_descs(ool_desc_count: u32) -> bool {
    ool_desc_count <= MKMSG_MAX_OOL_DESCS
}

/// Returns `true` when `qos` lies within Darwin Mach QoS bounds (`0..=63`).
#[inline]
pub const fn is_valid_mkmsg_qos(qos: u32) -> bool {
    qos <= MKMSG_QOS_MAX
}

/// Returns `true` when `relpri_delta` lies within `-16..=16`.
#[inline]
pub const fn is_valid_mkmsg_relpri_delta(relpri_delta: i32) -> bool {
    relpri_delta >= MKMSG_RELPRI_DELTA_MIN && relpri_delta <= MKMSG_RELPRI_DELTA_MAX
}

/// Returns `true` when `consume_flag` is `0` (`MKMSG_CONSUME_PEEK`) or `1` (`MKMSG_CONSUME_DEQUEUE`).
#[inline]
pub const fn is_valid_mkmsg_consume_flag(consume_flag: u32) -> bool {
    consume_flag == MKMSG_CONSUME_PEEK || consume_flag == MKMSG_CONSUME_DEQUEUE
}

/// Computes `MACH_MSG_PRIORITY_RELPRI` deadline-arbitrated `effective_qos`:
/// `((sender_base_qos as i32) + relpri_delta).clamp(0, 63) as u32`.
#[inline]
pub const fn compute_effective_qos(sender_base_qos: u32, relpri_delta: i32) -> u32 {
    let raw = (sender_base_qos as i32) + relpri_delta;
    if raw < 0 {
        0
    } else if raw > (MKMSG_QOS_MAX as i32) {
        MKMSG_QOS_MAX
    } else {
        raw as u32
    }
}

/// Synthesizes a deterministic `ipc_kmsg` handle: `0x4B4D_0039_0000_0000 | (seq as u64)`.
#[inline]
pub const fn synthesize_kmsg_handle(seq: u32) -> u64 {
    MKMSG_HANDLE_MAGIC_BASE | (seq as u64)
}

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

/// Branchless constant-time verification of `expected_sig` against both the stored
/// `rec_sig` and the freshly recomputed `SipHash-2-4` `recomputed_sig` over queued header fields.
#[inline]
pub const fn constant_time_ikm_sig_match(
    rec_sig: u64,
    expected_sig: u64,
    recomputed_sig: u64,
) -> bool {
    let diff = (rec_sig ^ recomputed_sig) | (expected_sig ^ recomputed_sig);
    diff == 0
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

/// Computes non-zero 64-bit keyed `SipHash-2-4` `ipc_kmsg_ikm_signature` over
/// `(boot_secret = (boot_k0, boot_k1), caller_pid, kmsg_handle, port_name, msg_id,
/// body_bytes, ool_desc_count, effective_qos, body_digest)`.
#[allow(clippy::too_many_arguments)]
pub const fn siphash24_ikm_signature(
    boot_k0: u64,
    boot_k1: u64,
    caller_pid: u32,
    kmsg_handle: u64,
    port_name: u32,
    msg_id: u32,
    body_bytes: u32,
    ool_desc_count: u32,
    effective_qos: u32,
    body_digest: u64,
) -> u64 {
    let pid = caller_pid.to_le_bytes();
    let hdl = kmsg_handle.to_le_bytes();
    let prt = port_name.to_le_bytes();
    let mid = msg_id.to_le_bytes();
    let bsz = body_bytes.to_le_bytes();
    let ool = ool_desc_count.to_le_bytes();
    let qos = effective_qos.to_le_bytes();
    let dig = body_digest.to_le_bytes();

    let msg = [
        pid[0], pid[1], pid[2], pid[3], hdl[0], hdl[1], hdl[2], hdl[3], hdl[4], hdl[5], hdl[6],
        hdl[7], prt[0], prt[1], prt[2], prt[3], mid[0], mid[1], mid[2], mid[3], bsz[0], bsz[1],
        bsz[2], bsz[3], ool[0], ool[1], ool[2], ool[3], qos[0], qos[1], qos[2], qos[3], dig[0],
        dig[1], dig[2], dig[3], dig[4], dig[5], dig[6], dig[7],
    ];
    let sig = siphash24(boot_k0, boot_k1, &msg);
    if sig == 0 {
        1
    } else {
        sig
    }
}

/// 48-byte little-endian wire payload for `MKMSG_IOC_ENQUEUE_SIGN` (`0xC030_4D01`).
///
/// Exact byte layout:
/// - `[0..4]`   `port_name: u32` (`!= 0`)
/// - `[4..8]`   `msg_id: u32`
/// - `[8..12]`  `body_bytes: u32` (`24..=65_536`)
/// - `[12..16]` `ool_desc_count: u32` (`<= 16`)
/// - `[16..20]` `sender_base_qos: u32` (`<= 63`)
/// - `[20..24]` `relpri_delta: i32` (`-16..=16`; `> 0` requires `euid == 0`)
/// - `[24..32]` `body_digest: u64`
/// - `[32..40]` `out_kmsg_handle: u64`
/// - `[40..48]` `out_ikm_signature: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKmsgEnqueueSignWire {
    pub port_name: u32,
    pub msg_id: u32,
    pub body_bytes: u32,
    pub ool_desc_count: u32,
    pub sender_base_qos: u32,
    pub relpri_delta: i32,
    pub body_digest: u64,
    pub out_kmsg_handle: u64,
    pub out_ikm_signature: u64,
}

impl MachKmsgEnqueueSignWire {
    pub const SIZE: usize = MACH_KMSG_SIGN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_name: 0,
            msg_id: 0,
            body_bytes: 0,
            ool_desc_count: 0,
            sender_base_qos: 0,
            relpri_delta: 0,
            body_digest: 0,
            out_kmsg_handle: 0,
            out_ikm_signature: 0,
        }
    }

    #[inline]
    pub const fn new_enqueue(
        port_name: u32,
        msg_id: u32,
        body_bytes: u32,
        ool_desc_count: u32,
        sender_base_qos: u32,
        relpri_delta: i32,
        body_digest: u64,
    ) -> Self {
        Self {
            port_name,
            msg_id,
            body_bytes,
            ool_desc_count,
            sender_base_qos,
            relpri_delta,
            body_digest,
            out_kmsg_handle: 0,
            out_ikm_signature: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KMSG_SIGN_WIRE_LEN] {
        let mut out = [0u8; MACH_KMSG_SIGN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_name.to_le_bytes());
        out[4..8].copy_from_slice(&self.msg_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.body_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.ool_desc_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.sender_base_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.relpri_delta.to_le_bytes());
        out[24..32].copy_from_slice(&self.body_digest.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_kmsg_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_ikm_signature.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_KMSG_SIGN_WIRE_LEN {
            dst[..MACH_KMSG_SIGN_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KMSG_SIGN_WIRE_LEN {
            return None;
        }
        Some(Self {
            port_name: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            msg_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            body_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            ool_desc_count: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            sender_base_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            relpri_delta: i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            body_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_kmsg_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_ikm_signature: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte little-endian wire payload for `MKMSG_IOC_VERIFY_DEQUEUE` (`0xC028_4D02`).
///
/// Exact byte layout:
/// - `[0..8]`   `kmsg_handle: u64`
/// - `[8..16]`  `expected_sig: u64`
/// - `[16..24]` `verify_body_digest: u64`
/// - `[24..28]` `expected_msg_id: u32`
/// - `[28..32]` `consume_flag: u32` (`0` = peek, `1` = dequeue)
/// - `[32..36]` `out_effective_qos: u32`
/// - `[36..40]` `out_sig_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKmsgVerifyDequeueWire {
    pub kmsg_handle: u64,
    pub expected_sig: u64,
    pub verify_body_digest: u64,
    pub expected_msg_id: u32,
    pub consume_flag: u32,
    pub out_effective_qos: u32,
    pub out_sig_traps: u32,
}

impl MachKmsgVerifyDequeueWire {
    pub const SIZE: usize = MACH_KMSG_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            kmsg_handle: 0,
            expected_sig: 0,
            verify_body_digest: 0,
            expected_msg_id: 0,
            consume_flag: 0,
            out_effective_qos: 0,
            out_sig_traps: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        kmsg_handle: u64,
        expected_sig: u64,
        verify_body_digest: u64,
        expected_msg_id: u32,
        consume_flag: u32,
    ) -> Self {
        Self {
            kmsg_handle,
            expected_sig,
            verify_body_digest,
            expected_msg_id,
            consume_flag,
            out_effective_qos: 0,
            out_sig_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KMSG_VERIFY_WIRE_LEN] {
        let mut out = [0u8; MACH_KMSG_VERIFY_WIRE_LEN];
        out[0..8].copy_from_slice(&self.kmsg_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.expected_sig.to_le_bytes());
        out[16..24].copy_from_slice(&self.verify_body_digest.to_le_bytes());
        out[24..28].copy_from_slice(&self.expected_msg_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.consume_flag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_sig_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_KMSG_VERIFY_WIRE_LEN {
            dst[..MACH_KMSG_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KMSG_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            kmsg_handle: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            expected_sig: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            verify_body_digest: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            expected_msg_id: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            consume_flag: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_qos: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_sig_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
