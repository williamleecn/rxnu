#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — Darwin 24.2 Mach
//! `ipc_kmsg_ikm_signature` `SipHash-2-4` In-Queue Header/Port/OOL Descriptor
//! Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter
//! (`/dev/machkmsgsig`, `sysctl [1, 277]` `kern.mach_kmsg_sig_guard_summary`)
//! Constants, Bounds Predicates, Pure-Safe-Rust Keyed `SipHash-2-4` MAC
//! Signature Helpers, Constant-Time Verifiers, and Fixed-Size Little-Endian
//! `48B` / `40B` `ioctl` Wire Codecs.

#[path = "mach_kmsg_sig_guard_consts_p64.rs"]
mod mach_kmsg_sig_guard_consts_p64;
pub use self::mach_kmsg_sig_guard_consts_p64::*;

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
