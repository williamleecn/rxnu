#![forbid(unsafe_code)]

//! Stage M190 (`v37.0.0` 190-Milestone & 38-VT-d-Domain 5-Root-Port 6-Bus Major
//! Architecture GA!) — Darwin 24.2 `x86_THREAD_STATE64` / `sigreturn` `SipHash-2-4`
//! Anti-SROP Thread-State Seal & Privileged `RFLAGS` Sanitizer (`/dev/thstatepac`)
//! Constants, Ring-3 Canonical Address & `RFLAGS` Privilege Masks, Context Flavors,
//! Pure-Safe-Rust `SipHash-2-4` Thread-State MAC Helpers, `/dev/thstatepac` Darwin
//! `ioctl` Commands (`0xC030_5401`, `0xC028_5402`), and Fixed-Size Little-Endian
//! `48B` / `40B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `x86_THREAD_STATE64` / `sigreturn` Anti-SROP Seal.
pub const DEV_THSTATEPAC_PATH: &str = "/dev/thstatepac";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.pac_thread_state_v37_summary` (`[1, 271]`).
pub const KERN_PAC_THREAD_STATE_V37_SUMMARY_OID: i32 = 271;

/// Alias for `KERN_PAC_THREAD_STATE_V37_SUMMARY_OID` (`271`).
pub const CTL_KERN_PAC_THREAD_STATE_V37_SUMMARY: i32 = KERN_PAC_THREAD_STATE_V37_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 271]`.
pub const SYSCTL_KERN_PAC_THREAD_STATE_V37_SUMMARY_NAME: &str =
    "kern.pac_thread_state_v37_summary";

/// Stage M190 (`Phase XXXVIII`) Major Architecture GA release tag (`"v37.0.0"`).
pub const RXNU_V37_RELEASE_TAG: &str = "v37.0.0";

/// Cumulative completed RXNU milestone count at `v37.0.0` Major GA (`190`).
pub const RXNU_V37_MILESTONE_COUNT: u32 = 190;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v37.0.0` GA (`38`).
pub const RXNU_V37_VTD_DOMAINS: u32 = 38;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v37.0.0` GA (`455`).
pub const RXNU_V37_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V37_BSD_SYSCALLS` (`455`).
pub const RXNU_V37_XNU_BSD_SYSCALLS: u32 = RXNU_V37_BSD_SYSCALLS;

/// Compatibility alias for `RXNU_V37_BSD_SYSCALLS` (`455`).
pub const RXNU_V37_BSD_SYSCALL_PARITY: u32 = RXNU_V37_BSD_SYSCALLS;

/// One-shot BSD `sigreturn` `ucontext64` signal frame context flavor (`1`).
/// Retired into the bounded 64-entry consumed-sigframe tombstone ring upon first restore.
pub const THSTATE_CTX_SIGRETURN_UC: u32 = 1;

/// Reusable Mach `thread_set_state(x86_THREAD_STATE64)` context flavor (`2`).
/// Remains valid across repeated `AUTH_RESTORE` calls until thread/process exit.
pub const THSTATE_CTX_MACH_SET_STATE: u32 = 2;

/// Exclusive upper bound of 48-bit x86_64 lower-half Ring-3 canonical user addresses (`2^47`).
pub const USER_CANONICAL_UPPER_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Required 8-byte alignment mask for Ring-3 x86_64 stack pointer `user_rsp` (`(rsp & 0x7) == 0`).
pub const USER_RSP_ALIGNMENT_MASK: u64 = 0x7;

/// Privileged `RFLAGS.IOPL` bits (`12..=13`, `0x3000`) forbidden in Ring-3 user thread states.
pub const RFLAGS_IOPL_MASK: u64 = 0x0000_3000;

/// Privileged `RFLAGS.NT` nested-task bit (`14`, `0x4000`) forbidden in Ring-3 user thread states.
pub const RFLAGS_NT_MASK: u64 = 0x0000_4000;

/// Privileged `RFLAGS.VM` virtual-8086 bit (`17`, `0x20000`) forbidden in Ring-3 user thread states.
pub const RFLAGS_VM_MASK: u64 = 0x0002_0000;

/// Combined privileged `RFLAGS` sanitizer mask (`IOPL = 0x3000 | NT = 0x4000 | VM = 0x20000`).
pub const RFLAGS_PRIV_FORBIDDEN_MASK: u64 = 0x0002_7000;

/// Maximum concurrent active sealed thread-state frames in `/dev/thstatepac` (`64`).
pub const TSPAC_MAX_FRAMES: usize = 64;

/// Bounded capacity (`64`) of the consumed `SIGRETURN_UC` one-shot anti-replay tombstone ring.
pub const TSPAC_TOMBSTONE_RING_CAP: usize = TSPAC_MAX_FRAMES;

/// Fixed wire payload byte length (`48` bytes) for `TSPAC_IOC_SEAL_FRAME`.
pub const THREAD_STATE_SEAL_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `TSPAC_IOC_AUTH_RESTORE`.
pub const THREAD_STATE_AUTH_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('T', 0x01, ThreadStateSealWire)` (`48` bytes): sanitize & PAC-seal frame.
pub const TSPAC_IOC_SEAL_FRAME: u64 = 0xC030_5401;

/// Darwin `ioctl` `_IOWR('T', 0x02, ThreadStateAuthWire)` (`40` bytes): authenticate & restore frame.
pub const TSPAC_IOC_AUTH_RESTORE: u64 = 0xC028_5402;

/// Deterministic `v37.0.0` thread-state handle magic prefix (`"TS\x00\x37"` in upper 32 bits).
pub const TSPAC_HANDLE_MAGIC_BASE: u64 = 0x5453_0037_0000_0000;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `/dev/thstatepac` frame sealing.
pub const TSPAC_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3337_5453;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `/dev/thstatepac` frame sealing.
pub const TSPAC_DEFAULT_BOOT_K1: u64 = 0x5448_5354_4154_4550;

/// Wire struct constant size for `ThreadStateSealWire` (`48` bytes).
pub const THREAD_STATE_SEAL_WIRE_SIZE: usize = THREAD_STATE_SEAL_WIRE_LEN;

/// Wire struct constant size for `ThreadStateAuthWire` (`40` bytes).
pub const THREAD_STATE_AUTH_WIRE_SIZE: usize = THREAD_STATE_AUTH_WIRE_LEN;

/// Returns `true` when `ctx_flavor` is `THSTATE_CTX_SIGRETURN_UC` (`1`) or `THSTATE_CTX_MACH_SET_STATE` (`2`).
#[inline]
pub const fn is_valid_thstate_ctx_flavor(ctx_flavor: u32) -> bool {
    ctx_flavor == THSTATE_CTX_SIGRETURN_UC || ctx_flavor == THSTATE_CTX_MACH_SET_STATE
}

/// Returns `true` when `(user_rip, user_rsp, user_rflags)` satisfies Ring-3 canonical lower-half
/// bounds, 8-byte stack alignment, and privileged `RFLAGS` (`IOPL | NT | VM`) sanitization.
#[inline]
pub const fn is_sanitized_ring3_thread_state(
    user_rip: u64,
    user_rsp: u64,
    user_rflags: u64,
) -> bool {
    if user_rip == 0 || user_rip >= USER_CANONICAL_UPPER_LIMIT {
        return false;
    }
    if user_rsp == 0
        || user_rsp >= USER_CANONICAL_UPPER_LIMIT
        || (user_rsp & USER_RSP_ALIGNMENT_MASK) != 0
    {
        return false;
    }
    (user_rflags & RFLAGS_PRIV_FORBIDDEN_MASK) == 0
}

/// Synthesizes deterministic `v37.0.0` thread-state handle:
/// `0x5453_0037_0000_0000 | ((ctx_flavor as u64) << 24) | (seq as u64)`.
#[inline]
pub const fn synthesize_thread_state_handle(ctx_flavor: u32, seq: u64) -> u64 {
    TSPAC_HANDLE_MAGIC_BASE | ((ctx_flavor as u64) << 24) | seq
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

/// Branchless constant-time verification of `(user_rip, user_rsp, pac_tag)` against both the
/// sealed kernel record and recomputed `SipHash-2-4` tag during `TSPAC_IOC_AUTH_RESTORE`.
#[inline]
pub const fn constant_time_thread_state_match(
    rec_rip: u64,
    verify_rip: u64,
    rec_rsp: u64,
    verify_rsp: u64,
    rec_pac_tag: u64,
    verify_pac_tag: u64,
    expected_pac_tag: u64,
) -> bool {
    let diff = (rec_rip ^ verify_rip)
        | (rec_rsp ^ verify_rsp)
        | (rec_pac_tag ^ expected_pac_tag)
        | (verify_pac_tag ^ expected_pac_tag);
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

/// Computes non-zero 64-bit keyed `SipHash-2-4` PAC tag over
/// `(boot_secret = (boot_k0, boot_k1), caller_pid, tid, ctx_flavor, frame_handle, user_rip, user_rsp, user_rflags)`.
#[allow(clippy::too_many_arguments)]
pub const fn siphash24_thread_state_pac_tag(
    boot_k0: u64,
    boot_k1: u64,
    caller_pid: u32,
    tid: u32,
    ctx_flavor: u32,
    frame_handle: u64,
    user_rip: u64,
    user_rsp: u64,
    user_rflags: u64,
) -> u64 {
    let p = caller_pid.to_le_bytes();
    let t = tid.to_le_bytes();
    let c = ctx_flavor.to_le_bytes();
    let h = frame_handle.to_le_bytes();
    let ip = user_rip.to_le_bytes();
    let sp = user_rsp.to_le_bytes();
    let rf = user_rflags.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], t[0], t[1], t[2], t[3], c[0], c[1], c[2], c[3], h[0], h[1], h[2],
        h[3], h[4], h[5], h[6], h[7], ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
        sp[0], sp[1], sp[2], sp[3], sp[4], sp[5], sp[6], sp[7], rf[0], rf[1], rf[2], rf[3], rf[4],
        rf[5], rf[6], rf[7],
    ];
    let tag = siphash24(boot_k0, boot_k1, &msg);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 48-byte wire payload for `TSPAC_IOC_SEAL_FRAME` (`0xC030_5401`).
///
/// Exact byte offsets:
/// - `[0..4]`   `ctx_flavor: u32` (`THSTATE_CTX_SIGRETURN_UC = 1`, `THSTATE_CTX_MACH_SET_STATE = 2`)
/// - `[4..8]`   `tid: u32` (`!= 0`)
/// - `[8..16]`  `user_rip: u64`
/// - `[16..24]` `user_rsp: u64`
/// - `[24..32]` `user_rflags: u64`
/// - `[32..40]` `out_frame_handle: u64`
/// - `[40..48]` `out_pac_tag: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadStateSealWire {
    pub ctx_flavor: u32,
    pub tid: u32,
    pub user_rip: u64,
    pub user_rsp: u64,
    pub user_rflags: u64,
    pub out_frame_handle: u64,
    pub out_pac_tag: u64,
}

impl ThreadStateSealWire {
    pub const SIZE: usize = THREAD_STATE_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            ctx_flavor: 0,
            tid: 0,
            user_rip: 0,
            user_rsp: 0,
            user_rflags: 0,
            out_frame_handle: 0,
            out_pac_tag: 0,
        }
    }

    #[inline]
    pub const fn new_seal(
        ctx_flavor: u32,
        tid: u32,
        user_rip: u64,
        user_rsp: u64,
        user_rflags: u64,
    ) -> Self {
        Self {
            ctx_flavor,
            tid,
            user_rip,
            user_rsp,
            user_rflags,
            out_frame_handle: 0,
            out_pac_tag: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; THREAD_STATE_SEAL_WIRE_LEN] {
        let mut out = [0u8; THREAD_STATE_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.ctx_flavor.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..16].copy_from_slice(&self.user_rip.to_le_bytes());
        out[16..24].copy_from_slice(&self.user_rsp.to_le_bytes());
        out[24..32].copy_from_slice(&self.user_rflags.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_frame_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_pac_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < THREAD_STATE_SEAL_WIRE_LEN {
            return false;
        }
        dst[..THREAD_STATE_SEAL_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THREAD_STATE_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            ctx_flavor: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            user_rip: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            user_rsp: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            user_rflags: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_frame_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_pac_tag: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `TSPAC_IOC_AUTH_RESTORE` (`0xC028_5402`).
///
/// Exact byte offsets:
/// - `[0..8]`   `frame_handle: u64`
/// - `[8..16]`  `verify_rip: u64`
/// - `[16..24]` `verify_rsp: u64`
/// - `[24..32]` `verify_pac_tag: u64`
/// - `[32..36]` `out_restored_ok: u32`
/// - `[36..40]` `out_srop_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadStateAuthWire {
    pub frame_handle: u64,
    pub verify_rip: u64,
    pub verify_rsp: u64,
    pub verify_pac_tag: u64,
    pub out_restored_ok: u32,
    pub out_srop_traps: u32,
}

impl ThreadStateAuthWire {
    pub const SIZE: usize = THREAD_STATE_AUTH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            frame_handle: 0,
            verify_rip: 0,
            verify_rsp: 0,
            verify_pac_tag: 0,
            out_restored_ok: 0,
            out_srop_traps: 0,
        }
    }

    #[inline]
    pub const fn new_auth(
        frame_handle: u64,
        verify_rip: u64,
        verify_rsp: u64,
        verify_pac_tag: u64,
    ) -> Self {
        Self {
            frame_handle,
            verify_rip,
            verify_rsp,
            verify_pac_tag,
            out_restored_ok: 0,
            out_srop_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; THREAD_STATE_AUTH_WIRE_LEN] {
        let mut out = [0u8; THREAD_STATE_AUTH_WIRE_LEN];
        out[0..8].copy_from_slice(&self.frame_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.verify_rip.to_le_bytes());
        out[16..24].copy_from_slice(&self.verify_rsp.to_le_bytes());
        out[24..32].copy_from_slice(&self.verify_pac_tag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_restored_ok.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_srop_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < THREAD_STATE_AUTH_WIRE_LEN {
            return false;
        }
        dst[..THREAD_STATE_AUTH_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THREAD_STATE_AUTH_WIRE_LEN {
            return None;
        }
        Some(Self {
            frame_handle: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            verify_rip: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            verify_rsp: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            verify_pac_tag: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_restored_ok: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_srop_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
