#![forbid(unsafe_code)]

//! Stage M180 (`v35.0.0` 180-Milestone & 36-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 Read-Only `ucred` Integrity Seal & Anti-Privilege-Escalation
//! `uid=0` Mutation Trap (`/dev/credguard`) Constants, Seal Operations,
//! Pure-Safe-Rust `SipHash-2-4` `ucred` PAC/MAC Helpers, Constant-Time Credential
//! Verification Helpers, `/dev/credguard` Darwin `ioctl` Commands (`0xC028_4B01`,
//! `0xC020_4B02`), and Fixed-Size Little-Endian `40B` / `32B` Wire Codecs.

/// VFS character device path for Darwin 24.2 Read-Only `ucred` Integrity Seal & Mutation Trap.
pub const DEV_CREDGUARD_PATH: &str = "/dev/credguard";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.kauth_cred_pac_v35_summary` (`[1, 261]`).
pub const KERN_KAUTH_CRED_PAC_V35_SUMMARY_OID: i32 = 261;

/// Alias for `KERN_KAUTH_CRED_PAC_V35_SUMMARY_OID` (`261`).
pub const CTL_KERN_KAUTH_CRED_PAC_V35_SUMMARY: i32 = KERN_KAUTH_CRED_PAC_V35_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 261]`.
pub const SYSCTL_KERN_KAUTH_CRED_PAC_V35_SUMMARY_NAME: &str = "kern.kauth_cred_pac_v35_summary";

/// Stage M180 (`Phase XXXVI`) Major Architecture GA release tag (`"v35.0.0"`).
pub const RXNU_V35_RELEASE_TAG: &str = "v35.0.0";

/// Cumulative completed RXNU milestone count at `v35.0.0` Major GA (`180`).
pub const RXNU_V35_MILESTONE_COUNT: u32 = 180;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v35.0.0` GA (`36`).
pub const RXNU_V35_VTD_DOMAINS: u32 = 36;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v35.0.0` GA (`455`).
pub const RXNU_V35_XNU_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V35_XNU_BSD_SYSCALLS` (`455`).
pub const RXNU_V35_BSD_SYSCALL_PARITY: u32 = RXNU_V35_XNU_BSD_SYSCALLS;

/// Maximum concurrent anchored processes in `/dev/credguard` (`64`).
pub const CRED_MAX_ANCHORED_PROCS: usize = 64;

/// `CredAnchorSealWire::op` operation code to seal & anchor a process `ucred` (`1`).
pub const CRED_SEAL_OP_ANCHOR_PROC: u32 = 1;

/// `CredAnchorSealWire::op` operation code to perform a strict monotone privilege drop (`2`).
pub const CRED_SEAL_OP_MONOTONE_DROP: u32 = 2;

/// `CredAnchorSealWire::op` operation code for root (`euid == 0`) to remove an anchor (`3`).
pub const CRED_SEAL_OP_UNANCHOR: u32 = 3;

/// Fixed wire payload byte length (`40` bytes) for `CGUARD_IOC_SEAL_ANCHOR`.
pub const CRED_ANCHOR_SEAL_WIRE_LEN: usize = 40;

/// Fixed wire payload byte length (`32` bytes) for `CGUARD_IOC_VERIFY_MUTATION`.
pub const CRED_INTEGRITY_VERIFY_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('K', 0x01, CredAnchorSealWire)` (`40` bytes): seal, monotone-drop, or unanchor `ucred`.
pub const CGUARD_IOC_SEAL_ANCHOR: u64 = 0xC028_4B01;

/// Darwin `ioctl` `_IOWR('K', 0x02, CredIntegrityVerifyWire)` (`32` bytes): verify `ucred` & trap `uid=0` mutation.
pub const CGUARD_IOC_VERIFY_MUTATION: u64 = 0xC020_4B02;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `kauth_cred` PAC signing.
pub const CRED_PAC_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3335_4352;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `kauth_cred` PAC signing.
pub const CRED_PAC_DEFAULT_BOOT_K1: u64 = 0x5543_5245_4450_4143;

/// Returns `true` when `op` is a valid `/dev/credguard` seal operation (`1..=3`).
#[inline]
pub const fn is_valid_cred_seal_op(op: u32) -> bool {
    op >= CRED_SEAL_OP_ANCHOR_PROC && op <= CRED_SEAL_OP_UNANCHOR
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

/// Branchless constant-time comparison of an anchored `ucred` seal against observed process credentials.
#[inline]
pub const fn constant_time_ucred_match(
    anchor_pac_tag: u64,
    observed_pac_tag: u64,
    anchor_euid: u32,
    observed_euid: u32,
    anchor_ruid: u32,
    observed_ruid: u32,
    anchor_svuid: u32,
    observed_svuid: u32,
) -> bool {
    let diff = (anchor_pac_tag ^ observed_pac_tag)
        | ((anchor_euid ^ observed_euid) as u64)
        | ((anchor_ruid ^ observed_ruid) as u64)
        | ((anchor_svuid ^ observed_svuid) as u64);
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

/// Computes non-zero 64-bit SipHash-2-4 `ucred` PAC tag over
/// `(cred_k0, cred_k1, target_pid, euid, ruid, svuid, mac_label_slot, generation)`.
pub const fn siphash24_ucred_pac(
    cred_k0: u64,
    cred_k1: u64,
    target_pid: u32,
    euid: u32,
    ruid: u32,
    svuid: u32,
    mac_label_slot: u32,
    generation: u32,
) -> u64 {
    let p = target_pid.to_le_bytes();
    let e = euid.to_le_bytes();
    let r = ruid.to_le_bytes();
    let s = svuid.to_le_bytes();
    let m = mac_label_slot.to_le_bytes();
    let g = generation.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], e[0], e[1], e[2], e[3], r[0], r[1], r[2], r[3], s[0], s[1], s[2],
        s[3], m[0], m[1], m[2], m[3], g[0], g[1], g[2], g[3],
    ];
    let tag = siphash24(cred_k0, cred_k1, &msg);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 40-byte wire payload for `CGUARD_IOC_SEAL_ANCHOR` (`0xC028_4B01`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `target_pid: u32` (`!= 0`)
/// - `[8..12]`  `euid: u32`
/// - `[12..16]` `ruid: u32`
/// - `[16..20]` `svuid: u32`
/// - `[20..24]` `mac_label_slot: u32`
/// - `[24..32]` `out_cred_pac_tag: u64`
/// - `[32..36]` `out_generation: u32`
/// - `[36..40]` `out_anchored_procs: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CredAnchorSealWire {
    pub op: u32,
    pub target_pid: u32,
    pub euid: u32,
    pub ruid: u32,
    pub svuid: u32,
    pub mac_label_slot: u32,
    pub out_cred_pac_tag: u64,
    pub out_generation: u32,
    pub out_anchored_procs: u32,
}

impl CredAnchorSealWire {
    pub const SIZE: usize = CRED_ANCHOR_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_pid: 0,
            euid: 0,
            ruid: 0,
            svuid: 0,
            mac_label_slot: 0,
            out_cred_pac_tag: 0,
            out_generation: 0,
            out_anchored_procs: 0,
        }
    }

    #[inline]
    pub const fn new_anchor(
        target_pid: u32,
        euid: u32,
        ruid: u32,
        svuid: u32,
        mac_label_slot: u32,
    ) -> Self {
        Self {
            op: CRED_SEAL_OP_ANCHOR_PROC,
            target_pid,
            euid,
            ruid,
            svuid,
            mac_label_slot,
            out_cred_pac_tag: 0,
            out_generation: 0,
            out_anchored_procs: 0,
        }
    }

    #[inline]
    pub const fn new_monotone_drop(
        target_pid: u32,
        euid: u32,
        ruid: u32,
        svuid: u32,
        mac_label_slot: u32,
    ) -> Self {
        Self {
            op: CRED_SEAL_OP_MONOTONE_DROP,
            target_pid,
            euid,
            ruid,
            svuid,
            mac_label_slot,
            out_cred_pac_tag: 0,
            out_generation: 0,
            out_anchored_procs: 0,
        }
    }

    #[inline]
    pub const fn new_unanchor(target_pid: u32) -> Self {
        Self {
            op: CRED_SEAL_OP_UNANCHOR,
            target_pid,
            euid: 0,
            ruid: 0,
            svuid: 0,
            mac_label_slot: 0,
            out_cred_pac_tag: 0,
            out_generation: 0,
            out_anchored_procs: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CRED_ANCHOR_SEAL_WIRE_LEN] {
        let mut out = [0u8; CRED_ANCHOR_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.euid.to_le_bytes());
        out[12..16].copy_from_slice(&self.ruid.to_le_bytes());
        out[16..20].copy_from_slice(&self.svuid.to_le_bytes());
        out[20..24].copy_from_slice(&self.mac_label_slot.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_cred_pac_tag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_generation.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_anchored_procs.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < CRED_ANCHOR_SEAL_WIRE_LEN {
            return false;
        }
        dst[..CRED_ANCHOR_SEAL_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CRED_ANCHOR_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            euid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            ruid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            svuid: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            mac_label_slot: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_cred_pac_tag: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_generation: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_anchored_procs: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}

/// 32-byte wire payload for `CGUARD_IOC_VERIFY_MUTATION` (`0xC020_4B02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `target_pid: u32` (`!= 0`)
/// - `[4..8]`   `observed_euid: u32`
/// - `[8..12]`  `observed_ruid: u32`
/// - `[12..16]` `observed_svuid: u32`
/// - `[16..24]` `observed_pac_tag: u64`
/// - `[24..28]` `out_integrity_ok: u32`
/// - `[28..32]` `out_escalation_trapped: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CredIntegrityVerifyWire {
    pub target_pid: u32,
    pub observed_euid: u32,
    pub observed_ruid: u32,
    pub observed_svuid: u32,
    pub observed_pac_tag: u64,
    pub out_integrity_ok: u32,
    pub out_escalation_trapped: u32,
}

impl CredIntegrityVerifyWire {
    pub const SIZE: usize = CRED_INTEGRITY_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            target_pid: 0,
            observed_euid: 0,
            observed_ruid: 0,
            observed_svuid: 0,
            observed_pac_tag: 0,
            out_integrity_ok: 0,
            out_escalation_trapped: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        target_pid: u32,
        observed_euid: u32,
        observed_ruid: u32,
        observed_svuid: u32,
        observed_pac_tag: u64,
    ) -> Self {
        Self {
            target_pid,
            observed_euid,
            observed_ruid,
            observed_svuid,
            observed_pac_tag,
            out_integrity_ok: 0,
            out_escalation_trapped: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CRED_INTEGRITY_VERIFY_WIRE_LEN] {
        let mut out = [0u8; CRED_INTEGRITY_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.observed_euid.to_le_bytes());
        out[8..12].copy_from_slice(&self.observed_ruid.to_le_bytes());
        out[12..16].copy_from_slice(&self.observed_svuid.to_le_bytes());
        out[16..24].copy_from_slice(&self.observed_pac_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_integrity_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_escalation_trapped.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < CRED_INTEGRITY_VERIFY_WIRE_LEN {
            return false;
        }
        dst[..CRED_INTEGRITY_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CRED_INTEGRITY_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            observed_euid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            observed_ruid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            observed_svuid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            observed_pac_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_integrity_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_escalation_trapped: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
