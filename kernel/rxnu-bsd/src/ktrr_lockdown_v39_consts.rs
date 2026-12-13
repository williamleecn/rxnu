#![forbid(unsafe_code)]

//! Bicentennial Phase XL Stage M200 (`v39.0.0` Bicentennial 200-Milestone &
//! 40-VT-d-Domain Full 7-Root-Port 8-Bus `Bus 0..=7` Major Architecture GA!) —
//! Darwin 24.2 `KTRR / RoZone` Post-Boot Immutable Kernel Security-Anchor
//! Lockdown & Cross-Subsystem Invariant Attestation (`/dev/ktrrseal`) Constants,
//! Lockdown Operations (`1..=2`), RoZone Anchor Classes (`1..=4`), Invariant
//! Audit Operations (`1..=2`), Pure-Safe-Rust `SipHash-2-4` Seal MAC Helpers,
//! `/dev/ktrrseal` Darwin `ioctl` Commands (`0xC030_4B01`, `0xC028_4B02`), and
//! Fixed-Size Little-Endian `48B` / `40B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `KTRR / RoZone` Security-Anchor Lockdown.
pub const DEV_KTRRSEAL_PATH: &str = "/dev/ktrrseal";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.ktrr_lockdown_v39_summary` (`[1, 281]`).
pub const KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID: i32 = 281;

/// Alias for `KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID` (`281`).
pub const CTL_KERN_KTRR_LOCKDOWN_V39_SUMMARY: i32 = KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 281]`.
pub const SYSCTL_KERN_KTRR_LOCKDOWN_V39_SUMMARY_NAME: &str = "kern.ktrr_lockdown_v39_summary";

/// Stage M200 (`Phase XL`) Bicentennial Major Architecture GA release tag (`"v39.0.0"`).
pub const RXNU_V39_RELEASE_TAG: &str = "v39.0.0";

/// Cumulative completed RXNU milestone count at `v39.0.0` Bicentennial Major GA (`200`).
pub const RXNU_V39_MILESTONE_COUNT: u32 = 200;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v39.0.0` GA (`40`).
pub const RXNU_V39_VTD_DOMAINS: u32 = 40;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v39.0.0` GA (`455`).
pub const RXNU_V39_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V39_BSD_SYSCALLS` (`455`).
pub const RXNU_V39_XNU_BSD_SYSCALLS: u32 = RXNU_V39_BSD_SYSCALLS;

/// Compatibility alias for `RXNU_V39_BSD_SYSCALLS` (`455`).
pub const RXNU_V39_BSD_SYSCALL_PARITY: u32 = RXNU_V39_BSD_SYSCALLS;

/// KTRR lockdown op `1`: register a 4 KiB page-aligned high-half `RoZone` kernel security anchor.
pub const KTRR_OP_REGISTER_ROZONE_ANCHOR: u32 = 1;

/// KTRR lockdown op `2`: irreversibly freeze `caller_pid`'s `KTRR / RoZone` lockdown domain (`euid == 0`).
pub const KTRR_OP_FREEZE_KTRR_LOCKDOWN: u32 = 2;

/// `RoZone` anchor class `1`: immutable XNU BSD `sysent` syscall dispatch table (`455/455`).
pub const KTRR_CLASS_SYSCALL_TABLE: u32 = 1;

/// `RoZone` anchor class `2`: Mandatory Access Control Framework (`MACF`) policy ops vector.
pub const KTRR_CLASS_MACF_POLICY_OPS: u32 = 2;

/// `RoZone` anchor class `3`: Intel VT-d DMAR root-entry / context-table physical root pointer (`40` domains).
pub const KTRR_CLASS_VTD_ROOT_PTR: u32 = 3;

/// `RoZone` anchor class `4`: Darwin `kauth_cred` read-only zone (`RoZone`) credential allocator descriptor.
pub const KTRR_CLASS_CRED_ROZONE: u32 = 4;

/// KTRR audit op `1`: attest `RoZone` security anchor MAC authenticity and digest intactness.
pub const KTRR_AUDIT_ATTEST_INTACT: u32 = 1;

/// KTRR audit op `2`: attempted write/remap mutation against a locked `KTRR / RoZone` region (always traps).
pub const KTRR_AUDIT_ATTEMPT_WRITE_MUTATION: u32 = 2;

/// Maximum concurrent locked `KTRR / RoZone` security anchors across `/dev/ktrrseal` (`32`).
pub const KTRR_MAX_ANCHORS: usize = 32;

/// Minimum canonical 48-bit x86_64 higher-half Ring-0 kernel virtual address (`0xFFFF_8000_0000_0000`).
pub const KERNEL_HIGH_HALF_MIN: u64 = 0xFFFF_8000_0000_0000;

/// Required 4 KiB page alignment unit (`4096` bytes).
pub const KTRR_PAGE_SIZE: u64 = 0x1000;

/// 4 KiB page offset alignment bitmask (`0xFFF`).
pub const KTRR_PAGE_OFFSET_MASK: u64 = 0xFFF;

/// Minimum valid `RoZone` anchor byte length (`4096` bytes = 1 page).
pub const KTRR_MIN_ANCHOR_LEN: u64 = 4096;

/// Maximum valid `RoZone` anchor byte length (`67_108_864` bytes = 64 MiB).
pub const KTRR_MAX_ANCHOR_LEN: u64 = 67_108_864;

/// Fixed wire payload byte length (`48` bytes) for `KTRR_IOC_REGISTER_ANCHOR`.
pub const KTRR_ANCHOR_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `KTRR_IOC_ATTEST_INVARIANT`.
pub const KTRR_ATTEST_WIRE_LEN: usize = 40;

/// Wire struct constant size alias for `KtrrAnchorLockWire` (`48` bytes).
pub const KTRR_ANCHOR_WIRE_SIZE: usize = KTRR_ANCHOR_WIRE_LEN;

/// Wire struct constant size alias for `KtrrAttestMutationWire` (`40` bytes).
pub const KTRR_ATTEST_WIRE_SIZE: usize = KTRR_ATTEST_WIRE_LEN;

/// Darwin `ioctl` `_IOWR('K', 0x01, KtrrAnchorLockWire)` (`48` bytes): register anchor or freeze lockdown.
pub const KTRR_IOC_REGISTER_ANCHOR: u64 = 0xC030_4B01;

/// Darwin `ioctl` `_IOWR('K', 0x02, KtrrAttestMutationWire)` (`40` bytes): attest invariant or trap mutation.
pub const KTRR_IOC_ATTEST_INVARIANT: u64 = 0xC028_4B02;

/// Deterministic `v39.0.0` KTRR anchor handle magic prefix (`"KT\x00\x39"` in upper 32 bits).
pub const KTRR_HANDLE_MAGIC_BASE: u64 = 0x4B54_0039_0000_0000;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `/dev/ktrrseal`.
pub const KTRR_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3339_4B54;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `/dev/ktrrseal`.
pub const KTRR_DEFAULT_BOOT_K1: u64 = 0x4B54_5252_524F_5A4E;

/// Returns `true` when `op` is a valid `KTRR_IOC_REGISTER_ANCHOR` operation (`1..=2`).
#[inline]
pub const fn is_valid_ktrr_op(op: u32) -> bool {
    op == KTRR_OP_REGISTER_ROZONE_ANCHOR || op == KTRR_OP_FREEZE_KTRR_LOCKDOWN
}

/// Returns `true` when `anchor_class` is in `1..=4`.
#[inline]
pub const fn is_valid_anchor_class(anchor_class: u32) -> bool {
    anchor_class >= KTRR_CLASS_SYSCALL_TABLE && anchor_class <= KTRR_CLASS_CRED_ROZONE
}

/// Returns `true` when `audit_op` is in `1..=2`.
#[inline]
pub const fn is_valid_audit_op(audit_op: u32) -> bool {
    audit_op == KTRR_AUDIT_ATTEST_INTACT || audit_op == KTRR_AUDIT_ATTEMPT_WRITE_MUTATION
}

/// Returns `true` when `anchor_base` resides in canonical higher-half kernel VA space
/// (`>= KERNEL_HIGH_HALF_MIN`), both `anchor_base` and `anchor_len` are 4 KiB page-aligned,
/// `anchor_len` is within `4096..=67_108_864`, and `[anchor_base, anchor_base + anchor_len - 1]`
/// does not wrap past `u64::MAX`.
#[inline]
pub const fn is_valid_rozone_anchor_range(anchor_base: u64, anchor_len: u64) -> bool {
    if anchor_base < KERNEL_HIGH_HALF_MIN || (anchor_base & KTRR_PAGE_OFFSET_MASK) != 0 {
        return false;
    }
    if anchor_len < KTRR_MIN_ANCHOR_LEN
        || anchor_len > KTRR_MAX_ANCHOR_LEN
        || (anchor_len & KTRR_PAGE_OFFSET_MASK) != 0
    {
        return false;
    }
    anchor_base.checked_add(anchor_len - 1).is_some()
}

/// Synthesizes deterministic `v39.0.0` KTRR anchor handle: `0x4B54_0039_0000_0000 | seq`.
#[inline]
pub const fn synthesize_ktrr_anchor_handle(seq: u64) -> u64 {
    KTRR_HANDLE_MAGIC_BASE | seq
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

/// Branchless constant-time verification of `seal_mac` against both the locked kernel record
/// and recomputed `SipHash-2-4` MAC during `KTRR_IOC_ATTEST_INVARIANT`.
#[inline]
pub const fn constant_time_seal_mac_match(
    rec_seal_mac: u64,
    verify_seal_mac: u64,
    expected_seal_mac: u64,
) -> bool {
    let diff = (rec_seal_mac ^ expected_seal_mac) | (verify_seal_mac ^ expected_seal_mac);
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

/// Computes non-zero 64-bit keyed `SipHash-2-4` KTRR `seal_mac` over
/// `(boot_secret = (boot_k0, boot_k1), caller_pid, anchor_handle, anchor_class, anchor_base, anchor_len, anchor_digest)`.
#[allow(clippy::too_many_arguments)]
pub const fn siphash24_ktrr_seal_mac(
    boot_k0: u64,
    boot_k1: u64,
    caller_pid: u32,
    anchor_handle: u64,
    anchor_class: u32,
    anchor_base: u64,
    anchor_len: u64,
    anchor_digest: u64,
) -> u64 {
    let p = caller_pid.to_le_bytes();
    let h = anchor_handle.to_le_bytes();
    let c = anchor_class.to_le_bytes();
    let b = anchor_base.to_le_bytes();
    let l = anchor_len.to_le_bytes();
    let d = anchor_digest.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], c[0], c[1], c[2],
        c[3], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], l[0], l[1], l[2], l[3], l[4], l[5],
        l[6], l[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
    ];
    let mac = siphash24(boot_k0, boot_k1, &msg);
    if mac == 0 {
        1
    } else {
        mac
    }
}

/// Computes non-zero 64-bit keyed `SipHash-2-4` domain lockdown freeze MAC over
/// `(boot_secret = (boot_k0, boot_k1), caller_pid, anchor_count, domain_digest_acc)`.
pub const fn siphash24_ktrr_freeze_mac(
    boot_k0: u64,
    boot_k1: u64,
    caller_pid: u32,
    anchor_count: u64,
    domain_digest_acc: u64,
) -> u64 {
    let p = caller_pid.to_le_bytes();
    let n = anchor_count.to_le_bytes();
    let a = domain_digest_acc.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], a[0], a[1], a[2],
        a[3], a[4], a[5], a[6], a[7],
    ];
    let mac = siphash24(boot_k0, boot_k1, &msg);
    if mac == 0 {
        1
    } else {
        mac
    }
}

/// 48-byte wire payload for `KTRR_IOC_REGISTER_ANCHOR` (`0xC030_4B01`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32` (`1 = REGISTER_ROZONE_ANCHOR`, `2 = FREEZE_KTRR_LOCKDOWN`)
/// - `[4..8]`   `anchor_class: u32` (`1..=4`)
/// - `[8..16]`  `anchor_base: u64` (`>= 0xFFFF_8000_0000_0000`, 4 KiB page-aligned)
/// - `[16..24]` `anchor_len: u64` (`4096..=67_108_864`, 4 KiB page-aligned)
/// - `[24..32]` `anchor_digest: u64` (`!= 0`)
/// - `[32..40]` `out_anchor_handle: u64`
/// - `[40..48]` `out_ktrr_seal_mac: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtrrAnchorLockWire {
    pub op: u32,
    pub anchor_class: u32,
    pub anchor_base: u64,
    pub anchor_len: u64,
    pub anchor_digest: u64,
    pub out_anchor_handle: u64,
    pub out_ktrr_seal_mac: u64,
}

impl KtrrAnchorLockWire {
    pub const SIZE: usize = KTRR_ANCHOR_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            anchor_class: 0,
            anchor_base: 0,
            anchor_len: 0,
            anchor_digest: 0,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub const fn new_register(
        anchor_class: u32,
        anchor_base: u64,
        anchor_len: u64,
        anchor_digest: u64,
    ) -> Self {
        Self {
            op: KTRR_OP_REGISTER_ROZONE_ANCHOR,
            anchor_class,
            anchor_base,
            anchor_len,
            anchor_digest,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub const fn new_freeze() -> Self {
        Self {
            op: KTRR_OP_FREEZE_KTRR_LOCKDOWN,
            anchor_class: 0,
            anchor_base: 0,
            anchor_len: 0,
            anchor_digest: 0,
            out_anchor_handle: 0,
            out_ktrr_seal_mac: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KTRR_ANCHOR_WIRE_LEN] {
        let mut out = [0u8; KTRR_ANCHOR_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.anchor_class.to_le_bytes());
        out[8..16].copy_from_slice(&self.anchor_base.to_le_bytes());
        out[16..24].copy_from_slice(&self.anchor_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.anchor_digest.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_anchor_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_ktrr_seal_mac.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < KTRR_ANCHOR_WIRE_LEN {
            return false;
        }
        dst[..KTRR_ANCHOR_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KTRR_ANCHOR_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            anchor_class: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            anchor_base: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            anchor_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            anchor_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_anchor_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_ktrr_seal_mac: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `KTRR_IOC_ATTEST_INVARIANT` (`0xC028_4B02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `audit_op: u32` (`1 = ATTEST_INTACT`, `2 = ATTEMPT_WRITE_MUTATION`)
/// - `[4..8]`   `reserved: u32`
/// - `[8..16]`  `anchor_handle: u64`
/// - `[16..24]` `seal_mac: u64`
/// - `[24..32]` `observed_digest: u64`
/// - `[32..36]` `out_intact: u32`
/// - `[36..40]` `out_violation_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtrrAttestMutationWire {
    pub audit_op: u32,
    pub reserved: u32,
    pub anchor_handle: u64,
    pub seal_mac: u64,
    pub observed_digest: u64,
    pub out_intact: u32,
    pub out_violation_traps: u32,
}

impl KtrrAttestMutationWire {
    pub const SIZE: usize = KTRR_ATTEST_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            audit_op: 0,
            reserved: 0,
            anchor_handle: 0,
            seal_mac: 0,
            observed_digest: 0,
            out_intact: 0,
            out_violation_traps: 0,
        }
    }

    #[inline]
    pub const fn new_attest(
        audit_op: u32,
        anchor_handle: u64,
        seal_mac: u64,
        observed_digest: u64,
    ) -> Self {
        Self {
            audit_op,
            reserved: 0,
            anchor_handle,
            seal_mac,
            observed_digest,
            out_intact: 0,
            out_violation_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KTRR_ATTEST_WIRE_LEN] {
        let mut out = [0u8; KTRR_ATTEST_WIRE_LEN];
        out[0..4].copy_from_slice(&self.audit_op.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.anchor_handle.to_le_bytes());
        out[16..24].copy_from_slice(&self.seal_mac.to_le_bytes());
        out[24..32].copy_from_slice(&self.observed_digest.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_intact.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_violation_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < KTRR_ATTEST_WIRE_LEN {
            return false;
        }
        dst[..KTRR_ATTEST_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KTRR_ATTEST_WIRE_LEN {
            return None;
        }
        Some(Self {
            audit_op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            reserved: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            anchor_handle: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            seal_mac: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            observed_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_intact: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_violation_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
