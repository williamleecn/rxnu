#![forbid(unsafe_code)]

//! Quadragesimal Phase XLI Stage M205 (`v40.0.0` 40th-Major-Release, 205-Milestone
//! & 41-VT-d-Domain Major Architecture GA!) — Darwin 24.2 `TXM / SPTM` Trusted
//! Execution Monitor & Cross-Domain Physical Frame / IOMMU Ownership Exclusivity
//! Guard (`/dev/txmguard`) Constants, `SPTM` Physical Frame Types (`0..=4`),
//! Frame Bind/Retype/Unpin Operations (`1..=3`), Pure-Safe-Rust `SipHash-2-4`
//! Ownership Token & Cross-Domain Attestation Helpers, `/dev/txmguard` Darwin
//! `ioctl` Commands (`0xC030_5801`, `0xC028_5802`), and Fixed-Width Little-Endian
//! `48B` / `40B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `TXM / SPTM` Trusted Execution Monitor.
pub const DEV_TXMGUARD_PATH: &str = "/dev/txmguard";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.txm_domain_guard_v40_summary` (`[1, 286]`).
pub const KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID: i32 = 286;

/// Alias for `KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID` (`286`).
pub const CTL_KERN_TXM_DOMAIN_GUARD_V40_SUMMARY: i32 = KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 286]`.
pub const KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME: &str = "kern.txm_domain_guard_v40_summary";

/// Compatibility alias for `KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME`.
pub const SYSCTL_KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME: &str =
    KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME;

/// Stage M205 (`Phase XLI`) Quadragesimal Major Architecture GA release version (`"v40.0.0"`).
pub const RXNU_V40_RELEASE_VERSION: &str = "v40.0.0";

/// Compatibility alias for `RXNU_V40_RELEASE_VERSION` (`"v40.0.0"`).
pub const RXNU_V40_RELEASE_TAG: &str = RXNU_V40_RELEASE_VERSION;

/// Cumulative completed RXNU milestone count at `v40.0.0` Quadragesimal Major GA (`205`).
pub const RXNU_V40_MILESTONE_COUNT: u32 = 205;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v40.0.0` GA (`41`).
pub const RXNU_V40_VTD_DOMAIN_COUNT: u32 = 41;

/// Compatibility alias for `RXNU_V40_VTD_DOMAIN_COUNT` (`41`).
pub const RXNU_V40_VTD_DOMAINS: u32 = RXNU_V40_VTD_DOMAIN_COUNT;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v40.0.0` GA (`455`).
pub const RXNU_V40_XNU_BSD_SYSCALL_COUNT: u32 = 455;

/// Compatibility alias for `RXNU_V40_XNU_BSD_SYSCALL_COUNT` (`455`).
pub const RXNU_V40_BSD_SYSCALLS: u32 = RXNU_V40_XNU_BSD_SYSCALL_COUNT;

/// Compatibility alias for `RXNU_V40_XNU_BSD_SYSCALL_COUNT` (`455`).
pub const RXNU_V40_XNU_BSD_SYSCALLS: u32 = RXNU_V40_XNU_BSD_SYSCALL_COUNT;

/// Compatibility alias for `RXNU_V40_XNU_BSD_SYSCALL_COUNT` (`455`).
pub const RXNU_V40_BSD_SYSCALL_PARITY: u32 = RXNU_V40_XNU_BSD_SYSCALL_COUNT;

/// SPTM physical frame type `0`: scrubbed free / untyped physical page frame.
pub const SPTM_FRAME_FREE_UNTYPED: u8 = 0;

/// SPTM physical frame type `1`: TXM-verified Ring-3 user executable code page.
pub const SPTM_FRAME_USER_EXEC_CODE: u8 = 1;

/// SPTM physical frame type `2`: read-only kernel / SPTM page-table frame (`caller_euid == 0`).
pub const SPTM_FRAME_KERNEL_RO_PTABLE: u8 = 2;

/// SPTM physical frame type `3`: Intel VT-d IOMMU DMA-pinned frame (`vtd_domain` in `1..=41`, `pin_count >= 1`).
pub const SPTM_FRAME_IOMMU_DMA_PINNED: u8 = 3;

/// SPTM physical frame type `4`: TXM CSBlob / CE entitlement metadata frame.
pub const SPTM_FRAME_TXM_ENTITLEMENT: u8 = 4;

/// `TXM_IOC_BIND_RETYPE` op `1`: bind a new or `FREE_UNTYPED` physical frame to a typed SPTM domain (`1..=4`).
pub const TXM_OP_BIND_FRAME: u32 = 1;

/// `TXM_IOC_BIND_RETYPE` op `2`: transition an unpinned typed frame back to `SPTM_FRAME_FREE_UNTYPED` (`0`).
pub const TXM_OP_RETYPE_FRAME: u32 = 2;

/// `TXM_IOC_BIND_RETYPE` op `3`: release IOMMU DMA pin (`pin_count = 0`) on an owned `IOMMU_DMA_PINNED` frame.
pub const TXM_OP_UNPIN_DMA: u32 = 3;

/// Maximum concurrent active typed SPTM physical frames tracked across `/dev/txmguard` (`64`).
pub const TXM_MAX_ACTIVE_FRAMES: usize = 64;

/// Required 4 KiB physical page frame alignment unit (`0x1000`).
pub const TXM_PAGE_SIZE: u64 = 0x1000;

/// 4 KiB physical page offset mask (`0xFFF`).
pub const TXM_PAGE_OFFSET_MASK: u64 = 0xFFF;

/// Maximum valid Intel VT-d IOMMU isolation domain identifier at `v40.0.0` GA (`41`).
pub const TXM_MAX_VTD_DOMAIN: u16 = 41;

/// Verified cross-domain VT-d / SPTM invariant count reported by `TXM_IOC_AUDIT_INVARIANT` (`41`).
pub const TXM_VERIFIED_INVARIANT_COUNT: u32 = 41;

/// Fixed wire payload byte length (`48` bytes) for `TXM_IOC_BIND_RETYPE`.
pub const TXM_FRAME_TYPE_BIND_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `TXM_IOC_AUDIT_INVARIANT`.
pub const TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN: usize = 40;

/// Alias for `TXM_FRAME_TYPE_BIND_WIRE_LEN` (`48` bytes).
pub const TXM_BIND_RETYPE_WIRE_LEN: usize = TXM_FRAME_TYPE_BIND_WIRE_LEN;

/// Alias for `TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN` (`40` bytes).
pub const TXM_AUDIT_INVARIANT_WIRE_LEN: usize = TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN;

/// Darwin `ioctl` `_IOWR('X', 0x01, TxmFrameTypeBindWire)` (`48` bytes): bind, retype, or unpin SPTM frame.
pub const TXM_IOC_BIND_RETYPE: u64 = 0xC030_5801;

/// Darwin `ioctl` `_IOWR('X', 0x02, TxmCrossDomainAuditWire)` (`40` bytes): audit `v40.0.0` cross-domain invariants.
pub const TXM_IOC_AUDIT_INVARIANT: u64 = 0xC028_5802;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `/dev/txmguard`.
pub const TXM_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3430_5458;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `/dev/txmguard`.
pub const TXM_DEFAULT_BOOT_K1: u64 = 0x5350_544D_4755_4152;

/// Returns `true` when `op` is in `1..=3` (`BIND_FRAME`, `RETYPE_FRAME`, `UNPIN_DMA`).
#[inline]
pub const fn is_valid_txm_op(op: u32) -> bool {
    op >= TXM_OP_BIND_FRAME && op <= TXM_OP_UNPIN_DMA
}

/// Returns `true` when `frame_type` is in `0..=4`.
#[inline]
pub const fn is_valid_sptm_frame_type(frame_type: u8) -> bool {
    frame_type <= SPTM_FRAME_TXM_ENTITLEMENT
}

/// Returns `true` when `frame_type` is an active typed SPTM domain (`1..=4`).
#[inline]
pub const fn is_valid_typed_sptm_frame(frame_type: u8) -> bool {
    frame_type >= SPTM_FRAME_USER_EXEC_CODE && frame_type <= SPTM_FRAME_TXM_ENTITLEMENT
}

/// Returns `true` when `phys_addr` is non-zero and 4 KiB page-aligned.
#[inline]
pub const fn is_page_aligned_nonzero_pa(phys_addr: u64) -> bool {
    phys_addr != 0 && (phys_addr & TXM_PAGE_OFFSET_MASK) == 0
}

/// Returns `true` when `phys_addr` is 4 KiB page-aligned (`0` permitted on `RETYPE`/`UNPIN` lookup by `frame_id`).
#[inline]
pub const fn is_page_aligned_pa(phys_addr: u64) -> bool {
    (phys_addr & TXM_PAGE_OFFSET_MASK) == 0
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

/// Branchless constant-time verification of `in_ownership_token64` against both the stored
/// SPTM frame record and recomputed `SipHash-2-4` ownership token.
#[inline]
pub const fn constant_time_ownership_token_match(
    rec_token: u64,
    provided_token: u64,
    expected_token: u64,
) -> bool {
    let diff = (rec_token ^ expected_token) | (provided_token ^ expected_token);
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

/// Computes deterministic non-zero 64-bit keyed `SipHash-2-4` SPTM `ownership_token64` over
/// `(boot_secret = (boot_k0, boot_k1), owner_pid, frame_id, phys_addr, frame_type, vtd_domain, bind_seq)`.
///
/// Note: `pin_count` is intentionally excluded from the ownership token input so that
/// `TXM_OP_UNPIN_DMA` (`pin_count -> 0`) preserves `ownership_token64` for subsequent
/// `TXM_OP_RETYPE_FRAME` (`-> SPTM_FRAME_FREE_UNTYPED`).
#[allow(clippy::too_many_arguments)]
pub const fn siphash24_txm_ownership_token(
    boot_k0: u64,
    boot_k1: u64,
    owner_pid: u32,
    frame_id: u32,
    phys_addr: u64,
    frame_type: u8,
    vtd_domain: u16,
    bind_seq: u64,
) -> u64 {
    let p = owner_pid.to_le_bytes();
    let f = frame_id.to_le_bytes();
    let a = phys_addr.to_le_bytes();
    let d = vtd_domain.to_le_bytes();
    let s = bind_seq.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], f[0], f[1], f[2], f[3], a[0], a[1], a[2], a[3], a[4], a[5], a[6],
        a[7], frame_type, d[0], d[1], 0x40, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ];
    let tok = siphash24(boot_k0, boot_k1, &msg);
    if tok == 0 {
        1
    } else {
        tok
    }
}

/// Computes deterministic non-zero 64-bit keyed `SipHash-2-4` cross-domain attestation digest
/// for `TXM_IOC_AUDIT_INVARIANT`.
#[allow(clippy::too_many_arguments)]
pub const fn siphash24_txm_audit_digest(
    boot_k0: u64,
    boot_k1: u64,
    milestones: u32,
    vtd_domains: u32,
    bsd_syscalls: u32,
    probe_frame_id: u32,
    audit_nonce: u64,
    active_frames: u32,
    probed_frame_token: u64,
    table_chain_digest: u64,
) -> u64 {
    let m = milestones.to_le_bytes();
    let v = vtd_domains.to_le_bytes();
    let b = bsd_syscalls.to_le_bytes();
    let p = probe_frame_id.to_le_bytes();
    let n = audit_nonce.to_le_bytes();
    let af = active_frames.to_le_bytes();
    let pt = probed_frame_token.to_le_bytes();
    let tc = table_chain_digest.to_le_bytes();
    let msg = [
        m[0], m[1], m[2], m[3], v[0], v[1], v[2], v[3], b[0], b[1], b[2], b[3], p[0], p[1], p[2],
        p[3], n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], af[0], af[1], af[2], af[3], pt[0],
        pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7], tc[0], tc[1], tc[2], tc[3], tc[4], tc[5],
        tc[6], tc[7],
    ];
    let digest = siphash24(boot_k0, boot_k1, &msg);
    if digest == 0 {
        1
    } else {
        digest
    }
}

/// 48-byte wire payload for `TXM_IOC_BIND_RETYPE` (`0xC030_5801`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32` (`1 = BIND_FRAME`, `2 = RETYPE_FRAME`, `3 = UNPIN_DMA`)
/// - `[4..8]`   `frame_id: u32`
/// - `[8]`      `target_type: u8` (`0..=4`)
/// - `[9]`      `pin_count: u8`
/// - `[10..12]` `vtd_domain: u16` (`0..=41`)
/// - `[12..16]` `flags: u32`
/// - `[16..24]` `phys_addr: u64` (`4 KiB`-aligned, non-zero on `BIND_FRAME`)
/// - `[24..32]` `in_ownership_token64: u64`
/// - `[32..40]` `out_ownership_token64: u64`
/// - `[40..44]` `out_active_frames: u32`
/// - `[44..48]` `out_retype_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxmFrameTypeBindWire {
    pub op: u32,
    pub frame_id: u32,
    pub target_type: u8,
    pub pin_count: u8,
    pub vtd_domain: u16,
    pub flags: u32,
    pub phys_addr: u64,
    pub in_ownership_token64: u64,
    pub out_ownership_token64: u64,
    pub out_active_frames: u32,
    pub out_retype_traps: u32,
}

impl TxmFrameTypeBindWire {
    pub const SIZE: usize = TXM_FRAME_TYPE_BIND_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            frame_id: 0,
            target_type: 0,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr: 0,
            in_ownership_token64: 0,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_bind(
        frame_id: u32,
        target_type: u8,
        pin_count: u8,
        vtd_domain: u16,
        flags: u32,
        phys_addr: u64,
    ) -> Self {
        Self {
            op: TXM_OP_BIND_FRAME,
            frame_id,
            target_type,
            pin_count,
            vtd_domain,
            flags,
            phys_addr,
            in_ownership_token64: 0,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_retype(
        frame_id: u32,
        target_type: u8,
        phys_addr: u64,
        in_ownership_token64: u64,
    ) -> Self {
        Self {
            op: TXM_OP_RETYPE_FRAME,
            frame_id,
            target_type,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr,
            in_ownership_token64,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_unpin(frame_id: u32, phys_addr: u64, in_ownership_token64: u64) -> Self {
        Self {
            op: TXM_OP_UNPIN_DMA,
            frame_id,
            target_type: 0,
            pin_count: 0,
            vtd_domain: 0,
            flags: 0,
            phys_addr,
            in_ownership_token64,
            out_ownership_token64: 0,
            out_active_frames: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TXM_FRAME_TYPE_BIND_WIRE_LEN] {
        let mut out = [0u8; TXM_FRAME_TYPE_BIND_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.frame_id.to_le_bytes());
        out[8] = self.target_type;
        out[9] = self.pin_count;
        out[10..12].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.phys_addr.to_le_bytes());
        out[24..32].copy_from_slice(&self.in_ownership_token64.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_ownership_token64.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_active_frames.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_retype_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < TXM_FRAME_TYPE_BIND_WIRE_LEN {
            return false;
        }
        dst[..TXM_FRAME_TYPE_BIND_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TXM_FRAME_TYPE_BIND_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            frame_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            target_type: raw[8],
            pin_count: raw[9],
            vtd_domain: u16::from_le_bytes([raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            phys_addr: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            in_ownership_token64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_ownership_token64: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_active_frames: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_retype_traps: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte wire payload for `TXM_IOC_AUDIT_INVARIANT` (`0xC028_5802`).
///
/// Exact byte offsets:
/// - `[0..4]`   `expected_milestones: u32` (`205`)
/// - `[4..8]`   `expected_vtd_domains: u32` (`41`)
/// - `[8..12]`  `expected_bsd_syscalls: u32` (`455`)
/// - `[12..16]` `probe_frame_id: u32`
/// - `[16..24]` `audit_nonce: u64`
/// - `[24..32]` `out_attest_digest64: u64`
/// - `[32..36]` `out_verified_invariants: u32` (`41`)
/// - `[36..40]` `out_retype_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxmCrossDomainAuditWire {
    pub expected_milestones: u32,
    pub expected_vtd_domains: u32,
    pub expected_bsd_syscalls: u32,
    pub probe_frame_id: u32,
    pub audit_nonce: u64,
    pub out_attest_digest64: u64,
    pub out_verified_invariants: u32,
    pub out_retype_traps: u32,
}

impl TxmCrossDomainAuditWire {
    pub const SIZE: usize = TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            expected_milestones: 0,
            expected_vtd_domains: 0,
            expected_bsd_syscalls: 0,
            probe_frame_id: 0,
            audit_nonce: 0,
            out_attest_digest64: 0,
            out_verified_invariants: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub const fn new_audit(
        expected_milestones: u32,
        expected_vtd_domains: u32,
        expected_bsd_syscalls: u32,
        probe_frame_id: u32,
        audit_nonce: u64,
    ) -> Self {
        Self {
            expected_milestones,
            expected_vtd_domains,
            expected_bsd_syscalls,
            probe_frame_id,
            audit_nonce,
            out_attest_digest64: 0,
            out_verified_invariants: 0,
            out_retype_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN] {
        let mut out = [0u8; TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.expected_milestones.to_le_bytes());
        out[4..8].copy_from_slice(&self.expected_vtd_domains.to_le_bytes());
        out[8..12].copy_from_slice(&self.expected_bsd_syscalls.to_le_bytes());
        out[12..16].copy_from_slice(&self.probe_frame_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.audit_nonce.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_attest_digest64.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_verified_invariants.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_retype_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN {
            return false;
        }
        dst[..TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            expected_milestones: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            expected_vtd_domains: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            expected_bsd_syscalls: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            probe_frame_id: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            audit_nonce: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_attest_digest64: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_verified_invariants: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_retype_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
