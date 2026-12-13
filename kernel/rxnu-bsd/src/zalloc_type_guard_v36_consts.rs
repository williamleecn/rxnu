#![forbid(unsafe_code)]

//! Stage M185 (`v36.0.0` 185-Milestone & 37-VT-d-Domain Full 4-Root-Port 5-Bus
//! Major Architecture GA!) — Darwin 24.2 `zalloc` `zone_require` Type-Isolated
//! Kernel Zone Guard & `kalloc_type` Signature Anti-Confusion Trap (`/dev/zoneguard`)
//! Constants, Isolated Zone Identifiers, Pure-Safe-Rust `SipHash-2-4` Typed Element
//! Authentication Helpers, `/dev/zoneguard` Darwin `ioctl` Commands (`0xC028_5A01`,
//! `0xC020_5A02`), and Fixed-Size Little-Endian `40B` / `32B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `zalloc` `zone_require` & `kalloc_type` Zone Guard.
pub const DEV_ZONEGUARD_PATH: &str = "/dev/zoneguard";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.zalloc_type_guard_v36_summary` (`[1, 266]`).
pub const KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID: i32 = 266;

/// Alias for `KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID` (`266`).
pub const CTL_KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY: i32 = KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 266]`.
pub const SYSCTL_KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_NAME: &str =
    "kern.zalloc_type_guard_v36_summary";

/// Stage M185 (`Phase XXXVII`) Major Architecture GA release tag (`"v36.0.0"`).
pub const RXNU_V36_RELEASE_TAG: &str = "v36.0.0";

/// Cumulative completed RXNU milestone count at `v36.0.0` Major GA (`185`).
pub const RXNU_V36_MILESTONE_COUNT: u32 = 185;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v36.0.0` GA (`37`).
pub const RXNU_V36_VTD_DOMAINS: u32 = 37;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v36.0.0` GA (`455`).
pub const RXNU_V36_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V36_BSD_SYSCALLS` (`455`).
pub const RXNU_V36_XNU_BSD_SYSCALLS: u32 = RXNU_V36_BSD_SYSCALLS;

/// Compatibility alias for `RXNU_V36_BSD_SYSCALLS` (`455`).
pub const RXNU_V36_BSD_SYSCALL_PARITY: u32 = RXNU_V36_BSD_SYSCALLS;

/// Isolated kernel zone ID for Mach `ipc_port_t` objects (`1`).
pub const KZONE_IPC_PORT: u32 = 1;

/// Isolated kernel zone ID for BSD/Mach `task` / `kauth_cred` objects (`2`).
pub const KZONE_TASK_CRED: u32 = 2;

/// Isolated kernel zone ID for IOKit `IOUserClient` objects (`3`).
pub const KZONE_IOKIT_USERCLIENT: u32 = 3;

/// Isolated kernel zone ID for BSD socket protocol control block (`inpcb` / `socket`) objects (`4`).
pub const KZONE_SOCKET_PCB: u32 = 4;

/// Maximum concurrent active live typed elements in `/dev/zoneguard` (`64`),
/// and bounded capacity of the 64-entry UAF quarantine tombstone ring.
pub const ZGUARD_MAX_ELEMS: usize = 64;

/// Bounded capacity (`64`) of the `/dev/zoneguard` freed-element quarantine tombstone ring.
pub const ZGUARD_QUARANTINE_RING_CAP: usize = ZGUARD_MAX_ELEMS;

/// `ZallocTypedElemWire::op` operation code to allocate a type-isolated zone element (`1`).
pub const ZGUARD_OP_ALLOC_TYPED: u32 = 1;

/// `ZallocTypedElemWire::op` operation code to free and quarantine a typed zone element (`2`).
pub const ZGUARD_OP_FREE_QUARANTINE: u32 = 2;

/// Fixed wire payload byte length (`40` bytes) for `ZGUARD_IOC_ALLOC_FREE`.
pub const ZALLOC_TYPED_ELEM_WIRE_LEN: usize = 40;

/// Fixed wire payload byte length (`32` bytes) for `ZGUARD_IOC_ZONE_REQUIRE`.
pub const ZONE_REQUIRE_VERIFY_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('Z', 0x01, ZallocTypedElemWire)` (`40` bytes): allocate or free/quarantine typed element.
pub const ZGUARD_IOC_ALLOC_FREE: u64 = 0xC028_5A01;

/// Darwin `ioctl` `_IOWR('Z', 0x02, ZoneRequireVerifyWire)` (`32` bytes): `zone_require` & `kalloc_type` verification.
pub const ZGUARD_IOC_ZONE_REQUIRE: u64 = 0xC020_5A02;

/// Synthetic high-half kernel virtual address prefix for `v36.0.0` typed zone handles.
pub const ZGUARD_HANDLE_HIGH_HALF_BASE: u64 = 0xFFFF_8036_0000_0000;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `zalloc` typed element authentication.
pub const ZGUARD_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3336_5A47;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `zalloc` typed element authentication.
pub const ZGUARD_DEFAULT_BOOT_K1: u64 = 0x5A41_4C4C_4F43_5447;

/// Returns `true` when `zone_id` names one of the 4 isolated kernel zones (`1..=4`).
#[inline]
pub const fn is_valid_kzone_id(zone_id: u32) -> bool {
    zone_id >= KZONE_IPC_PORT && zone_id <= KZONE_SOCKET_PCB
}

/// Returns `true` when `op` is a valid `ZGUARD_IOC_ALLOC_FREE` operation (`1..=2`).
#[inline]
pub const fn is_valid_zguard_op(op: u32) -> bool {
    op == ZGUARD_OP_ALLOC_TYPED || op == ZGUARD_OP_FREE_QUARANTINE
}

/// Synthesizes a deterministic high-half typed element handle:
/// `0xFFFF_8036_0000_0000 | ((zone_id as u64) << 24) | (seq as u64)`.
#[inline]
pub const fn synthesize_typed_elem_handle(zone_id: u32, seq: u64) -> u64 {
    ZGUARD_HANDLE_HIGH_HALF_BASE | ((zone_id as u64) << 24) | seq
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

/// Branchless constant-time verification of `(zone_id, type_signature, auth_tag)` for `zone_require`.
#[inline]
pub const fn constant_time_zone_elem_match(
    rec_zone_id: u32,
    expected_zone_id: u32,
    rec_type_sig: u64,
    expected_type_sig: u64,
    rec_auth_tag: u64,
    expected_auth_tag: u64,
) -> bool {
    let diff = ((rec_zone_id ^ expected_zone_id) as u64)
        | (rec_type_sig ^ expected_type_sig)
        | (rec_auth_tag ^ expected_auth_tag);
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

/// Computes non-zero 64-bit keyed `SipHash-2-4` authentication tag over
/// `(boot_secret = (boot_k0, boot_k1), zone_id, type_signature, elem_handle, epoch)`.
pub const fn siphash24_zone_elem_tag(
    boot_k0: u64,
    boot_k1: u64,
    zone_id: u32,
    type_signature: u64,
    elem_handle: u64,
    epoch: u64,
) -> u64 {
    let z = zone_id.to_le_bytes();
    let t = type_signature.to_le_bytes();
    let h = elem_handle.to_le_bytes();
    let e = epoch.to_le_bytes();
    let msg = [
        z[0], z[1], z[2], z[3], t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], h[0], h[1], h[2],
        h[3], h[4], h[5], h[6], h[7], e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7],
    ];
    let tag = siphash24(boot_k0, boot_k1, &msg);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 40-byte wire payload for `ZGUARD_IOC_ALLOC_FREE` (`0xC028_5A01`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32` (`ZGUARD_OP_ALLOC_TYPED = 1`, `ZGUARD_OP_FREE_QUARANTINE = 2`)
/// - `[4..8]`   `zone_id: u32` (`1..=4`)
/// - `[8..16]`  `type_signature: u64` (`!= 0` for `ALLOC_TYPED`)
/// - `[16..24]` `elem_handle_in: u64`
/// - `[24..32]` `out_elem_handle: u64`
/// - `[32..40]` `out_auth_tag: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZallocTypedElemWire {
    pub op: u32,
    pub zone_id: u32,
    pub type_signature: u64,
    pub elem_handle_in: u64,
    pub out_elem_handle: u64,
    pub out_auth_tag: u64,
}

impl ZallocTypedElemWire {
    pub const SIZE: usize = ZALLOC_TYPED_ELEM_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            zone_id: 0,
            type_signature: 0,
            elem_handle_in: 0,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub const fn new_alloc(zone_id: u32, type_signature: u64) -> Self {
        Self {
            op: ZGUARD_OP_ALLOC_TYPED,
            zone_id,
            type_signature,
            elem_handle_in: 0,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub const fn new_free_quarantine(zone_id: u32, elem_handle_in: u64) -> Self {
        Self {
            op: ZGUARD_OP_FREE_QUARANTINE,
            zone_id,
            type_signature: 0,
            elem_handle_in,
            out_elem_handle: 0,
            out_auth_tag: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ZALLOC_TYPED_ELEM_WIRE_LEN] {
        let mut out = [0u8; ZALLOC_TYPED_ELEM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.zone_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.type_signature.to_le_bytes());
        out[16..24].copy_from_slice(&self.elem_handle_in.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_elem_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_auth_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < ZALLOC_TYPED_ELEM_WIRE_LEN {
            return false;
        }
        dst[..ZALLOC_TYPED_ELEM_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ZALLOC_TYPED_ELEM_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            zone_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            type_signature: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elem_handle_in: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_elem_handle: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_auth_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 32-byte wire payload for `ZGUARD_IOC_ZONE_REQUIRE` (`0xC020_5A02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `expected_zone_id: u32` (`1..=4`)
/// - `[4..8]`   `reserved: u32`
/// - `[8..16]`  `expected_type_sig: u64` (`!= 0`)
/// - `[16..24]` `elem_handle: u64`
/// - `[24..28]` `out_verified_ok: u32`
/// - `[28..32]` `out_confusion_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZoneRequireVerifyWire {
    pub expected_zone_id: u32,
    pub reserved: u32,
    pub expected_type_sig: u64,
    pub elem_handle: u64,
    pub out_verified_ok: u32,
    pub out_confusion_traps: u32,
}

impl ZoneRequireVerifyWire {
    pub const SIZE: usize = ZONE_REQUIRE_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            expected_zone_id: 0,
            reserved: 0,
            expected_type_sig: 0,
            elem_handle: 0,
            out_verified_ok: 0,
            out_confusion_traps: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        expected_zone_id: u32,
        expected_type_sig: u64,
        elem_handle: u64,
    ) -> Self {
        Self {
            expected_zone_id,
            reserved: 0,
            expected_type_sig,
            elem_handle,
            out_verified_ok: 0,
            out_confusion_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ZONE_REQUIRE_VERIFY_WIRE_LEN] {
        let mut out = [0u8; ZONE_REQUIRE_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.expected_zone_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.expected_type_sig.to_le_bytes());
        out[16..24].copy_from_slice(&self.elem_handle.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_verified_ok.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_confusion_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < ZONE_REQUIRE_VERIFY_WIRE_LEN {
            return false;
        }
        dst[..ZONE_REQUIRE_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ZONE_REQUIRE_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            expected_zone_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            reserved: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            expected_type_sig: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elem_handle: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_verified_ok: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_confusion_traps: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
