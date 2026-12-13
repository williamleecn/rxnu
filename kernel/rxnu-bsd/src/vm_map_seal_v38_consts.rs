#![forbid(unsafe_code)]

//! Stage M195 (`v38.0.0` 195-Milestone & 39-VT-d-Domain 6-Root-Port 7-Bus Major
//! Architecture GA!) — Darwin 24.2 `VM_FLAGS_PERMANENT` / `mach_vm_protect`
//! Irreversible VMA Permission Seal & `PPL`-Style Downgrade-Only Guard
//! (`/dev/vmmapseal`) Constants, Seal Policy Flags (`0x01..=0x0F`), VM Protection
//! Masks (`0..=7`), VMA Mutation Audit Operations (`1..=3`), Pure-Safe-Rust
//! `SipHash-2-4` VMA Seal MAC Helpers, `/dev/vmmapseal` Darwin `ioctl` Commands
//! (`0xC030_5601`, `0xC028_5602`), and Fixed-Size Little-Endian `48B` / `40B`
//! Wire Codecs.

/// VFS character device path for Darwin 24.2 `VM_FLAGS_PERMANENT` / `PPL` VMA Permission Seal.
pub const DEV_VMMAPSEAL_PATH: &str = "/dev/vmmapseal";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.vm_map_seal_v38_summary` (`[1, 276]`).
pub const KERN_VM_MAP_SEAL_V38_SUMMARY_OID: i32 = 276;

/// Alias for `KERN_VM_MAP_SEAL_V38_SUMMARY_OID` (`276`).
pub const CTL_KERN_VM_MAP_SEAL_V38_SUMMARY: i32 = KERN_VM_MAP_SEAL_V38_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 276]`.
pub const SYSCTL_KERN_VM_MAP_SEAL_V38_SUMMARY_NAME: &str = "kern.vm_map_seal_v38_summary";

/// Stage M195 (`Phase XXXIX`) Major Architecture GA release tag (`"v38.0.0"`).
pub const RXNU_V38_RELEASE_TAG: &str = "v38.0.0";

/// Cumulative completed RXNU milestone count at `v38.0.0` Major GA (`195`).
pub const RXNU_V38_MILESTONE_COUNT: u32 = 195;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v38.0.0` GA (`39`).
pub const RXNU_V38_VTD_DOMAINS: u32 = 39;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v38.0.0` GA (`455`).
pub const RXNU_V38_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V38_BSD_SYSCALLS` (`455`).
pub const RXNU_V38_XNU_BSD_SYSCALLS: u32 = RXNU_V38_BSD_SYSCALLS;

/// Compatibility alias for `RXNU_V38_BSD_SYSCALLS` (`455`).
pub const RXNU_V38_BSD_SYSCALL_PARITY: u32 = RXNU_V38_BSD_SYSCALLS;

/// Darwin `VM_FLAGS_PERMANENT` irreversible lifetime mapping seal (`1 << 0`):
/// blocks `munmap` / `mach_vm_deallocate` and `MAP_FIXED` overwrites permanently.
pub const VMSEAL_FLAG_PERMANENT_MAPPING: u32 = 1 << 0;

/// Strict immutable VMA protection seal (`1 << 1`):
/// rejects any `mprotect` / `mach_vm_protect` transition where `new_prot != cur_max_prot`.
pub const VMSEAL_FLAG_IMMUTABLE_PROT: u32 = 1 << 1;

/// Strict `W^X` enforcement seal (`1 << 2`):
/// traps any simultaneous `WRITE | EXEC` (`0x06`) protection bit combination.
pub const VMSEAL_FLAG_WX_STRICT_ENFORCE: u32 = 1 << 2;

/// Anti-remap overwrite seal (`1 << 3`):
/// blocks `mmap(MAP_FIXED)` / `mach_vm_remap(VM_FLAGS_OVERWRITE)` over the sealed VMA.
pub const VMSEAL_FLAG_NO_OVERWRITE_REMAP: u32 = 1 << 3;

/// Combined valid `seal_flags` bitmask (`0x01..=0x0F`).
pub const VMSEAL_FLAG_ALL_MASK: u32 = 0x0F;

/// Zero-access VM protection mask (`PROT_NONE = 0`).
pub const VMSEAL_PROT_NONE: u32 = 0;

/// Read permission bit (`PROT_READ = 1 << 0`).
pub const VMSEAL_PROT_READ: u32 = 1 << 0;

/// Write permission bit (`PROT_WRITE = 1 << 1`).
pub const VMSEAL_PROT_WRITE: u32 = 1 << 1;

/// Execute permission bit (`PROT_EXEC = 1 << 2`).
pub const VMSEAL_PROT_EXEC: u32 = 1 << 2;

/// Combined valid VM protection bitmask (`0..=7`).
pub const VMSEAL_PROT_ALL_MASK: u32 = 0x07;

/// Simultaneous `WRITE | EXEC` (`W+X`) forbidden bitmask (`0x06`).
pub const VMSEAL_PROT_WX_MASK: u32 = 0x06;

/// Mutation audit op `1`: `mach_vm_protect` / `mprotect` VMA permission transition.
pub const VMSEAL_OP_PROTECT_CHANGE: u32 = 1;

/// Mutation audit op `2`: `mach_vm_deallocate` / `munmap` VMA unmapping attempt.
pub const VMSEAL_OP_UNMAP_DEALLOCATE: u32 = 2;

/// Mutation audit op `3`: `mmap(MAP_FIXED)` / `mach_vm_remap(OVERWRITE)` VMA replacement attempt.
pub const VMSEAL_OP_MMAP_FIXED_OVERWRITE: u32 = 3;

/// Maximum concurrent active sealed VMA regions across `/dev/vmmapseal` (`64`).
pub const VMSEAL_MAX_REGIONS: usize = 64;

/// Exclusive upper bound of 48-bit x86_64 lower-half Ring-3 canonical user VMA space (`2^47`).
pub const USER_VMA_UPPER_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Required 4 KiB page size and minimum user VMA base/length (`0x1000`).
pub const VMSEAL_PAGE_SIZE: u64 = 0x1000;

/// 4 KiB page offset alignment mask (`0xFFF`).
pub const VMSEAL_PAGE_OFFSET_MASK: u64 = 0xFFF;

/// Fixed wire payload byte length (`48` bytes) for `VMSEAL_IOC_SEAL_REGION`.
pub const VMMAP_REGION_SEAL_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `VMSEAL_IOC_AUDIT_MUTATION`.
pub const VMMAP_MUTATION_AUDIT_WIRE_LEN: usize = 40;

/// Wire struct constant size alias for `VmMapRegionSealWire` (`48` bytes).
pub const VMMAP_REGION_SEAL_WIRE_SIZE: usize = VMMAP_REGION_SEAL_WIRE_LEN;

/// Wire struct constant size alias for `VmMapMutationAuditWire` (`40` bytes).
pub const VMMAP_MUTATION_AUDIT_WIRE_SIZE: usize = VMMAP_MUTATION_AUDIT_WIRE_LEN;

/// Darwin `ioctl` `_IOWR('V', 0x01, VmMapRegionSealWire)` (`48` bytes): seal user VMA region.
pub const VMSEAL_IOC_SEAL_REGION: u64 = 0xC030_5601;

/// Darwin `ioctl` `_IOWR('V', 0x02, VmMapMutationAuditWire)` (`40` bytes): audit VMA mutation.
pub const VMSEAL_IOC_AUDIT_MUTATION: u64 = 0xC028_5602;

/// Deterministic `v38.0.0` VMA seal handle magic prefix (`"VM\x00\x38"` in upper 32 bits).
pub const VMSEAL_HANDLE_MAGIC_BASE: u64 = 0x564D_0038_0000_0000;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `/dev/vmmapseal`.
pub const VMSEAL_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3338_564D;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `/dev/vmmapseal`.
pub const VMSEAL_DEFAULT_BOOT_K1: u64 = 0x564D_4D41_5053_4541;

/// Returns `true` when `seal_flags` is non-zero and contains only `VMSEAL_FLAG_ALL_MASK` (`0x01..=0x0F`).
#[inline]
pub const fn is_valid_seal_flags(seal_flags: u32) -> bool {
    seal_flags != 0 && (seal_flags & !VMSEAL_FLAG_ALL_MASK) == 0
}

/// Returns `true` when `prot` contains only `READ | WRITE | EXEC` (`0..=7`).
#[inline]
pub const fn is_valid_vmseal_prot(prot: u32) -> bool {
    (prot & !VMSEAL_PROT_ALL_MASK) == 0
}

/// Returns `true` when `prot` simultaneously enables `WRITE` and `EXEC` (`W+X`, `0x06`).
#[inline]
pub const fn is_wx_prot(prot: u32) -> bool {
    (prot & VMSEAL_PROT_WX_MASK) == VMSEAL_PROT_WX_MASK
}

/// Returns `true` when `mutation_op` is in `1..=3`.
#[inline]
pub const fn is_valid_mutation_op(mutation_op: u32) -> bool {
    mutation_op >= VMSEAL_OP_PROTECT_CHANGE && mutation_op <= VMSEAL_OP_MMAP_FIXED_OVERWRITE
}

/// Returns `true` when `[vma_base, vma_base + vma_len)` is 4 KiB page-aligned, non-zero,
/// avoids page zero (`>= 0x1000`), does not overflow `u64`, and stays `<= USER_VMA_UPPER_LIMIT`.
#[inline]
pub const fn is_valid_user_vma_range(vma_base: u64, vma_len: u64) -> bool {
    if vma_base < VMSEAL_PAGE_SIZE || (vma_base & VMSEAL_PAGE_OFFSET_MASK) != 0 {
        return false;
    }
    if vma_len < VMSEAL_PAGE_SIZE || (vma_len & VMSEAL_PAGE_OFFSET_MASK) != 0 {
        return false;
    }
    match vma_base.checked_add(vma_len) {
        Some(end) => end <= USER_VMA_UPPER_LIMIT,
        None => false,
    }
}

/// Returns `true` when half-open intervals `[base_a, base_a + len_a)` and `[base_b, base_b + len_b)` intersect.
#[inline]
pub const fn vma_ranges_overlap(base_a: u64, len_a: u64, base_b: u64, len_b: u64) -> bool {
    let end_a = base_a.saturating_add(len_a);
    let end_b = base_b.saturating_add(len_b);
    base_a < end_b && base_b < end_a
}

/// Synthesizes deterministic `v38.0.0` VMA seal handle: `0x564D_0038_0000_0000 | seq`.
#[inline]
pub const fn synthesize_vma_seal_handle(seq: u64) -> u64 {
    VMSEAL_HANDLE_MAGIC_BASE | seq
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

/// Branchless constant-time verification of `seal_tag` against both the sealed kernel record
/// and recomputed `SipHash-2-4` tag during `VMSEAL_IOC_AUDIT_MUTATION`.
#[inline]
pub const fn constant_time_seal_tag_match(
    rec_seal_tag: u64,
    verify_seal_tag: u64,
    expected_seal_tag: u64,
) -> bool {
    let diff = (rec_seal_tag ^ expected_seal_tag) | (verify_seal_tag ^ expected_seal_tag);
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

/// Computes non-zero 64-bit keyed `SipHash-2-4` VMA `seal_tag` over
/// `(boot_secret = (boot_k0, boot_k1), caller_pid, seal_handle, vma_base, vma_len, seal_flags)`.
pub const fn siphash24_vma_seal_tag(
    boot_k0: u64,
    boot_k1: u64,
    caller_pid: u32,
    seal_handle: u64,
    vma_base: u64,
    vma_len: u64,
    seal_flags: u32,
) -> u64 {
    let p = caller_pid.to_le_bytes();
    let h = seal_handle.to_le_bytes();
    let b = vma_base.to_le_bytes();
    let l = vma_len.to_le_bytes();
    let f = seal_flags.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], b[0], b[1], b[2],
        b[3], b[4], b[5], b[6], b[7], l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7], f[0], f[1],
        f[2], f[3],
    ];
    let tag = siphash24(boot_k0, boot_k1, &msg);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 48-byte wire payload for `VMSEAL_IOC_SEAL_REGION` (`0xC030_5601`).
///
/// Exact byte offsets:
/// - `[0..4]`   `seal_flags: u32` (`0x01..=0x0F`)
/// - `[4..8]`   `init_prot: u32` (`0..=7`, non-`W+X`)
/// - `[8..16]`  `vma_base: u64` (`>= 0x1000`, 4 KiB page-aligned)
/// - `[16..24]` `vma_len: u64` (`>= 0x1000`, 4 KiB page-aligned)
/// - `[24..32]` `out_seal_handle: u64`
/// - `[32..40]` `out_seal_tag: u64`
/// - `[40..44]` `out_sealed_regions: u32`
/// - `[44..48]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMapRegionSealWire {
    pub seal_flags: u32,
    pub init_prot: u32,
    pub vma_base: u64,
    pub vma_len: u64,
    pub out_seal_handle: u64,
    pub out_seal_tag: u64,
    pub out_sealed_regions: u32,
    pub reserved: u32,
}

impl VmMapRegionSealWire {
    pub const SIZE: usize = VMMAP_REGION_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            seal_flags: 0,
            init_prot: 0,
            vma_base: 0,
            vma_len: 0,
            out_seal_handle: 0,
            out_seal_tag: 0,
            out_sealed_regions: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_seal(seal_flags: u32, init_prot: u32, vma_base: u64, vma_len: u64) -> Self {
        Self {
            seal_flags,
            init_prot,
            vma_base,
            vma_len,
            out_seal_handle: 0,
            out_seal_tag: 0,
            out_sealed_regions: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMMAP_REGION_SEAL_WIRE_LEN] {
        let mut out = [0u8; VMMAP_REGION_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.seal_flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.init_prot.to_le_bytes());
        out[8..16].copy_from_slice(&self.vma_base.to_le_bytes());
        out[16..24].copy_from_slice(&self.vma_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_seal_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_seal_tag.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_sealed_regions.to_le_bytes());
        out[44..48].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < VMMAP_REGION_SEAL_WIRE_LEN {
            return false;
        }
        dst[..VMMAP_REGION_SEAL_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMMAP_REGION_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            seal_flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            init_prot: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            vma_base: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            vma_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_seal_handle: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_seal_tag: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_sealed_regions: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            reserved: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte wire payload for `VMSEAL_IOC_AUDIT_MUTATION` (`0xC028_5602`).
///
/// Exact byte offsets:
/// - `[0..4]`   `mutation_op: u32` (`1..=3`)
/// - `[4..8]`   `new_prot: u32` (`0..=7`)
/// - `[8..16]`  `seal_handle: u64`
/// - `[16..24]` `seal_tag: u64`
/// - `[24..32]` `target_addr: u64`
/// - `[32..36]` `out_allowed: u32`
/// - `[36..40]` `out_seal_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMapMutationAuditWire {
    pub mutation_op: u32,
    pub new_prot: u32,
    pub seal_handle: u64,
    pub seal_tag: u64,
    pub target_addr: u64,
    pub out_allowed: u32,
    pub out_seal_traps: u32,
}

impl VmMapMutationAuditWire {
    pub const SIZE: usize = VMMAP_MUTATION_AUDIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            mutation_op: 0,
            new_prot: 0,
            seal_handle: 0,
            seal_tag: 0,
            target_addr: 0,
            out_allowed: 0,
            out_seal_traps: 0,
        }
    }

    #[inline]
    pub const fn new_audit(
        mutation_op: u32,
        new_prot: u32,
        seal_handle: u64,
        seal_tag: u64,
        target_addr: u64,
    ) -> Self {
        Self {
            mutation_op,
            new_prot,
            seal_handle,
            seal_tag,
            target_addr,
            out_allowed: 0,
            out_seal_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMMAP_MUTATION_AUDIT_WIRE_LEN] {
        let mut out = [0u8; VMMAP_MUTATION_AUDIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.mutation_op.to_le_bytes());
        out[4..8].copy_from_slice(&self.new_prot.to_le_bytes());
        out[8..16].copy_from_slice(&self.seal_handle.to_le_bytes());
        out[16..24].copy_from_slice(&self.seal_tag.to_le_bytes());
        out[24..32].copy_from_slice(&self.target_addr.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_allowed.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_seal_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < VMMAP_MUTATION_AUDIT_WIRE_LEN {
            return false;
        }
        dst[..VMMAP_MUTATION_AUDIT_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMMAP_MUTATION_AUDIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            mutation_op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            new_prot: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            seal_handle: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            seal_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            target_addr: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_allowed: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_seal_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
