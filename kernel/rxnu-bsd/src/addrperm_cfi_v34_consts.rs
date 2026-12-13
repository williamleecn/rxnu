#![forbid(unsafe_code)]

//! Stage M175 (`v34.0.0` 175-Milestone & 35-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `vm_kernel_addrperm_ext` SipHash-2-4 Kernel Pointer Anti-Leak
//! Obfuscation & Control-Flow Frame Return Signature Guard (`/dev/krngguard`)
//! Constants, Address-Permutation Domains, Canonical VA Bounds, Pure-Safe-Rust
//! `SipHash-2-4` Keyed PRF Helpers, `/dev/krngguard` Darwin `ioctl` Commands
//! (`0xC020_4B01`, `0xC028_4B02`), and Fixed-Size Little-Endian `32B` / `40B`
//! Wire Codecs.

/// VFS character device path for Darwin 24.2 `vm_kernel_addrperm_ext` & CFI Frame Guard.
pub const DEV_KRNGGUARD_PATH: &str = "/dev/krngguard";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.addrperm_cfi_v34_summary` (`[1, 256]`).
pub const KERN_ADDRPERM_CFI_V34_SUMMARY_OID: i32 = 256;

/// Alias for `KERN_ADDRPERM_CFI_V34_SUMMARY_OID` (`256`).
pub const CTL_KERN_ADDRPERM_CFI_V34_SUMMARY: i32 = KERN_ADDRPERM_CFI_V34_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 256]`.
pub const SYSCTL_KERN_ADDRPERM_CFI_V34_SUMMARY_NAME: &str = "kern.addrperm_cfi_v34_summary";

/// Stage M175 (`Phase XXXV`) Major Architecture GA release tag (`"v34.0.0"`).
pub const RXNU_V34_RELEASE_TAG: &str = "v34.0.0";

/// Cumulative completed RXNU milestone count at `v34.0.0` Major GA (`175`).
pub const RXNU_V34_MILESTONE_COUNT: u32 = 175;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v34.0.0` GA (`35`).
pub const RXNU_V34_VTD_DOMAINS: u32 = 35;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v34.0.0` GA (`455`).
pub const RXNU_V34_XNU_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V34_XNU_BSD_SYSCALLS` (`455`).
pub const RXNU_V34_BSD_SYSCALL_PARITY: u32 = RXNU_V34_XNU_BSD_SYSCALLS;

/// Maximum concurrent active signed control-flow stack frames in `/dev/krngguard` (`64`).
pub const CFI_MAX_ACTIVE_FRAMES: usize = 64;

/// `vm_kernel_addrperm_ext` domain: VFS `vnode` opaque identifier (`1`).
pub const ADDRPERM_DOMAIN_VNODE_ID: u32 = 1;

/// `vm_kernel_addrperm_ext` domain: Mach `ipc_port` opaque identifier (`2`).
pub const ADDRPERM_DOMAIN_IPC_PORT: u32 = 2;

/// `vm_kernel_addrperm_ext` domain: BSD network `socket` / `inpcb` control block (`3`).
pub const ADDRPERM_DOMAIN_SOCKET_PCB: u32 = 3;

/// `vm_kernel_addrperm_ext` domain: Mach `vm_object` opaque identifier (`4`).
pub const ADDRPERM_DOMAIN_VM_OBJECT: u32 = 4;

/// Minimum canonical x86_64/arm64 high-half kernel virtual address (`0xFFFF_8000_0000_0000`).
pub const KERNEL_HIGH_HALF_MIN_VA: u64 = 0xFFFF_8000_0000_0000;

/// Exclusive upper bound for canonical 48-bit low-half user-space virtual addresses.
pub const USER_LOW_HALF_MAX_VA_EXCL: u64 = 0x0000_8000_0000_0000;

/// Required 8-byte stack pointer alignment mask (`(sp_anchor & 0x7) == 0`).
pub const CFI_SP_ALIGN_MASK: u64 = 0x7;

/// `CfiFrameAuthWire::op` operation code to sign & push an active return frame (`1`).
pub const CFI_OP_SIGN_FRAME: u32 = 1;

/// `CfiFrameAuthWire::op` operation code to verify & pop an active return frame (`2`).
pub const CFI_OP_AUTH_FRAME: u32 = 2;

/// Fixed wire payload byte length (`32` bytes) for `KGUARD_IOC_ADDRPERM`.
pub const KERNEL_ADDRPERM_WIRE_LEN: usize = 32;

/// Fixed wire payload byte length (`40` bytes) for `KGUARD_IOC_CFI_AUTH`.
pub const CFI_FRAME_AUTH_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('K', 0x01, KernelAddrpermWire)` (`32` bytes): SipHash-2-4 kernel pointer obfuscation.
pub const KGUARD_IOC_ADDRPERM: u64 = 0xC020_4B01;

/// Darwin `ioctl` `_IOWR('K', 0x02, CfiFrameAuthWire)` (`40` bytes): CFI frame return signature sign/auth.
pub const KGUARD_IOC_CFI_AUTH: u64 = 0xC028_4B02;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for `vm_kernel_addrperm_ext`.
pub const ADDRPERM_DEFAULT_BOOT_K0: u64 = 0x5258_4E55_3334_4150;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for `vm_kernel_addrperm_ext`.
pub const ADDRPERM_DEFAULT_BOOT_K1: u64 = 0x4461_7277_696E_3234;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k0` for CFI return-frame MAC signing.
pub const CFI_DEFAULT_BOOT_K0: u64 = 0x4B52_4E47_4346_4930;

/// Default per-boot 128-bit SipHash-2-4 secret key half `k1` for CFI return-frame MAC signing.
pub const CFI_DEFAULT_BOOT_K1: u64 = 0x5041_4347_5541_5244;

/// Returns `true` when `domain` is one of the 4 valid `vm_kernel_addrperm_ext` domains (`1..=4`).
#[inline]
pub const fn is_valid_addrperm_domain(domain: u32) -> bool {
    domain >= ADDRPERM_DOMAIN_VNODE_ID && domain <= ADDRPERM_DOMAIN_VM_OBJECT
}

/// Returns `true` when `sp_anchor` is non-zero, 8-byte aligned, and strictly in canonical user VA space.
#[inline]
pub const fn is_valid_cfi_sp_anchor(sp_anchor: u64) -> bool {
    sp_anchor != 0 && (sp_anchor & CFI_SP_ALIGN_MASK) == 0 && sp_anchor < USER_LOW_HALF_MAX_VA_EXCL
}

/// Returns `true` when `return_pc` is non-zero and strictly in canonical user VA space.
#[inline]
pub const fn is_valid_cfi_return_pc(return_pc: u64) -> bool {
    return_pc != 0 && return_pc < USER_LOW_HALF_MAX_VA_EXCL
}

/// Constant-time 64-bit equality comparison using bitwise XOR (`(a ^ b) == 0`).
#[inline]
pub const fn constant_time_u64_eq(a: u64, b: u64) -> bool {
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

/// Computes `vm_kernel_addrperm_ext` 64-bit SipHash-2-4 keyed obfuscated ID over
/// `(boot_k0, boot_k1, domain, raw_kernel_ptr)`, guaranteeing `out != 0 && out != raw_kernel_ptr`.
pub const fn siphash24_addrperm(
    boot_k0: u64,
    boot_k1: u64,
    domain: u32,
    raw_kernel_ptr: u64,
) -> u64 {
    let d = domain.to_le_bytes();
    let p = raw_kernel_ptr.to_le_bytes();
    let mut msg = [
        d[0], d[1], d[2], d[3], 0, 0, 0, 0, p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7],
    ];
    let mut tweak = 0u8;
    loop {
        msg[4] = tweak;
        let candidate = siphash24(boot_k0, boot_k1, &msg);
        if candidate != 0 && candidate != raw_kernel_ptr {
            return candidate;
        }
        if tweak == u8::MAX {
            let fallback = raw_kernel_ptr ^ 0xA5A5_5A5A_F0F0_0F0F;
            return if fallback == 0 { 1 } else { fallback };
        }
        tweak += 1;
    }
}

/// Computes 64-bit SipHash-2-4 CFI frame return MAC tag over
/// `(cfi_k0, cfi_k1, caller_pid, tid, sp_anchor, return_pc)`, guaranteeing `sig != 0`.
pub const fn siphash24_cfi_frame_mac(
    cfi_k0: u64,
    cfi_k1: u64,
    caller_pid: u32,
    tid: u32,
    sp_anchor: u64,
    return_pc: u64,
) -> u64 {
    let p = caller_pid.to_le_bytes();
    let t = tid.to_le_bytes();
    let s = sp_anchor.to_le_bytes();
    let r = return_pc.to_le_bytes();
    let msg = [
        p[0], p[1], p[2], p[3], t[0], t[1], t[2], t[3], s[0], s[1], s[2], s[3], s[4], s[5], s[6],
        s[7], r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
    ];
    let tag = siphash24(cfi_k0, cfi_k1, &msg);
    if tag == 0 {
        1
    } else {
        tag
    }
}

/// 32-byte wire payload for `KGUARD_IOC_ADDRPERM` (`0xC020_4B01`).
///
/// Exact byte offsets:
/// - `[0..4]`   `domain: u32`
/// - `[4..8]`   `flags: u32`
/// - `[8..16]`  `raw_kernel_ptr: u64`
/// - `[16..24]` `out_obfuscated_id: u64`
/// - `[24..28]` `out_zero_preserved: u32`
/// - `[28..32]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelAddrpermWire {
    pub domain: u32,
    pub flags: u32,
    pub raw_kernel_ptr: u64,
    pub out_obfuscated_id: u64,
    pub out_zero_preserved: u32,
    pub reserved: u32,
}

impl KernelAddrpermWire {
    pub const SIZE: usize = KERNEL_ADDRPERM_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            domain: 0,
            flags: 0,
            raw_kernel_ptr: 0,
            out_obfuscated_id: 0,
            out_zero_preserved: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_request(domain: u32, raw_kernel_ptr: u64) -> Self {
        Self {
            domain,
            flags: 0,
            raw_kernel_ptr,
            out_obfuscated_id: 0,
            out_zero_preserved: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KERNEL_ADDRPERM_WIRE_LEN] {
        let mut out = [0u8; KERNEL_ADDRPERM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.domain.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.raw_kernel_ptr.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_obfuscated_id.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_zero_preserved.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < KERNEL_ADDRPERM_WIRE_LEN {
            return false;
        }
        dst[..KERNEL_ADDRPERM_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KERNEL_ADDRPERM_WIRE_LEN {
            return None;
        }
        Some(Self {
            domain: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            raw_kernel_ptr: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_obfuscated_id: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_zero_preserved: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            reserved: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 40-byte wire payload for `KGUARD_IOC_CFI_AUTH` (`0xC028_4B02`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `tid: u32`
/// - `[8..16]`  `sp_anchor: u64`
/// - `[16..24]` `return_pc: u64`
/// - `[24..32]` `pac_signature: u64`
/// - `[32..36]` `out_auth_ok: u32`
/// - `[36..40]` `out_active_frames: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CfiFrameAuthWire {
    pub op: u32,
    pub tid: u32,
    pub sp_anchor: u64,
    pub return_pc: u64,
    pub pac_signature: u64,
    pub out_auth_ok: u32,
    pub out_active_frames: u32,
}

impl CfiFrameAuthWire {
    pub const SIZE: usize = CFI_FRAME_AUTH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            tid: 0,
            sp_anchor: 0,
            return_pc: 0,
            pac_signature: 0,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub const fn new_sign(tid: u32, sp_anchor: u64, return_pc: u64) -> Self {
        Self {
            op: CFI_OP_SIGN_FRAME,
            tid,
            sp_anchor,
            return_pc,
            pac_signature: 0,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub const fn new_auth(
        tid: u32,
        sp_anchor: u64,
        return_pc: u64,
        pac_signature: u64,
    ) -> Self {
        Self {
            op: CFI_OP_AUTH_FRAME,
            tid,
            sp_anchor,
            return_pc,
            pac_signature,
            out_auth_ok: 0,
            out_active_frames: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CFI_FRAME_AUTH_WIRE_LEN] {
        let mut out = [0u8; CFI_FRAME_AUTH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..16].copy_from_slice(&self.sp_anchor.to_le_bytes());
        out[16..24].copy_from_slice(&self.return_pc.to_le_bytes());
        out[24..32].copy_from_slice(&self.pac_signature.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_auth_ok.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_active_frames.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < CFI_FRAME_AUTH_WIRE_LEN {
            return false;
        }
        dst[..CFI_FRAME_AUTH_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CFI_FRAME_AUTH_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            sp_anchor: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            return_pc: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            pac_signature: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_auth_ok: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_active_frames: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
