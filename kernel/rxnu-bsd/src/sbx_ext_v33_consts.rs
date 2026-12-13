#![forbid(unsafe_code)]

//! Stage M170 (`v33.0.0` 170-Milestone & 34-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `Sandbox Extension` Keyed-HMAC Capability Delegation Tokens &
//! `MACF` Multi-Policy Unanimous Veto Arbiter (`/dev/sbxext`) Constants, Capability
//! Classes, Token Flags, `MACF` Policy Bitmasks, `/dev/sbxext` Darwin `ioctl`
//! Commands (`0xC028_5801`, `0xC018_5802`), and Fixed-Size Little-Endian `40B` /
//! `24B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `Sandbox Extension` & `MACF` Arbiter.
pub const DEV_SBXEXT_PATH: &str = "/dev/sbxext";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.sbx_ext_v33_summary` (`[1, 251]`).
pub const KERN_SBX_EXT_V33_SUMMARY_OID: i32 = 251;

/// Alias for `KERN_SBX_EXT_V33_SUMMARY_OID` (`251`).
pub const CTL_KERN_SBX_EXT_V33_SUMMARY: i32 = KERN_SBX_EXT_V33_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 251]`.
pub const SYSCTL_KERN_SBX_EXT_V33_SUMMARY_NAME: &str = "kern.sbx_ext_v33_summary";

/// Stage M170 (`Phase XXXIV`) Major Architecture GA release tag (`"v33.0.0"`).
pub const RXNU_V33_RELEASE_TAG: &str = "v33.0.0";

/// Cumulative completed RXNU milestone count at `v33.0.0` Major GA (`170`).
pub const RXNU_V33_MILESTONE_COUNT: u32 = 170;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v33.0.0` GA (`34`).
pub const RXNU_V33_VTD_DOMAINS: u32 = 34;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v33.0.0` GA (`455`).
pub const RXNU_V33_XNU_BSD_SYSCALLS: u32 = 455;

/// Compatibility alias for `RXNU_V33_XNU_BSD_SYSCALLS` (`455`).
pub const RXNU_V33_BSD_SYSCALL_PARITY: u32 = RXNU_V33_XNU_BSD_SYSCALLS;

/// Maximum concurrent active Darwin `Sandbox Extension` capability delegation leases (`64`).
pub const SBX_EXT_MAX_LEASES: usize = 64;

/// Non-storage sandbox capability extension class: Mach bootstrap service lookup/register (`1`).
pub const SBX_EXT_CLASS_MACH_BOOTSTRAP: u8 = 1;

/// Non-storage sandbox capability extension class: IOKit user-client open/connect (`2`).
pub const SBX_EXT_CLASS_IOKIT_CLIENT: u8 = 2;

/// Non-storage sandbox capability extension class: POSIX shared memory & named semaphore (`3`).
pub const SBX_EXT_CLASS_POSIX_SHM_SEM: u8 = 3;

/// Non-storage sandbox capability extension class: local/inet network socket bind (`4`).
pub const SBX_EXT_CLASS_NET_BIND: u8 = 4;

/// Token delegation flag: binds token consumption strictly to `target_pid` (`1 << 0`).
pub const SBX_TOKEN_FLAG_PID_BOUND: u32 = 1 << 0;

/// Token delegation flag: permits at most a single successful consumption (`1 << 1`).
pub const SBX_TOKEN_FLAG_ONE_SHOT: u32 = 1 << 1;

/// Combined valid bitmask of `SBX_TOKEN_FLAG_*` flags (`0x3`).
pub const SBX_TOKEN_FLAGS_ALL_MASK: u32 = SBX_TOKEN_FLAG_PID_BOUND | SBX_TOKEN_FLAG_ONE_SHOT;

/// `SbxExtTokenWire::op` operation code to issue a new keyed-HMAC capability token (`1`).
pub const SBX_OP_ISSUE_TOKEN: u32 = 1;

/// `SbxExtTokenWire::op` operation code to verify & consume an active capability token (`2`).
pub const SBX_OP_CONSUME_TOKEN: u32 = 2;

/// `SbxExtTokenWire::op` operation code to revoke an active capability token lease (`3`).
pub const SBX_OP_REVOKE_TOKEN: u32 = 3;

/// Fixed wire payload byte length (`40` bytes) for `SBXEXT_IOC_ISSUE_CONSUME`.
pub const SBX_EXT_TOKEN_WIRE_LEN: usize = 40;

/// Fixed wire payload byte length (`24` bytes) for `SBXEXT_IOC_MACF_EVAL`.
pub const MACF_MULTIPLEX_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOWR('X', 0x01, SbxExtTokenWire)` (`40` bytes): issue, consume, or revoke token.
pub const SBXEXT_IOC_ISSUE_CONSUME: u64 = 0xC028_5801;

/// Darwin `ioctl` `_IOWR('X', 0x02, MacfMultiplexEvalWire)` (`24` bytes): `MACF` multi-policy arbiter.
pub const SBXEXT_IOC_MACF_EVAL: u64 = 0xC018_5802;

/// `MACF` registered policy bit: Apple `Seatbelt` Sandbox (`1 << 0`).
pub const MACF_POL_SEATBELT: u32 = 1 << 0;

/// `MACF` registered policy bit: `AMFI` + `LWCR` code-signing & launch constraints (`1 << 1`).
pub const MACF_POL_AMFI_LWCR: u32 = 1 << 1;

/// `MACF` registered policy bit: `EndpointSecurity` mandatory auth client (`1 << 2`).
pub const MACF_POL_ENDPOINT_SEC: u32 = 1 << 2;

/// `MACF` registered policy bit: `RunningBoard` lifecycle & entitlement domain (`1 << 3`).
pub const MACF_POL_RUNNINGBOARD: u32 = 1 << 3;

/// Combined valid bitmask of all 4 `MACF` mandatory security policies (`0x0F`).
pub const MACF_POL_ALL_MASK: u32 =
    MACF_POL_SEATBELT | MACF_POL_AMFI_LWCR | MACF_POL_ENDPOINT_SEC | MACF_POL_RUNNINGBOARD;

/// Well-known `MACF` hook operation identifier: `mpo_vnode_check_exec` (`1`).
pub const MACF_HOOK_VNODE_CHECK_EXEC: u32 = 1;

/// Well-known `MACF` hook operation identifier: `mpo_mach_check_service_lookup` (`2`).
pub const MACF_HOOK_MACH_LOOKUP: u32 = 2;

/// Well-known `MACF` hook operation identifier: `mpo_iokit_check_open` (`3`).
pub const MACF_HOOK_IOKIT_OPEN: u32 = 3;

/// Well-known `MACF` hook operation identifier: `mpo_socket_check_bind` (`4`).
pub const MACF_HOOK_SOCKET_BIND: u32 = 4;

/// Default per-boot 256-bit kernel secret seed for `Sandbox Extension` RFC 2104 `HMAC-SHA256-64`.
pub const SBX_EXT_DEFAULT_HMAC_KEY: [u8; 32] = *b"RXNU-v33-Darwin24.2-SbxExt-HMAC!";

/// Returns `true` when `ext_class` is one of the 4 supported non-storage capability classes (`1..=4`).
#[inline]
pub const fn is_valid_sbx_ext_class(ext_class: u8) -> bool {
    ext_class >= SBX_EXT_CLASS_MACH_BOOTSTRAP && ext_class <= SBX_EXT_CLASS_NET_BIND
}

/// 40-byte wire payload for `SBXEXT_IOC_ISSUE_CONSUME` (`0xC028_5801`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4]`      `ext_class: u8`
/// - `[5..8]`   `reserved: [u8; 3]`
/// - `[8..12]`  `target_pid: u32`
/// - `[12..16]` `flags: u32`
/// - `[16..24]` `resource_hash_or_token_id: u64`
/// - `[24..32]` `hmac_tag: u64`
/// - `[32..36]` `out_active_leases: u32`
/// - `[36..40]` `out_consumed_ok: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SbxExtTokenWire {
    pub op: u32,
    pub ext_class: u8,
    pub reserved: [u8; 3],
    pub target_pid: u32,
    pub flags: u32,
    pub resource_hash_or_token_id: u64,
    pub hmac_tag: u64,
    pub out_active_leases: u32,
    pub out_consumed_ok: u32,
}

impl SbxExtTokenWire {
    pub const SIZE: usize = SBX_EXT_TOKEN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            ext_class: 0,
            reserved: [0; 3],
            target_pid: 0,
            flags: 0,
            resource_hash_or_token_id: 0,
            hmac_tag: 0,
            out_active_leases: 0,
            out_consumed_ok: 0,
        }
    }

    #[inline]
    pub const fn new_issue(ext_class: u8, target_pid: u32, flags: u32, resource_hash: u64) -> Self {
        Self {
            op: SBX_OP_ISSUE_TOKEN,
            ext_class,
            reserved: [0; 3],
            target_pid,
            flags,
            resource_hash_or_token_id: resource_hash,
            hmac_tag: 0,
            out_active_leases: 0,
            out_consumed_ok: 0,
        }
    }

    #[inline]
    pub const fn new_consume(token_id: u64, hmac_tag: u64) -> Self {
        Self {
            op: SBX_OP_CONSUME_TOKEN,
            ext_class: 0,
            reserved: [0; 3],
            target_pid: 0,
            flags: 0,
            resource_hash_or_token_id: token_id,
            hmac_tag,
            out_active_leases: 0,
            out_consumed_ok: 0,
        }
    }

    #[inline]
    pub const fn new_revoke(token_id: u64) -> Self {
        Self {
            op: SBX_OP_REVOKE_TOKEN,
            ext_class: 0,
            reserved: [0; 3],
            target_pid: 0,
            flags: 0,
            resource_hash_or_token_id: token_id,
            hmac_tag: 0,
            out_active_leases: 0,
            out_consumed_ok: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; SBX_EXT_TOKEN_WIRE_LEN] {
        let mut out = [0u8; SBX_EXT_TOKEN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4] = self.ext_class;
        out[5..8].copy_from_slice(&self.reserved);
        out[8..12].copy_from_slice(&self.target_pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.resource_hash_or_token_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.hmac_tag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_active_leases.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_consumed_ok.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < SBX_EXT_TOKEN_WIRE_LEN {
            return false;
        }
        dst[..SBX_EXT_TOKEN_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SBX_EXT_TOKEN_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ext_class: raw[4],
            reserved: [raw[5], raw[6], raw[7]],
            target_pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            resource_hash_or_token_id: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            hmac_tag: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_active_leases: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_consumed_ok: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}

/// 24-byte wire payload for `SBXEXT_IOC_MACF_EVAL` (`0xC018_5802`).
///
/// Exact byte offsets:
/// - `[0..4]`   `active_policies_mask: u32`
/// - `[4..8]`   `allow_votes_mask: u32`
/// - `[8..12]`  `explicit_veto_mask: u32`
/// - `[12..16]` `hook_op_id: u32`
/// - `[16..20]` `out_winning_veto_pol: u32`
/// - `[20..24]` `out_unanimous_allow: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacfMultiplexEvalWire {
    pub active_policies_mask: u32,
    pub allow_votes_mask: u32,
    pub explicit_veto_mask: u32,
    pub hook_op_id: u32,
    pub out_winning_veto_pol: u32,
    pub out_unanimous_allow: u32,
}

impl MacfMultiplexEvalWire {
    pub const SIZE: usize = MACF_MULTIPLEX_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            active_policies_mask: 0,
            allow_votes_mask: 0,
            explicit_veto_mask: 0,
            hook_op_id: 0,
            out_winning_veto_pol: 0,
            out_unanimous_allow: 0,
        }
    }

    #[inline]
    pub const fn new_eval(
        active_policies_mask: u32,
        allow_votes_mask: u32,
        explicit_veto_mask: u32,
        hook_op_id: u32,
    ) -> Self {
        Self {
            active_policies_mask,
            allow_votes_mask,
            explicit_veto_mask,
            hook_op_id,
            out_winning_veto_pol: 0,
            out_unanimous_allow: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACF_MULTIPLEX_WIRE_LEN] {
        let mut out = [0u8; MACF_MULTIPLEX_WIRE_LEN];
        out[0..4].copy_from_slice(&self.active_policies_mask.to_le_bytes());
        out[4..8].copy_from_slice(&self.allow_votes_mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.explicit_veto_mask.to_le_bytes());
        out[12..16].copy_from_slice(&self.hook_op_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_winning_veto_pol.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_unanimous_allow.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < MACF_MULTIPLEX_WIRE_LEN {
            return false;
        }
        dst[..MACF_MULTIPLEX_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACF_MULTIPLEX_WIRE_LEN {
            return None;
        }
        Some(Self {
            active_policies_mask: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            allow_votes_mask: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            explicit_veto_mask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            hook_op_id: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_winning_veto_pol: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_unanimous_allow: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
