#![forbid(unsafe_code)]

//! Stage M165 (`v32.0.0` 165-Milestone & 33-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `RunningBoard` Process Lifecycle Assertion Domain (`RBSAssertion`
//! Jetsam / QoS / GPU Arbitration) & Dynamic Entitlement Domain Irreversible Seal
//! (`/dev/runningboard`) Constants, Role Priorities, Grant Bitmasks, Entitlement
//! Operations, `/dev/runningboard` Darwin `ioctl` Commands (`0xC018_5201`,
//! `0xC010_5202`), and Fixed-Size Little-Endian `24B` / `16B` Wire Codecs.

/// VFS character device path for Darwin 24.2 `RunningBoard` & Entitlement Domain Seal.
pub const DEV_RUNNINGBOARD_PATH: &str = "/dev/runningboard";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.runningboard_v32_summary` (`[1, 246]`).
pub const KERN_RUNNINGBOARD_V32_SUMMARY_OID: i32 = 246;

/// Alias for `KERN_RUNNINGBOARD_V32_SUMMARY_OID` (`246`).
pub const CTL_KERN_RUNNINGBOARD_V32_SUMMARY: i32 = KERN_RUNNINGBOARD_V32_SUMMARY_OID;

/// Stage M165 (`Phase XXXIII`) Major Architecture GA release tag (`"v32.0.0"`).
pub const RXNU_V32_RELEASE_TAG: &str = "v32.0.0";

/// Cumulative completed RXNU milestone count at `v32.0.0` Major GA (`165`).
pub const RXNU_V32_MILESTONE_COUNT: u32 = 165;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v32.0.0` GA (`33`).
pub const RXNU_V32_VTD_DOMAINS: u32 = 33;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v32.0.0` GA (`455`).
pub const RXNU_V32_BSD_SYSCALL_PARITY: u32 = 455;

/// Darwin `RunningBoard` uninitialized role sentinel (`0`).
pub const RBS_ROLE_NONE: u8 = 0;

/// Darwin `RunningBoard` background / throttled baseline process role (`1`).
pub const RBS_ROLE_BACKGROUND: u8 = 1;

/// Darwin `RunningBoard` utility / maintenance task role (`2`).
pub const RBS_ROLE_UTILITY: u8 = 2;

/// Darwin `RunningBoard` user-interactive non-focal visible role (`3`).
pub const RBS_ROLE_NON_FOCAL: u8 = 3;

/// Darwin `RunningBoard` user-interactive focal foreground role (`4`).
pub const RBS_ROLE_USER_INTERACTIVE_FOCAL: u8 = 4;

/// `RBSAssertion` grant bit: unthrottled foreground CPU scheduling (`1 << 0`).
pub const RBS_GRANT_CPU_UNTHROTTLED: u32 = 1 << 0;

/// `RBSAssertion` grant bit: foreground GPU accelerator arbitration (`1 << 1`).
pub const RBS_GRANT_GPU_ACCESS: u32 = 1 << 1;

/// `RBSAssertion` grant bit: foreground Jetsam memory-pressure band elevation (`1 << 2`).
pub const RBS_GRANT_JETSAM_FOREGROUND: u32 = 1 << 2;

/// Combined `RBSAssertion` Jetsam/QoS/GPU arbitration grant mask (`0x7`).
pub const RBS_GRANT_ALL_MASK: u32 =
    RBS_GRANT_CPU_UNTHROTTLED | RBS_GRANT_GPU_ACCESS | RBS_GRANT_JETSAM_FOREGROUND;

/// `RunningBoard` default lifecycle domain identifier (`1`).
pub const RBS_DOMAIN_DEFAULT: u32 = 1;

/// `RunningBoard` foreground focal UI application domain identifier (`2`).
pub const RBS_DOMAIN_FOREGROUND_FOCAL: u32 = 2;

/// `RunningBoard` finite-length background assertion domain identifier (`3`).
pub const RBS_DOMAIN_BACKGROUND_TASK: u32 = 3;

/// `RunningBoard` GPU compute / media playback assertion domain identifier (`4`).
pub const RBS_DOMAIN_GPU_COMPUTE: u32 = 4;

/// Darwin XNU `OS_REASON_RUNNINGBOARD` termination / jetsam reason namespace (`0x15`).
pub const OS_REASON_RUNNINGBOARD: u32 = 0x15;

/// `RbsAssertionWire::op` operation code to acquire a new `RBSAssertion` (`1`).
pub const RBS_OP_ACQUIRE: u32 = 1;

/// `RbsAssertionWire::op` operation code to invalidate an active `RBSAssertion` (`2`).
pub const RBS_OP_INVALIDATE: u32 = 2;

/// `EntitlementSealWire::op` operation code to dynamically grant entitlement bits (`1`).
pub const ENT_OP_GRANT_DYNAMIC: u32 = 1;

/// `EntitlementSealWire::op` operation code to irreversibly seal a PID's entitlement domain (`2`).
pub const ENT_OP_SEAL_IRREVERSIBLE: u32 = 2;

/// `EntitlementSealWire::out_sealed` unsealed mutable domain state (`0`).
pub const ENT_SEAL_UNSEALED: u32 = 0;

/// `EntitlementSealWire::out_sealed` irreversibly sealed domain state (`1`).
pub const ENT_SEAL_IRREVERSIBLE: u32 = 1;

/// Dynamic entitlement bit: `com.apple.security.cs.allow-jit` (`1 << 0`).
pub const ENT_SEAL_DYNAMIC_ALLOW_JIT: u32 = 1 << 0;

/// Dynamic entitlement bit: `com.apple.vm.hypervisor` (`1 << 1`).
pub const ENT_SEAL_DYNAMIC_HYPERVISOR: u32 = 1 << 1;

/// Dynamic entitlement bit: `com.apple.runningboard.primitiveattribute` (`1 << 2`).
pub const ENT_SEAL_DYNAMIC_RBS_PRIMITIVE: u32 = 1 << 2;

/// Fixed wire payload byte length (`24` bytes) for `RBS_IOC_ASSERTION`.
pub const RBS_ASSERTION_WIRE_LEN: usize = 24;

/// Fixed wire payload byte length (`16` bytes) for `RBS_IOC_ENTITLEMENT_SEAL`.
pub const ENTITLEMENT_SEAL_WIRE_LEN: usize = 16;

/// Darwin `ioctl` `_IOWR('R', 0x01, RbsAssertionWire)` (`24` bytes): acquires or invalidates an `RBSAssertion`.
pub const RBS_IOC_ASSERTION: u64 = 0xC018_5201;

/// Darwin `ioctl` `_IOWR('R', 0x02, EntitlementSealWire)` (`16` bytes): grants dynamic entitlements or seals domain.
pub const RBS_IOC_ENTITLEMENT_SEAL: u64 = 0xC010_5202;

/// 24-byte wire payload for `RBS_IOC_ASSERTION` (`0xC018_5201`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RbsAssertionWire {
    pub op: u32,
    pub target_pid: u32,
    pub role: u8,
    pub pad: [u8; 3],
    pub grant_mask: u32,
    pub assertion_id: u32,
    pub out_effective_role: u32,
}

impl RbsAssertionWire {
    pub const SIZE: usize = RBS_ASSERTION_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_pid: 0,
            role: 0,
            pad: [0; 3],
            grant_mask: 0,
            assertion_id: 0,
            out_effective_role: 0,
        }
    }

    #[inline]
    pub const fn new_acquire(target_pid: u32, role: u8, grant_mask: u32) -> Self {
        Self {
            op: RBS_OP_ACQUIRE,
            target_pid,
            role,
            pad: [0; 3],
            grant_mask,
            assertion_id: 0,
            out_effective_role: 0,
        }
    }

    #[inline]
    pub const fn new_invalidate(target_pid: u32, assertion_id: u32) -> Self {
        Self {
            op: RBS_OP_INVALIDATE,
            target_pid,
            role: 0,
            pad: [0; 3],
            grant_mask: 0,
            assertion_id,
            out_effective_role: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; RBS_ASSERTION_WIRE_LEN] {
        let mut out = [0u8; RBS_ASSERTION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_pid.to_le_bytes());
        out[8] = self.role;
        out[9..12].copy_from_slice(&self.pad);
        out[12..16].copy_from_slice(&self.grant_mask.to_le_bytes());
        out[16..20].copy_from_slice(&self.assertion_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_effective_role.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RBS_ASSERTION_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            role: raw[8],
            pad: [raw[9], raw[10], raw[11]],
            grant_mask: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            assertion_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_effective_role: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 16-byte wire payload for `RBS_IOC_ENTITLEMENT_SEAL` (`0xC010_5202`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntitlementSealWire {
    pub op: u32,
    pub target_pid: u32,
    pub entitlement_mask: u32,
    pub out_sealed: u32,
}

impl EntitlementSealWire {
    pub const SIZE: usize = ENTITLEMENT_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_pid: 0,
            entitlement_mask: 0,
            out_sealed: 0,
        }
    }

    #[inline]
    pub const fn new_grant(target_pid: u32, entitlement_mask: u32) -> Self {
        Self {
            op: ENT_OP_GRANT_DYNAMIC,
            target_pid,
            entitlement_mask,
            out_sealed: 0,
        }
    }

    #[inline]
    pub const fn new_seal(target_pid: u32) -> Self {
        Self {
            op: ENT_OP_SEAL_IRREVERSIBLE,
            target_pid,
            entitlement_mask: 0,
            out_sealed: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ENTITLEMENT_SEAL_WIRE_LEN] {
        let mut out = [0u8; ENTITLEMENT_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.entitlement_mask.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_sealed.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ENTITLEMENT_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            entitlement_mask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_sealed: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}
