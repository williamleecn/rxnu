#![forbid(unsafe_code)]

//! Stage M160 (`v31.0.0` 160-Milestone & 32-VT-d-Domain Major Architecture GA!)
//! — macOS 15 Sequoia `LaunchConstraints` (Self / Parent / Responsible Process-Lineage Verdict
//! Engine) & Darwin 24.2 `GUARD_TYPE_VIRT_MEMORY` (`EXC_GUARD` VMA Region Protection
//! `/dev/launchcons`) Constants, Lineage Requirement Bitmasks, VMA Guard Operations,
//! `/dev/launchcons` Darwin `ioctl` Commands (`0xC018_4701`, `0xC020_4702`), and Fixed-Size
//! Little-Endian `24B` / `32B` Wire Codecs.

/// VFS character device path for the macOS 15 Sequoia `LaunchConstraints` & VMA Guard engine.
pub const DEV_LAUNCHCONS_PATH: &str = "/dev/launchcons";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.launch_constraints_v31_summary` (`[1, 241]`).
pub const KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID: i32 = 241;

/// Alias for `KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID` (`241`).
pub const CTL_KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY: i32 = KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID;

/// Stage M160 (`Phase XXXII`) Major Architecture GA release tag (`"v31.0.0"`).
pub const RXNU_V31_RELEASE_TAG: &str = "v31.0.0";

/// Cumulative completed RXNU milestone count at `v31.0.0` Major GA (`160`).
pub const RXNU_V31_MILESTONE_COUNT: u32 = 160;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v31.0.0` GA (`32`).
pub const RXNU_V31_VTD_DOMAINS: u32 = 32;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v31.0.0` GA (`455`).
pub const RXNU_V31_BSD_SYSCALL_PARITY: u32 = 455;

/// macOS 15 Sequoia `LaunchConstraints` self-constraint: Apple platform binary (`1 << 0`).
pub const LC_REQ_SELF_PLATFORM: u32 = 1 << 0;

/// macOS 15 Sequoia `LaunchConstraints` parent-constraint: spawned by `launchd` PID 1 (`1 << 1`).
pub const LC_REQ_PARENT_LAUNCHD: u32 = 1 << 1;

/// macOS 15 Sequoia `LaunchConstraints` responsible-constraint: valid code signature (`1 << 2`).
pub const LC_REQ_RESP_SIGNED: u32 = 1 << 2;

/// Combined 3-stage lineage constraint bitmask (`Self | Parent | Responsible` = `0x7`).
pub const LC_REQ_ALL_MASK: u32 =
    LC_REQ_SELF_PLATFORM | LC_REQ_PARENT_LAUNCHD | LC_REQ_RESP_SIGNED;

/// `LaunchConstraints` category alias: self Apple platform binary (`1 << 0`).
pub const LC_CAT_SELF_PLATFORM: u32 = LC_REQ_SELF_PLATFORM;

/// `LaunchConstraints` category alias: parent `launchd` PID 1 (`1 << 1`).
pub const LC_CAT_PARENT_LAUNCHD: u32 = LC_REQ_PARENT_LAUNCHD;

/// `LaunchConstraints` category alias: responsible process signed (`1 << 2`).
pub const LC_CAT_RESP_SIGNED: u32 = LC_REQ_RESP_SIGNED;

/// Apple `LaunchConstraints` system constraint category (`1`).
pub const LC_CAT_SYSTEM: u32 = 1;

/// Apple `LaunchConstraints` `launchd` daemon constraint category (`2`).
pub const LC_CAT_DAEMON: u32 = 2;

/// Apple `LaunchConstraints` third-party signed application category (`3`).
pub const LC_CAT_APP: u32 = 3;

/// Darwin 24.2 `EXC_GUARD` virtual memory protection flavor (`GUARD_TYPE_VIRT_MEMORY = 5`).
pub const GUARD_TYPE_VIRT_MEMORY: u32 = 5;

/// `VmaGuardWire::op` operation code to install an immutable `GUARD_TYPE_VIRT_MEMORY` range.
pub const VMA_GUARD_OP_INSTALL: u32 = 1;

/// `VmaGuardWire::op` operation code to check/attempt a VMA `munmap`/mutation against active guards.
pub const VMA_GUARD_OP_MUNMAP_ATTEMPT: u32 = 2;

/// `VmaGuardWire::op` operation code to uninstall an existing `GUARD_TYPE_VIRT_MEMORY` range.
pub const VMA_GUARD_OP_UNINSTALL: u32 = 3;

/// 4 KiB page alignment offset mask (`0xFFF`) for `GUARD_TYPE_VIRT_MEMORY` VMA ranges.
pub const VMA_GUARD_PAGE_MASK: u64 = 0xFFF;

/// Upper canonical x86_64 user-space virtual address limit (`0x0000_8000_0000_0000`).
pub const VMA_GUARD_USER_MAX_VA: u64 = 0x0000_8000_0000_0000;

/// `LaunchConstraintEvalWire::out_verdict` denial sentinel (`0`).
pub const LC_VERDICT_DENY: u32 = 0;

/// `LaunchConstraintEvalWire::out_verdict` allow sentinel (`1`).
pub const LC_VERDICT_ALLOW: u32 = 1;

/// Fixed wire payload byte length (`24` bytes) for `LC_IOC_EVAL_LINEAGE`.
pub const LC_EVAL_WIRE_LEN: usize = 24;

/// Fixed wire payload byte length (`32` bytes) for `LC_IOC_VMA_GUARD`.
pub const VMA_GUARD_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('G', 0x01, LaunchConstraintEvalWire)` (`24` bytes): evaluates process lineage.
pub const LC_IOC_EVAL_LINEAGE: u64 = 0xC018_4701;

/// Darwin `ioctl` `_IOWR('G', 0x02, VmaGuardWire)` (`32` bytes): installs, checks, or removes VMA guards.
pub const LC_IOC_VMA_GUARD: u64 = 0xC020_4702;

/// 24-byte wire payload for `LC_IOC_EVAL_LINEAGE` (`0xC018_4701`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaunchConstraintEvalWire {
    pub self_pid: u32,
    pub parent_pid: u32,
    pub responsible_pid: u32,
    pub required_mask: u32,
    pub actual_lineage_mask: u32,
    pub out_verdict: u32,
}

impl LaunchConstraintEvalWire {
    pub const SIZE: usize = LC_EVAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            self_pid: 0,
            parent_pid: 0,
            responsible_pid: 0,
            required_mask: 0,
            actual_lineage_mask: 0,
            out_verdict: 0,
        }
    }

    #[inline]
    pub const fn new(
        self_pid: u32,
        parent_pid: u32,
        responsible_pid: u32,
        required_mask: u32,
        actual_lineage_mask: u32,
    ) -> Self {
        Self {
            self_pid,
            parent_pid,
            responsible_pid,
            required_mask,
            actual_lineage_mask,
            out_verdict: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; LC_EVAL_WIRE_LEN] {
        let mut out = [0u8; LC_EVAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.self_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.parent_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.responsible_pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.required_mask.to_le_bytes());
        out[16..20].copy_from_slice(&self.actual_lineage_mask.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_verdict.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < LC_EVAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            self_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            parent_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            responsible_pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            required_mask: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            actual_lineage_mask: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_verdict: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 32-byte wire payload for `LC_IOC_VMA_GUARD` (`0xC020_4702`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmaGuardWire {
    pub op: u32,
    pub pad: u32,
    pub base_va: u64,
    pub length: u64,
    pub guard_token: u64,
}

impl VmaGuardWire {
    pub const SIZE: usize = VMA_GUARD_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            pad: 0,
            base_va: 0,
            length: 0,
            guard_token: 0,
        }
    }

    #[inline]
    pub const fn new(op: u32, base_va: u64, length: u64, guard_token: u64) -> Self {
        Self {
            op,
            pad: 0,
            base_va,
            length,
            guard_token,
        }
    }

    #[inline]
    pub const fn new_install(base_va: u64, length: u64, guard_token: u64) -> Self {
        Self::new(VMA_GUARD_OP_INSTALL, base_va, length, guard_token)
    }

    #[inline]
    pub const fn new_munmap_attempt(base_va: u64, length: u64, guard_token: u64) -> Self {
        Self::new(VMA_GUARD_OP_MUNMAP_ATTEMPT, base_va, length, guard_token)
    }

    #[inline]
    pub const fn new_uninstall(base_va: u64, guard_token: u64) -> Self {
        Self::new(VMA_GUARD_OP_UNINSTALL, base_va, 0, guard_token)
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMA_GUARD_WIRE_LEN] {
        let mut out = [0u8; VMA_GUARD_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.pad.to_le_bytes());
        out[8..16].copy_from_slice(&self.base_va.to_le_bytes());
        out[16..24].copy_from_slice(&self.length.to_le_bytes());
        out[24..32].copy_from_slice(&self.guard_token.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMA_GUARD_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pad: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            base_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            length: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            guard_token: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}
