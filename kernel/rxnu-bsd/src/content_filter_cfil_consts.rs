#![forbid(unsafe_code)]

//! Stage M145 (`v28.0.0` Major Architecture GA — 145th Milestone & 29 Intel VT-d IOMMU Domains!)
//! — Apple `NetworkExtension` `ContentFilter` & `DNSProxy` Kernel Socket Stream Verdict Engine
//! (`/dev/cfil`, `PF_SYSTEM` `com.apple.content-filter`) Constants, Verdict Codes
//! (`CFIL_VERDICT_ALLOW`, `CFIL_VERDICT_DROP`, `CFIL_VERDICT_PEEK_PASS`), `/dev/cfil` Darwin
//! `ioctl` Commands (`0xC010_4601`..`0x8004_4603`), and Fixed-Size Little-Endian Wire Codecs.

/// VFS character device path for the Apple `NetworkExtension` `ContentFilter` engine (`/dev/cfil`).
pub const DEV_CFIL_PATH: &str = "/dev/cfil";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.content_filter_v28_summary` (`[1, 226]`).
pub const KERN_CONTENT_FILTER_V28_SUMMARY_OID: i32 = 226;

/// Alias for `KERN_CONTENT_FILTER_V28_SUMMARY_OID` (`226`).
pub const CTL_KERN_CONTENT_FILTER_V28_SUMMARY: i32 = KERN_CONTENT_FILTER_V28_SUMMARY_OID;

/// Stage M145 (`Phase XXIX`) Major Architecture GA release tag (`"v28.0.0"`).
pub const RXNU_V28_RELEASE_TAG: &str = "v28.0.0";

/// Cumulative completed RXNU milestone count at `v28.0.0` GA (`145`).
pub const RXNU_V28_MILESTONE_COUNT: u32 = 145;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v28.0.0` GA (`29`).
pub const RXNU_V28_VTD_DOMAINS: u32 = 29;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v28.0.0` GA (`455`).
pub const RXNU_V28_BSD_SYSCALL_PARITY: u32 = 455;

/// Apple `PF_SYSTEM` (`SYSPROTO_CONTROL`) kernel control name for `ContentFilter`.
pub const CFIL_CONTROL_NAME: &str = "com.apple.content-filter";

/// Apple `NetworkExtension` `DNSProxy` companion control identifier.
pub const CFIL_DNSPROXY_CONTROL_NAME: &str = "com.apple.net.dnsproxy";

/// Optional filter attachment mode bitflags (`SocketFilter` and `DNSProxy`).
pub const CFIL_ATTACH_FLAG_SOCKET_FILTER: u32 = 1 << 0;
pub const CFIL_ATTACH_FLAG_DNS_PROXY: u32 = 1 << 1;

/// Unconditional stream pass verdict (`CFIL_PASS_OFFSET_UNLIMITED` zero-copy fast-pass).
pub const CFIL_VERDICT_ALLOW: u32 = 1;

/// Immediate malicious flow block verdict (`Err(Errno::Eperm)` on stream payload chunks).
pub const CFIL_VERDICT_DROP: u32 = 2;

/// Bounded zero-copy kernel fast-pass window (`pass_offset` bytes before next user-space peek).
pub const CFIL_VERDICT_PEEK_PASS: u32 = 3;

/// Sentinel `pass_offset` representing unbounded zero-copy kernel fast-pass (`u64::MAX`).
pub const CFIL_PASS_OFFSET_UNLIMITED: u64 = u64::MAX;

/// Maximum concurrent attached `com.apple.content-filter` instances across the kernel (`8`).
pub const CFIL_MAX_FILTERS: usize = 8;

/// Fixed wire payload byte lengths for `/dev/cfil` Darwin `ioctl` commands.
pub const CFIL_ATTACH_WIRE_LEN: usize = 16;
pub const CFIL_FLOW_VERDICT_WIRE_LEN: usize = 32;
pub const CFIL_DETACH_WIRE_LEN: usize = 4;

/// Darwin `ioctl` `_IOWR('F', 1, CfilAttachWire)` (`16` bytes): attaches a root `ContentFilter` unit.
pub const CFIL_IOC_ATTACH_FILTER: u64 = 0xC010_4601;

/// Darwin `ioctl` `_IOWR('F', 2, CfilFlowVerdictWire)` (`32` bytes): applies verdict & evaluates chunk.
pub const CFIL_IOC_EVAL_FLOW: u64 = 0xC020_4602;

/// Darwin `ioctl` `_IOW('F', 3, u32)` (`4` bytes): detaches an active `kcunit` filter instance.
pub const CFIL_IOC_DETACH_FILTER: u64 = 0x8004_4603;

/// 16-byte wire payload for `CFIL_IOC_ATTACH_FILTER` (`0xC010_4601`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CfilAttachWire {
    pub necp_control_unit: u32,
    pub flags: u32,
    pub out_kcunit: u32,
    pub pad: u32,
}

impl CfilAttachWire {
    pub const SIZE: usize = CFIL_ATTACH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            necp_control_unit: 0,
            flags: 0,
            out_kcunit: 0,
            pad: 0,
        }
    }

    #[inline]
    pub const fn new(necp_control_unit: u32, flags: u32) -> Self {
        Self {
            necp_control_unit,
            flags,
            out_kcunit: 0,
            pad: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CFIL_ATTACH_WIRE_LEN] {
        let mut out = [0u8; CFIL_ATTACH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.necp_control_unit.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_kcunit.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CFIL_ATTACH_WIRE_LEN {
            return None;
        }
        Some(Self {
            necp_control_unit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_kcunit: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 32-byte wire payload for `CFIL_IOC_EVAL_FLOW` (`0xC020_4602`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CfilFlowVerdictWire {
    pub kcunit: u32,
    pub verdict: u32,
    pub sock_id: u64,
    pub pass_offset: u64,
    pub payload_bytes: u64,
}

impl CfilFlowVerdictWire {
    pub const SIZE: usize = CFIL_FLOW_VERDICT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            kcunit: 0,
            verdict: 0,
            sock_id: 0,
            pass_offset: 0,
            payload_bytes: 0,
        }
    }

    #[inline]
    pub const fn new(
        kcunit: u32,
        verdict: u32,
        sock_id: u64,
        pass_offset: u64,
        payload_bytes: u64,
    ) -> Self {
        Self {
            kcunit,
            verdict,
            sock_id,
            pass_offset,
            payload_bytes,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CFIL_FLOW_VERDICT_WIRE_LEN] {
        let mut out = [0u8; CFIL_FLOW_VERDICT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.kcunit.to_le_bytes());
        out[4..8].copy_from_slice(&self.verdict.to_le_bytes());
        out[8..16].copy_from_slice(&self.sock_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.pass_offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CFIL_FLOW_VERDICT_WIRE_LEN {
            return None;
        }
        Some(Self {
            kcunit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            verdict: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            sock_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            pass_offset: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            payload_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

// ============================================================================
// Phase 159 (Wave 26 Track 6) — Darwin 25 (`xnu-12377.121.6`)
// `bsd/net/content_filter.h` Complete Constants & Message Validators
// ============================================================================

/// Darwin 25 `CONTENT_FILTER_CONTROL_NAME` (`"com.apple.content-filter"`).
pub const CONTENT_FILTER_CONTROL_NAME: &str = CFIL_CONTROL_NAME;

/// Sentinel invalid content filter socket ID (`UINT64_MAX`).
pub const CFIL_SOCK_ID_NONE: u64 = u64::MAX;

/// `SYSPROTO_CONTROL` socket options for `com.apple.content-filter`.
pub const CFIL_OPT_NECP_CONTROL_UNIT: u32 = 1;
pub const CFIL_OPT_GET_SOCKET_INFO: u32 = 2;
pub const CFIL_OPT_PRESERVE_CONNECTIONS: u32 = 3;

/// Maximum simultaneously active content filters (`CFIL_MAX_FILTER_COUNT`).
pub const CFIL_MAX_FILTER_COUNT: usize = 8;

/// Content filter crypto support constants (`bsd/net/content_filter.h`).
pub const CFIL_CRYPTO: u32 = 1;
pub const CFIL_CRYPTO_SIGNATURE_SIZE: usize = 32;
pub const CFIL_CRYPTO_DATA_EVENT: u32 = 1;
pub const CFIL_RESPONSIBLE_PID_SUPPORT: u32 = 1;

/// Content filter message direction types (`bsd/net/content_filter.h`).
pub const CFM_TYPE_EVENT: u32 = 1;
pub const CFM_TYPE_ACTION: u32 = 2;

/// Content filter message header version (`bsd/net/content_filter.h`).
pub const CFM_VERSION_CURRENT: u32 = 1;

/// Maximum offset sentinel (`UINT64_MAX`).
pub const CFM_MAX_OFFSET: u64 = u64::MAX;

/// Event operations sent from kernel to user space (`CFM_TYPE_EVENT`).
pub const CFM_OP_SOCKET_ATTACHED: u32 = 1;
pub const CFM_OP_SOCKET_CLOSED: u32 = 2;
pub const CFM_OP_DATA_OUT: u32 = 3;
pub const CFM_OP_DATA_IN: u32 = 4;
pub const CFM_OP_DISCONNECT_OUT: u32 = 5;
pub const CFM_OP_DISCONNECT_IN: u32 = 6;
pub const CFM_OP_STATS: u32 = 7;

/// Action operations sent from filter to kernel (`CFM_TYPE_ACTION`).
pub const CFM_OP_DATA_UPDATE: u32 = 16;
pub const CFM_OP_DROP: u32 = 17;
pub const CFM_OP_BLESS_CLIENT: u32 = 18;
pub const CFM_OP_SET_CRYPTO_KEY: u32 = 19;
pub const CFM_OP_QUALIFY_FLOW: u32 = 20;

/// Connection direction and metadata constants (`bsd/net/content_filter.h`).
pub const CFS_CONNECTION_DIR_IN: u32 = 0;
pub const CFS_CONNECTION_DIR_OUT: u32 = 1;
pub const CFS_REAL_AUDIT_TOKEN: u32 = 1;
pub const CFS_MAX_DOMAIN_NAME_LENGTH: usize = 256;

/// Data event flags and metadata markers (`bsd/net/content_filter.h`).
pub const CFD_DATA_FLAG_IP_HEADER: u32 = 0x0000_0001;
pub const CFIL_DATA_HAS_DELEGATED_PID: u32 = 1;
pub const CFI_MAX_TIME_LOG_ENTRY: usize = 6;
pub const CFC_CLOSED_EVENT_LADDR: u32 = 1;

/// Returns `true` if `op` is a valid Darwin 25 `CFM_TYPE_EVENT` operation (`1..=7`).
#[inline]
pub const fn is_valid_cfm_event_op(op: u32) -> bool {
    op >= CFM_OP_SOCKET_ATTACHED && op <= CFM_OP_STATS
}

/// Returns `true` if `op` is a valid Darwin 25 `CFM_TYPE_ACTION` operation (`16..=20`).
#[inline]
pub const fn is_valid_cfm_action_op(op: u32) -> bool {
    op >= CFM_OP_DATA_UPDATE && op <= CFM_OP_QUALIFY_FLOW
}
