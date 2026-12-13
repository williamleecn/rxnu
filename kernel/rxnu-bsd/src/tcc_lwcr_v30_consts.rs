#![forbid(unsafe_code)]

//! Stage M155 (`v30.0.0` Tricennial 155-Milestone & 31-VT-d-Domain Major Architecture GA!)
//! — Apple Darwin `TCC` (`responsible_pid` Attribution Chain) & `LightweightCodeRequirements`
//! (`LWCR` Bounded Constraint Verdict Plane `/dev/tcc`) Constants, Service IDs, `LWCR` Category
//! Bitmasks, Darwin `/dev/tcc` `ioctl` Commands (`0xC018_5411`, `0xC018_5412`), and Fixed-Size
//! `24B` Little-Endian Wire Codecs.

/// VFS character device path for the Apple Darwin `TCC` & `LWCR` attribution/verdict engine.
pub const DEV_TCC_PATH: &str = "/dev/tcc";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.tcc_lwcr_v30_summary` (`[1, 236]`).
pub const KERN_TCC_LWCR_V30_SUMMARY_OID: i32 = 236;

/// Alias for `KERN_TCC_LWCR_V30_SUMMARY_OID` (`236`).
pub const CTL_KERN_TCC_LWCR_V30_SUMMARY: i32 = KERN_TCC_LWCR_V30_SUMMARY_OID;

/// Stage M155 (`Phase XXXI`) Tricennial Major Architecture GA release tag (`"v30.0.0"`).
pub const RXNU_V30_RELEASE_TAG: &str = "v30.0.0";

/// Cumulative completed RXNU milestone count at `v30.0.0` Tricennial GA (`155`).
pub const RXNU_V30_MILESTONE_COUNT: u32 = 155;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v30.0.0` GA (`31`).
pub const RXNU_V30_VTD_DOMAINS: u32 = 31;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v30.0.0` GA (`455`).
pub const RXNU_V30_BSD_SYSCALL_PARITY: u32 = 455;

/// Apple Darwin `TCC` protected service identifier: `kTCCServiceSystemPolicyAllFiles` (`1`).
pub const TCC_SVC_FULL_DISK: u32 = 1;

/// Apple Darwin `TCC` protected service identifier: `kTCCServiceCamera` (`2`).
pub const TCC_SVC_CAMERA: u32 = 2;

/// Apple Darwin `TCC` protected service identifier: `kTCCServiceMicrophone` (`3`).
pub const TCC_SVC_MICROPHONE: u32 = 3;

/// Apple Darwin `TCC` protected service identifier: `kTCCServiceScreenCapture` (`4`).
pub const TCC_SVC_SCREEN_CAPTURE: u32 = 4;

/// Valid 4-service bitmask covering `TCC_SVC_FULL_DISK..=TCC_SVC_SCREEN_CAPTURE` (`0xF`).
pub const TCC_SVC_VALID_MASK: u32 = 0xF;

/// `LightweightCodeRequirements` (`LWCR`) constraint category: Apple platform binary (`1 << 0`).
pub const LWCR_CAT_PLATFORM_BINARY: u32 = 1 << 0;

/// `LightweightCodeRequirements` (`LWCR`) constraint category: Developer ID signed (`1 << 1`).
pub const LWCR_CAT_DEVELOPER_ID: u32 = 1 << 1;

/// `LightweightCodeRequirements` (`LWCR`) constraint category: Apple notarized ticket (`1 << 2`).
pub const LWCR_CAT_NOTARIZED: u32 = 1 << 2;

/// Maximum `child_pid -> responsible_pid` attribution chain walk depth without cycles (`8`).
pub const TCC_MAX_RESP_CHAIN_HOPS: usize = 8;

/// `TccGrantWire::op` operation code to install a `(responsible_pid, service_mask, lwcr)` grant.
pub const TCC_OP_INSTALL_GRANT: u32 = 1;

/// `TccGrantWire::op` operation code to bind `target_pid (child) -> responsible_pid`.
pub const TCC_OP_BIND_RESPONSIBLE: u32 = 2;

/// `TccEvalWire::out_verdict` denial sentinel (`0`).
pub const TCC_VERDICT_DENY: u64 = 0;

/// `TccEvalWire::out_verdict` allow sentinel (`1`).
pub const TCC_VERDICT_ALLOW: u64 = 1;

/// Fixed wire payload byte lengths (`24` bytes) for `/dev/tcc` Darwin `ioctl` commands.
pub const TCC_GRANT_WIRE_LEN: usize = 24;
pub const TCC_EVAL_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOWR('T', 0x11, TccGrantWire)` (`24` bytes): installs grant or binds `responsible_pid`.
pub const TCC_IOC_BIND_GRANT: u64 = 0xC018_5411;

/// Darwin `ioctl` `_IOWR('T', 0x12, TccEvalWire)` (`24` bytes): evaluates `TCC` + `LWCR` access verdict.
pub const TCC_IOC_EVAL_ACCESS: u64 = 0xC018_5412;

/// Converts a 1-based `TCC_SVC_*` service ID (`1..=4`) into its grant `service_mask` bit (`1 << (id - 1)`).
#[inline]
pub const fn tcc_service_bit(service_id: u32) -> Option<u32> {
    match service_id {
        1..=4 => Some(1u32 << (service_id - 1)),
        _ => None,
    }
}

/// 24-byte wire payload for `TCC_IOC_BIND_GRANT` (`0xC018_5411`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TccGrantWire {
    /// `1` = `install_grant`, `2` = `bind_responsible`.
    pub op: u32,
    pub target_pid: u32,
    pub responsible_pid: u32,
    pub service_mask: u32,
    pub required_lwcr_mask: u32,
    pub pad: u32,
}

impl TccGrantWire {
    pub const SIZE: usize = TCC_GRANT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_pid: 0,
            responsible_pid: 0,
            service_mask: 0,
            required_lwcr_mask: 0,
            pad: 0,
        }
    }

    #[inline]
    pub const fn new_install_grant(
        responsible_pid: u32,
        service_mask: u32,
        required_lwcr_mask: u32,
    ) -> Self {
        Self {
            op: TCC_OP_INSTALL_GRANT,
            target_pid: responsible_pid,
            responsible_pid,
            service_mask,
            required_lwcr_mask,
            pad: 0,
        }
    }

    #[inline]
    pub const fn new_bind_responsible(target_pid: u32, responsible_pid: u32) -> Self {
        Self {
            op: TCC_OP_BIND_RESPONSIBLE,
            target_pid,
            responsible_pid,
            service_mask: 0,
            required_lwcr_mask: 0,
            pad: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TCC_GRANT_WIRE_LEN] {
        let mut out = [0u8; TCC_GRANT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_pid.to_le_bytes());
        out[8..12].copy_from_slice(&self.responsible_pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.service_mask.to_le_bytes());
        out[16..20].copy_from_slice(&self.required_lwcr_mask.to_le_bytes());
        out[20..24].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCC_GRANT_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            responsible_pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            service_mask: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            required_lwcr_mask: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            pad: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 24-byte wire payload for `TCC_IOC_EVAL_ACCESS` (`0xC018_5412`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TccEvalWire {
    pub caller_pid: u32,
    pub service_id: u32,
    pub caller_lwcr_mask: u32,
    pub out_responsible_pid: u32,
    pub out_verdict: u64,
}

impl TccEvalWire {
    pub const SIZE: usize = TCC_EVAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            caller_pid: 0,
            service_id: 0,
            caller_lwcr_mask: 0,
            out_responsible_pid: 0,
            out_verdict: 0,
        }
    }

    #[inline]
    pub const fn new(caller_pid: u32, service_id: u32, caller_lwcr_mask: u32) -> Self {
        Self {
            caller_pid,
            service_id,
            caller_lwcr_mask,
            out_responsible_pid: 0,
            out_verdict: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TCC_EVAL_WIRE_LEN] {
        let mut out = [0u8; TCC_EVAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.caller_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.service_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.caller_lwcr_mask.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_responsible_pid.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_verdict.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCC_EVAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            caller_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            service_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            caller_lwcr_mask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_responsible_pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_verdict: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
