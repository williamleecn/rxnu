#![forbid(unsafe_code)]

//! Stage M150 (`v29.0.0` Sesquicentennial 150-Milestone & 30-VT-d-Domain Major Architecture GA!)
//! — Apple Darwin `TrustCache` (Sorted Static Base & Loadable `20B` `CDHash` `O(log N)`
//! Binary-Search Engine) & `ExecutionPolicy` (`/dev/trustcache` Kernel Launch Constraint Verdict
//! Plane) Constants, Category/CodeSign Bitflags, Darwin `/dev/trustcache` `ioctl` Commands
//! (`0xC020_5401`, `0xC01C_5402`), and Fixed-Size Little-Endian Wire Codecs.

/// VFS character device path for the Apple Darwin `TrustCache` & `ExecutionPolicy` engine.
pub const DEV_TRUSTCACHE_PATH: &str = "/dev/trustcache";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.trustcache_v29_summary` (`[1, 231]`).
pub const KERN_TRUSTCACHE_V29_SUMMARY_OID: i32 = 231;

/// Alias for `KERN_TRUSTCACHE_V29_SUMMARY_OID` (`231`).
pub const CTL_KERN_TRUSTCACHE_V29_SUMMARY: i32 = KERN_TRUSTCACHE_V29_SUMMARY_OID;

/// Stage M150 (`Phase XXX`) Sesquicentennial Major Architecture GA release tag (`"v29.0.0"`).
pub const RXNU_V29_RELEASE_TAG: &str = "v29.0.0";

/// Cumulative completed RXNU milestone count at `v29.0.0` Sesquicentennial GA (`150`).
pub const RXNU_V29_MILESTONE_COUNT: u32 = 150;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v29.0.0` GA (`30`).
pub const RXNU_V29_VTD_DOMAINS: u32 = 30;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v29.0.0` GA (`455`).
pub const RXNU_V29_BSD_SYSCALL_PARITY: u32 = 455;

/// Apple Darwin Mach-O CodeDirectory truncated SHA-256 `CDHash` byte length (`20` bytes).
pub const CDHASH_LEN: usize = 20;

/// Immutable static base OS `TrustCache` module category (`1`).
pub const TC_CATEGORY_STATIC_BASE: u8 = 1;

/// Dynamically loaded engineering / personalized `TrustCache` module category (`2`).
pub const TC_CATEGORY_ENGINEERING_LOADABLE: u8 = 2;

/// Optional `TrustCache` entry flag permitting `amfid` user-space upcall bypass (`1 << 0`).
pub const TC_FLAG_AMFID_BYPASS: u8 = 1 << 0;

/// Darwin `kern/cs_blobs.h` `CS_VALID` code-signature validity bitflag (`0x0000_0001`).
pub const CS_VALID_DARWIN: u32 = 0x0000_0001;

/// Darwin `kern/cs_blobs.h` `CS_PLATFORM_BINARY` platform binary bitflag (`0x0400_0000`).
pub const CS_PLATFORM_BINARY_DARWIN: u32 = 0x0400_0000;

/// Launch constraint denial verdict sentinel (`0`).
pub const TC_VERDICT_DENY: u32 = 0;

/// Launch constraint allow verdict sentinel (`1`).
pub const TC_VERDICT_ALLOW: u32 = 1;

/// Fixed wire payload byte lengths for `/dev/trustcache` Darwin `ioctl` commands.
pub const TC_LOAD_WIRE_LEN: usize = 32;
pub const TC_EVAL_WIRE_LEN: usize = 28;

/// Darwin `ioctl` `_IOWR('T', 1, TrustCacheLoadWire)` (`32` bytes): loads a `20B` `CDHash` entry.
pub const TC_IOC_LOAD_MODULE: u64 = 0xC020_5401;

/// Darwin `ioctl` `_IOWR('T', 2, TrustCacheEvalWire)` (`28` bytes): evaluates launch constraint.
pub const TC_IOC_EVAL_EXEC: u64 = 0xC01C_5402;

/// 32-byte wire payload for `TC_IOC_LOAD_MODULE` (`0xC020_5401`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrustCacheLoadWire {
    pub category: u8,
    pub flags: u8,
    pub pad: u16,
    pub module_id: u32,
    pub cdhash: [u8; CDHASH_LEN],
    pub out_total_entries: u32,
}

impl TrustCacheLoadWire {
    pub const SIZE: usize = TC_LOAD_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            category: 0,
            flags: 0,
            pad: 0,
            module_id: 0,
            cdhash: [0u8; CDHASH_LEN],
            out_total_entries: 0,
        }
    }

    #[inline]
    pub const fn new(
        module_id: u32,
        category: u8,
        flags: u8,
        cdhash: [u8; CDHASH_LEN],
    ) -> Self {
        Self {
            category,
            flags,
            pad: 0,
            module_id,
            cdhash,
            out_total_entries: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TC_LOAD_WIRE_LEN] {
        let mut out = [0u8; TC_LOAD_WIRE_LEN];
        out[0] = self.category;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.pad.to_le_bytes());
        out[4..8].copy_from_slice(&self.module_id.to_le_bytes());
        out[8..28].copy_from_slice(&self.cdhash);
        out[28..32].copy_from_slice(&self.out_total_entries.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TC_LOAD_WIRE_LEN {
            return None;
        }
        let mut cdhash = [0u8; CDHASH_LEN];
        cdhash.copy_from_slice(&raw[8..28]);
        Some(Self {
            category: raw[0],
            flags: raw[1],
            pad: u16::from_le_bytes([raw[2], raw[3]]),
            module_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            cdhash,
            out_total_entries: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 28-byte wire payload for `TC_IOC_EVAL_EXEC` (`0xC01C_5402`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrustCacheEvalWire {
    pub cdhash: [u8; CDHASH_LEN],
    pub cs_flags: u32,
    pub out_verdict: u32,
}

impl TrustCacheEvalWire {
    pub const SIZE: usize = TC_EVAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cdhash: [0u8; CDHASH_LEN],
            cs_flags: 0,
            out_verdict: 0,
        }
    }

    #[inline]
    pub const fn new(cdhash: [u8; CDHASH_LEN], cs_flags: u32) -> Self {
        Self {
            cdhash,
            cs_flags,
            out_verdict: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TC_EVAL_WIRE_LEN] {
        let mut out = [0u8; TC_EVAL_WIRE_LEN];
        out[0..20].copy_from_slice(&self.cdhash);
        out[20..24].copy_from_slice(&self.cs_flags.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_verdict.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TC_EVAL_WIRE_LEN {
            return None;
        }
        let mut cdhash = [0u8; CDHASH_LEN];
        cdhash.copy_from_slice(&raw[0..20]);
        Some(Self {
            cdhash,
            cs_flags: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_verdict: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
        })
    }
}
