#![forbid(unsafe_code)]

//! Stage M90 (`v17.0.0` GA) & Wave 13 (`Phase XLIX`, `M242`) — Darwin `#483 csrctl`
//! (`xnu/bsd/sys/csr.h` System Integrity Protection `CSR_ALLOW_*` State Machine, Op 2 Pending Config
//! & NVRAM `csr-active-config` Sync), `#550 map_with_linking_np` (Zero-Fault Page-In Chained-Fixup
//! Batch Region Mapper), `#556 sys_coalition_policy_set` / `#557 sys_coalition_policy_get` Coalition
//! QoS Suppression Engine, & `sysctl kern.csr_maplink_summary` (`[1, 171]`) Constants & Wire Codecs.

/// Darwin BSD syscall `#483 csrctl(uint32_t op, void *useraddr, size_t usersize)`.
pub const SYS_CSRCTL_NUM: u32 = 483;

/// Darwin BSD syscall `#550 map_with_linking_np(regions, region_count, link_info, link_info_size)`.
pub const SYS_MAP_WITH_LINKING_NP_NUM: u32 = 550;

/// Darwin BSD syscall `#556 coalition_policy_set(uint64_t cid, uint32_t flavor, uint32_t value)`.
pub const SYS_COALITION_POLICY_SET_NUM: u32 = 556;

/// Darwin BSD syscall `#557 coalition_policy_get(uint64_t cid, uint32_t flavor)`.
pub const SYS_COALITION_POLICY_GET_NUM: u32 = 557;

/// `CTL_KERN` leaf OID for `sysctl kern.csr_maplink_summary` (`[1, 171]`).
pub const KERN_CSR_MAPLINK_SUMMARY_OID: i32 = 171;
pub const CTL_KERN_CSR_MAPLINK_SUMMARY: i32 = KERN_CSR_MAPLINK_SUMMARY_OID;

/// System Integrity Protection (`CSR_ALLOW_*`) configuration flags (`xnu-12377.121.6/bsd/sys/csr.h`).
pub const CSR_ALLOW_UNTRUSTED_KEXTS: u32 = 1 << 0;
pub const CSR_ALLOW_UNRESTRICTED_FS: u32 = 1 << 1;
pub const CSR_ALLOW_TASK_FOR_PID: u32 = 1 << 2;
pub const CSR_ALLOW_KERNEL_DEBUGGER: u32 = 1 << 3;
pub const CSR_ALLOW_APPLE_INTERNAL: u32 = 1 << 4;
/// Deprecated alias for `CSR_ALLOW_UNRESTRICTED_DTRACE` (`xnu-12377.121.6/bsd/sys/csr.h`).
pub const CSR_ALLOW_DESTRUCTIVE_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_NVRAM: u32 = 1 << 6;
pub const CSR_ALLOW_DEVICE_CONFIGURATION: u32 = 1 << 7;
pub const CSR_ALLOW_ANY_RECOVERY_OS: u32 = 1 << 8;
pub const CSR_ALLOW_UNAPPROVED_KEXTS: u32 = 1 << 9;
pub const CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE: u32 = 1 << 10;
pub const CSR_ALLOW_UNAUTHENTICATED_ROOT: u32 = 1 << 11;
pub const CSR_ALLOW_RESEARCH_GUESTS: u32 = 1 << 12;
pub const CSR_ALLOW_EXEC_MAPPED_FILES: u32 = 1 << 13;

/// Exact Darwin 25 `CSR_VALID_FLAGS` bitmask (`xnu-12377.121.6/bsd/sys/csr.h`, bits `0..=12`, `0x0000_1FFF`).
pub const CSR_VALID_FLAGS: u32 = CSR_ALLOW_UNTRUSTED_KEXTS
    | CSR_ALLOW_UNRESTRICTED_FS
    | CSR_ALLOW_TASK_FOR_PID
    | CSR_ALLOW_KERNEL_DEBUGGER
    | CSR_ALLOW_APPLE_INTERNAL
    | CSR_ALLOW_UNRESTRICTED_DTRACE
    | CSR_ALLOW_UNRESTRICTED_NVRAM
    | CSR_ALLOW_DEVICE_CONFIGURATION
    | CSR_ALLOW_ANY_RECOVERY_OS
    | CSR_ALLOW_UNAPPROVED_KEXTS
    | CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE
    | CSR_ALLOW_UNAUTHENTICATED_ROOT
    | CSR_ALLOW_RESEARCH_GUESTS;

/// Flags that are always enforced even on BaseSystem/recovery overrides (`xnu-12377.121.6/bsd/sys/csr.h`).
pub const CSR_ALWAYS_ENFORCED_FLAGS: u32 =
    CSR_ALLOW_DEVICE_CONFIGURATION | CSR_ALLOW_ANY_RECOVERY_OS;

/// Flags set by `csrutil disable` (`xnu-12377.121.6/bsd/sys/csr.h`, bits `0..=6`, `0x0000_007F`).
pub const CSR_DISABLE_FLAGS: u32 = CSR_ALLOW_UNTRUSTED_KEXTS
    | CSR_ALLOW_UNRESTRICTED_FS
    | CSR_ALLOW_TASK_FOR_PID
    | CSR_ALLOW_KERNEL_DEBUGGER
    | CSR_ALLOW_APPLE_INTERNAL
    | CSR_ALLOW_UNRESTRICTED_DTRACE
    | CSR_ALLOW_UNRESTRICTED_NVRAM;

/// CSR capabilities granted by the booter (`xnu-12377.121.6/bsd/sys/csr.h`).
pub const CSR_CAPABILITY_UNLIMITED: u32 = 1 << 0;
pub const CSR_CAPABILITY_CONFIG: u32 = 1 << 1;
pub const CSR_CAPABILITY_APPLE_INTERNAL: u32 = 1 << 2;

/// Bitmask of all valid Darwin 25 CSR capability bits (`0x0000_0007`).
pub const CSR_VALID_CAPABILITIES: u32 =
    CSR_CAPABILITY_UNLIMITED | CSR_CAPABILITY_CONFIG | CSR_CAPABILITY_APPLE_INTERNAL;

/// Default CSR capabilities for `BaseSystem.dmg` boot (`CSR_CAPABILITY_APPLE_INTERNAL` cleared).
pub const CSR_DEFAULT_CAPABILITIES: u32 = CSR_CAPABILITY_UNLIMITED | CSR_CAPABILITY_CONFIG;

/// Extended RXNU bitmask including `CSR_ALLOW_EXEC_MAPPED_FILES` (`bits 0..=13`, `0x0000_3FFF`).
pub const CSR_VALID_FLAGS_MASK: u32 = CSR_VALID_FLAGS | CSR_ALLOW_EXEC_MAPPED_FILES;

/// Default active SIP configuration for macOS 15.2 `BaseSystem.dmg` boot (`0x0000_066F`, `CSR_ALLOW_APPLE_INTERNAL` cleared).
pub const CSR_DEFAULT_BASESYSTEM_CONFIG: u32 = 0x0000_066F;

/// `#483 csrctl` operation selector: check whether all bits in `*useraddr` are permitted (`0`).
pub const CSR_SYSCALL_CHECK: u32 = 0;

/// `#483 csrctl` operation selector: copy out 32-bit active SIP config to `*useraddr` (`1`).
pub const CSR_SYSCALL_GET_ACTIVE_CONFIG: u32 = 1;

/// `#483 csrctl` operation selector: copy out 32-bit pending NVRAM SIP config to `*useraddr` (`2`).
pub const CSR_SYSCALL_GET_PENDING_CONFIG: u32 = 2;

/// `#483 csrctl` RXNU operation selector: copy out 32-bit active CSR capabilities to `*useraddr` (`3`).
pub const CSR_SYSCALL_GET_CAPABILITIES_RXNU: u32 = 3;

/// `#483 csrctl` RXNU privileged operation selector: update active SIP config (`0x5258`, `'RX'`).
pub const CSR_SYSCALL_SET_ACTIVE_CONFIG_RXNU: u32 = 0x5258;

/// Canonical wire length in bytes of a 32-bit `csr_config_t` payload (`4` bytes).
pub const CSR_CONFIG_WIRE_LEN: usize = 4;

/// Canonical `IODTNVRAM` (`IODeviceTree:/options`) variable name storing `csr_config_t`.
pub const CSR_NVRAM_ACTIVE_CONFIG_KEY: &str = "csr-active-config";

/// Maximum batch region descriptors accepted by `#550 map_with_linking_np` (`16`).
pub const MAPLINK_MAX_REGIONS: usize = 16;

/// Maximum 64-bit chained-fixup entries accepted by `#550 map_with_linking_np` (`256`).
pub const MAPLINK_MAX_FIXUPS: usize = 256;

/// Wire size in bytes of `MapLinkRegionWire` (`32` bytes).
pub const MAPLINK_REGION_WIRE_LEN: usize = 32;

/// Wire size in bytes of `MapLinkFixupWire` (`16` bytes).
pub const MAPLINK_FIXUP_WIRE_LEN: usize = 16;

/// Byte width of each 64-bit pointer fixup slot written by `#550 map_with_linking_np` (`8` bytes).
pub const MAPLINK_FIXUP_SLOT_BYTES: u64 = 8;

/// 4 KiB page alignment constants and canonical user VA bounds for `#550 map_with_linking_np`.
pub const MAPLINK_PAGE_SIZE: u64 = 0x1000;
pub const MAPLINK_PAGE_OFFSET_MASK: u64 = 0x0FFF;
pub const MAPLINK_MIN_USER_VA: u64 = 0x1000;
pub const MAPLINK_MAX_USER_VA_LIMIT: u64 = 0x0000_7FFF_FFFF_0000;

/// Threshold up to which `#550 map_with_linking_np` eagerly installs zero-fault physical PTEs (`16 MiB`).
pub const MAPLINK_EAGER_PREFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Valid `VM_PROT_*` / `PROT_*` bitmask (`PROT_READ | PROT_WRITE | PROT_EXEC = 0x07`).
pub const MAPLINK_PROT_VALID_MASK: u32 = 0x07;

/// `#556` / `#557` coalition policy flavor: background suppression state (`1`).
pub const COALITION_POLICY_FLAVOR_SUPPRESS: u32 = 1;

/// `#556` / `#557` coalition policy flavor: coalition-wide QoS tier clamp (`2`).
pub const COALITION_POLICY_FLAVOR_QOS_CLAMP: u32 = 2;

/// Coalition suppression policy value: no background suppression (`0`).
pub const COALITION_POLICY_SUPPRESS_NONE: u32 = 0;

/// Coalition suppression policy value: clamp coalition members to background QoS (`1`).
pub const COALITION_POLICY_SUPPRESS_BG: u32 = 1;

/// Maximum permitted coalition policy value (`6`, matching `THREAD_QOS_LAST`).
pub const COALITION_POLICY_MAX_VALUE: u32 = 6;

/// Returns `true` when `flavor` is a recognized Darwin coalition policy flavor (`1..=2`).
#[inline]
pub const fn is_valid_coalition_policy_flavor(flavor: u32) -> bool {
    matches!(
        flavor,
        COALITION_POLICY_FLAVOR_SUPPRESS | COALITION_POLICY_FLAVOR_QOS_CLAMP
    )
}

/// 32-byte region descriptor passed to `#550 map_with_linking_np`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MapLinkRegionWire {
    pub addr: u64,
    pub size: u64,
    pub prot: u32,
    pub flags: u32,
    pub file_offset: u64,
}

const _: () = assert!(core::mem::size_of::<MapLinkRegionWire>() == MAPLINK_REGION_WIRE_LEN);

impl MapLinkRegionWire {
    pub const SIZE: usize = MAPLINK_REGION_WIRE_LEN;

    #[inline]
    pub const fn new(addr: u64, size: u64, prot: u32, flags: u32, file_offset: u64) -> Self {
        Self {
            addr,
            size,
            prot,
            flags,
            file_offset,
        }
    }

    /// Validates non-zero 4 KiB page-aligned `[addr, addr + size)` within user canonical limits.
    #[inline]
    pub const fn is_valid_geometry(&self) -> bool {
        if self.addr < MAPLINK_MIN_USER_VA
            || (self.addr & MAPLINK_PAGE_OFFSET_MASK) != 0
            || self.size == 0
            || (self.size & MAPLINK_PAGE_OFFSET_MASK) != 0
            || self.addr >= MAPLINK_MAX_USER_VA_LIMIT
        {
            return false;
        }
        match self.addr.checked_add(self.size) {
            Some(end) => end <= MAPLINK_MAX_USER_VA_LIMIT,
            None => false,
        }
    }

    /// Returns `true` when the 8-byte slot `[target_va, target_va + 8)` lies wholly inside `self`.
    #[inline]
    pub const fn contains_fixup_slot(&self, target_va: u64) -> bool {
        if target_va < self.addr {
            return false;
        }
        match (
            target_va.checked_add(MAPLINK_FIXUP_SLOT_BYTES),
            self.addr.checked_add(self.size),
        ) {
            (Some(fix_end), Some(reg_end)) => fix_end <= reg_end,
            _ => false,
        }
    }

    /// Encodes `self` into a 32-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.addr.to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out[16..20].copy_from_slice(&self.prot.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.file_offset.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `MapLinkRegionWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            size: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            prot: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            flags: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            file_offset: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 16-byte 64-bit pointer chained-fixup entry passed to `#550 map_with_linking_np`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MapLinkFixupWire {
    pub target_va: u64,
    pub resolved_value: u64,
}

const _: () = assert!(core::mem::size_of::<MapLinkFixupWire>() == MAPLINK_FIXUP_WIRE_LEN);

impl MapLinkFixupWire {
    pub const SIZE: usize = MAPLINK_FIXUP_WIRE_LEN;

    #[inline]
    pub const fn new(target_va: u64, resolved_value: u64) -> Self {
        Self {
            target_va,
            resolved_value,
        }
    }

    /// Encodes `self` into a 16-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.target_va.to_le_bytes());
        out[8..16].copy_from_slice(&self.resolved_value.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `MapLinkFixupWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            target_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            resolved_value: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}
