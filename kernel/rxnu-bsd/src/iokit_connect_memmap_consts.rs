#![forbid(unsafe_code)]

//! Stage M198 (`v38.3.0`) of Bicentennial Phase XL — Darwin 24.2 IOKit `IOMemoryMap` /
//! `IOConnectMapMemory64` (`MIG 2872`) Cross-Task Shared Mapping Table, `EBUSY` Active-Retainer
//! Teardown Interlock & `kIOMapReadOnly` W^X Auditor (`/dev/iomemmap`), `sysctl [1, 279]`
//! (`kern.iokit_connect_memmap_summary`), and Fixed-Size Little-Endian `ioctl` Wire Codecs
//! (`IoConnectMapMemoryWire` `48B`, `IoMemoryMapQueryWire` `40B`).

/// VFS character device path for the Darwin 24.2 IOKit `IOMemoryMap` / `IOConnectMapMemory64` subsystem.
pub const DEV_IOMEMMAP_PATH: &str = "/dev/iomemmap";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_connect_memmap_summary` (`[1, 279]`).
pub const KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID: i32 = 279;

/// Alias for `KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID` (`279`).
pub const CTL_KERN_IOKIT_CONNECT_MEMMAP_SUMMARY: i32 = KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitConnectMemMapSubsystem` (`kern.iokit_connect_memmap_summary`).
pub const SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME: &str = "kern.iokit_connect_memmap_summary";

/// Alias for `SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME: &str =
    SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY_NAME;

/// Darwin 24.2 `iokit.defs` Mach MIG routine ID for `io_connect_map_memory_into_task` / `IOConnectMapMemory64` (`2872`).
pub const MIG_IO_CONNECT_MAP_MEMORY_64_ID: u32 = 2872;

/// Maximum number of concurrently active `IOMemoryMap` shared backing allocations (`32`).
pub const IOMMAP_MAX_BACKINGS: usize = 32;

/// `IOMemoryMap` mapping option `kIOMapReadOnly` (`1 << 0`): enforces read-only task mappings.
pub const KIOMAP_READ_ONLY: u32 = 1 << 0;

/// `IOMemoryMap` mapping option `kIOMapInhibitCache` (`1 << 1`): uncached MMIO/DMA mapping;
/// backing creation with this option requires `caller_euid == 0`.
pub const KIOMAP_INHIBIT_CACHE: u32 = 1 << 1;

/// `IOMemoryMap` illegal W^X execute option (`1 << 2`): strictly rejected by the W^X auditor
/// (`Errno::Eperm` + `guard_denials`).
pub const KIOMAP_ILLEGAL_WX_EXEC: u32 = 1 << 2;

/// Bitmask of all defined `map_options` bits (`0x07`). Any bit outside `0x07` fails with `Errno::Einval`.
pub const IOMMAP_VALID_OPTIONS_MASK: u32 =
    KIOMAP_READ_ONLY | KIOMAP_INHIBIT_CACHE | KIOMAP_ILLEGAL_WX_EXEC;

/// Hardware 4 KiB VM page size in bytes (`4096`).
pub const IOMMAP_PAGE_SIZE: u64 = 4096;

/// Low 12-bit 4 KiB VM page alignment mask (`0x0FFF`).
pub const IOMMAP_PAGE_MASK: u64 = 0x0FFF;

/// Minimum `IOMemoryMap` shared backing byte length (`4096` bytes / 1 page).
pub const IOMMAP_MIN_BYTE_LEN: u64 = 4096;

/// Maximum `IOMemoryMap` shared backing byte length (`16 MiB` / `16_777_216` bytes).
pub const IOMMAP_MAX_BYTE_LEN: u64 = 16_777_216;

/// Deterministic synthetic user VA base for `IOConnectMapMemory64` shared backings (`0x0000_0002_4000_0000`).
pub const IOMMAP_SYNTH_UADDR_BASE: u64 = 0x0000_0002_4000_0000;

/// Per-backing `16 MiB` synthetic user VA stride (`0x0100_0000`).
pub const IOMMAP_SYNTH_UADDR_STRIDE: u64 = 0x0100_0000;

/// `IoConnectMapMemoryWire::op` (`1`): allocate a new `IOMemoryMap` shared backing entry.
pub const IOMMAP_OP_CREATE_BACKING: u32 = 1;

/// `IoConnectMapMemoryWire::op` (`2`): map an existing backing into a target task (`MIG 2872`).
pub const IOMMAP_OP_MAP_INTO_TASK: u32 = 2;

/// `IoConnectMapMemoryWire::op` (`3`): unmap a task retainer from an active backing.
pub const IOMMAP_OP_UNMAP_TASK: u32 = 3;

/// `IoConnectMapMemoryWire::op` (`4`): tear down an owned backing (`Errno::Ebusy` if `retainer_count > 0`).
pub const IOMMAP_OP_DESTROY_BACKING: u32 = 4;

/// Fixed byte length for `IoConnectMapMemoryWire` (`48` bytes).
pub const IOCONNECT_MEMMAP_WIRE_LEN: usize = 48;

/// Fixed byte length for `IoMemoryMapQueryWire` (`40` bytes).
pub const IOMEMMAP_QUERY_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('M', 1, IoConnectMapMemoryWire)` (`48` bytes): create backing, map into task,
/// unmap task retainer, or destroy backing.
pub const IOMMAP_IOC_MAP_UNMAP: u64 = 0xC030_4D01;

/// Darwin `ioctl` `_IOR('M', 2, IoMemoryMapQueryWire)` (`40` bytes): query active backing metadata,
/// retainer count, and interlock/guard telemetry counters.
pub const IOMMAP_IOC_QUERY_BACKING: u64 = 0x4028_4D02;

/// Returns `true` iff `map_options` sets no undefined bits outside `IOMMAP_VALID_OPTIONS_MASK` (`0x07`).
#[inline]
pub const fn is_valid_map_options(map_options: u32) -> bool {
    (map_options & !IOMMAP_VALID_OPTIONS_MASK) == 0
}

/// Returns `true` iff `byte_len` is within `4096..=16_777_216` and 4 KiB page-aligned.
#[inline]
pub const fn is_valid_backing_byte_len(byte_len: u64) -> bool {
    byte_len >= IOMMAP_MIN_BYTE_LEN
        && byte_len <= IOMMAP_MAX_BYTE_LEN
        && (byte_len & IOMMAP_PAGE_MASK) == 0
}

/// Returns `true` iff `map_options` requests illegal W^X executable mapping (`KIOMAP_ILLEGAL_WX_EXEC`).
#[inline]
pub const fn has_illegal_wx_exec(map_options: u32) -> bool {
    (map_options & KIOMAP_ILLEGAL_WX_EXEC) != 0
}

/// Returns `true` iff `map_options` requests cache-inhibited mapping (`KIOMAP_INHIBIT_CACHE`).
#[inline]
pub const fn has_inhibit_cache(map_options: u32) -> bool {
    (map_options & KIOMAP_INHIBIT_CACHE) != 0
}

/// Returns `true` iff `map_options` specifies `kIOMapReadOnly` (`KIOMAP_READ_ONLY`).
#[inline]
pub const fn is_read_only_option(map_options: u32) -> bool {
    (map_options & KIOMAP_READ_ONLY) != 0
}

/// Returns `true` iff a `MAP_INTO_TASK` request attempts a writable mapping (omitting
/// `KIOMAP_READ_ONLY`) against a read-only (`KIOMAP_READ_ONLY`) backing.
#[inline]
pub const fn violates_ro_backing_guard(backing_options: u32, map_options: u32) -> bool {
    is_read_only_option(backing_options) && !is_read_only_option(map_options)
}

/// Computes the deterministic synthetic user virtual address for `backing_id`:
/// `0x0000_0002_4000_0000 + (backing_id as u64) * 0x0100_0000`.
#[inline]
pub const fn synthesize_backing_uaddr(backing_id: u32) -> u64 {
    IOMMAP_SYNTH_UADDR_BASE
        .wrapping_add((backing_id as u64).wrapping_mul(IOMMAP_SYNTH_UADDR_STRIDE))
}

/// Symbolic human-readable name for an `IoConnectMapMemoryWire::op` code.
#[inline]
pub const fn iommap_op_name(op: u32) -> &'static str {
    match op {
        IOMMAP_OP_CREATE_BACKING => "CreateBacking",
        IOMMAP_OP_MAP_INTO_TASK => "MapIntoTask",
        IOMMAP_OP_UNMAP_TASK => "UnmapTask",
        IOMMAP_OP_DESTROY_BACKING => "DestroyBacking",
        _ => "InvalidOp",
    }
}

/// 48-byte wire payload for `IOMMAP_IOC_MAP_UNMAP` (`0xC030_4D01`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`CREATE_BACKING = 1`, `MAP_INTO_TASK = 2`, `UNMAP_TASK = 3`, `DESTROY_BACKING = 4`)
/// - `[4..8]`   `backing_id_in: u32`
/// - `[8..12]`  `map_options: u32`
/// - `[12..16]` `target_pid: u32`
/// - `[16..24]` `byte_len: u64`
/// - `[24..32]` `out_mapped_uaddr: u64`
/// - `[32..36]` `out_backing_id: u32`
/// - `[36..40]` `out_retainer_count: u32`
/// - `[40..48]` `reserved_out: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoConnectMapMemoryWire {
    pub op: u32,
    pub backing_id_in: u32,
    pub map_options: u32,
    pub target_pid: u32,
    pub byte_len: u64,
    pub out_mapped_uaddr: u64,
    pub out_backing_id: u32,
    pub out_retainer_count: u32,
    pub reserved_out: u64,
}

impl IoConnectMapMemoryWire {
    pub const SIZE: usize = IOCONNECT_MEMMAP_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            backing_id_in: 0,
            map_options: 0,
            target_pid: 0,
            byte_len: 0,
            out_mapped_uaddr: 0,
            out_backing_id: 0,
            out_retainer_count: 0,
            reserved_out: 0,
        }
    }

    #[inline]
    pub const fn new_create_backing(map_options: u32, byte_len: u64) -> Self {
        Self {
            op: IOMMAP_OP_CREATE_BACKING,
            map_options,
            byte_len,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_map_into_task(
        backing_id_in: u32,
        map_options: u32,
        target_pid: u32,
    ) -> Self {
        Self {
            op: IOMMAP_OP_MAP_INTO_TASK,
            backing_id_in,
            map_options,
            target_pid,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_unmap_task(backing_id_in: u32, target_pid: u32) -> Self {
        Self {
            op: IOMMAP_OP_UNMAP_TASK,
            backing_id_in,
            target_pid,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_destroy_backing(backing_id_in: u32) -> Self {
        Self {
            op: IOMMAP_OP_DESTROY_BACKING,
            backing_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOCONNECT_MEMMAP_WIRE_LEN] {
        let mut out = [0u8; IOCONNECT_MEMMAP_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.backing_id_in.to_le_bytes());
        out[8..12].copy_from_slice(&self.map_options.to_le_bytes());
        out[12..16].copy_from_slice(&self.target_pid.to_le_bytes());
        out[16..24].copy_from_slice(&self.byte_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_mapped_uaddr.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_backing_id.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_retainer_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.reserved_out.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOCONNECT_MEMMAP_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            backing_id_in: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            map_options: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            target_pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            byte_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_mapped_uaddr: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_backing_id: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_retainer_count: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            reserved_out: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `IOMMAP_IOC_QUERY_BACKING` (`0x4028_4D02`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `backing_id: u32`
/// - `[4..8]`   `out_retainer_count: u32`
/// - `[8..12]`  `out_map_options: u32`
/// - `[12..16]` `out_owner_pid: u32`
/// - `[16..24]` `out_byte_len: u64`
/// - `[24..32]` `out_mapped_uaddr: u64`
/// - `[32..36]` `out_ebusy_interlocks: u32`
/// - `[36..40]` `out_guard_denials: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoMemoryMapQueryWire {
    pub backing_id: u32,
    pub out_retainer_count: u32,
    pub out_map_options: u32,
    pub out_owner_pid: u32,
    pub out_byte_len: u64,
    pub out_mapped_uaddr: u64,
    pub out_ebusy_interlocks: u32,
    pub out_guard_denials: u32,
}

impl IoMemoryMapQueryWire {
    pub const SIZE: usize = IOMEMMAP_QUERY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            backing_id: 0,
            out_retainer_count: 0,
            out_map_options: 0,
            out_owner_pid: 0,
            out_byte_len: 0,
            out_mapped_uaddr: 0,
            out_ebusy_interlocks: 0,
            out_guard_denials: 0,
        }
    }

    #[inline]
    pub const fn new_query(backing_id: u32) -> Self {
        Self {
            backing_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOMEMMAP_QUERY_WIRE_LEN] {
        let mut out = [0u8; IOMEMMAP_QUERY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.backing_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_retainer_count.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_map_options.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_owner_pid.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_byte_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_mapped_uaddr.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_ebusy_interlocks.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_guard_denials.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOMEMMAP_QUERY_WIRE_LEN {
            return None;
        }
        Some(Self {
            backing_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            out_retainer_count: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_map_options: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_owner_pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_byte_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_mapped_uaddr: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_ebusy_interlocks: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_guard_denials: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
