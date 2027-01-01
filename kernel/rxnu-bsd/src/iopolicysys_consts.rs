#![forbid(unsafe_code)]

//! Stage M113 (`v21.3.0`) — Darwin `#322 iopolicysys` (`_iopol_param_t` Disk/VFS I/O Tier Engine,
//! `xnu/bsd/sys/resource.h`), `#323 process_policy`, `#186 thread_selfcounts` (`THSC_CPI`),
//! `#451 telemetry`, `#477 proc_trace_log`, & `sysctl kern.iopolicysys_summary` (`[1, 194]`)
//! ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#186 thread_selfcounts(int type, user_addr_t buf, user_size_t nbytes)`.
pub const SYS_THREAD_SELFCOUNTS: u32 = 186;

/// Darwin BSD syscall `#322 iopolicysys(int cmd, void *arg)`.
pub const SYS_IOPOLICYSYS: u32 = 322;

/// Darwin BSD syscall `#323 process_policy(int scope, int action, int policy, int policy_subtype, user_addr_t attrp, pid_t target_pid, uint64_t target_threadid)`.
pub const SYS_PROCESS_POLICY: u32 = 323;

/// Darwin BSD syscall `#451 telemetry(uint64_t cmd, uint64_t deadline, uint64_t interval, uint64_t leeway, uint64_t arg4, uint64_t arg5)`.
pub const SYS_TELEMETRY: u32 = 451;

/// Darwin BSD syscall `#477 proc_trace_log(pid_t pid, uint64_t uniqueid)`.
pub const SYS_PROC_TRACE_LOG: u32 = 477;

/// `CTL_KERN` leaf OID for `sysctl kern.iopolicysys_summary` (`[1, 194]`).
pub const KERN_IOPOLICYSYS_SUMMARY_OID: i32 = 194;
pub const CTL_KERN_IOPOLICYSYS_SUMMARY: i32 = KERN_IOPOLICYSYS_SUMMARY_OID;

/// `#322 iopolicysys` commands (`xnu/bsd/sys/resource.h`: `IOPOL_CMD_GET = 1`, `IOPOL_CMD_SET = 2`).
pub const IOPOL_CMD_GET: i32 = 1;
pub const IOPOL_CMD_SET: i32 = 2;

/// `#322 iopolicysys` I/O types (`xnu/bsd/sys/resource.h`).
pub const IOPOL_TYPE_DISK: i32 = 0;
pub const IOPOL_TYPE_VFS_ATIME_UPDATES: i32 = 2;
pub const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: i32 = 3;
pub const IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME: i32 = 4;
pub const IOPOL_TYPE_VFS_TRIGGER_RESOLVE: i32 = 5;
pub const IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION: i32 = 6;
pub const IOPOL_TYPE_VFS_IGNORE_PERMISSIONS: i32 = 7;
pub const IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE: i32 = 8;
pub const IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES: i32 = 9;
pub const IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY: i32 = 10;
pub const IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS: i32 = 14;

/// `#322 iopolicysys` target scopes (`xnu/bsd/sys/resource.h`).
pub const IOPOL_SCOPE_PROCESS: i32 = 0;
pub const IOPOL_SCOPE_THREAD: i32 = 1;
pub const IOPOL_SCOPE_DARWIN_BG: i32 = 2;

/// `#322 iopolicysys` I/O tier policies (`xnu/bsd/sys/resource.h`).
pub const IOPOL_DEFAULT: i32 = 0;
pub const IOPOL_IMPORTANT: i32 = 1;
pub const IOPOL_PASSIVE: i32 = 2;
pub const IOPOL_THROTTLE: i32 = 3;
pub const IOPOL_UTILITY: i32 = 4;
pub const IOPOL_STANDARD: i32 = 5;

/// Compatibility aliases matching `xnu/bsd/sys/resource.h`.
pub const IOPOL_APPLICATION: i32 = IOPOL_STANDARD;
pub const IOPOL_NORMAL: i32 = IOPOL_IMPORTANT;

/// `IOPOL_TYPE_VFS_ATIME_UPDATES` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_ATIME_UPDATES_DEFAULT: i32 = 0;
pub const IOPOL_ATIME_UPDATES_OFF: i32 = 1;

/// `IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT: i32 = 0;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: i32 = 1;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_ON: i32 = 2;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_ORIG: i32 = 4;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_BASIC_MASK: i32 = 3;

/// `IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_STATFS_NO_DATA_VOLUME_DEFAULT: i32 = 0;
pub const IOPOL_VFS_STATFS_FORCE_NO_DATA_VOLUME: i32 = 1;

/// `IOPOL_TYPE_VFS_TRIGGER_RESOLVE` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_TRIGGER_RESOLVE_DEFAULT: i32 = 0;
pub const IOPOL_VFS_TRIGGER_RESOLVE_OFF: i32 = 1;

/// `IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_CONTENT_PROTECTION_DEFAULT: i32 = 0;
pub const IOPOL_VFS_CONTENT_PROTECTION_IGNORE: i32 = 1;

/// `IOPOL_TYPE_VFS_IGNORE_PERMISSIONS` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_IGNORE_PERMISSIONS_OFF: i32 = 0;
pub const IOPOL_VFS_IGNORE_PERMISSIONS_ON: i32 = 1;

/// `IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_SKIP_MTIME_UPDATE_OFF: i32 = 0;
pub const IOPOL_VFS_SKIP_MTIME_UPDATE_ON: i32 = 1;
pub const IOPOL_VFS_SKIP_MTIME_UPDATE_IGNORE: i32 = 2;

/// `IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_OFF: i32 = 0;
pub const IOPOL_VFS_ALLOW_LOW_SPACE_WRITES_ON: i32 = 1;

/// `IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_DEFAULT: i32 = 0;
pub const IOPOL_VFS_DISALLOW_RW_FOR_O_EVTONLY_ON: i32 = 1;

/// `IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_DEFAULT: i32 = 0;
pub const IOPOL_VFS_NOCACHE_WRITE_FS_BLKSIZE_ON: i32 = 1;

/// Darwin 25 `IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS` policy values (`xnu/bsd/sys/resource.h`).
pub const IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF: i32 = 0;
pub const IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON: i32 = 1;

/// Number of cache-line-aligned `IrqRwLock` shards in `IoPolicySysSubsystem`.
pub const IOPOL_SHARD_COUNT: usize = 16;

/// Maps a process ID to its `IoPolicySysSubsystem` shard index (`0..16`).
#[inline]
pub const fn iopol_shard_index(pid: u32) -> usize {
    ((pid as usize).wrapping_mul(0x9E37_79B1)) & (IOPOL_SHARD_COUNT - 1)
}

/// Wire byte length of 16-byte C struct `_iopol_param_t`
/// (`iop_scope: i32, iop_iotype: i32, iop_policy: i32, iop_pad: i32`).
pub const IOPOL_PARAM_WIRE_LEN: usize = 16;

/// Minimum wire byte length accepted by `IoPolParamWire::decode` (`12` bytes: 3 `i32` fields).
pub const IOPOL_PARAM_MIN_DECODE_LEN: usize = 12;

/// `#323 process_policy` scopes (`xnu/bsd/sys/process_policy.h`).
pub const PROC_POLICY_SCOPE_PROCESS: i32 = 1;
pub const PROC_POLICY_SCOPE_THREAD: i32 = 2;

/// `#323 process_policy` actions (`xnu/bsd/sys/process_policy.h`).
pub const PROC_POLICY_ACTION_ENABLE: i32 = 1;
pub const PROC_POLICY_ACTION_DISABLE: i32 = 2;
pub const PROC_POLICY_ACTION_SET: i32 = 3;
pub const PROC_POLICY_ACTION_GET: i32 = 4;

/// `#323 process_policy` policy categories (`xnu/bsd/sys/process_policy.h`).
pub const PROC_POLICY_BACKGROUND: i32 = 1;
pub const PROC_POLICY_HARDWARE_ACCESS: i32 = 2;
pub const PROC_POLICY_RESOURCE_STARVATION: i32 = 3;
pub const PROC_POLICY_RESOURCE_USAGE: i32 = 4;
pub const PROC_POLICY_APP_LIFECYCLE: i32 = 5;
pub const PROC_POLICY_APPTYPE: i32 = 6;
pub const PROC_POLICY_BOOST: i32 = 7;

/// `#186 thread_selfcounts` flavors (`xnu/bsd/sys/resource_private.h`).
pub const THSC_CPI: i32 = 1;
pub const THSC_THC_CPI_PER_PERF_LEVEL: i32 = 2;
pub const THSC_CPI_PER_PERF_LEVEL: i32 = 2;
pub const THSC_ENERGY: i32 = 3;
pub const THSC_TIME_CPI: i32 = 3;
pub const THSC_TIME_CPI_PER_PERF_LEVEL: i32 = 4;
pub const THSC_TIME_ENERGY_CPI: i32 = 5;
pub const THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL: i32 = 6;

/// Wire byte lengths for `#186 thread_selfcounts` flavors (`xnu/bsd/sys/resource_private.h`).
pub const THSC_CPI_WIRE_LEN: usize = 16;
pub const THSC_THC_CPI_PER_PERF_LEVEL_WIRE_LEN: usize = 32;
pub const THSC_ENERGY_WIRE_LEN: usize = 8;
pub const THSC_TIME_CPI_WIRE_LEN: usize = 32;
pub const THSC_TIME_CPI_PER_PERF_LEVEL_WIRE_LEN: usize = 64;
pub const THSC_TIME_ENERGY_CPI_WIRE_LEN: usize = 40;
pub const THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL_WIRE_LEN: usize = 80;

/// `#451 telemetry` command selectors.
pub const TELEMETRY_CMD_TIMER_EVENT: u32 = 0;
pub const TELEMETRY_CMD_PMI_SETUP: u32 = 1;
pub const TELEMETRY_CMD_VOUCHER_NAME: u32 = 2;
pub const TELEMETRY_CMD_VOUCHER_TAG: u32 = 3;
pub const TELEMETRY_CMD_MICROSTACKSHOT: u32 = 4;
pub const TELEMETRY_CMD_MAX: u32 = 4;

/// Circular ring capacity for `#477 proc_trace_log` records.
pub const PROC_TRACE_RING_CAPACITY: usize = 32;

/// Returns `true` when `scope` is a valid `IOPOL_SCOPE_*` selector (`0..=2`).
#[inline]
pub const fn is_valid_iopol_scope(scope: i32) -> bool {
    matches!(
        scope,
        IOPOL_SCOPE_PROCESS | IOPOL_SCOPE_THREAD | IOPOL_SCOPE_DARWIN_BG
    )
}

/// Returns `true` when `iotype` is a valid `IOPOL_TYPE_*` selector (`0`, `2..=10`, or `14`).
#[inline]
pub const fn is_valid_iopol_iotype(iotype: i32) -> bool {
    iotype == IOPOL_TYPE_DISK
        || (iotype >= IOPOL_TYPE_VFS_ATIME_UPDATES
            && iotype <= IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY)
        || iotype == IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS
}

/// Returns `true` when `policy` is a valid `IOPOL_*` tier (`0..=5`).
#[inline]
pub const fn is_valid_iopol_policy(policy: i32) -> bool {
    policy >= IOPOL_DEFAULT && policy <= IOPOL_STANDARD
}

/// Returns `true` when `policy` is valid for `IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS` (`0` or `1`).
#[inline]
pub const fn is_valid_entitled_reserve_access_policy(policy: i32) -> bool {
    policy == IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF
        || policy == IOPOL_VFS_ENTITLED_RESERVE_ACCESS_ON
}

/// Returns the default XNU policy value for `(scope, iotype)` on the 0-lock fast-path.
#[inline]
pub const fn default_iopol_policy(scope: i32, iotype: i32) -> i32 {
    if iotype == IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS {
        IOPOL_VFS_ENTITLED_RESERVE_ACCESS_OFF
    } else if scope == IOPOL_SCOPE_DARWIN_BG {
        IOPOL_THROTTLE
    } else {
        IOPOL_DEFAULT
    }
}

/// Returns `true` when `policy` places an active scope into a throttled I/O tier
/// (`IOPOL_THROTTLE` or `IOPOL_PASSIVE`).
#[inline]
pub const fn is_throttled_iopol_policy(policy: i32) -> bool {
    policy == IOPOL_THROTTLE || policy == IOPOL_PASSIVE
}

/// Returns `true` when `scope` is a valid `PROC_POLICY_SCOPE_*` selector (`1..=2`).
#[inline]
pub const fn is_valid_proc_policy_scope(scope: i32) -> bool {
    scope == PROC_POLICY_SCOPE_PROCESS || scope == PROC_POLICY_SCOPE_THREAD
}

/// Returns `true` when `action` is a valid `PROC_POLICY_ACTION_*` selector (`1..=4`).
#[inline]
pub const fn is_valid_proc_policy_action(action: i32) -> bool {
    action >= PROC_POLICY_ACTION_ENABLE && action <= PROC_POLICY_ACTION_GET
}

/// Returns `true` when `policy` is a valid `PROC_POLICY_*` category (`1..=7`).
#[inline]
pub const fn is_valid_proc_policy_kind(policy: i32) -> bool {
    policy >= PROC_POLICY_BACKGROUND && policy <= PROC_POLICY_BOOST
}

/// Darwin `_iopol_param_t` wire descriptor (`16` bytes on wire with trailing 4-byte pad).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoPolParamWire {
    pub iop_scope: i32,
    pub iop_iotype: i32,
    pub iop_policy: i32,
}

impl IoPolParamWire {
    pub const SIZE: usize = IOPOL_PARAM_WIRE_LEN;

    #[inline]
    pub const fn new(iop_scope: i32, iop_iotype: i32, iop_policy: i32) -> Self {
        Self {
            iop_scope,
            iop_iotype,
            iop_policy,
        }
    }

    /// Encodes `self` into the 16-byte little-endian C `_iopol_param_t` wire layout
    /// (`iop_scope`, `iop_iotype`, `iop_policy`, `iop_pad = 0`).
    #[inline]
    pub fn encode(&self) -> [u8; IOPOL_PARAM_WIRE_LEN] {
        let mut out = [0u8; IOPOL_PARAM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.iop_scope.to_le_bytes());
        out[4..8].copy_from_slice(&self.iop_iotype.to_le_bytes());
        out[8..12].copy_from_slice(&self.iop_policy.to_le_bytes());
        out
    }

    /// Decodes a little-endian `IoPolParamWire` from `raw` (accepting `>= 12` bytes).
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOPOL_PARAM_MIN_DECODE_LEN {
            return None;
        }
        Some(Self {
            iop_scope: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            iop_iotype: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            iop_policy: i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}

/// 16-byte `#186 thread_selfcounts(THSC_CPI)` wire sample (`[instructions: u64, cycles: u64]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThscCpiWire {
    pub instructions: u64,
    pub cycles: u64,
}

impl ThscCpiWire {
    pub const SIZE: usize = THSC_CPI_WIRE_LEN;

    #[inline]
    pub const fn new(instructions: u64, cycles: u64) -> Self {
        Self {
            instructions,
            cycles,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; THSC_CPI_WIRE_LEN] {
        let mut out = [0u8; THSC_CPI_WIRE_LEN];
        out[0..8].copy_from_slice(&self.instructions.to_le_bytes());
        out[8..16].copy_from_slice(&self.cycles.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THSC_CPI_WIRE_LEN {
            return None;
        }
        Some(Self {
            instructions: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            cycles: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// Circular ring record captured by `#477 proc_trace_log(pid, trace_addr)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcTraceLogEntry {
    pub pid: u32,
    pub trace_addr: u64,
}
