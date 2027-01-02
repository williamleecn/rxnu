#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `osfmk/kern/{exc_resource,energy_perf,restartable,work_interval}.h`
//! constants, bitfield codecs, and wire validators.

// ---------------------------------------------------------------------------
// osfmk/kern/exc_resource.h
// ---------------------------------------------------------------------------

/// `RESOURCE_TYPE_*` values from `osfmk/kern/exc_resource.h`.
pub const RESOURCE_TYPE_CPU: u64 = 1;
pub const RESOURCE_TYPE_WAKEUPS: u64 = 2;
pub const RESOURCE_TYPE_MEMORY: u64 = 3;
pub const RESOURCE_TYPE_IO: u64 = 4;
pub const RESOURCE_TYPE_THREADS: u64 = 5;
pub const RESOURCE_TYPE_PORTS: u64 = 6;

/// `RESOURCE_TYPE_CPU` flavors.
pub const FLAVOR_CPU_MONITOR: u64 = 1;
pub const FLAVOR_CPU_MONITOR_FATAL: u64 = 2;

/// `RESOURCE_TYPE_WAKEUPS` flavors.
pub const FLAVOR_WAKEUPS_MONITOR: u64 = 1;

/// `RESOURCE_TYPE_MEMORY` flavors.
pub const FLAVOR_HIGH_WATERMARK: u64 = 1;
pub const FLAVOR_DIAG_MEMLIMIT: u64 = 2;
pub const FLAVOR_CONCLAVE_LIMIT: u64 = 3;

/// `RESOURCE_TYPE_IO` flavors.
pub const FLAVOR_IO_PHYSICAL_WRITES: u64 = 1;
pub const FLAVOR_IO_LOGICAL_WRITES: u64 = 2;

/// `RESOURCE_TYPE_THREADS` flavors.
pub const FLAVOR_THREADS_HIGH_WATERMARK: u64 = 1;

/// `RESOURCE_TYPE_PORTS` flavors.
pub const FLAVOR_PORT_SPACE_FULL: u64 = 1;

/// `RESOURCE_TYPE_MEMORY` / `FLAVOR_HIGH_WATERMARK` masks.
pub const EXC_RESOURCE_HWM_LIMIT_MASK: u64 = 0xFFFF;
pub const EXC_RESOURCE_HWM_ACTIVE_BIT: u64 = 1 << 16;

/// `EXC_RESOURCE_ENCODE_TYPE` / `EXC_RESOURCE_ENCODE_FLAVOR`.
#[inline]
pub const fn exc_resource_encode_type(code: u64, resource_type: u64) -> u64 {
    code | ((resource_type & 0x7) << 61)
}

#[inline]
pub const fn exc_resource_encode_flavor(code: u64, flavor: u64) -> u64 {
    code | ((flavor & 0x7) << 58)
}

/// `EXC_RESOURCE_DECODE_RESOURCE_TYPE` / `EXC_RESOURCE_DECODE_FLAVOR`.
#[inline]
pub const fn exc_resource_decode_resource_type(code: u64) -> u64 {
    (code >> 61) & 0x7
}

#[inline]
pub const fn exc_resource_decode_flavor(code: u64) -> u64 {
    (code >> 58) & 0x7
}

/// `RESOURCE_TYPE_CPU::FLAVOR_CPU_MONITOR[_FATAL]` encode/decode helpers.
#[inline]
pub const fn exc_resource_cpumonitor_encode_interval(code: u64, interval_sec: u64) -> u64 {
    code | ((interval_sec & 0x01FF_FFFF) << 7)
}

#[inline]
pub const fn exc_resource_cpumonitor_encode_percentage(code: u64, percentage: u64) -> u64 {
    code | (percentage & 0x7F)
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_interval(code: u64) -> u64 {
    (code >> 7) & 0x01FF_FFFF
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_percentage(code: u64) -> u64 {
    code & 0x7F
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_percentage_observed(subcode: u64) -> u64 {
    subcode & 0x7F
}

#[inline]
pub const fn encode_exc_resource_cpu(
    fatal: bool,
    interval_sec: u64,
    limit_pct: u64,
    observed_pct: u64,
) -> (u64, u64) {
    let flavor = if fatal {
        FLAVOR_CPU_MONITOR_FATAL
    } else {
        FLAVOR_CPU_MONITOR
    };
    let mut code = 0u64;
    code = exc_resource_encode_type(code, RESOURCE_TYPE_CPU);
    code = exc_resource_encode_flavor(code, flavor);
    code = exc_resource_cpumonitor_encode_interval(code, interval_sec);
    code = exc_resource_cpumonitor_encode_percentage(code, limit_pct);
    (code, observed_pct & 0x7F)
}

/// `RESOURCE_TYPE_WAKEUPS::FLAVOR_WAKEUPS_MONITOR` encode/decode helpers.
///
/// Note: in `xnu-12377.121.6/osfmk/kern/exc_resource.h`, the diagram and encoder macros pack
/// `wakeups_permitted` in `[19:0]` (`0xFFFFF`) and `observation_interval` in `[31:20]` (`0xFFF`),
/// whereas Apple's decoder macros at lines 130-133 swap those two masks (`0xFFF` / `0xFFFFF`).
#[inline]
pub const fn exc_resource_cpumonitor_encode_wakeups_permitted(code: u64, num: u64) -> u64 {
    code | (num & 0x000F_FFFF)
}

#[inline]
pub const fn exc_resource_cpumonitor_encode_observation_interval(code: u64, num: u64) -> u64 {
    code | ((num & 0x0FFF) << 20)
}

#[inline]
pub const fn exc_resource_cpumonitor_encode_wakeups_observed(subcode: u64, num: u64) -> u64 {
    subcode | (num & 0x000F_FFFF)
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_wakeups_permitted(code: u64) -> u64 {
    code & 0x000F_FFFF
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_observation_interval(code: u64) -> u64 {
    (code >> 20) & 0x0FFF
}

#[inline]
pub const fn exc_resource_cpumonitor_decode_wakeups_observed(subcode: u64) -> u64 {
    subcode & 0x000F_FFFF
}

/// Verbatim header macro quirk: `((code) & 0xFFFULL)` from `exc_resource.h:130`.
#[inline]
pub const fn exc_resource_decode_wakeups_permitted_xnu_macro(code: u64) -> u64 {
    code & 0x0FFF
}

/// Verbatim header macro quirk: `(((code) >> 20) & 0xFFFFFULL)` from `exc_resource.h:132`.
#[inline]
pub const fn exc_resource_decode_observation_interval_xnu_macro(code: u64) -> u64 {
    (code >> 20) & 0x000F_FFFF
}

#[inline]
pub const fn encode_exc_resource_wakeups(
    observation_interval_sec: u64,
    wakeups_permitted: u64,
    wakeups_observed: u64,
) -> (u64, u64) {
    let mut code = 0u64;
    code = exc_resource_encode_type(code, RESOURCE_TYPE_WAKEUPS);
    code = exc_resource_encode_flavor(code, FLAVOR_WAKEUPS_MONITOR);
    code = exc_resource_cpumonitor_encode_observation_interval(code, observation_interval_sec);
    code = exc_resource_cpumonitor_encode_wakeups_permitted(code, wakeups_permitted);
    (code, exc_resource_cpumonitor_encode_wakeups_observed(0, wakeups_observed))
}

/// `RESOURCE_TYPE_MEMORY::FLAVOR_HIGH_WATERMARK` encode/decode helpers.
#[inline]
pub const fn exc_resource_hwm_encode_limit(code: u64, limit_mb: u64) -> u64 {
    code | (limit_mb & EXC_RESOURCE_HWM_LIMIT_MASK)
}

#[inline]
pub const fn exc_resource_hwm_decode_limit(code: u64) -> u64 {
    code & EXC_RESOURCE_HWM_LIMIT_MASK
}

#[inline]
pub const fn exc_resource_hwm_is_active(code: u64) -> bool {
    (code & EXC_RESOURCE_HWM_ACTIVE_BIT) != 0
}

#[inline]
pub const fn encode_exc_resource_memory_hwm(limit_mb: u64, active: bool) -> (u64, u64) {
    let mut code = 0u64;
    code = exc_resource_encode_type(code, RESOURCE_TYPE_MEMORY);
    code = exc_resource_encode_flavor(code, FLAVOR_HIGH_WATERMARK);
    code = exc_resource_hwm_encode_limit(code, limit_mb);
    if active {
        code |= EXC_RESOURCE_HWM_ACTIVE_BIT;
    }
    (code, 0)
}

/// `RESOURCE_TYPE_IO::FLAVOR_IO_{PHYSICAL,LOGICAL}_WRITES` encode/decode helpers.
#[inline]
pub const fn exc_resource_io_encode_interval(code: u64, interval_sec: u64) -> u64 {
    code | ((interval_sec & 0x0001_FFFF) << 15)
}

#[inline]
pub const fn exc_resource_io_encode_limit(code: u64, limit_mb: u64) -> u64 {
    code | (limit_mb & 0x7FFF)
}

#[inline]
pub const fn exc_resource_io_encode_observed(subcode: u64, observed_mb: u64) -> u64 {
    subcode | (observed_mb & 0x7FFF)
}

#[inline]
pub const fn exc_resource_io_decode_interval(code: u64) -> u64 {
    (code >> 15) & 0x0001_FFFF
}

#[inline]
pub const fn exc_resource_io_decode_limit(code: u64) -> u64 {
    code & 0x7FFF
}

#[inline]
pub const fn exc_resource_io_decode_observed(subcode: u64) -> u64 {
    subcode & 0x7FFF
}

/// `RESOURCE_TYPE_THREADS` encode/decode helpers.
#[inline]
pub const fn exc_resource_threads_encode_threads(code: u64, threads: u64) -> u64 {
    code | (threads & 0x7FFF)
}

#[inline]
pub const fn exc_resource_threads_decode_threads(code: u64) -> u64 {
    code & 0x7FFF
}

/// `RESOURCE_TYPE_PORTS::FLAVOR_PORT_SPACE_FULL` encode/decode helpers.
#[inline]
pub const fn exc_resource_ports_encode_ports(code: u64, ports: u64) -> u64 {
    code | (ports & 0x00FF_FFFF)
}

#[inline]
pub const fn exc_resource_ports_decode_ports(code: u64) -> u64 {
    code & 0x00FF_FFFF
}

#[inline]
pub const fn encode_exc_resource_ports(ports_allocated: u64) -> (u64, u64) {
    let mut code = 0u64;
    code = exc_resource_encode_type(code, RESOURCE_TYPE_PORTS);
    code = exc_resource_encode_flavor(code, FLAVOR_PORT_SPACE_FULL);
    code = exc_resource_ports_encode_ports(code, ports_allocated);
    (code, 0)
}

// ---------------------------------------------------------------------------
// osfmk/kern/energy_perf.h
// ---------------------------------------------------------------------------

pub const GPU_SCOPE_CURRENT_THREAD: u32 = 0x1;
pub const GPU_SCOPE_MISC: u32 = 0x2;

pub const SUPPORT_ENERGY_ID_REPORT_ENERGY: u32 = 1;
pub const ENERGY_ID_NONE: u64 = 0x0;
pub const ENERGY_ID_SOURCE_GPU: u32 = 1;

pub const IO_MEDIUM_ROTATING: u64 = 0x0;
pub const IO_MEDIUM_SOLID_STATE: u64 = 0x1;
pub const IO_PRIORITY_LOW: u64 = 0x1 << 8;
pub const IO_PRIORITY_PREDICTIVE: u64 = 0x1 << 16;

pub const GPU_NCMDS_VALID: u64 = 0x1;
pub const GPU_NOUTSTANDING_VALID: u64 = 0x2;
pub const GPU_BUSY_VALID: u64 = 0x4;
pub const GPU_CYCLE_COUNT_VALID: u64 = 0x8;
pub const GPU_MISC_VALID: u64 = 0x10;

// ---------------------------------------------------------------------------
// osfmk/kern/restartable.h
// ---------------------------------------------------------------------------

/// `TASK_RESTARTABLE_OFFSET_MAX` from `osfmk/kern/restartable.h`.
pub const TASK_RESTARTABLE_OFFSET_MAX: u16 = 4096;

/// Size of LP64 `task_restartable_range_t` (`u64 + u16 + u16 + u32`).
pub const TASK_RESTARTABLE_RANGE_WIRE_SIZE: usize = 16;

/// Wire representation of LP64 `task_restartable_range_t` (`osfmk/kern/restartable.h:57-62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskRestartableRangeWire {
    pub location: u64,
    pub length: u16,
    pub recovery_offs: u16,
    pub flags: u32,
}

impl TaskRestartableRangeWire {
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; TASK_RESTARTABLE_RANGE_WIRE_SIZE] {
        let loc = self.location.to_le_bytes();
        let len = self.length.to_le_bytes();
        let rec = self.recovery_offs.to_le_bytes();
        let flg = self.flags.to_le_bytes();
        [
            loc[0], loc[1], loc[2], loc[3], loc[4], loc[5], loc[6], loc[7],
            len[0], len[1], rec[0], rec[1], flg[0], flg[1], flg[2], flg[3],
        ]
    }

    #[inline]
    pub const fn from_le_bytes(bytes: [u8; TASK_RESTARTABLE_RANGE_WIRE_SIZE]) -> Self {
        let location = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let length = u16::from_le_bytes([bytes[8], bytes[9]]);
        let recovery_offs = u16::from_le_bytes([bytes[10], bytes[11]]);
        let flags = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            location,
            length,
            recovery_offs,
            flags,
        }
    }
}

/// Validates a `TaskRestartableRangeWire` per `osfmk/kern/restartable.h`.
#[inline]
pub const fn validate_restartable_range(range: &TaskRestartableRangeWire) -> bool {
    if range.flags != 0 || range.location == 0 || range.length == 0 {
        return false;
    }
    if range.length > TASK_RESTARTABLE_OFFSET_MAX
        || range.recovery_offs > TASK_RESTARTABLE_OFFSET_MAX
    {
        return false;
    }
    if range.recovery_offs < range.length {
        return false;
    }
    let max_off = if range.recovery_offs > range.length {
        range.recovery_offs as u64
    } else {
        range.length as u64
    };
    range.location.checked_add(max_off).is_some()
}

// ---------------------------------------------------------------------------
// osfmk/kern/work_interval.h
// ---------------------------------------------------------------------------

/// `wi_class_t` (`uint8_t`) values from `osfmk/kern/work_interval.h`.
pub const WI_CLASS_NONE: u8 = 0;
pub const WI_CLASS_DISCRETIONARY: u8 = 1;
pub const WI_CLASS_BEST_EFFORT: u8 = 2;
pub const WI_CLASS_APPLICATION: u8 = 3;
pub const WI_CLASS_SYSTEM: u8 = 4;
pub const WI_CLASS_SYSTEM_CRITICAL: u8 = 5;
pub const WI_CLASS_REALTIME: u8 = 6;
pub const WI_CLASS_REALTIME_CRITICAL: u8 = 7;
pub const WI_CLASS_APP_SUPPORT: u8 = 8;
pub const WI_CLASS_COUNT: u8 = 9;
