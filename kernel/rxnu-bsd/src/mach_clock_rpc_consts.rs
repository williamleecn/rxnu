#![forbid(unsafe_code)]

//! Stage M141 (`v27.1.0`, Phase XXIX) — Darwin Mach `clock` Service (`MIG 203`
//! `host_get_clock_service`, `MIG 1000..1003` `clock_get_time` / `clock_get_attributes` /
//! `clock_alarm`, `MIG 1200..1202` `clock_set_time` / `clock_set_attributes`,
//! `MIG 3125107` `clock_alarm_reply`) & Extended Port Guard/Status RPCs +
//! `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`) ABI Constants & Wire Types.

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`).
pub const KERN_MACH_CLOCK_RPC_SUMMARY_OID: i32 = 222;

/// Alias for `sysctl [1, 222]` (`CTL_KERN` leaf OID `222`).
pub const CTL_KERN_MACH_CLOCK_RPC_SUMMARY: i32 = KERN_MACH_CLOCK_RPC_SUMMARY_OID;

/// `osfmk/mach/clock_types.h`: `SYSTEM_CLOCK` (`0`) monotonic uptime clock service.
pub const SYSTEM_CLOCK: i32 = 0;

/// `osfmk/mach/clock_types.h`: `CALENDAR_CLOCK` (`1`) UTC wall-clock calendar service.
pub const CALENDAR_CLOCK: i32 = 1;

/// `osfmk/mach/clock_types.h`: `REALTIME_CLOCK` (`2`) realtime deadline clock service.
pub const REALTIME_CLOCK: i32 = 2;

/// `osfmk/mach/clock_types.h`: `TIME_ABSOLUTE` (`0`) absolute alarm deadline specification.
pub const TIME_ABSOLUTE: i32 = 0;

/// `osfmk/mach/clock_types.h`: `TIME_RELATIVE` (`1`) relative alarm offset from current clock time.
pub const TIME_RELATIVE: i32 = 1;

/// `osfmk/mach/clock_types.h`: `CLOCK_GET_TIME_RES` (`1`) clock attribute flavor.
pub const CLOCK_GET_TIME_RES: i32 = 1;

/// `osfmk/mach/clock_types.h`: `CLOCK_ALARM_CURRES` (`3`) current alarm resolution flavor.
pub const CLOCK_ALARM_CURRES: i32 = 3;

/// `osfmk/mach/clock_types.h`: `CLOCK_ALARM_MINRES` (`4`) minimum alarm resolution flavor.
pub const CLOCK_ALARM_MINRES: i32 = 4;

/// `osfmk/mach/clock_types.h`: `CLOCK_ALARM_MAXRES` (`5`) maximum alarm resolution flavor.
pub const CLOCK_ALARM_MAXRES: i32 = 5;

/// Default RXNU Mach clock resolution (`1_000` ns = `1` microsecond).
pub const DEFAULT_CLOCK_RESOLUTION_NS: i32 = 1_000;

/// Nanoseconds per second (`1_000_000_000`).
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Deterministic kobject port base (`0xC100`) for `SYSTEM_CLOCK..=REALTIME_CLOCK`.
pub const MACH_CLOCK_PORT_BASE: u32 = 0xC100;

/// Initial monotonic 64-bit Mach clock alarm identifier (`1`).
pub const MACH_CLOCK_INITIAL_ALARM_ID: u64 = 1;

/// Legacy Stage M141 alias (`203`) retained for `m141_mach_clock_rpc_tests`.
/// Canonical XNU `mach_host.defs` routine ID is `MIG_HOST_GET_CLOCK_SERVICE_XNU` (`206`).
pub const MIG_HOST_GET_CLOCK_SERVICE: u32 = 203;

/// Canonical XNU `osfmk/mach/mach_host.defs` routine `206` (`host_get_clock_service`).
pub const MIG_HOST_GET_CLOCK_SERVICE_XNU: u32 = 206;

/// Canonical XNU `osfmk/mach/host_priv.defs` routine `408` (`host_get_clock_control`).
pub const MIG_HOST_GET_CLOCK_CONTROL_XNU: u32 = 408;

/// Mach `clock` subsystem (`osfmk/mach/clock.defs`) MIG base ID (`1000`).
pub const MIG_CLOCK_SUBSYSTEM_BASE: u32 = 1000;

/// Mach `clock` MIG routine `1000` (`clock_get_time`).
pub const MIG_CLOCK_GET_TIME: u32 = 1000;

/// Mach `clock` MIG routine `1001` (`clock_get_attributes`).
pub const MIG_CLOCK_GET_ATTRIBUTES: u32 = 1001;

/// Mach `clock` MIG routine `1002` (`clock_alarm`).
pub const MIG_CLOCK_ALARM: u32 = 1002;

/// Mach `clock` MIG routine `1003` (`clock_map_time` / upper `clock.defs` slot).
pub const MIG_CLOCK_MAP_TIME: u32 = 1003;

/// Mach `clock_priv` subsystem (`osfmk/mach/clock_priv.defs`) MIG base ID (`1200`).
pub const MIG_CLOCK_PRIV_SUBSYSTEM_BASE: u32 = 1200;

/// Mach `clock_priv` MIG routine `1200` (`clock_set_time`).
pub const MIG_CLOCK_SET_TIME: u32 = 1200;

/// Mach `clock_priv` MIG routine `1201` (`clock_set_attributes`).
pub const MIG_CLOCK_SET_ATTRIBUTES: u32 = 1201;

/// Mach `clock_priv` MIG routine `1202` (reserved upper `clock_priv.defs` slot).
pub const MIG_CLOCK_PRIV_RESERVED: u32 = 1202;

/// Mach `clock_reply` MIG routine `3125107` (`clock_alarm_reply` asynchronous alarm message ID).
pub const MIG_CLOCK_ALARM_REPLY: u32 = 3_125_107;

/// Exact byte size (`24` bytes) of `MachClockCtlWire` submitted via `sysctl [1, 222]`.
pub const MACH_CLOCK_CTL_WIRE_LEN: usize = 24;

/// `MachClockCtlWire::op` (`1`): look up Mach clock service port (`MIG 203`).
pub const MCLK_OP_GET_CLOCK_SERVICE: u32 = 1;

/// `MachClockCtlWire::op` (`2`): sample Mach clock time and attributes (`MIG 1000` / `MIG 1001`).
pub const MCLK_OP_SAMPLE_TIME_AND_ATTR: u32 = 2;

/// `MachClockCtlWire::op` (`3`): schedule asynchronous `clock_alarm` (`MIG 1002`).
pub const MCLK_OP_SCHEDULE_ALARM: u32 = 3;

/// `MachClockCtlWire::op` (`4`): poll and deliver due `clock_alarm_reply` (`MIG 3125107`) alarms.
pub const MCLK_OP_FIRE_DUE_ALARMS: u32 = 4;

/// Darwin `mach_timespec_t` (`osfmk/mach/clock_types.h`) seconds + nanoseconds tuple.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MachTimespecTuple {
    pub tv_sec: u32,
    pub tv_nsec: i32,
}

impl MachTimespecTuple {
    /// Constructs a `MachTimespecTuple` from `(tv_sec, tv_nsec)`.
    #[inline]
    pub const fn new(tv_sec: u32, tv_nsec: i32) -> Self {
        Self { tv_sec, tv_nsec }
    }

    /// Converts a monotonic nanosecond timestamp into `MachTimespecTuple`.
    #[inline]
    pub const fn from_nanos(total_ns: u64) -> Self {
        Self {
            tv_sec: (total_ns / NSEC_PER_SEC) as u32,
            tv_nsec: (total_ns % NSEC_PER_SEC) as i32,
        }
    }

    /// Converts a validated `MachTimespecTuple` (`0 <= tv_nsec < 1_000_000_000`) into nanoseconds.
    #[inline]
    pub const fn to_nanos(self) -> Option<u64> {
        if self.tv_nsec < 0 || (self.tv_nsec as u64) >= NSEC_PER_SEC {
            return None;
        }
        Some(
            (self.tv_sec as u64)
                .saturating_mul(NSEC_PER_SEC)
                .saturating_add(self.tv_nsec as u64),
        )
    }
}

/// 24-byte Ring-3 -> Ring-0 control wire submitted via `sysctl kern.mach_clock_rpc_summary`
/// (`[1, 222]`) `newp`/`newlen` by `/usr/bin/machclockctl`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MachClockCtlWire {
    pub op: u32,
    pub clock_id: i32,
    pub alarm_type: i32,
    pub reply_port: u32,
    pub time_ns: u64,
}

impl MachClockCtlWire {
    /// Wire byte length (`24` bytes).
    pub const WIRE_LEN: usize = MACH_CLOCK_CTL_WIRE_LEN;

    /// Constructs a 24-byte `MachClockCtlWire` command packet.
    #[inline]
    pub const fn new(
        op: u32,
        clock_id: i32,
        alarm_type: i32,
        reply_port: u32,
        time_ns: u64,
    ) -> Self {
        Self {
            op,
            clock_id,
            alarm_type,
            reply_port,
            time_ns,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `[u8; 24]` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MACH_CLOCK_CTL_WIRE_LEN] {
        let mut out = [0u8; MACH_CLOCK_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.clock_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.alarm_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.reply_port.to_le_bytes());
        out[16..24].copy_from_slice(&self.time_ns.to_le_bytes());
        out
    }

    /// Decodes a `>= 24`-byte little-endian slice into `MachClockCtlWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MACH_CLOCK_CTL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            clock_id: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            alarm_type: i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            reply_port: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            time_ns: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        })
    }
}
