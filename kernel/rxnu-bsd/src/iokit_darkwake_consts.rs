#![forbid(unsafe_code)]

//! Stage M178 (`v34.3.0`) of Phase XXXVI — Darwin 24.2 IOKit `IOPMrootDomain` `DarkWake` /
//! `PowerNap` Thermal-Budgeted Power State Machine, `SleepWakeUUID` Driver Ack Barrier &
//! `WakeReason` Attribution Ledger (`/dev/darkwake`), `sysctl kern.iokit_darkwake_summary`
//! (`[1, 259]`), and Fixed-Size Little-Endian `ioctl` Wire Codecs (`DarkWakeTransitionWire`
//! `48B`, `DriverSleepAckBarrierWire` `32B`).

/// VFS character device path for the Darwin 24.2 IOKit `IOPMrootDomain` `DarkWake` / `PowerNap`
/// state machine & driver sleep-ack barrier (`/dev/darkwake`).
pub const DEV_DARKWAKE_PATH: &str = "/dev/darkwake";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_darkwake_summary` (`[1, 259]`).
pub const KERN_IOKIT_DARKWAKE_SUMMARY_OID: i32 = 259;

/// Alias for `KERN_IOKIT_DARKWAKE_SUMMARY_OID` (`259`).
pub const CTL_KERN_IOKIT_DARKWAKE_SUMMARY: i32 = KERN_IOKIT_DARKWAKE_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitDarkWakeSubsystem` (`kern.iokit_darkwake_summary`).
pub const SYSCTL_IOKIT_DARKWAKE_SUMMARY_NAME: &str = "kern.iokit_darkwake_summary";

/// Alias for `SYSCTL_IOKIT_DARKWAKE_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_DARKWAKE_SUMMARY_NAME: &str = SYSCTL_IOKIT_DARKWAKE_SUMMARY_NAME;

/// `IOPMrootDomain` power phase `1`: full system wake with displays & user sessions active.
pub const PM_PHASE_FULL_WAKE: u32 = 1;

/// `IOPMrootDomain` power phase `2`: sleep preparation (`SleepWakeUUID` rotated, driver acks armed).
pub const PM_PHASE_SLEEP_PREP: u32 = 2;

/// `IOPMrootDomain` power phase `3`: deep system sleep (all driver sleep-prep acks satisfied/expired).
pub const PM_PHASE_SYSTEM_SLEEP: u32 = 3;

/// `IOPMrootDomain` power phase `4`: thermal-budgeted headless `DarkWake` / `PowerNap` maintenance.
pub const PM_PHASE_DARK_WAKE: u32 = 4;

/// Wake attribution `0`: no wake event / administrative transition (`WAKE_REASON_NONE`).
pub const WAKE_REASON_NONE: u32 = 0;

/// Wake attribution `1`: RTC / PMU maintenance alarm for `PowerNap` (`WAKE_REASON_RTC_ALARM`).
pub const WAKE_REASON_RTC_ALARM: u32 = 1;

/// Wake attribution `2`: NIC Wake-on-Magic-Packet / Bonjour Sleep Proxy (`WAKE_REASON_MAGIC_PACKET_WOM`).
pub const WAKE_REASON_MAGIC_PACKET_WOM: u32 = 2;

/// Wake attribution `3`: AppleHID clamshell lid-open / keyboard wake (`WAKE_REASON_HID_LID_OPEN`).
pub const WAKE_REASON_HID_LID_OPEN: u32 = 3;

/// Wake attribution `4`: CXL Type-3 `.vmem` device hotplug event (`WAKE_REASON_CXL_VMEM_HOTPLUG`).
pub const WAKE_REASON_CXL_VMEM_HOTPLUG: u32 = 4;

/// Number of `WakeReason` attribution ledger slots (`0..=4`).
pub const WAKE_REASON_SLOT_COUNT: usize = 5;

/// `OSThermalNotificationLevel` `0`: nominal thermal headroom (`DarkWake` permitted).
pub const THERMAL_LEVEL_NOMINAL: u32 = 0;

/// `OSThermalNotificationLevel` `1`: fair / moderate thermal state (`DarkWake` permitted).
pub const THERMAL_LEVEL_FAIR: u32 = 1;

/// `OSThermalNotificationLevel` `2`: serious thermal pressure (`DarkWake` aborted to `SYSTEM_SLEEP`).
pub const THERMAL_LEVEL_SERIOUS: u32 = 2;

/// `OSThermalNotificationLevel` `3`: critical thermal emergency (`DarkWake` aborted to `SYSTEM_SLEEP`).
pub const THERMAL_LEVEL_CRITICAL: u32 = 3;

/// Maximum number of concurrently registered `IOPMrootDomain` sleep-ack barrier drivers (`32`).
pub const DWAKE_MAX_DRIVERS: usize = 32;

/// Default per-driver `SLEEP_PREP` acknowledgement deadline in milliseconds (`5_000` ms).
pub const DWAKE_DEFAULT_ACK_TIMEOUT_MS: u32 = 5_000;

/// Initial deterministic `IOPMrootDomain` sleep-ack barrier cookie (`"DWAK\0\0\0\x01"`).
pub const DWAKE_INITIAL_ACK_COOKIE: u64 = 0x4457_414B_0000_0001;

/// Fixed byte length for `DarkWakeTransitionWire` (`48` bytes).
pub const DARKWAKE_TRANSITION_WIRE_LEN: usize = 48;

/// Fixed byte length for `DriverSleepAckBarrierWire` (`32` bytes).
pub const DRIVER_SLEEP_ACK_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('D', 1, DarkWakeTransitionWire)` (`48` bytes): transition or query power state.
pub const DWAKE_IOC_TRANSITION: u64 = 0xC030_4401;

/// Darwin `ioctl` `_IOWR('D', 2, DriverSleepAckBarrierWire)` (`32` bytes): register/ack/expire drivers.
pub const DWAKE_IOC_DRIVER_ACK: u64 = 0xC020_4402;

/// `DarkWakeTransitionWire::op` (`1`): privileged (`caller_euid == 0`) `IOPMrootDomain` phase transition.
pub const DWAKE_OP_TRANSITION: u32 = 1;

/// `DarkWakeTransitionWire::op` (`2`): unprivileged snapshot filling `[16..48]`.
pub const DWAKE_OP_QUERY: u32 = 2;

/// `DriverSleepAckBarrierWire::op` (`1`): register a per-PID sleep-ack barrier listener (`driver_id >= 1`).
pub const DWAKE_ACK_OP_REGISTER: u32 = 1;

/// `DriverSleepAckBarrierWire::op` (`2`): acknowledge current `SLEEP_PREP` barrier for `driver_id`.
pub const DWAKE_ACK_OP_ACK_PREP: u32 = 2;

/// `DriverSleepAckBarrierWire::op` (`3`): privileged (`caller_euid == 0`) tardy driver deadline sweep.
pub const DWAKE_ACK_OP_EXPIRE_TARDY: u32 = 3;

/// Returns `true` iff `phase` is in `PM_PHASE_FULL_WAKE..=PM_PHASE_DARK_WAKE` (`1..=4`).
#[inline]
pub const fn is_valid_pm_phase(phase: u32) -> bool {
    phase >= PM_PHASE_FULL_WAKE && phase <= PM_PHASE_DARK_WAKE
}

/// Returns `true` iff `wake_reason` is in `WAKE_REASON_NONE..=WAKE_REASON_CXL_VMEM_HOTPLUG` (`0..=4`).
#[inline]
pub const fn is_valid_wake_reason(wake_reason: u32) -> bool {
    wake_reason <= WAKE_REASON_CXL_VMEM_HOTPLUG
}

/// Returns `true` iff `thermal_level` is in `THERMAL_LEVEL_NOMINAL..=THERMAL_LEVEL_CRITICAL` (`0..=3`).
#[inline]
pub const fn is_valid_thermal_level(thermal_level: u32) -> bool {
    thermal_level <= THERMAL_LEVEL_CRITICAL
}

/// Returns `true` iff `op` is `DWAKE_OP_TRANSITION` (`1`) or `DWAKE_OP_QUERY` (`2`).
#[inline]
pub const fn is_valid_transition_op(op: u32) -> bool {
    op == DWAKE_OP_TRANSITION || op == DWAKE_OP_QUERY
}

/// Returns `true` iff `op` is in `DWAKE_ACK_OP_REGISTER..=DWAKE_ACK_OP_EXPIRE_TARDY` (`1..=3`).
#[inline]
pub const fn is_valid_driver_ack_op(op: u32) -> bool {
    op >= DWAKE_ACK_OP_REGISTER && op <= DWAKE_ACK_OP_EXPIRE_TARDY
}

/// Canonical symbolic name for an `IOPMrootDomain` power phase (`1..=4`).
#[inline]
pub const fn pm_phase_name(phase: u32) -> &'static str {
    match phase {
        PM_PHASE_FULL_WAKE => "FullWake",
        PM_PHASE_SLEEP_PREP => "SleepPrep",
        PM_PHASE_SYSTEM_SLEEP => "SystemSleep",
        PM_PHASE_DARK_WAKE => "DarkWake",
        _ => "UnknownPhase",
    }
}

/// Canonical symbolic name for a Darwin `IOPMrootDomain` `WakeReason` (`0..=4`).
#[inline]
pub const fn wake_reason_name(reason: u32) -> &'static str {
    match reason {
        WAKE_REASON_NONE => "None",
        WAKE_REASON_RTC_ALARM => "RTCAlarm",
        WAKE_REASON_MAGIC_PACKET_WOM => "MagicPacketWoM",
        WAKE_REASON_HID_LID_OPEN => "HIDLidOpen",
        WAKE_REASON_CXL_VMEM_HOTPLUG => "CXLVmemHotplug",
        _ => "UnknownReason",
    }
}

/// Canonical symbolic name for a 4-tier `OSThermalNotificationLevel` (`0..=3`).
#[inline]
pub const fn thermal_level_name(level: u32) -> &'static str {
    match level {
        THERMAL_LEVEL_NOMINAL => "Nominal",
        THERMAL_LEVEL_FAIR => "Fair",
        THERMAL_LEVEL_SERIOUS => "Serious",
        THERMAL_LEVEL_CRITICAL => "Critical",
        _ => "UnknownThermal",
    }
}

/// Synthesizes a fresh deterministic non-zero `ack_cookie` for sleep cycle `cycle_seq`.
#[inline]
pub const fn synthesize_ack_cookie(cycle_seq: u64) -> u64 {
    let cookie = DWAKE_INITIAL_ACK_COOKIE.wrapping_add(cycle_seq);
    if cookie == 0 {
        1
    } else {
        cookie
    }
}

/// Synthesizes a deterministic, guaranteed non-zero RFC-4122-framed 16-byte `SleepWakeUUID`
/// uniquely keyed by `cycle_seq` (with `wake_reason` and `thermal_level` mixed into `[8..16]`).
#[inline]
pub const fn synthesize_sleep_wake_uuid(
    cycle_seq: u64,
    wake_reason: u32,
    thermal_level: u32,
) -> [u8; 16] {
    let seq_bytes = (cycle_seq ^ 0xD424_1780_A55A_3C91).to_le_bytes();
    let mut mix = cycle_seq
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(((wake_reason as u64) << 32) | (thermal_level as u64) | 0x4457_414B);
    mix = (mix ^ (mix >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mix = (mix ^ (mix >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mix ^= mix >> 31;
    let tail = mix.to_le_bytes();

    let mut uuid = [0u8; 16];
    uuid[0] = seq_bytes[0];
    uuid[1] = seq_bytes[1];
    uuid[2] = seq_bytes[2];
    uuid[3] = seq_bytes[3];
    uuid[4] = seq_bytes[4];
    uuid[5] = seq_bytes[5];
    uuid[6] = (seq_bytes[6] & 0x0F) | 0x40;
    uuid[7] = seq_bytes[7];
    uuid[8] = (tail[0] & 0x3F) | 0x80;
    uuid[9] = tail[1];
    uuid[10] = tail[2];
    uuid[11] = tail[3];
    uuid[12] = tail[4];
    uuid[13] = tail[5];
    uuid[14] = tail[6];
    uuid[15] = tail[7];
    uuid
}

/// 48-byte wire payload for `DWAKE_IOC_TRANSITION` (`0xC030_4401`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`DWAKE_OP_TRANSITION = 1`, `DWAKE_OP_QUERY = 2`)
/// - `[4..8]`   `target_phase: u32`
/// - `[8..12]`  `wake_reason: u32`
/// - `[12..16]` `thermal_level: u32`
/// - `[16..32]` `out_sleep_wake_uuid: [u8; 16]`
/// - `[32..36]` `out_effective_phase: u32`
/// - `[36..40]` `out_darkwake_entries: u32`
/// - `[40..44]` `out_thermal_aborts: u32`
/// - `[44..48]` `out_pending_acks: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarkWakeTransitionWire {
    pub op: u32,
    pub target_phase: u32,
    pub wake_reason: u32,
    pub thermal_level: u32,
    pub out_sleep_wake_uuid: [u8; 16],
    pub out_effective_phase: u32,
    pub out_darkwake_entries: u32,
    pub out_thermal_aborts: u32,
    pub out_pending_acks: u32,
}

impl DarkWakeTransitionWire {
    pub const SIZE: usize = DARKWAKE_TRANSITION_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_phase: 0,
            wake_reason: 0,
            thermal_level: 0,
            out_sleep_wake_uuid: [0u8; 16],
            out_effective_phase: 0,
            out_darkwake_entries: 0,
            out_thermal_aborts: 0,
            out_pending_acks: 0,
        }
    }

    #[inline]
    pub const fn new_transition(target_phase: u32, wake_reason: u32, thermal_level: u32) -> Self {
        Self {
            op: DWAKE_OP_TRANSITION,
            target_phase,
            wake_reason,
            thermal_level,
            out_sleep_wake_uuid: [0u8; 16],
            out_effective_phase: 0,
            out_darkwake_entries: 0,
            out_thermal_aborts: 0,
            out_pending_acks: 0,
        }
    }

    #[inline]
    pub const fn new_query() -> Self {
        Self {
            op: DWAKE_OP_QUERY,
            target_phase: 0,
            wake_reason: 0,
            thermal_level: 0,
            out_sleep_wake_uuid: [0u8; 16],
            out_effective_phase: 0,
            out_darkwake_entries: 0,
            out_thermal_aborts: 0,
            out_pending_acks: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DARKWAKE_TRANSITION_WIRE_LEN] {
        let mut out = [0u8; DARKWAKE_TRANSITION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_phase.to_le_bytes());
        out[8..12].copy_from_slice(&self.wake_reason.to_le_bytes());
        out[12..16].copy_from_slice(&self.thermal_level.to_le_bytes());
        out[16..32].copy_from_slice(&self.out_sleep_wake_uuid);
        out[32..36].copy_from_slice(&self.out_effective_phase.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_darkwake_entries.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_thermal_aborts.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_pending_acks.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DARKWAKE_TRANSITION_WIRE_LEN {
            return None;
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[16..32]);
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_phase: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            wake_reason: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            thermal_level: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_sleep_wake_uuid: uuid,
            out_effective_phase: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_darkwake_entries: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_thermal_aborts: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_pending_acks: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 32-byte wire payload for `DWAKE_IOC_DRIVER_ACK` (`0xC020_4402`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`REGISTER = 1`, `ACK_PREP = 2`, `EXPIRE_TARDY = 3`)
/// - `[4..8]`   `driver_id: u32`
/// - `[8..16]`  `ack_cookie: u64`
/// - `[16..20]` `elapsed_ms: u32`
/// - `[20..24]` `timeout_ms: u32`
/// - `[24..28]` `out_remaining_acks: u32`
/// - `[28..32]` `out_tardy_timeouts: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverSleepAckBarrierWire {
    pub op: u32,
    pub driver_id: u32,
    pub ack_cookie: u64,
    pub elapsed_ms: u32,
    pub timeout_ms: u32,
    pub out_remaining_acks: u32,
    pub out_tardy_timeouts: u32,
}

impl DriverSleepAckBarrierWire {
    pub const SIZE: usize = DRIVER_SLEEP_ACK_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms: 0,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_register(timeout_ms: u32) -> Self {
        Self {
            op: DWAKE_ACK_OP_REGISTER,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms: 0,
            timeout_ms,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_ack_prep(driver_id: u32, ack_cookie: u64) -> Self {
        Self {
            op: DWAKE_ACK_OP_ACK_PREP,
            driver_id,
            ack_cookie,
            elapsed_ms: 0,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub const fn new_expire_tardy(elapsed_ms: u32) -> Self {
        Self {
            op: DWAKE_ACK_OP_EXPIRE_TARDY,
            driver_id: 0,
            ack_cookie: 0,
            elapsed_ms,
            timeout_ms: 0,
            out_remaining_acks: 0,
            out_tardy_timeouts: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DRIVER_SLEEP_ACK_WIRE_LEN] {
        let mut out = [0u8; DRIVER_SLEEP_ACK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.driver_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.ack_cookie.to_le_bytes());
        out[16..20].copy_from_slice(&self.elapsed_ms.to_le_bytes());
        out[20..24].copy_from_slice(&self.timeout_ms.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_remaining_acks.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_tardy_timeouts.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DRIVER_SLEEP_ACK_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            driver_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ack_cookie: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            elapsed_ms: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            timeout_ms: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_remaining_acks: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_tardy_timeouts: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
