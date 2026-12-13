#![forbid(unsafe_code)]

//! Stage M143 (`v27.3.0`, Phase XXIX) — Darwin IOKit `IOPMrootDomain` Power Assertions,
//! 4-Tier `OSThermalNotificationLevel` Thermal Pressure Engine, and `AppleSMC` (`/dev/smc0`)
//! FourCC Hardware Sensor & Fan Control Bus Constants and Fixed-Size Little-Endian `ioctl`
//! Wire Codecs.

/// VFS character device path for the `AppleSMC` & `IOPMrootDomain` control bus (`/dev/smc0`).
pub const DEV_SMC0_PATH: &str = "/dev/smc0";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iopm_smc_summary` (`[1, 224]`).
pub const KERN_IOPM_SMC_SUMMARY_OID: i32 = 224;

/// Alias for `KERN_IOPM_SMC_SUMMARY_OID` (`224`).
pub const CTL_KERN_IOPM_SMC_SUMMARY: i32 = KERN_IOPM_SMC_SUMMARY_OID;

/// `IOPMrootDomain` assertion bit: `kIOPMAssertionTypePreventUserIdleSystemSleep` (`1 << 0`).
pub const IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP: u32 = 1 << 0;

/// `IOPMrootDomain` assertion bit: `kIOPMAssertionTypePreventUserIdleDisplaySleep` (`1 << 1`).
pub const IOPM_ASSERT_PREVENT_IDLE_DISPLAY_SLEEP: u32 = 1 << 1;

/// `IOPMrootDomain` assertion bit: `kIOPMAssertionTypePreventDiskIdle` (`1 << 2`).
pub const IOPM_ASSERT_PREVENT_DISK_IDLE: u32 = 1 << 2;

/// Combined valid `IOPM_ASSERT_*` bitmask (`0x7`).
pub const IOPM_ASSERT_VALID_MASK: u32 = IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP
    | IOPM_ASSERT_PREVENT_IDLE_DISPLAY_SLEEP
    | IOPM_ASSERT_PREVENT_DISK_IDLE;

/// `IopmAssertionWire::op` command selector: create a new `IOPMrootDomain` power assertion (`1`).
pub const IOPM_ASSERT_OP_CREATE: u32 = 1;

/// `IopmAssertionWire::op` command selector: release an existing `IOPMrootDomain` assertion (`2`).
pub const IOPM_ASSERT_OP_RELEASE: u32 = 2;

/// Darwin 4-tier thermal pressure level 0: Nominal (`OSThermalNotificationLevelNominal`).
pub const THERMAL_LEVEL_NOMINAL: u32 = 0;

/// Darwin 4-tier thermal pressure level 1: Fair / Moderate (`OSThermalNotificationLevelFair`).
pub const THERMAL_LEVEL_FAIR: u32 = 1;

/// Darwin 4-tier thermal pressure level 2: Serious / Heavy (`OSThermalNotificationLevelSerious`).
pub const THERMAL_LEVEL_SERIOUS: u32 = 2;

/// Darwin 4-tier thermal pressure level 3: Critical / Trapping (`OSThermalNotificationLevelCritical`).
pub const THERMAL_LEVEL_CRITICAL: u32 = 3;

/// Upper-snake Darwin `OSThermalNotificationLevel*` aliases.
pub const OS_THERMAL_NOTIFICATION_LEVEL_NOMINAL: u32 = THERMAL_LEVEL_NOMINAL;
pub const OS_THERMAL_NOTIFICATION_LEVEL_FAIR: u32 = THERMAL_LEVEL_FAIR;
pub const OS_THERMAL_NOTIFICATION_LEVEL_SERIOUS: u32 = THERMAL_LEVEL_SERIOUS;
pub const OS_THERMAL_NOTIFICATION_LEVEL_CRITICAL: u32 = THERMAL_LEVEL_CRITICAL;

/// Exact Darwin IOKit C++ `OSThermalNotificationLevel*` symbol aliases.
#[allow(non_upper_case_globals)]
pub const OSThermalNotificationLevelNominal: u32 = THERMAL_LEVEL_NOMINAL;
#[allow(non_upper_case_globals)]
pub const OSThermalNotificationLevelFair: u32 = THERMAL_LEVEL_FAIR;
#[allow(non_upper_case_globals)]
pub const OSThermalNotificationLevelSerious: u32 = THERMAL_LEVEL_SERIOUS;
#[allow(non_upper_case_globals)]
pub const OSThermalNotificationLevelCritical: u32 = THERMAL_LEVEL_CRITICAL;

/// `IopmThermalWire::set_or_get` selector: read current thermal pressure level (`0`).
pub const IOPM_THERMAL_OP_GET: u32 = 0;

/// `IopmThermalWire::set_or_get` selector: update current thermal pressure level (`1`, root only).
pub const IOPM_THERMAL_OP_SET: u32 = 1;

/// Authentic `AppleSMC` FourCC key `"TC0P"` (`0x5443_3050`): CPU 0 proximity temperature (`sp78`).
pub const SMC_KEY_TC0P: u32 = 0x5443_3050;

/// Authentic `AppleSMC` FourCC key `"F0Ac"` (`0x4630_4163`): Fan 0 actual speed RPM (`fpe2`).
pub const SMC_KEY_F0AC: u32 = 0x4630_4163;

/// Authentic `AppleSMC` FourCC key `"BATP"` (`0x4241_5450`): AC / battery power presence (`flag`).
pub const SMC_KEY_BATP: u32 = 0x4241_5450;

/// Authentic `AppleSMC` FourCC key `"#KEY"` (`0x234B_4559`): big-endian `ui32` registered key count.
pub const SMC_KEY_NUM_KEYS: u32 = 0x234B_4559;

/// Authentic `AppleSMC` FourCC key `"OSK0"` (`0x4F53_4B30`): clean-room platform key token half 0.
pub const SMC_KEY_OSK0: u32 = 0x4F53_4B30;

/// Authentic `AppleSMC` FourCC key `"OSK1"` (`0x4F53_4B31`): clean-room platform key token half 1.
pub const SMC_KEY_OSK1: u32 = 0x4F53_4B31;

/// `AppleSMC` FourCC data type `"sp78"` (`0x7370_3738`): signed 8.8 fixed-point temperature (`2B` BE).
pub const SMC_TYPE_SP78: u32 = 0x7370_3738;

/// `AppleSMC` FourCC data type `"fpe2"` (`0x6670_6532`): unsigned 14.2 fixed-point fan RPM (`2B` BE).
pub const SMC_TYPE_FPE2: u32 = 0x6670_6532;

/// `AppleSMC` FourCC data type `"flag"` (`0x666C_6167`): 1-byte boolean status flag (`1B`).
pub const SMC_TYPE_FLAG: u32 = 0x666C_6167;

/// `AppleSMC` FourCC data type `"ui32"` (`0x7569_3332`): unsigned 32-bit big-endian integer (`4B`).
pub const SMC_TYPE_UI32: u32 = 0x7569_3332;

/// `AppleSMC` FourCC data type `"ch8*"` (`0x6368_382A`): UTF-8 / ASCII byte array.
pub const SMC_TYPE_CH8: u32 = 0x6368_382A;

/// Default `TC0P` CPU proximity temperature in `sp78` fixed-point (`42.5C == 0x2A80`).
pub const SMC_TC0P_DEFAULT_SP78: u16 = 0x2A80;

/// Default `F0Ac` Fan 0 speed (`2150` RPM) and hardware RPM safety bounds (`800..=6500` RPM).
pub const SMC_F0AC_DEFAULT_RPM: u16 = 2150;
pub const SMC_FAN_MIN_RPM: u16 = 800;
pub const SMC_FAN_MAX_RPM: u16 = 6500;

/// Default `BATP` AC/battery power presence byte (`1`).
pub const SMC_BATP_DEFAULT_AC: u8 = 1;

/// Built-in `AppleSMC` key count (`TC0P`, `F0Ac`, `BATP`, `#KEY`, `OSK0`, `OSK1` = `6`).
pub const SMC_BUILTIN_KEY_COUNT: u32 = 6;

/// Clean-room 24-byte `OSK0` / `OSK1` token payloads fitting `SmcKeyReadWire::data`.
pub const SMC_OSK0_DEFAULT_BYTES: [u8; 24] = *b"RXNU-SMC-OSK0-STAGE-M143";
pub const SMC_OSK1_DEFAULT_BYTES: [u8; 24] = *b"RXNU-SMC-OSK1-STAGE-M143";

/// Maximum inline value payload size in `SmcKeyReadWire` (`24` bytes) and `SMC_STATUS_OK` (`0`).
pub const SMC_MAX_WIRE_DATA_LEN: usize = 24;
pub const SMC_STATUS_OK: u32 = 0;

/// Fixed wire payload byte lengths for `/dev/smc0` Darwin `ioctl` commands.
pub const SMC_KEY_READ_WIRE_LEN: usize = 40;
pub const IOPM_ASSERTION_WIRE_LEN: usize = 16;
pub const IOPM_THERMAL_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOWR('M', 1, SmcKeyReadWire)` (`40` bytes): reads an `AppleSMC` FourCC key.
pub const SMC_IOC_READ_KEY: u64 = 0xC028_4D01;

/// Darwin `ioctl` `_IOWR('M', 2, IopmAssertionWire)` (`16` bytes): creates or releases an `IOPM` assertion.
pub const SMC_IOC_IOPM_ASSERT: u64 = 0xC010_4D02;

/// Darwin `ioctl` `_IOWR('M', 3, IopmThermalWire)` (`8` bytes): queries or updates thermal pressure level.
pub const SMC_IOC_THERMAL_LEVEL: u64 = 0xC008_4D03;

/// Encodes an integer RPM into 2-byte big-endian `AppleSMC` `fpe2` (unsigned 14.2 fixed-point).
#[inline]
pub const fn encode_smc_fpe2_rpm(rpm: u16) -> [u8; 2] {
    (rpm << 2).to_be_bytes()
}

/// Decodes a 2-byte big-endian `AppleSMC` `fpe2` payload back into integer RPM.
#[inline]
pub const fn decode_smc_fpe2_rpm(bytes: [u8; 2]) -> u16 {
    u16::from_be_bytes(bytes) >> 2
}

/// Encodes a raw `sp78` signed 8.8 fixed-point word (e.g. `0x2A80` = `42.5C`) as 2 big-endian bytes.
#[inline]
pub const fn encode_smc_sp78(raw_sp78: u16) -> [u8; 2] {
    raw_sp78.to_be_bytes()
}

/// Decodes a 2-byte big-endian `AppleSMC` `sp78` temperature payload into its `u16` fixed-point word.
#[inline]
pub const fn decode_smc_sp78(bytes: [u8; 2]) -> u16 {
    u16::from_be_bytes(bytes)
}

/// 40-byte wire payload for `SMC_IOC_READ_KEY` (`0xC028_4D01`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SmcKeyReadWire {
    pub key_fourcc: u32,
    pub data_type_fourcc: u32,
    pub data_len: u32,
    pub status: u32,
    pub data: [u8; 24],
}

impl SmcKeyReadWire {
    pub const SIZE: usize = SMC_KEY_READ_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            key_fourcc: 0,
            data_type_fourcc: 0,
            data_len: 0,
            status: 0,
            data: [0u8; 24],
        }
    }

    #[inline]
    pub const fn new(key_fourcc: u32) -> Self {
        Self {
            key_fourcc,
            data_type_fourcc: 0,
            data_len: 0,
            status: 0,
            data: [0u8; 24],
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; SMC_KEY_READ_WIRE_LEN] {
        let mut out = [0u8; SMC_KEY_READ_WIRE_LEN];
        out[0..4].copy_from_slice(&self.key_fourcc.to_le_bytes());
        out[4..8].copy_from_slice(&self.data_type_fourcc.to_le_bytes());
        out[8..12].copy_from_slice(&self.data_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.status.to_le_bytes());
        out[16..40].copy_from_slice(&self.data);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SMC_KEY_READ_WIRE_LEN {
            return None;
        }
        let mut data = [0u8; 24];
        data.copy_from_slice(&raw[16..40]);
        Some(Self {
            key_fourcc: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            data_type_fourcc: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            data_len: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            status: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            data,
        })
    }
}

/// 16-byte wire payload for `SMC_IOC_IOPM_ASSERT` (`0xC010_4D02`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IopmAssertionWire {
    pub op: u32,
    pub assertion_mask: u32,
    pub assertion_id: u32,
    pub out_sleep_blocked: u32,
}

impl IopmAssertionWire {
    pub const SIZE: usize = IOPM_ASSERTION_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            assertion_mask: 0,
            assertion_id: 0,
            out_sleep_blocked: 0,
        }
    }

    #[inline]
    pub const fn new_create(assertion_mask: u32) -> Self {
        Self {
            op: IOPM_ASSERT_OP_CREATE,
            assertion_mask,
            assertion_id: 0,
            out_sleep_blocked: 0,
        }
    }

    #[inline]
    pub const fn new_release(assertion_id: u32) -> Self {
        Self {
            op: IOPM_ASSERT_OP_RELEASE,
            assertion_mask: 0,
            assertion_id,
            out_sleep_blocked: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOPM_ASSERTION_WIRE_LEN] {
        let mut out = [0u8; IOPM_ASSERTION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.assertion_mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.assertion_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_sleep_blocked.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOPM_ASSERTION_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            assertion_mask: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            assertion_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_sleep_blocked: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 8-byte wire payload for `SMC_IOC_THERMAL_LEVEL` (`0xC008_4D03`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IopmThermalWire {
    pub set_or_get: u32,
    pub level: u32,
}

impl IopmThermalWire {
    pub const SIZE: usize = IOPM_THERMAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            set_or_get: 0,
            level: 0,
        }
    }

    #[inline]
    pub const fn new_get() -> Self {
        Self {
            set_or_get: IOPM_THERMAL_OP_GET,
            level: 0,
        }
    }

    #[inline]
    pub const fn new_set(level: u32) -> Self {
        Self {
            set_or_get: IOPM_THERMAL_OP_SET,
            level,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOPM_THERMAL_WIRE_LEN] {
        let mut out = [0u8; IOPM_THERMAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.set_or_get.to_le_bytes());
        out[4..8].copy_from_slice(&self.level.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOPM_THERMAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            set_or_get: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            level: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}
