#![forbid(unsafe_code)]

//! Stage M85 (`v16.0.0` GA) — Darwin `#538 task_inspect_for_pid` / `#539 task_read_for_pid`
//! Graded Read-Only Task Ports, `#552 sys_record_system_event` Boot/Lifecycle Ring, & Darwin
//! `EndpointSecurity` (`/dev/es`, `EndpointSecurity/ESTypes.h`) ABI Constants and Wire Codecs.

/// Darwin BSD syscall `#538 task_inspect_for_pid(mach_port_name_t target_tport, int pid, mach_port_name_t *t)`.
pub const SYS_TASK_INSPECT_FOR_PID_NUM: u32 = 538;

/// Darwin BSD syscall `#539 task_read_for_pid(mach_port_name_t target_tport, int pid, mach_port_name_t *t)`.
pub const SYS_TASK_READ_FOR_PID_NUM: u32 = 539;

/// Darwin BSD syscall `#552 record_system_event(uint32_t type, uint32_t subsystem, const char *event, const char *payload)`.
pub const SYS_RECORD_SYSTEM_EVENT_NUM: u32 = 552;

/// VFS character device path for the Darwin `EndpointSecurity` MAC event bus & policy engine.
pub const DEV_ENDPOINT_SEC_PATH: &str = "/dev/es";

/// `CTL_KERN` leaf OID for `sysctl kern.endpoint_sec_summary` (`[1, 166]`).
pub const KERN_ENDPOINT_SEC_SUMMARY_OID: i32 = 166;
pub const CTL_KERN_ENDPOINT_SEC_SUMMARY: i32 = KERN_ENDPOINT_SEC_SUMMARY_OID;

/// Bounded circular ring capacity for `#552 sys_record_system_event` boot/lifecycle records.
pub const SYSTEM_EVENT_RING_CAP: usize = 64;

/// Bounded circular ring capacity for `/dev/es` `EsEventWire` MAC authorization & notification events.
pub const ES_EVENT_RING_CAP: usize = 64;

/// Maximum UTF-8 byte length copied in for `event` and `payload` strings in `#552 sys_record_system_event`.
pub const SYSTEM_EVENT_MAX_STR: usize = 128;

/// Maximum concurrent path prefix rules retained in `EndpointSecSubsystem`.
pub const ES_MAX_PATH_RULES: usize = 128;

/// Maximum `(event_type, target_path) -> auth_result` entries retained in the `IrqRwLock` auth cache.
pub const ES_AUTH_CACHE_CAP: usize = 256;

/// Darwin `es_event_type_t` constants (`EndpointSecurity/ESTypes.h`).
pub const ES_EVENT_TYPE_AUTH_EXEC: u32 = 0;
pub const ES_EVENT_TYPE_AUTH_OPEN: u32 = 1;
pub const ES_EVENT_TYPE_NOTIFY_EXEC: u32 = 9;
pub const ES_EVENT_TYPE_NOTIFY_OPEN: u32 = 10;
pub const ES_EVENT_TYPE_NOTIFY_FORK: u32 = 11;
pub const ES_EVENT_TYPE_NOTIFY_EXIT: u32 = 12;

/// Darwin `es_auth_result_t` constants (`EndpointSecurity/ESTypes.h`).
pub const ES_AUTH_RESULT_ALLOW: u32 = 0;
pub const ES_AUTH_RESULT_DENY: u32 = 1;

/// `/dev/es` Darwin `ioctl` commands (`'E' = 0x45`).
///
/// - `ES_IOC_SUBSCRIBE`: `_IOW('E', 1, uint32_t)` (`4` bytes; requires `euid == 0`)
/// - `ES_IOC_SET_PATH_RULE`: `_IOW('E', 2, EsPathRuleWire)` (`72` bytes; requires `euid == 0`)
/// - `ES_IOC_CLEAR_RULES`: `_IO('E', 3)` (`0` bytes; clears path rules & auth cache; requires `euid == 0`)
/// - `ES_IOC_POP_EVENT`: `_IOR('E', 4, EsEventWire)` (`80` bytes; returns `Eagain` when empty)
pub const ES_IOC_SUBSCRIBE: u64 = 0x8004_4501;
pub const ES_IOC_SET_PATH_RULE: u64 = 0x8048_4502;
pub const ES_IOC_CLEAR_RULES: u64 = 0x2000_4503;
pub const ES_IOC_POP_EVENT: u64 = 0x4050_4504;

/// Fixed wire payload sizes & embedded NUL-padded path buffer lengths for `/dev/es` `ioctl`s.
pub const ES_SUBSCRIBE_WIRE_LEN: usize = 4;
pub const ES_PATH_RULE_PREFIX_LEN: usize = 56;
pub const ES_PATH_RULE_WIRE_LEN: usize = 72;
pub const ES_EVENT_TARGET_PATH_LEN: usize = 48;
pub const ES_EVENT_WIRE_LEN: usize = 80;

/// Returns the subscription bitmask bit `(1 << event_type)` for `event_type < 32`, or `0` otherwise.
#[inline]
pub const fn es_event_bit(event_type: u32) -> u32 {
    if event_type < 32 {
        1u32 << event_type
    } else {
        0
    }
}

/// 72-byte wire structure passed to `ioctl(fd, ES_IOC_SET_PATH_RULE, &rule)` on `/dev/es`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EsPathRuleWire {
    pub event_type: u32,
    pub auth_result: u32,
    pub cacheable: u32,
    pub reserved: u32,
    pub path_prefix: [u8; ES_PATH_RULE_PREFIX_LEN],
}

const _: () = assert!(core::mem::size_of::<EsPathRuleWire>() == ES_PATH_RULE_WIRE_LEN);

impl Default for EsPathRuleWire {
    fn default() -> Self {
        Self {
            event_type: ES_EVENT_TYPE_AUTH_EXEC,
            auth_result: ES_AUTH_RESULT_ALLOW,
            cacheable: 0,
            reserved: 0,
            path_prefix: [0u8; ES_PATH_RULE_PREFIX_LEN],
        }
    }
}

impl EsPathRuleWire {
    pub const SIZE: usize = ES_PATH_RULE_WIRE_LEN;

    /// Constructs an `EsPathRuleWire` encoding up to `56` UTF-8 bytes of `prefix`.
    #[inline]
    pub fn from_prefix(event_type: u32, auth_result: u32, cacheable: u32, prefix: &str) -> Self {
        let mut path_prefix = [0u8; ES_PATH_RULE_PREFIX_LEN];
        let bytes = prefix.as_bytes();
        let take = bytes.len().min(ES_PATH_RULE_PREFIX_LEN);
        path_prefix[..take].copy_from_slice(&bytes[..take]);
        Self {
            event_type,
            auth_result,
            cacheable,
            reserved: 0,
            path_prefix,
        }
    }

    /// Extracts the NUL-terminated UTF-8 path prefix slice from `self.path_prefix`.
    #[inline]
    pub fn prefix_str(&self) -> Option<&str> {
        let len = self
            .path_prefix
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ES_PATH_RULE_PREFIX_LEN);
        core::str::from_utf8(&self.path_prefix[..len]).ok()
    }

    /// Encodes `self` into a 72-byte little-endian `ES_IOC_SET_PATH_RULE` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.event_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.auth_result.to_le_bytes());
        out[8..12].copy_from_slice(&self.cacheable.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..72].copy_from_slice(&self.path_prefix);
        out
    }

    /// Decodes a 72-byte little-endian `ES_IOC_SET_PATH_RULE` wire buffer.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut path_prefix = [0u8; ES_PATH_RULE_PREFIX_LEN];
        path_prefix.copy_from_slice(&raw[16..72]);
        Some(Self {
            event_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            auth_result: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            cacheable: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            reserved: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            path_prefix,
        })
    }
}

/// 80-byte wire structure returned by `ioctl(fd, ES_IOC_POP_EVENT, &mut ev)` on `/dev/es`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EsEventWire {
    pub seq: u64,
    pub event_type: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub auth_result: u32,
    pub cached_hit: u32,
    pub target_path: [u8; ES_EVENT_TARGET_PATH_LEN],
}

const _: () = assert!(core::mem::size_of::<EsEventWire>() == ES_EVENT_WIRE_LEN);

impl Default for EsEventWire {
    fn default() -> Self {
        Self {
            seq: 0,
            event_type: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            auth_result: ES_AUTH_RESULT_ALLOW,
            cached_hit: 0,
            target_path: [0u8; ES_EVENT_TARGET_PATH_LEN],
        }
    }
}

impl EsEventWire {
    pub const SIZE: usize = ES_EVENT_WIRE_LEN;

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        seq: u64,
        event_type: u32,
        pid: u32,
        ppid: u32,
        uid: u32,
        auth_result: u32,
        cached_hit: u32,
        path: &str,
    ) -> Self {
        let mut target_path = [0u8; ES_EVENT_TARGET_PATH_LEN];
        let bytes = path.as_bytes();
        let take = bytes.len().min(ES_EVENT_TARGET_PATH_LEN);
        target_path[..take].copy_from_slice(&bytes[..take]);
        Self {
            seq,
            event_type,
            pid,
            ppid,
            uid,
            auth_result,
            cached_hit,
            target_path,
        }
    }

    /// Extracts the NUL-terminated UTF-8 target path slice from `self.target_path`.
    #[inline]
    pub fn target_path_str(&self) -> &str {
        let len = self
            .target_path
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ES_EVENT_TARGET_PATH_LEN);
        core::str::from_utf8(&self.target_path[..len]).unwrap_or("")
    }

    /// Encodes `self` into an 80-byte little-endian `ES_IOC_POP_EVENT` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.event_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.pid.to_le_bytes());
        out[16..20].copy_from_slice(&self.ppid.to_le_bytes());
        out[20..24].copy_from_slice(&self.uid.to_le_bytes());
        out[24..28].copy_from_slice(&self.auth_result.to_le_bytes());
        out[28..32].copy_from_slice(&self.cached_hit.to_le_bytes());
        out[32..80].copy_from_slice(&self.target_path);
        out
    }

    /// Decodes an 80-byte little-endian `ES_IOC_POP_EVENT` wire buffer.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut target_path = [0u8; ES_EVENT_TARGET_PATH_LEN];
        target_path.copy_from_slice(&raw[32..80]);
        Some(Self {
            seq: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            event_type: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ppid: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            uid: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            auth_result: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            cached_hit: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            target_path,
        })
    }
}
