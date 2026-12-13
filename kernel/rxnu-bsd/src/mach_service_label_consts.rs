#![forbid(unsafe_code)]

//! Stage M161 (`v31.1.0`, Phase XXXIII) — Darwin Mach Service Port Anti-Spoofing
//! Sandbox Label (`IKOT_LABELH = 22`, `ipc_service_port_label`), XPC Peer Connection
//! Authorization (`MIG 3237 mach_port_is_connection_for_service`, `/dev/machlabel`),
//! and Fixed-Size Little-Endian `ioctl` Wire Codecs (`40B` & `16B`).

/// VFS character device path for Darwin Mach Service Port Anti-Spoofing Label (`/dev/machlabel`).
pub const DEV_MACHLABEL_PATH: &str = "/dev/machlabel";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_service_label_summary` (`[1, 242]`).
pub const KERN_MACH_SERVICE_LABEL_SUMMARY_OID: i32 = 242;

/// Alias for `KERN_MACH_SERVICE_LABEL_SUMMARY_OID` (`242`).
pub const CTL_KERN_MACH_SERVICE_LABEL_SUMMARY: i32 = KERN_MACH_SERVICE_LABEL_SUMMARY_OID;

/// Darwin Mach IPC kernel object type for service port label handles (`IKOT_LABELH = 22`).
pub const IKOT_LABELH: u32 = 22;

/// Darwin Mach MIG routine ID for `mach_port_is_connection_for_service` (`3237`).
pub const MIG_IS_CONNECTION_FOR_SERVICE_ID: u32 = 3237;

/// `ipc_service_port_label` flag marking a privileged platform launchd daemon (`euid == 0` required).
pub const SPL_FLAG_PLATFORM_DAEMON: u32 = 1 << 0;

/// `ipc_service_port_label` flag enabling strict XPC peer connection port origin verification.
pub const SPL_FLAG_XPC_STRICT_CONN: u32 = 1 << 1;

/// Maximum inline wire byte length for a Mach service bootstrap name (`24` bytes).
pub const SERVICE_LABEL_NAME_MAX: usize = 24;

/// Maximum concurrent active labeled service port slots tracked by `MachServiceLabelSubsystem` (`64`).
pub const SERVICE_LABEL_MAX_SLOTS: usize = 64;

/// Minimum allocated Mach port name for `IKOT_LABELH` labeled service ports (`0x8101`).
pub const SERVICE_LABEL_PORT_BASE: u32 = 0x8101;

/// Minimum allocated Mach port name for XPC derived peer connection ports (`0x9101`).
pub const SERVICE_CONN_PORT_BASE: u32 = 0x9101;

/// `MachServiceLabelWire::op` selector to create a labeled service port (`1`).
pub const MLABEL_OP_CREATE_SERVICE: u32 = 1;

/// `MachServiceLabelWire::op` selector to derive/spawn a bound peer connection port (`2`).
pub const MLABEL_OP_SPAWN_CONNECTION: u32 = 2;

/// Fixed wire payload byte length (`40` bytes) for `MLABEL_IOC_ATTACH_SERVICE`.
pub const MACH_SERVICE_LABEL_WIRE_LEN: usize = 40;

/// Fixed wire payload byte length (`16` bytes) for `MLABEL_IOC_VERIFY_CONN`.
pub const MACH_CONN_VERIFY_WIRE_LEN: usize = 16;

/// Darwin `ioctl` `_IOWR('J', 1, MachServiceLabelWire)` (`40` bytes): creates an `IKOT_LABELH`
/// labeled service port (`op = 1`) or derives a bound peer connection port (`op = 2`).
pub const MLABEL_IOC_ATTACH_SERVICE: u64 = 0xC028_4A01;

/// Darwin `ioctl` `_IOWR('J', 2, MachConnVerifyWire)` (`16` bytes): executes `MIG 3237`
/// `mach_port_is_connection_for_service` peer connection anti-spoofing verification.
pub const MLABEL_IOC_VERIFY_CONN: u64 = 0xC010_4A02;

/// 40-byte wire payload for `MLABEL_IOC_ATTACH_SERVICE` (`0xC028_4A01`).
///
/// - On `op = 1` (`create_service_port`): `domain`, `flags`, and `name` are inputs;
///   `service_port` receives the newly allocated labeled service port (`>= 0x8101`).
/// - On `op = 2` (`spawn_connection_port`): `service_port` is input (with optional filter
///   policy ID in `flags` or `domain`); `name[0..4]` receives `out_conn_port` as little-endian `u32`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachServiceLabelWire {
    pub op: u32,
    pub domain: u32,
    pub flags: u32,
    pub service_port: u32,
    pub name: [u8; SERVICE_LABEL_NAME_MAX],
}

impl Default for MachServiceLabelWire {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl MachServiceLabelWire {
    pub const SIZE: usize = MACH_SERVICE_LABEL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            domain: 0,
            flags: 0,
            service_port: 0,
            name: [0u8; SERVICE_LABEL_NAME_MAX],
        }
    }

    #[inline]
    pub fn new_create(domain: u32, flags: u32, service_name: &str) -> Self {
        let mut name = [0u8; SERVICE_LABEL_NAME_MAX];
        let raw = service_name.as_bytes();
        let take = raw.len().min(SERVICE_LABEL_NAME_MAX);
        name[..take].copy_from_slice(&raw[..take]);
        Self {
            op: MLABEL_OP_CREATE_SERVICE,
            domain,
            flags,
            service_port: 0,
            name,
        }
    }

    #[inline]
    pub const fn new_spawn(service_port: u32, filter_policy_id: u32) -> Self {
        Self {
            op: MLABEL_OP_SPAWN_CONNECTION,
            domain: 0,
            flags: filter_policy_id,
            service_port,
            name: [0u8; SERVICE_LABEL_NAME_MAX],
        }
    }

    #[inline]
    pub fn out_conn_port(&self) -> u32 {
        u32::from_le_bytes([self.name[0], self.name[1], self.name[2], self.name[3]])
    }

    #[inline]
    pub fn set_out_conn_port(&mut self, conn_port: u32) {
        self.name[0..4].copy_from_slice(&conn_port.to_le_bytes());
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_SERVICE_LABEL_WIRE_LEN] {
        let mut out = [0u8; MACH_SERVICE_LABEL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.domain.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.service_port.to_le_bytes());
        out[16..40].copy_from_slice(&self.name);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_SERVICE_LABEL_WIRE_LEN {
            return None;
        }
        let mut name = [0u8; SERVICE_LABEL_NAME_MAX];
        name.copy_from_slice(&raw[16..40]);
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            flags: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            service_port: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            name,
        })
    }
}

/// 16-byte wire payload for `MLABEL_IOC_VERIFY_CONN` (`0xC010_4A02`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachConnVerifyWire {
    pub service_port: u32,
    pub connection_port: u32,
    pub out_filter_policy_id: u32,
    pub out_verified: u32,
}

impl MachConnVerifyWire {
    pub const SIZE: usize = MACH_CONN_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            service_port: 0,
            connection_port: 0,
            out_filter_policy_id: 0,
            out_verified: 0,
        }
    }

    #[inline]
    pub const fn new(service_port: u32, connection_port: u32) -> Self {
        Self {
            service_port,
            connection_port,
            out_filter_policy_id: 0,
            out_verified: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_CONN_VERIFY_WIRE_LEN] {
        let mut out = [0u8; MACH_CONN_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.service_port.to_le_bytes());
        out[4..8].copy_from_slice(&self.connection_port.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_filter_policy_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_verified.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_CONN_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            service_port: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            connection_port: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_filter_policy_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_verified: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}
