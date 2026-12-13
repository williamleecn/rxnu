#![forbid(unsafe_code)]

//! Stage M151 (`v29.1.0`, Phase XXXI) — Darwin Mach `MACH_RCV_TRAILER_AUDIT` (`3`)
//! 32-Byte Unforgeable Kernel `audit_token_t`, `MACH_MSG_OOL_PORTS_DESCRIPTOR` (`2`) /
//! `MACH_MSG_GUARDED_PORT_DESCRIPTOR` (`4`) Transactional Port Descriptor Transfer,
//! `Bootstrap` Domain Service Namespace Bus (`/dev/machboot`), and Fixed-Size
//! Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for the Darwin Mach Audit Trailer & Bootstrap Service Bus (`/dev/machboot`).
pub const DEV_MACHBOOT_PATH: &str = "/dev/machboot";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_audit_ool_summary` (`[1, 232]`).
pub const KERN_MACH_AUDIT_OOL_SUMMARY_OID: i32 = 232;

/// Alias for `KERN_MACH_AUDIT_OOL_SUMMARY_OID` (`232`).
pub const CTL_KERN_MACH_AUDIT_OOL_SUMMARY: i32 = KERN_MACH_AUDIT_OOL_SUMMARY_OID;

/// Darwin Mach message receive trailer format requesting the 32-byte kernel `audit_token_t` (`3`).
pub const MACH_RCV_TRAILER_AUDIT: u32 = 3;

/// Number of 32-bit `u32` words in Darwin's `audit_token_t` (`val[8]`).
pub const AUDIT_TOKEN_WORDS: usize = 8;

/// Byte size of Darwin's unforgeable 8-word `audit_token_t` (`32` bytes).
pub const AUDIT_TOKEN_BYTES: usize = 32;

/// Darwin `mach_msg_ool_ports_descriptor_t` descriptor type (`MACH_MSG_OOL_PORTS_DESCRIPTOR = 2`).
pub const MACH_MSG_OOL_PORTS_DESCRIPTOR: u8 = 2;

/// Darwin `mach_msg_guarded_port_descriptor_t` descriptor type (`MACH_MSG_GUARDED_PORT_DESCRIPTOR = 4`).
pub const MACH_MSG_GUARDED_PORT_DESCRIPTOR: u8 = 4;

/// Root-gated system-wide `launchd` Mach `Bootstrap` domain (`1`).
pub const BOOTSTRAP_DOMAIN_SYSTEM: u32 = 1;

/// Per-user session `launchd` Mach `Bootstrap` domain (`2`).
pub const BOOTSTRAP_DOMAIN_USER: u32 = 2;

/// Maximum concurrent registered Mach `Bootstrap` namespace services (`64`).
pub const BOOTSTRAP_MAX_SERVICES: usize = 64;

/// Fixed NUL-padded ASCII/UTF-8 service name field capacity in `MachBootstrapSvcWire` (`24` bytes).
pub const BOOTSTRAP_SVC_NAME_MAX: usize = 24;

/// `MachBootstrapSvcWire::op` operation code for `bootstrap_register` (`1`).
pub const MBOOT_OP_REGISTER: u32 = 1;

/// `MachBootstrapSvcWire::op` operation code for `bootstrap_look_up` (`2`).
pub const MBOOT_OP_LOOK_UP: u32 = 2;

/// `MachBootstrapSvcWire::op` operation code for transactional OOL / guarded port transfer (`3`).
pub const MBOOT_OP_OOL_TRANSFER: u32 = 3;

/// Fixed wire payload byte lengths for `/dev/machboot` Darwin `ioctl` commands.
pub const MACH_AUDIT_TOKEN_WIRE_LEN: usize = AUDIT_TOKEN_BYTES;
pub const MACH_BOOTSTRAP_SVC_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOR('B', 1, MachAuditTokenWire)` (`32` bytes): stamps an unforgeable kernel
/// `audit_token_t` from the calling process credentials, ignoring any user-supplied forged fields.
pub const MBOOT_IOC_FORGE_AUDIT_TRAILER: u64 = 0x4020_4201;

/// Darwin `ioctl` `_IOWR('B', 2, MachBootstrapSvcWire)` (`40` bytes): registers or looks up a
/// `Bootstrap` domain service or executes a transactional OOL / guarded port transfer.
pub const MBOOT_IOC_REGISTER_SVC: u64 = 0xC028_4202;

/// Returns `true` if `domain` is a valid Mach `Bootstrap` service namespace domain (`1 | 2`).
#[inline]
pub const fn is_valid_bootstrap_domain(domain: u32) -> bool {
    matches!(domain, BOOTSTRAP_DOMAIN_SYSTEM | BOOTSTRAP_DOMAIN_USER)
}

/// 32-byte wire payload for `MBOOT_IOC_FORGE_AUDIT_TRAILER` (`0x4020_4201`) representing Darwin's
/// 8-word kernel-stamped `audit_token_t` (`[auid, euid, egid, ruid, rgid, pid, asid, pidversion]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachAuditTokenWire {
    pub words: [u32; AUDIT_TOKEN_WORDS],
}

impl MachAuditTokenWire {
    pub const SIZE: usize = AUDIT_TOKEN_BYTES;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            words: [0u32; AUDIT_TOKEN_WORDS],
        }
    }

    #[inline]
    pub const fn new(words: [u32; AUDIT_TOKEN_WORDS]) -> Self {
        Self { words }
    }

    #[inline]
    pub fn encode(&self) -> [u8; AUDIT_TOKEN_BYTES] {
        let mut out = [0u8; AUDIT_TOKEN_BYTES];
        let mut i = 0;
        while i < AUDIT_TOKEN_WORDS {
            let off = i * 4;
            out[off..off + 4].copy_from_slice(&self.words[i].to_le_bytes());
            i += 1;
        }
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < AUDIT_TOKEN_BYTES {
            return None;
        }
        let mut words = [0u32; AUDIT_TOKEN_WORDS];
        let mut i = 0;
        while i < AUDIT_TOKEN_WORDS {
            let off = i * 4;
            words[i] = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            i += 1;
        }
        Some(Self { words })
    }
}

/// 40-byte wire payload for `MBOOT_IOC_REGISTER_SVC` (`0xC028_4202`).
/// `op`: `1 = register`, `2 = look_up`, `3 = ool_transfer`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachBootstrapSvcWire {
    pub op: u32,
    pub domain: u32,
    pub port_right: u32,
    pub guard_tag: u32,
    pub name: [u8; BOOTSTRAP_SVC_NAME_MAX],
}

impl MachBootstrapSvcWire {
    pub const SIZE: usize = MACH_BOOTSTRAP_SVC_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            domain: 0,
            port_right: 0,
            guard_tag: 0,
            name: [0u8; BOOTSTRAP_SVC_NAME_MAX],
        }
    }

    #[inline]
    pub fn new(op: u32, domain: u32, port_right: u32, guard_tag: u32, service_name: &str) -> Self {
        Self {
            op,
            domain,
            port_right,
            guard_tag,
            name: Self::pack_name(service_name),
        }
    }

    #[inline]
    pub fn pack_name(service_name: &str) -> [u8; BOOTSTRAP_SVC_NAME_MAX] {
        let mut out = [0u8; BOOTSTRAP_SVC_NAME_MAX];
        let src = service_name.as_bytes();
        let take = src.len().min(BOOTSTRAP_SVC_NAME_MAX);
        out[..take].copy_from_slice(&src[..take]);
        out
    }

    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        let end = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(BOOTSTRAP_SVC_NAME_MAX);
        core::str::from_utf8(&self.name[..end]).ok()
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_BOOTSTRAP_SVC_WIRE_LEN] {
        let mut out = [0u8; MACH_BOOTSTRAP_SVC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.domain.to_le_bytes());
        out[8..12].copy_from_slice(&self.port_right.to_le_bytes());
        out[12..16].copy_from_slice(&self.guard_tag.to_le_bytes());
        out[16..40].copy_from_slice(&self.name);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_BOOTSTRAP_SVC_WIRE_LEN {
            return None;
        }
        let mut name = [0u8; BOOTSTRAP_SVC_NAME_MAX];
        name.copy_from_slice(&raw[16..40]);
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            port_right: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            guard_tag: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            name,
        })
    }
}
