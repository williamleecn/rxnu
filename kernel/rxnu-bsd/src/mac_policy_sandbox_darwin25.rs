#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `security/mac.h`, `security/_label.h`, `security/mac_data.h`, and `security/mac_policy.h`
//! - `security/mac_base.c` (`mac_error_select` composition rules & `mac_*_enforce` sysctls)
//! - Apple MACF policy module registry (`"Sandbox"`, `"AMFI"`, `"Quarantine"`, `"EndpointSecurity"`, `"ASP"`)
//! - `#381 __mac_syscall` selectors, `SANDBOX_FILTER_*` (`1..=14`), `SANDBOX_CHECK_*`, and
//!   `SandboxExtensionClass` token descriptor codec.
//!
//! Verified absences/notes in `xnu-12377.121.6`:
//! - `MAC_MAX_SLOTS` is defined in `security/_label.h:72` as `7` for `XNU_TARGET_OS_OSX`
//!   (`4` with `CONFIG_VNGUARD`, `3` otherwise).
//! - `MAC_POLICY_OPS_VERSION` is `93` (`security/mac_policy.h:6012`).
//! - `MAC_FLAG_LABELIZED` is not defined in `security/{mac,mac_data,mac_framework,mac_policy,_label}.h`.
//! - `mac_*_enforce` are `unsigned int` sysctl variables in `security/mac_base.c:179-225` (default `1`),
//!   represented here as `MAC_*_ENFORCE` bit flags for compact policy-state tracking.

// ============================================================================
// 1. security/mac.h, security/_label.h, security/mac_data.h, security/mac_policy.h
// ============================================================================

/// Maximum MAC policy slots on macOS (`security/_label.h:72`, `XNU_TARGET_OS_OSX`).
pub const MAC_MAX_SLOTS: usize = 7;

/// MAC policy operations table version in Darwin 25 (`security/mac_policy.h:6012`).
pub const MAC_POLICY_OPS_VERSION: u32 = 93;

/// Framework limits (`security/mac.h:86-90`).
pub const MAC_MAX_POLICY_NAME: usize = 32;
pub const MAC_MAX_LABEL_ELEMENT_NAME: usize = 32;
pub const MAC_MAX_LABEL_ELEMENT_DATA: usize = 4096;
pub const MAC_MAX_LABEL_BUF_LEN: usize = 8192;
pub const MAC_MAX_MANAGED_NAMESPACES: usize = 4;

/// `mac_proc_check_suspend_resume()` flags (`security/mac.h:132-136`).
pub const MAC_PROC_CHECK_SUSPEND: u32 = 0;
pub const MAC_PROC_CHECK_RESUME: u32 = 1;
pub const MAC_PROC_CHECK_HIBERNATE: u32 = 2;
pub const MAC_PROC_CHECK_SHUTDOWN_SOCKETS: u32 = 3;
pub const MAC_PROC_CHECK_PIDBIND: u32 = 4;

/// `SECURITY_MAC_CHECK_ENFORCE` build-time toggle (`security/mac.h:105-111`).
pub const SECURITY_MAC_CHECK_ENFORCE_DEBUG: u32 = 1;
pub const SECURITY_MAC_CHECK_ENFORCE_RELEASE: u32 = 0;

/// Policy load-time flags (`security/mac_policy.h:6561-6588`).
pub const MPC_LOADTIME_FLAG_NOTLATE: u32 = 0x0000_0001;
pub const MPC_LOADTIME_FLAG_UNLOADOK: u32 = 0x0000_0002;
pub const MPC_LOADTIME_FLAG_LABELMBUFS: u32 = 0x0000_0004;
pub const MPC_LOADTIME_BASE_POLICY: u32 = 0x0000_0008;

/// Policy runtime flag (`security/mac_policy.h:6601`).
pub const MPC_RUNTIME_FLAG_REGISTERED: u32 = 0x0000_0001;

/// MAC allocator flags (`security/mac_policy.h:6689,6698`).
pub const MAC_WAITOK: u32 = 0;
pub const MAC_NOWAIT: u32 = 1;

/// `mac_module_data_element.value_type` (`security/mac_data.h:119-121`).
pub const MAC_DATA_TYPE_PRIMITIVE: u32 = 0;
pub const MAC_DATA_TYPE_ARRAY: u32 = 1;
pub const MAC_DATA_TYPE_DICT: u32 = 2;

/// Reserved compatibility slot sentinel for `MAC_FLAG_LABELIZED` (absent in XNU 12377.121.6).
pub const MAC_FLAG_LABELIZED: u32 = 0x0000_0001;

/// Compact RXNU enforcement bitmask mirroring `security/mac_base.c:179-225` sysctl globals.
pub const MAC_PROCESS_ENFORCE: u32 = 0x0000_0001;
pub const MAC_VNODE_ENFORCE: u32 = 0x0000_0002;
pub const MAC_FILE_ENFORCE: u32 = 0x0000_0004;
pub const MAC_SOCKET_ENFORCE: u32 = 0x0000_0008;
pub const MAC_PIPE_ENFORCE: u32 = 0x0000_0010;
pub const MAC_SYSTEM_ENFORCE: u32 = 0x0000_0020;
pub const MAC_VM_ENFORCE: u32 = 0x0000_0040;
pub const MAC_MACH_ENFORCE: u32 = 0x0000_0080;
pub const MAC_ALL_ENFORCE: u32 = MAC_PROCESS_ENFORCE
    | MAC_VNODE_ENFORCE
    | MAC_FILE_ENFORCE
    | MAC_SOCKET_ENFORCE
    | MAC_PIPE_ENFORCE
    | MAC_SYSTEM_ENFORCE
    | MAC_VM_ENFORCE
    | MAC_MACH_ENFORCE;

// ============================================================================
// 2. LP64 16-byte `struct user64_mac` wire codec (`security/mac.h:123-126`)
// ============================================================================

/// Wire byte length of `struct user64_mac`.
pub const MAC_USER_LABEL_WIRE_LEN: usize = 16;

/// LP64 16-byte `struct user64_mac` wire representation (`security/mac.h:123-126`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacUserLabelWire {
    /// `[0..8]` `uint64_t m_buflen` (`1..=MAC_MAX_LABEL_BUF_LEN`).
    pub m_buflen: u64,
    /// `[8..16]` `uint64_t m_string` (user virtual address of NUL-terminated label string).
    pub m_string: u64,
}

const _: () = assert!(core::mem::size_of::<MacUserLabelWire>() == MAC_USER_LABEL_WIRE_LEN);

impl MacUserLabelWire {
    #[inline]
    pub const fn new(m_buflen: u64, m_string: u64) -> Self {
        Self { m_buflen, m_string }
    }

    /// Mirrors `mac_check_structmac_consistent()` (`security/mac_base.c:895-902`).
    #[inline]
    pub const fn is_consistent(&self) -> bool {
        self.m_buflen > 0 && self.m_buflen <= MAC_MAX_LABEL_BUF_LEN as u64
    }

    #[inline]
    pub fn encode(&self) -> [u8; MAC_USER_LABEL_WIRE_LEN] {
        let mut out = [0u8; MAC_USER_LABEL_WIRE_LEN];
        out[0..8].copy_from_slice(&self.m_buflen.to_le_bytes());
        out[8..16].copy_from_slice(&self.m_string.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MAC_USER_LABEL_WIRE_LEN {
            return None;
        }
        Some(Self {
            m_buflen: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            m_string: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

// ============================================================================
// 3. Apple MAC policy module registry & #381 __mac_syscall selectors
// ============================================================================

/// Darwin BSD syscall `#381 __mac_syscall(const char *policyname, int call, void *arg)`.
pub const SYS_MAC_SYSCALL_NUM: u32 = 381;

/// Canonical Apple MACF policy module names.
pub const MAC_POLICY_SANDBOX: &str = "Sandbox";
pub const MAC_POLICY_AMFI: &str = "AMFI";
pub const MAC_POLICY_QUARANTINE: &str = "Quarantine";
pub const MAC_POLICY_ENDPOINT_SECURITY: &str = "EndpointSecurity";
pub const MAC_POLICY_ASP: &str = "ASP";

/// Registered Apple MACF policy table.
pub const APPLE_MAC_POLICIES: [&str; 5] = [
    MAC_POLICY_SANDBOX,
    MAC_POLICY_AMFI,
    MAC_POLICY_QUARANTINE,
    MAC_POLICY_ENDPOINT_SECURITY,
    MAC_POLICY_ASP,
];

/// Returns `true` if `name` is one of the known Apple MACF policy modules.
#[inline]
pub fn is_registered_mac_policy(name: &str) -> bool {
    matches!(
        name,
        MAC_POLICY_SANDBOX
            | MAC_POLICY_AMFI
            | MAC_POLICY_QUARANTINE
            | MAC_POLICY_ENDPOINT_SECURITY
            | MAC_POLICY_ASP
    )
}

/// `#381 __mac_syscall("Sandbox", call, arg)` selectors (Darwin 25 Track 10 contract).
pub const SB_SYSCALL_POLICY_INIT: i32 = 0;
pub const SB_SYSCALL_CHECK_SANDBOX: i32 = 2;
pub const SB_SYSCALL_CONTAINER: i32 = 5;
pub const SB_SYSCALL_EXTENSION_ISSUE: i32 = 6;
pub const SB_SYSCALL_EXTENSION_CONSUME: i32 = 7;
pub const SB_SYSCALL_EXTENSION_RELEASE: i32 = 8;
pub const SB_SYSCALL_INSPECT: i32 = 10;
pub const SB_SYSCALL_UNSANDBOX: i32 = 12;

/// `#381 __mac_syscall("Quarantine", call, arg)` flag bits (`QTN_FLAGS_*`).
pub const QTN_FLAGS_DOWNLOAD: u32 = 0x0001;
pub const QTN_FLAGS_SANDBOX: u32 = 0x0002;
pub const QTN_FLAGS_HARD: u32 = 0x0004;
pub const QTN_FLAGS_USER_APPROVED: u32 = 0x0040;
pub const QTN_FLAGS_DO_TRANSLOCATE: u32 = 0x0100;

/// Named profile flags (`SANDBOX_NAMED*`).
pub const SANDBOX_NAMED: u64 = 0x0001;
pub const SANDBOX_NAMED_BUILTIN: u64 = 0x0002;
pub const SANDBOX_NAMED_STRICT: u64 = 0x0004;
pub const SANDBOX_NAMED_EXTERNAL: u64 = 0x0008;

/// `enum sandbox_filter_type` (`1..=14`).
pub const SB_FILTER_PATH: u32 = 1;
pub const SB_FILTER_GLOBAL_NAME: u32 = 2;
pub const SB_FILTER_LOCAL_NAME: u32 = 3;
pub const SB_FILTER_APPLEEVENT_DESTINATION: u32 = 4;
pub const SB_FILTER_RIGHT_NAME: u32 = 5;
pub const SB_FILTER_PREFERENCE_DOMAIN: u32 = 6;
pub const SB_FILTER_KEXT_BUNDLE_ID: u32 = 7;
pub const SB_FILTER_INFO_TYPE: u32 = 8;
pub const SB_FILTER_NOTIFICATION: u32 = 9;
pub const SB_FILTER_FILE_OPEN: u32 = 10;
pub const SB_FILTER_DESCRIPTOR: u32 = 11;
pub const SB_FILTER_XPC_SERVICE_NAME: u32 = 12;
pub const SB_FILTER_IOKIT_CONNECTION: u32 = 13;
pub const SB_FILTER_POSIX_NAME: u32 = 14;

/// `sandbox_check` modifier flags.
pub const SANDBOX_CHECK_CANONICAL: u32 = 0x2000_0000;
pub const SANDBOX_CHECK_NO_REPORT: u32 = 0x4000_0000;

/// Validates `filter_type` is within `1..=14`.
#[inline]
pub const fn is_valid_sandbox_filter(filter_type: u32) -> bool {
    filter_type >= SB_FILTER_PATH && filter_type <= SB_FILTER_POSIX_NAME
}

// ============================================================================
// 4. Deterministic XNU MACF multi-policy composition (`security/mac_base.c:856-892`)
// ============================================================================

/// Darwin errno values used by `mac_error_select` / `mac_compose_errno`.
pub const MAC_ERR_OK: i32 = 0;
pub const MAC_ERR_EPERM: i32 = 1;
pub const MAC_ERR_ENOENT: i32 = 2;
pub const MAC_ERR_ESRCH: i32 = 3;
pub const MAC_ERR_EDEADLK: i32 = 11;
pub const MAC_ERR_EACCES: i32 = 13;
pub const MAC_ERR_EINVAL: i32 = 22;

/// Exact port of XNU `mac_error_select(int error1, int error2)` (`security/mac_base.c:856-892`).
#[must_use]
pub const fn mac_error_select(error1: i32, error2: i32) -> i32 {
    if error1 == MAC_ERR_EDEADLK || error2 == MAC_ERR_EDEADLK {
        return MAC_ERR_EDEADLK;
    }
    if error1 == MAC_ERR_EINVAL || error2 == MAC_ERR_EINVAL {
        return MAC_ERR_EINVAL;
    }
    if error1 == MAC_ERR_ESRCH || error2 == MAC_ERR_ESRCH {
        return MAC_ERR_ESRCH;
    }
    if error1 == MAC_ERR_ENOENT || error2 == MAC_ERR_ENOENT {
        return MAC_ERR_ENOENT;
    }
    if error1 == MAC_ERR_EACCES || error2 == MAC_ERR_EACCES {
        return MAC_ERR_EACCES;
    }
    if error1 == MAC_ERR_EPERM || error2 == MAC_ERR_EPERM {
        return MAC_ERR_EPERM;
    }
    if error1 != 0 {
        error1
    } else {
        error2
    }
}

/// Composes an arbitrary slice of MACF policy errno returns using XNU `mac_error_select`.
#[must_use]
pub fn mac_compose_errno(results: &[i32]) -> i32 {
    let mut acc = MAC_ERR_OK;
    for &err in results {
        acc = mac_error_select(acc, err);
    }
    acc
}

// ============================================================================
// 5. Sandbox extension class & token descriptor wire codec
// ============================================================================

/// Canonical Darwin sandbox extension classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SandboxExtensionClass {
    Read = 1,
    ReadWrite = 2,
    MachLookup = 3,
    IokitClient = 4,
}

impl SandboxExtensionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "com.apple.app-sandbox.read",
            Self::ReadWrite => "com.apple.app-sandbox.read-write",
            Self::MachLookup => "com.apple.app-sandbox.mach-lookup",
            Self::IokitClient => "com.apple.app-sandbox.iokit-client",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "com.apple.app-sandbox.read" => Some(Self::Read),
            "com.apple.app-sandbox.read-write" => Some(Self::ReadWrite),
            "com.apple.app-sandbox.mach-lookup" => Some(Self::MachLookup),
            "com.apple.app-sandbox.iokit-client" => Some(Self::IokitClient),
            _ => None,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Read),
            2 => Some(Self::ReadWrite),
            3 => Some(Self::MachLookup),
            4 => Some(Self::IokitClient),
            _ => None,
        }
    }
}

/// Fixed 24-byte wire descriptor for a Darwin sandbox extension token handle.
pub const SANDBOX_EXT_TOKEN_WIRE_LEN: usize = 24;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxExtensionTokenDesc {
    pub class: SandboxExtensionClass,
    pub flags: u8,
    pub reserved: u16,
    pub filter_type: u32,
    pub token_id: u64,
    pub audit_pid: u64,
}

impl SandboxExtensionTokenDesc {
    pub const fn new(
        class: SandboxExtensionClass,
        flags: u8,
        filter_type: u32,
        token_id: u64,
        audit_pid: u64,
    ) -> Self {
        Self {
            class,
            flags,
            reserved: 0,
            filter_type,
            token_id,
            audit_pid,
        }
    }

    pub fn encode(&self) -> [u8; SANDBOX_EXT_TOKEN_WIRE_LEN] {
        let mut out = [0u8; SANDBOX_EXT_TOKEN_WIRE_LEN];
        out[0] = self.class as u8;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.reserved.to_le_bytes());
        out[4..8].copy_from_slice(&self.filter_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.token_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.audit_pid.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SANDBOX_EXT_TOKEN_WIRE_LEN {
            return None;
        }
        let class = SandboxExtensionClass::from_tag(raw[0])?;
        let flags = raw[1];
        let reserved = u16::from_le_bytes([raw[2], raw[3]]);
        let filter_type = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if !is_valid_sandbox_filter(filter_type) {
            return None;
        }
        let token_id = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let audit_pid = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        Some(Self {
            class,
            flags,
            reserved,
            filter_type,
            token_id,
            audit_pid,
        })
    }
}
