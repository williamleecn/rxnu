#![forbid(unsafe_code)]

//! Stage M123 (`v23.3.0`, Phase XXV) — Darwin `PF_SYSTEM` (`AF_SYSTEM = 32`,
//! `SYSPROTO_EVENT = 1`, `SYSPROTO_CONTROL = 2`) Kernel Control (`xnu/bsd/sys/kern_control.h`
//! `CTLIOCGINFO = 0xC064_4E03`, `CtlInfoWire` `100B`, `SockaddrCtlWire` `32B`),
//! `com.apple.net.utun_control` (`xnu/bsd/net/if_utun.h` `utun0..utun7` Dual-Stack L3 Virtual
//! Tunnel Options & Big-Endian `AF_INET` / `AF_INET6` Framing), `KEV_DL_IF_*` Kernel Events,
//! & `sysctl kern.kctl_utun_summary` (`[1, 204]`) Constants and Wire Codecs.

/// Darwin `AF_SYSTEM` / `PF_SYSTEM` socket address/protocol family (`xnu/bsd/sys/socket.h`).
pub const AF_SYSTEM_DARWIN: i32 = 32;

/// Darwin `AF_SYS_CONTROL` (`AF_SYS_KERNCONTROL`) system sub-address domain (`xnu/bsd/sys/sys_domain.h`).
pub const AF_SYS_CONTROL_DARWIN: u16 = 2;

/// Darwin `PF_SYSTEM` protocol number for kernel event delivery (`xnu/bsd/sys/sys_domain.h`).
pub const SYSPROTO_EVENT_DARWIN: i32 = 1;

/// Darwin `PF_SYSTEM` protocol number for kernel control sockets (`xnu/bsd/sys/sys_domain.h`).
pub const SYSPROTO_CONTROL_DARWIN: i32 = 2;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.kctl_utun_summary` (`[1, 204]`).
pub const KERN_KCTL_UTUN_SUMMARY_OID: i32 = 204;

/// Maximum kernel control bundle name buffer size including trailing NUL (`xnu/bsd/sys/kern_control.h`).
pub const MAX_KCTL_NAME: usize = 96;

/// Serialized byte length of Darwin `struct ctl_info` (`ctl_id: u32` + `ctl_name: [u8; 96]` = `100` bytes).
pub const CTL_INFO_WIRE_LEN: usize = 100;

/// Serialized byte length of Darwin `struct sockaddr_ctl` (`32` bytes).
pub const SOCKADDR_CTL_WIRE_LEN: usize = 32;

/// Darwin `_IOR('N', 2, int)` `CTLIOCGCOUNT` (`0x4004_4E02`) registered control count `ioctl`.
pub const CTLIOCGCOUNT_CMD: u64 = 0x4004_4E02;

/// Darwin `_IOWR('N', 3, struct ctl_info)` `CTLIOCGINFO` (`0xC064_4E03`, `0x64 == 100B`) resolution `ioctl`.
pub const CTLIOCGINFO_CMD: u64 = 0xC064_4E03;

/// Darwin `kern_ctl_reg` flag requiring superuser (`euid == 0`) on `connect()` (`CTL_FLAG_PRIVILEGED`).
pub const CTL_FLAG_PRIVILEGED: u32 = 0x01;

/// Built-in Darwin kernel control ID `1`: `"com.apple.network.statistics"`.
pub const KCTL_ID_NET_STATISTICS: u32 = 1;

/// Built-in Darwin kernel control ID `2`: `"com.apple.net.necp_control"`.
pub const KCTL_ID_NECP_CONTROL: u32 = 2;

/// Built-in Darwin kernel control ID `3`: `"com.apple.net.utun_control"`.
pub const KCTL_ID_UTUN_CONTROL: u32 = 3;

/// Built-in Darwin kernel control ID `4`: `"com.apple.net.netagent"`.
pub const KCTL_ID_NETAGENT: u32 = 4;

/// First dynamically assigned `ctl_id` for custom registered kernel controls (`5`).
pub const KCTL_CUSTOM_ID_BASE: u32 = 5;

/// Maximum total registered kernel controls (built-in + custom) tracked by `KctlUtunSubsystem`.
pub const MAX_REGISTERED_KCTLS: usize = 64;

/// Canonical bundle identifier for `KCTL_ID_NET_STATISTICS` (`1`).
pub const KCTL_NAME_NET_STATISTICS: &str = "com.apple.network.statistics";

/// Canonical bundle identifier for `KCTL_ID_NECP_CONTROL` (`2`).
pub const KCTL_NAME_NECP_CONTROL: &str = "com.apple.net.necp_control";

/// Canonical bundle identifier for `KCTL_ID_UTUN_CONTROL` (`3`).
pub const KCTL_NAME_UTUN_CONTROL: &str = "com.apple.net.utun_control";

/// Canonical bundle identifier for `KCTL_ID_NETAGENT` (`4`).
pub const KCTL_NAME_NETAGENT: &str = "com.apple.net.netagent";

/// `utun` socket option (`level = SYSPROTO_CONTROL_DARWIN = 2`): get/set `UTUN_FLAGS_*` (`xnu/bsd/net/if_utun.h`).
pub const UTUN_OPT_FLAGS: i32 = 1;

/// `utun` socket option (`level = SYSPROTO_CONTROL_DARWIN = 2`): query NUL-terminated `"utun0\0".."utun7\0"`.
pub const UTUN_OPT_IFNAME: i32 = 2;

/// `utun` socket option (`level = SYSPROTO_CONTROL_DARWIN = 2`): extended `if_data` statistics toggle.
pub const UTUN_OPT_EXT_IFDATA_STATS: i32 = 16;

/// `UTUN_OPT_FLAGS` bit disabling tunnel egress output (`xnu/bsd/net/if_utun.h`).
pub const UTUN_FLAGS_NO_OUTPUT: u32 = 0x01;

/// `UTUN_OPT_FLAGS` bit suppressing tunnel ingress loopback queuing (`xnu/bsd/net/if_utun.h`).
pub const UTUN_FLAGS_NO_INPUT: u32 = 0x02;

/// Mask of valid `UTUN_OPT_FLAGS` bits (`0x03`).
pub const UTUN_VALID_FLAGS_MASK: u32 = UTUN_FLAGS_NO_OUTPUT | UTUN_FLAGS_NO_INPUT;

/// Maximum concurrent `utun` virtual L3 tunnel interfaces (`sc_unit = 1..=8` -> `"utun0".."utun7"`).
pub const MAX_UTUN_UNITS: usize = 8;

/// Byte width of the 4-byte big-endian `AF_*` family header prepended to every `utun` L3 frame.
pub const UTUN_AF_HDR_LEN: usize = 4;

/// Maximum accepted `utun` L3 frame length including 4-byte `AF_*` prefix (`65536` bytes).
pub const UTUN_MAX_FRAME_LEN: usize = 65_536;

/// Bounded per-session loopback RX packet queue capacity (`64` frames).
pub const UTUN_MAX_RX_QUEUE_DEPTH: usize = 64;

/// 4-byte big-endian `utun` L3 frame family prefix for IPv4 (`AF_INET = 2`).
pub const UTUN_AF_INET_HDR: u32 = 2;

/// 4-byte big-endian `utun` L3 frame family prefix for IPv6 (`AF_INET6 = 30`).
pub const UTUN_AF_INET6_HDR: u32 = 30;

/// Apple kernel event vendor code (`KEV_VENDOR_APPLE = 1`, `xnu/bsd/sys/kern_event.h`).
pub const KEV_VENDOR_APPLE_DARWIN: u32 = 1;

/// Darwin `PF_SYSTEM` `SYSPROTO_EVENT` network event class (`KEV_NETWORK_CLASS = 1`).
pub const KEV_NETWORK_CLASS: u32 = 1;

/// Darwin data-link (`DLIL`) network event subclass (`KEV_DL_SUBCLASS = 2`, `xnu/bsd/net/dlil.h`).
pub const KEV_DL_SUBCLASS: u32 = 2;

/// Data-link kernel event code emitted when a `utun` interface attaches (`KEV_DL_IF_ATTACHED = 9`).
pub const KEV_DL_IF_ATTACHED: u32 = 9;

/// Data-link kernel event code emitted when a `utun` interface detaches (`KEV_DL_IF_DETACHED = 11`).
pub const KEV_DL_IF_DETACHED: u32 = 11;

/// Capacity of the bounded kernel event ring tracking `KEV_DL_IF_ATTACHED` / `KEV_DL_IF_DETACHED` (`32` slots).
pub const KEV_EVENT_RING_CAPACITY: usize = 32;

/// Recorded `PF_SYSTEM` (`SYSPROTO_EVENT`) data-link lifecycle event stored in the 32-slot KEV ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KevDlEventRecord {
    pub event_id: u64,
    pub vendor_code: u32,
    pub kev_class: u32,
    pub kev_subclass: u32,
    pub event_code: u32,
    pub sc_unit: u32,
    pub if_unit: u32,
}

/// 100-byte Darwin `struct ctl_info` wire payload (`xnu/bsd/sys/kern_control.h`) for `CTLIOCGINFO` (`0xC064_4E03`):
/// - `[0..4]`    `ctl_id: u32`        (little-endian resolved non-zero kernel control identifier)
/// - `[4..100]`  `ctl_name: [u8; 96]` (NUL-terminated kernel control bundle name, `MAX_KCTL_NAME = 96`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtlInfoWire {
    pub ctl_id: u32,
    pub ctl_name: [u8; MAX_KCTL_NAME],
}

const _: () = assert!(core::mem::size_of::<CtlInfoWire>() == CTL_INFO_WIRE_LEN);

impl Default for CtlInfoWire {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl CtlInfoWire {
    /// Serialized wire size of `struct ctl_info` (`100` bytes).
    pub const SIZE: usize = CTL_INFO_WIRE_LEN;

    /// Returns an all-zero `CtlInfoWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            ctl_id: 0,
            ctl_name: [0u8; MAX_KCTL_NAME],
        }
    }

    /// Builds a `CtlInfoWire` query (`ctl_id = 0`) copying `name` into `ctl_name` (`[u8; 96]`).
    /// Names with `name.len() < 96` remain NUL-terminated; names with `name.len() >= 96` fill all
    /// 96 bytes without a trailing NUL so `name_str()` rejects them per XNU `MAX_KCTL_NAME` rules.
    #[inline]
    pub fn from_name(name: &str) -> Self {
        let mut ctl_name = [0u8; MAX_KCTL_NAME];
        let src = name.as_bytes();
        let copy_len = src.len().min(MAX_KCTL_NAME);
        ctl_name[..copy_len].copy_from_slice(&src[..copy_len]);
        Self {
            ctl_id: 0,
            ctl_name,
        }
    }

    /// Extracts the NUL-terminated UTF-8 control name from `self.ctl_name`.
    /// Returns `None` if `ctl_name` lacks a NUL terminator within `96` bytes or contains invalid UTF-8.
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        let nul_pos = self.ctl_name.iter().position(|&b| b == 0)?;
        core::str::from_utf8(&self.ctl_name[..nul_pos]).ok()
    }

    /// Encodes `self` into a 100-byte little-endian `struct ctl_info` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; CTL_INFO_WIRE_LEN] {
        let mut out = [0u8; CTL_INFO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.ctl_id.to_le_bytes());
        out[4..CTL_INFO_WIRE_LEN].copy_from_slice(&self.ctl_name);
        out
    }

    /// Decodes a 100-byte `CtlInfoWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CTL_INFO_WIRE_LEN {
            return None;
        }
        let ctl_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let mut ctl_name = [0u8; MAX_KCTL_NAME];
        ctl_name.copy_from_slice(&raw[4..CTL_INFO_WIRE_LEN]);
        Some(Self { ctl_id, ctl_name })
    }
}

/// 32-byte Darwin `struct sockaddr_ctl` wire payload (`xnu/bsd/sys/kern_control.h`) passed to `connect(2)`:
/// - `[0]`      `sc_len: u8`           (`32`)
/// - `[1]`      `sc_family: u8`        (`AF_SYSTEM = 32`)
/// - `[2..4]`   `ss_sysaddr: u16`      (`AF_SYS_CONTROL = 2`, little-endian)
/// - `[4..8]`   `sc_id: u32`           (resolved `ctl_id`, little-endian)
/// - `[8..12]`  `sc_unit: u32`         (`0` for dynamic allocation, or `1..=8` -> `utun0..utun7`)
/// - `[12..32]` `sc_reserved: [u32; 5]` (must be zeroed)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockaddrCtlWire {
    pub sc_len: u8,
    pub sc_family: u8,
    pub ss_sysaddr: u16,
    pub sc_id: u32,
    pub sc_unit: u32,
    pub sc_reserved: [u32; 5],
}

const _: () = assert!(core::mem::size_of::<SockaddrCtlWire>() == SOCKADDR_CTL_WIRE_LEN);

impl SockaddrCtlWire {
    /// Serialized wire size of `struct sockaddr_ctl` (`32` bytes).
    pub const SIZE: usize = SOCKADDR_CTL_WIRE_LEN;

    /// Constructs a canonical Darwin `AF_SYSTEM` / `AF_SYS_CONTROL` `SockaddrCtlWire` for `(sc_id, sc_unit)`.
    #[inline]
    pub const fn new(sc_id: u32, sc_unit: u32) -> Self {
        Self {
            sc_len: SOCKADDR_CTL_WIRE_LEN as u8,
            sc_family: AF_SYSTEM_DARWIN as u8,
            ss_sysaddr: AF_SYS_CONTROL_DARWIN,
            sc_id,
            sc_unit,
            sc_reserved: [0u32; 5],
        }
    }

    /// Encodes `self` into a 32-byte little-endian `struct sockaddr_ctl` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; SOCKADDR_CTL_WIRE_LEN] {
        let mut out = [0u8; SOCKADDR_CTL_WIRE_LEN];
        out[0] = self.sc_len;
        out[1] = self.sc_family;
        out[2..4].copy_from_slice(&self.ss_sysaddr.to_le_bytes());
        out[4..8].copy_from_slice(&self.sc_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.sc_unit.to_le_bytes());
        let mut i = 0usize;
        while i < 5 {
            let base = 12 + i * 4;
            out[base..base + 4].copy_from_slice(&self.sc_reserved[i].to_le_bytes());
            i += 1;
        }
        out
    }

    /// Decodes a 32-byte `SockaddrCtlWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SOCKADDR_CTL_WIRE_LEN {
            return None;
        }
        let sc_len = raw[0];
        let sc_family = raw[1];
        let ss_sysaddr = u16::from_le_bytes([raw[2], raw[3]]);
        let sc_id = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let sc_unit = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let mut sc_reserved = [0u32; 5];
        let mut i = 0usize;
        while i < 5 {
            let base = 12 + i * 4;
            sc_reserved[i] =
                u32::from_le_bytes([raw[base], raw[base + 1], raw[base + 2], raw[base + 3]]);
            i += 1;
        }
        Some(Self {
            sc_len,
            sc_family,
            ss_sysaddr,
            sc_id,
            sc_unit,
            sc_reserved,
        })
    }
}

// --- Wave 25 Track 7 (Phase 153): Darwin 25 (xnu-12377.121.6) parity ---

/// Darwin `PF_SYSTEM` protocol family alias (`bsd/sys/socket.h`).
pub const PF_SYSTEM: i32 = AF_SYSTEM_DARWIN;

/// Darwin `SYSPROTO_EVENT` alias (`bsd/sys/sys_domain.h`).
pub const SYSPROTO_EVENT: i32 = SYSPROTO_EVENT_DARWIN;

/// Darwin `SYSPROTO_CONTROL` alias (`bsd/sys/sys_domain.h`).
pub const SYSPROTO_CONTROL: i32 = SYSPROTO_CONTROL_DARWIN;

/// Darwin `AF_SYS_CONTROL` alias (`bsd/sys/sys_domain.h`).
pub const AF_SYS_CONTROL: u16 = AF_SYS_CONTROL_DARWIN;

/// Darwin `sizeof(struct sockaddr_ctl)` alias (`bsd/sys/kern_control.h`).
pub const SOCKADDR_CTL_LEN: usize = SOCKADDR_CTL_WIRE_LEN;

/// Darwin `CTLIOCGCOUNT` (`_IOR('N', 2, int)`) alias (`bsd/sys/kern_control.h`).
pub const CTLIOCGCOUNT: u64 = CTLIOCGCOUNT_CMD;

/// Darwin `CTLIOCGINFO` (`_IOWR('N', 3, struct ctl_info)`) alias (`bsd/sys/kern_control.h`).
pub const CTLIOCGINFO: u64 = CTLIOCGINFO_CMD;

/// Darwin `kern_ctl_reg` flag: use caller-supplied `ctl_id`/`ctl_unit` (`bsd/sys/kern_control.h`).
pub const CTL_FLAG_REG_ID_UNIT: u32 = 0x2;

/// Darwin `kern_ctl_reg` flag: register `SOCK_STREAM` kernel control socket (`bsd/sys/kern_control.h`).
pub const CTL_FLAG_REG_SOCK_STREAM: u32 = 0x4;

/// Darwin `ctl_enqueuedata` / `ctl_enqueuembuf` flag: suppress immediate wakeup (`bsd/sys/kern_control.h`).
pub const CTL_DATA_NOWAKEUP: u32 = 0x1;

/// Darwin `ctl_enqueuedata` / `ctl_enqueuembuf` flag: end-of-record marker (`bsd/sys/kern_control.h`).
pub const CTL_DATA_EOR: u32 = 0x2;

/// Kernel control event subclass of `KEV_SYSTEM_CLASS` (`bsd/sys/kern_control.h`).
pub const KEV_CTL_SUBCLASS: u32 = 2;

/// Event code indicating a new kernel controller was registered (`bsd/sys/kern_control.h`).
pub const KEV_CTL_REGISTERED: u32 = 1;

/// Event code indicating a kernel controller was unregistered (`bsd/sys/kern_control.h`).
pub const KEV_CTL_DEREGISTERED: u32 = 2;

/// Default kernel event socket send buffer size (`bsd/sys/kern_event.h`).
pub const KEV_SNDSPACE: usize = 4 * 1024;

/// Default kernel event socket receive buffer size (`bsd/sys/kern_event.h`).
pub const KEV_RECVSPACE: usize = 32 * 1024;

/// Wildcard vendor code matching all kernel event vendors (`bsd/sys/kern_event.h`).
pub const KEV_ANY_VENDOR: u32 = 0;

/// Wildcard class code matching all kernel event classes (`bsd/sys/kern_event.h`).
pub const KEV_ANY_CLASS: u32 = 0;

/// Wildcard subclass code matching all kernel event subclasses (`bsd/sys/kern_event.h`).
pub const KEV_ANY_SUBCLASS: u32 = 0;

/// Apple kernel event vendor code alias (`bsd/sys/kern_event.h`).
pub const KEV_VENDOR_APPLE: u32 = KEV_VENDOR_APPLE_DARWIN;

/// IOKit kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_IOKIT_CLASS: u32 = 2;

/// System kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_SYSTEM_CLASS: u32 = 3;

/// AppleShare kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_APPLESHARE_CLASS: u32 = 4;

/// Firewall kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_FIREWALL_CLASS: u32 = 5;

/// IEEE 802.11 kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_IEEE80211_CLASS: u32 = 6;

/// NKE kernel event class (`bsd/sys/kern_event.h`).
pub const KEV_NKE_CLASS: u32 = 7;

/// NKE Application Layer Firewall subclass (`bsd/sys/kern_event.h`).
pub const KEV_NKE_ALF_SUBCLASS: u32 = 1;

/// NKE Application Layer Firewall state-changed event (`bsd/sys/kern_event.h`).
pub const KEV_NKE_ALF_STATE_CHANGED: u32 = 1;

/// Network kernel event subclasses (`bsd/net/net_kev.h`).
pub const KEV_INET_SUBCLASS: u32 = 1;
pub const KEV_NETPOLICY_SUBCLASS: u32 = 3;
pub const KEV_SOCKET_SUBCLASS: u32 = 4;
pub const KEV_INET6_SUBCLASS: u32 = 6;
pub const KEV_ND6_SUBCLASS: u32 = 7;
pub const KEV_NECP_SUBCLASS: u32 = 8;
pub const KEV_NETAGENT_SUBCLASS: u32 = 9;
pub const KEV_LOG_SUBCLASS: u32 = 10;
pub const KEV_NETEVENT_SUBCLASS: u32 = 11;
pub const KEV_MPTCP_SUBCLASS: u32 = 12;
pub const KEV_IPSEC_SUBCLASS: u32 = 13;
pub const KEV_POWER_SUBCLASS: u32 = 14;

/// Memory status kernel event subclass of `KEV_SYSTEM_CLASS` (`bsd/sys/kern_memorystatus.h`).
pub const KEV_MEMORYSTATUS_SUBCLASS: u32 = 3;

/// Size of `struct kern_event_msg` header before `event_data[0]` (`6 * 4 = 24`, `bsd/sys/kern_event.h`).
pub const KEV_MSG_HEADER_SIZE: usize = 24;

/// Maximum bundle string length in `struct kev_vendor_code` (`bsd/sys/kern_event.h`).
pub const KEV_VENDOR_CODE_MAX_STR_LEN: usize = 200;

/// Serialized size of `struct kev_request` (`3 * u32 = 12`, `bsd/sys/kern_event.h`).
pub const KEV_REQUEST_WIRE_LEN: usize = 12;

/// Serialized size of `#pragma pack(4) struct kev_vendor_code` (`4 + 200 = 204`, `bsd/sys/kern_event.h`).
pub const KEV_VENDOR_CODE_WIRE_LEN: usize = 204;

/// Maximum number of `kev_d_vectors` in kernel `struct kev_msg` (`bsd/sys/kern_event.h`).
pub const N_KEV_VECTORS: usize = 5;

/// Darwin `_IOR('e', 1, u_int32_t)` `SIOCGKEVID` (`0x4004_6501`, `bsd/sys/kern_event.h`).
pub const SIOCGKEVID: u64 = 0x4004_6501;

/// Darwin `_IOW('e', 2, struct kev_request)` `SIOCSKEVFILT` (`0x800C_6502`, `bsd/sys/kern_event.h`).
pub const SIOCSKEVFILT: u64 = 0x800C_6502;

/// Darwin `_IOR('e', 3, struct kev_request)` `SIOCGKEVFILT` (`0x400C_6503`, `bsd/sys/kern_event.h`).
pub const SIOCGKEVFILT: u64 = 0x400C_6503;

/// Darwin `_IOWR('e', 4, struct kev_vendor_code)` `SIOCGKEVVENDOR` (`0xC0CC_6504`, `bsd/sys/kern_event.h`).
pub const SIOCGKEVVENDOR: u64 = 0xC0CC_6504;

/// Wire representation of Darwin `struct kev_request` (`12` bytes, `bsd/sys/kern_event.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KevRequestWire {
    pub vendor_code: u32,
    pub kev_class: u32,
    pub kev_subclass: u32,
}

const _: () = assert!(core::mem::size_of::<KevRequestWire>() == KEV_REQUEST_WIRE_LEN);

/// Wire representation of Darwin `struct ctl_event_data` (`8` bytes, `bsd/sys/kern_control.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtlEventDataWire {
    pub ctl_id: u32,
    pub ctl_unit: u32,
}

const _: () = assert!(core::mem::size_of::<CtlEventDataWire>() == 8);

/// Matches a `(vendor, class, subclass)` tuple against a `kev_request` filter using Darwin wildcard rules.
#[inline]
pub const fn kev_match_filter(
    filter_vendor: u32,
    filter_class: u32,
    filter_subclass: u32,
    ev_vendor: u32,
    ev_class: u32,
    ev_subclass: u32,
) -> bool {
    if filter_vendor != KEV_ANY_VENDOR && filter_vendor != ev_vendor {
        return false;
    }
    if filter_class != KEV_ANY_CLASS && filter_class != ev_class {
        return false;
    }
    if filter_subclass != KEV_ANY_SUBCLASS && filter_subclass != ev_subclass {
        return false;
    }
    true
}
