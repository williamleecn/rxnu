#![forbid(unsafe_code)]

//! Stage M92 (`v17.2.0`) — Darwin `#382..#390 __mac_get_*` / `__mac_set_*` Mandatory Access
//! Control Label Policy Bus (`xnu/bsd/sys/mac.h`), `#489 mremap_encrypted` FairPlay/Encrypted
//! Segment Remapper (`xnu/bsd/kern/kern_mman.c`), & `sysctl kern.mac_label_summary` (`[1, 173]`)
//! Protocol/ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#382 __mac_get_file(const char *path_p, struct mac *mac_p)`.
pub const SYS_MAC_GET_FILE_NUM: u32 = 382;

/// Darwin BSD syscall `#383 __mac_set_file(const char *path_p, struct mac *mac_p)`.
pub const SYS_MAC_SET_FILE_NUM: u32 = 383;

/// Darwin BSD syscall `#384 __mac_get_link(const char *path_p, struct mac *mac_p)`.
pub const SYS_MAC_GET_LINK_NUM: u32 = 384;

/// Darwin BSD syscall `#385 __mac_set_link(const char *path_p, struct mac *mac_p)`.
pub const SYS_MAC_SET_LINK_NUM: u32 = 385;

/// Darwin BSD syscall `#386 __mac_get_proc(struct mac *mac_p)`.
pub const SYS_MAC_GET_PROC_NUM: u32 = 386;

/// Darwin BSD syscall `#387 __mac_set_proc(struct mac *mac_p)`.
pub const SYS_MAC_SET_PROC_NUM: u32 = 387;

/// Darwin BSD syscall `#388 __mac_get_fd(int fd, struct mac *mac_p)`.
pub const SYS_MAC_GET_FD_NUM: u32 = 388;

/// Darwin BSD syscall `#389 __mac_set_fd(int fd, struct mac *mac_p)`.
pub const SYS_MAC_SET_FD_NUM: u32 = 389;

/// Darwin BSD syscall `#390 __mac_get_pid(pid_t pid, struct mac *mac_p)`.
pub const SYS_MAC_GET_PID_NUM: u32 = 390;

/// Darwin BSD syscall `#489 mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype)`.
pub const SYS_MREMAP_ENCRYPTED_NUM: u32 = 489;

/// `CTL_KERN` leaf OID for `sysctl kern.mac_label_summary` (`[1, 173]`).
pub const KERN_MAC_LABEL_SUMMARY_OID: i32 = 173;
pub const CTL_KERN_MAC_LABEL_SUMMARY: i32 = KERN_MAC_LABEL_SUMMARY_OID;

/// Canonical LP64 wire byte size of `struct user64_mac` (`xnu/bsd/sys/mac.h`, `16` bytes).
pub const USER64_MAC_WIRE_LEN: usize = 16;

/// Maximum non-NUL byte length of a Darwin MAC policy label string (`256` bytes).
pub const MAC_MAX_LABEL_LEN: usize = 256;

/// Maximum path C-string length accepted by `__mac_get_file` / `__mac_set_file` / `*link` (`1024` bytes).
pub const MAC_MAX_PATH_LEN: usize = 1024;

/// Default MAC policy label reported for unlabeled processes (`__mac_get_proc` / `__mac_get_pid`).
pub const MAC_DEFAULT_PROC_LABEL: &str = "seatbelt/unrestricted";

/// Default MAC policy label reported for unlabeled vnodes/FDs (`__mac_get_file` / `__mac_get_link` / `__mac_get_fd`).
pub const MAC_DEFAULT_VNODE_LABEL: &str = "quarantine/none";

/// Permitted XNU MACF policy namespace prefixes for RXNU MAC labels.
pub const MAC_ALLOWED_LABEL_PREFIXES: [&str; 4] = ["seatbelt/", "amfi/", "quarantine/", "es/"];

/// Darwin `CPU_TYPE_X86_64` (`CPU_TYPE_I386 | CPU_ARCH_ABI64 = 0x0100_0007`).
pub const CPU_TYPE_X86_64_DARWIN: u32 = 0x0100_0007;

/// Darwin `CPU_SUBTYPE_X86_64_ALL` (`3`).
pub const CPU_SUBTYPE_X86_64_ALL_DARWIN: u32 = 3;

/// `#489 mremap_encrypted` `cryptid`: unencrypted passthrough remap to `VM_PROT_READ | VM_PROT_EXECUTE` (`0`).
pub const MREMAP_CRYPTID_NONE: u32 = 0;

/// `#489 mremap_encrypted` `cryptid`: FairPlay (`LC_ENCRYPTION_INFO_64` `cryptid = 1`) page unwrap (`1`).
pub const MREMAP_CRYPTID_FAIRPLAY: u32 = 1;

/// Deterministic RXNU FairPlay page-unwrap byte XOR key (`0xA5`).
pub const FAIRPLAY_PAGE_XOR_KEY: u8 = 0xA5;

/// 4 KiB page geometry and user canonical VA bounds for `#489 mremap_encrypted`.
pub const MREMAP_PAGE_SIZE: u64 = 0x1000;
pub const MREMAP_PAGE_OFFSET_MASK: u64 = 0x0FFF;
pub const MREMAP_MIN_USER_VA: u64 = 0x1000;
pub const MREMAP_MAX_USER_VA_LIMIT: u64 = 0x0000_7FFF_FFFF_0000;

/// Returns `true` when `num` is one of the 9 Darwin MAC label syscalls (`#382..=#390`).
#[inline]
pub const fn is_mac_label_syscall(num: u32) -> bool {
    matches!(num, SYS_MAC_GET_FILE_NUM..=SYS_MAC_GET_PID_NUM)
}

/// Validates a Darwin MAC policy label string (`<= 256` printable ASCII bytes, starting with one
/// of `["seatbelt/", "amfi/", "quarantine/", "es/"]` followed by a non-empty policy payload).
#[inline]
pub fn is_valid_mac_label(s: &str) -> bool {
    if s.is_empty() || s.len() > MAC_MAX_LABEL_LEN {
        return false;
    }
    if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    for pfx in MAC_ALLOWED_LABEL_PREFIXES {
        if let Some(rest) = s.strip_prefix(pfx) {
            return !rest.is_empty();
        }
    }
    false
}

/// Applies the deterministic RXNU FairPlay page-keyed XOR unwrap (`byte ^ 0xA5`) in-place.
#[inline]
pub fn unwrap_fairplay_bytes_in_place(buf: &mut [u8]) {
    for b in buf {
        *b ^= FAIRPLAY_PAGE_XOR_KEY;
    }
}

/// 16-byte LP64 `struct user64_mac` wire descriptor (`xnu/bsd/sys/mac.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct User64MacWire {
    /// `[0..8]` `user_size_t m_buflen` (capacity of `m_string` buffer in bytes, including NUL).
    pub m_buflen: u64,
    /// `[8..16]` `user_addr_t m_string` (user virtual address of NUL-terminated label C-string).
    pub m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64MacWire>() == USER64_MAC_WIRE_LEN);

impl User64MacWire {
    pub const SIZE: usize = USER64_MAC_WIRE_LEN;

    #[inline]
    pub const fn new(m_buflen: u64, m_string: u64) -> Self {
        Self { m_buflen, m_string }
    }

    /// Encodes `self` into a 16-byte little-endian `struct user64_mac` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; USER64_MAC_WIRE_LEN] {
        let mut out = [0u8; USER64_MAC_WIRE_LEN];
        out[0..8].copy_from_slice(&self.m_buflen.to_le_bytes());
        out[8..16].copy_from_slice(&self.m_string.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `User64MacWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < USER64_MAC_WIRE_LEN {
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
