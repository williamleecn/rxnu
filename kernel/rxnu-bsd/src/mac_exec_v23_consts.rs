#![forbid(unsafe_code)]

//! Stage M120 (`v23.0.0` Major Milestone GA — 100% `455 / 455` Non-`nosys` XNU BSD Syscall
//! Coverage Milestone) — Darwin `#380 __mac_execve` MAC Label Transition Validator,
//! `#38 crossarch_trap`, `#85 swapon`, `#155 nfssvc`, & `sysctl kern.mac_exec_v23_summary`
//! (`[1, 201]`) Constants and LP64 `struct mac` Wire Codec.

/// Darwin BSD syscall `#38 crossarch_trap(uint32_t op, uint64_t arg)`.
pub const SYS_CROSSARCH_TRAP: u32 = 38;

/// Darwin BSD syscall `#85 swapon(void)` (legacy BSD swap activation gate; XNU uses `dynamic_pager`).
pub const SYS_SWAPON: u32 = 85;

/// Darwin BSD syscall `#155 nfssvc(int flag, void *argp)`.
pub const SYS_NFSSVC: u32 = 155;

/// Darwin BSD syscall `#380 __mac_execve(char *fname, char **argp, char **envp, struct mac *mac_p)`.
pub const SYS_MAC_EXECVE: u32 = 380;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mac_exec_v23_summary` (`[1, 201]`).
pub const KERN_MAC_EXEC_V23_SUMMARY_OID: i32 = 201;

/// Stage M120 (`Phase XXIV`) Major Milestone GA release tag (`"v23.0.0"`).
pub const RXNU_V23_RELEASE_TAG: &str = "v23.0.0";

/// Cumulative completed RXNU milestone count at `v23.0.0` GA (`120`).
pub const RXNU_V23_MILESTONE_COUNT: u32 = 120;

/// Cumulative hardware VT-d / IOMMU isolation domain count at `v23.0.0` GA (`24`).
pub const RXNU_V23_VTD_DOMAINS: u32 = 24;

/// 100% completed non-`nosys` XNU BSD syscall count at `v23.0.0` GA (`455`).
pub const RXNU_XNU_NON_NOSYS_BSD_SYSCALLS: u32 = 455;

/// Wire byte length of Darwin LP64 `struct user64_mac` (`m_buflen: u64, m_string: u64` = `16` bytes).
pub const USER64_MAC_WIRE_LEN: usize = 16;

/// Maximum non-NUL byte length of an execve transition MAC policy label (`512` bytes).
pub const MAX_MAC_EXEC_LABEL_LEN: usize = 512;

/// Maximum user C-string binary path length copied for `#380 __mac_execve` (`1024` bytes).
pub const MAX_MAC_EXEC_PATH_LEN: usize = 1024;

/// Byte width of an LP64 user virtual pointer slot in `argp` / `envp` vectors (`8` bytes).
pub const USER64_PTR_WIRE_LEN: usize = 8;

/// Superuser effective UID required for privileged `swapon`, `nfssvc`, and `root_escalate` transitions (`0`).
pub const MAC_EXEC_SUPERUSER_EUID: u32 = 0;

/// Privileged MAC transition token rejected with `EPERM` when `caller_euid != 0`.
pub const MAC_EXEC_ROOT_ESCALATE_TOKEN: &str = "root_escalate";

/// POSIX `st_mode` file-type mask (`S_IFMT = 0o170000`) and directory mode (`S_IFDIR = 0o040000`).
pub const MAC_EXEC_S_IFMT_MASK: u16 = 0o170000;
pub const MAC_EXEC_S_IFDIR_MODE: u16 = 0o040000;

/// Darwin `bsd/nfs/nfs.h` `#155 nfssvc` daemon worker execution flag (`NFSSVC_NFSD`).
pub const NFSSVC_NFSD: i32 = 0x004;

/// Darwin `bsd/nfs/nfs.h` `#155 nfssvc` add transport socket flag (`NFSSVC_ADDSOCK`).
pub const NFSSVC_ADDSOCK: i32 = 0x008;

/// Darwin `bsd/nfs/nfs.h` `#155 nfssvc` filesystem export management flag (`NFSSVC_EXPORT`).
pub const NFSSVC_EXPORT: i32 = 0x200;

/// Darwin `bsd/nfs/nfs.h` `#155 nfssvc` server statistics query flag (`NFSSVC_GETSTATS`).
pub const NFSSVC_GETSTATS: i32 = 0x400;

/// Bitmask of all recognized Darwin `#155 nfssvc` operation flags.
pub const NFSSVC_VALID_FLAGS_MASK: i32 =
    NFSSVC_NFSD | NFSSVC_ADDSOCK | NFSSVC_EXPORT | NFSSVC_GETSTATS;

/// `#38 crossarch_trap` operation selector querying cross-architecture trap protocol version (`0`).
pub const CROSSARCH_OP_QUERY_VERSION: u32 = 0;

/// `#38 crossarch_trap` operation selector validating foreign-architecture translation ABI (`1`).
pub const CROSSARCH_OP_VALIDATE_ABI: u32 = 1;

/// Canonical RXNU `#38 crossarch_trap` protocol version returned by `CROSSARCH_OP_QUERY_VERSION` (`1`).
pub const CROSSARCH_PROTOCOL_VERSION: i64 = 1;

/// 16-byte Darwin LP64 `struct user64_mac` wire descriptor (`xnu/bsd/sys/mac.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct User64MacWire {
    /// `[0..8]` `user_size_t m_buflen` (buffer length in bytes, including trailing NUL).
    pub m_buflen: u64,
    /// `[8..16]` `user_addr_t m_string` (user virtual address of NUL-terminated MAC label string).
    pub m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64MacWire>() == USER64_MAC_WIRE_LEN);

impl User64MacWire {
    /// Total serialized LP64 wire size (`16` bytes).
    pub const SIZE: usize = USER64_MAC_WIRE_LEN;

    /// Constructs a new `User64MacWire` descriptor from `(m_buflen, m_string)`.
    #[inline]
    pub const fn new(m_buflen: u64, m_string: u64) -> Self {
        Self { m_buflen, m_string }
    }

    /// Encodes `self` into a 16-byte little-endian `struct user64_mac` wire array.
    #[inline]
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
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
