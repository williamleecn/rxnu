//! Stage M78 (`v14.3.0`) — Darwin `#447 connectx` / `#448 disconnectx` / `#449 peeloff`
//! (`xnu/bsd/sys/socket.h` `sa_endpoints_t`, `sae_associd_t`, `sae_connid_t`, `CONNECT_*` flags,
//! and Zero-RTT TCP Fast Open First-Flight `iovec` Wire Constants).

/// Darwin BSD `#447 connectx` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_CONNECTX_NUM: u32 = 447;

/// Darwin BSD `#448 disconnectx` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_DISCONNECTX_NUM: u32 = 448;

/// Darwin BSD `#449 peeloff` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_PEELOFF_NUM: u32 = 449;

/// Darwin association identifier (`sae_associd_t` in `xnu/bsd/sys/socket.h`).
pub type SaeAssocId = u32;

/// Darwin connection endpoint identifier (`sae_connid_t` in `xnu/bsd/sys/socket.h`).
pub type SaeConnId = u32;

/// Wildcard / unspecified association identifier (`SAE_ASSOCID_ANY`).
pub const SAE_ASSOCID_ANY: u32 = 0;

/// All associations selector (`SAE_ASSOCID_ALL`, valid only for `disconnectx`).
pub const SAE_ASSOCID_ALL: u32 = 0xFFFF_FFFF;

/// Wildcard / unspecified connection identifier (`SAE_CONNID_ANY`).
pub const SAE_CONNID_ANY: u32 = 0;

/// All connections selector (`SAE_CONNID_ALL`, valid only for `disconnectx`).
pub const SAE_CONNID_ALL: u32 = 0xFFFF_FFFF;

/// Resume connect on subsequent `read`/`write` (`CONNECT_RESUME_ON_READ_WRITE`).
pub const CONNECT_RESUME_ON_READ_WRITE: u32 = 0x1;

/// First-flight payload is idempotent; enables Zero-RTT TCP Fast Open (`CONNECT_DATA_IDEMPOTENT`).
pub const CONNECT_DATA_IDEMPOTENT: u32 = 0x2;

/// First-flight payload includes pre-authenticated session security token (`CONNECT_DATA_AUTHENTICATED`).
pub const CONNECT_DATA_AUTHENTICATED: u32 = 0x4;

/// Bitmask of all valid `connectx` flags (`0x7`).
pub const CONNECTX_VALID_FLAGS_MASK: u32 =
    CONNECT_RESUME_ON_READ_WRITE | CONNECT_DATA_IDEMPOTENT | CONNECT_DATA_AUTHENTICATED;

/// LP64 wire size of Darwin `sa_endpoints_t` (`40` bytes):
/// - `0..4`:   `sae_srcif` (`u32`)
/// - `4..8`:   4-byte LP64 struct alignment padding
/// - `8..16`:  `sae_srcaddr` (`u64` user pointer)
/// - `16..20`: `sae_srcaddrlen` (`u32` `socklen_t`)
/// - `20..24`: 4-byte LP64 struct alignment padding
/// - `24..32`: `sae_dstaddr` (`u64` user pointer)
/// - `32..36`: `sae_dstaddrlen` (`u32` `socklen_t`)
/// - `36..40`: 4-byte trailing LP64 alignment padding
pub const SA_ENDPOINTS_WIRE_BYTES: usize = 40;

pub const SAE_OFF_SRCIF: usize = 0;
pub const SAE_OFF_SRCADDR: usize = 8;
pub const SAE_OFF_SRCADDRLEN: usize = 16;
pub const SAE_OFF_DSTADDR: usize = 24;
pub const SAE_OFF_DSTADDRLEN: usize = 32;

/// LP64 wire size of a single `struct iovec` (`0..8 iov_base`, `8..16 iov_len`).
pub const IOVEC64_WIRE_BYTES: usize = 16;

pub const IOV64_OFF_BASE: usize = 0;
pub const IOV64_OFF_LEN: usize = 8;

/// Maximum `iovcnt` accepted by `#447 connectx` (`UIO_MAXIOV` bound for TFO gather).
pub const MAX_CONNECTX_IOVCNT: usize = 32;

/// Maximum Zero-RTT first-flight payload bytes gathered across `iovec`s (`64 KiB`).
pub const MAX_CONNECTX_TFO_BYTES: usize = 65_536;

/// `CTL_KERN` leaf OID for `sysctl kern.connectx_summary` (`[1, 159]`).
pub const KERN_CONNECTX_SUMMARY_OID: i32 = 159;

/// Minimum and maximum `socklen_t` bounds for `sae_srcaddrlen` / `sae_dstaddrlen`.
pub const CONNECTX_MIN_SOCKADDR_LEN: usize = 4;
pub const CONNECTX_MAX_SOCKADDR_LEN: usize = 128;

/// Darwin `x86_64` BSD `syscall` stack argument layout for 8-argument `#447 connectx`:
/// `[user_rsp + 8] = len_out_va`, `[user_rsp + 16] = connid_out_va`.
pub const CONNECTX_MIN_USER_STACK_VA: u64 = 0x1000;
pub const CONNECTX_STACK_ARGS_RSP_OFFSET: u64 = 8;
pub const CONNECTX_STACK_ARGS_WIRE_BYTES: usize = 16;

/// Darwin socket address family numbers supported by `connectx`.
pub const CONNECTX_AF_UNIX: u8 = 1;
pub const CONNECTX_AF_INET: u8 = 2;
pub const CONNECTX_AF_INET6: u8 = 30;
pub const CONNECTX_AF_SYSTEM: u8 = 32;
pub const CONNECTX_AF_VSOCK: u8 = 40;

/// Full-duplex shutdown mode (`SHUT_RDWR = 2`) for `disconnectx` on `AF_VSOCK`.
pub const CONNECTX_SHUT_RDWR: i32 = 2;

/// VFS mode and bounded socket ID scan window for `AF_UNIX` endpoint binding/resolution.
pub const CONNECTX_UNIX_SOCKET_MODE: u16 = 0o140755;
pub const CONNECTX_UNIX_SCAN_WINDOW: u32 = 256;

/// Blocking handshake wait budget (`1.5 s`) for non-loopback `AF_INET` connections.
pub const CONNECTX_NONLOOPBACK_TIMEOUT_NS: u64 = 1_500_000_000;

/// Decoded 64-bit Darwin `sa_endpoints_t` wire descriptor (`40` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SaEndpoints64 {
    pub sae_srcif: u32,
    pub sae_srcaddr: u64,
    pub sae_srcaddrlen: u32,
    pub sae_dstaddr: u64,
    pub sae_dstaddrlen: u32,
}

impl SaEndpoints64 {
    #[inline]
    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        if raw.len() < SA_ENDPOINTS_WIRE_BYTES {
            return None;
        }
        let sae_srcif = u32::from_le_bytes([
            raw[SAE_OFF_SRCIF],
            raw[SAE_OFF_SRCIF + 1],
            raw[SAE_OFF_SRCIF + 2],
            raw[SAE_OFF_SRCIF + 3],
        ]);
        let sae_srcaddr = u64::from_le_bytes([
            raw[SAE_OFF_SRCADDR],
            raw[SAE_OFF_SRCADDR + 1],
            raw[SAE_OFF_SRCADDR + 2],
            raw[SAE_OFF_SRCADDR + 3],
            raw[SAE_OFF_SRCADDR + 4],
            raw[SAE_OFF_SRCADDR + 5],
            raw[SAE_OFF_SRCADDR + 6],
            raw[SAE_OFF_SRCADDR + 7],
        ]);
        let sae_srcaddrlen = u32::from_le_bytes([
            raw[SAE_OFF_SRCADDRLEN],
            raw[SAE_OFF_SRCADDRLEN + 1],
            raw[SAE_OFF_SRCADDRLEN + 2],
            raw[SAE_OFF_SRCADDRLEN + 3],
        ]);
        let sae_dstaddr = u64::from_le_bytes([
            raw[SAE_OFF_DSTADDR],
            raw[SAE_OFF_DSTADDR + 1],
            raw[SAE_OFF_DSTADDR + 2],
            raw[SAE_OFF_DSTADDR + 3],
            raw[SAE_OFF_DSTADDR + 4],
            raw[SAE_OFF_DSTADDR + 5],
            raw[SAE_OFF_DSTADDR + 6],
            raw[SAE_OFF_DSTADDR + 7],
        ]);
        let sae_dstaddrlen = u32::from_le_bytes([
            raw[SAE_OFF_DSTADDRLEN],
            raw[SAE_OFF_DSTADDRLEN + 1],
            raw[SAE_OFF_DSTADDRLEN + 2],
            raw[SAE_OFF_DSTADDRLEN + 3],
        ]);
        Some(Self {
            sae_srcif,
            sae_srcaddr,
            sae_srcaddrlen,
            sae_dstaddr,
            sae_dstaddrlen,
        })
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; SA_ENDPOINTS_WIRE_BYTES] {
        let mut out = [0u8; SA_ENDPOINTS_WIRE_BYTES];
        out[SAE_OFF_SRCIF..SAE_OFF_SRCIF + 4].copy_from_slice(&self.sae_srcif.to_le_bytes());
        out[SAE_OFF_SRCADDR..SAE_OFF_SRCADDR + 8].copy_from_slice(&self.sae_srcaddr.to_le_bytes());
        out[SAE_OFF_SRCADDRLEN..SAE_OFF_SRCADDRLEN + 4]
            .copy_from_slice(&self.sae_srcaddrlen.to_le_bytes());
        out[SAE_OFF_DSTADDR..SAE_OFF_DSTADDR + 8].copy_from_slice(&self.sae_dstaddr.to_le_bytes());
        out[SAE_OFF_DSTADDRLEN..SAE_OFF_DSTADDRLEN + 4]
            .copy_from_slice(&self.sae_dstaddrlen.to_le_bytes());
        out
    }
}
