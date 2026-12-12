//! Stage M87 (`v16.2.0`) — Darwin `#480 recvmsg_x` / `#481 sendmsg_x` (`xnu/bsd/sys/socket_private.h`
//! `56`-byte LP64 `struct user64_msghdr_x` Batched Vectorized Socket/Pipe I/O) & `#490 netagent_trigger`
//! (NECP Network Agent UUID Wake Registry) + `sysctl kern.sock_batch_summary` (`[1, 168]`) Wire Constants.

/// Darwin BSD `#480 recvmsg_x` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_RECVMSG_X_NUM: u32 = 480;

/// Darwin BSD `#481 sendmsg_x` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_SENDMSG_X_NUM: u32 = 481;

/// Darwin BSD `#490 netagent_trigger` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_NETAGENT_TRIGGER_NUM: u32 = 490;

/// `CTL_KERN` leaf OID for `sysctl kern.sock_batch_summary` (`[1, 168]`).
pub const KERN_SOCK_BATCH_SUMMARY_OID: i32 = 168;

/// LP64 wire size of Darwin `struct user64_msghdr_x` (`56` bytes in `xnu/bsd/sys/socket_private.h`).
pub const MSGHDR_X_WIRE_LEN: usize = 56;

/// LP64 wire size of a single `struct user64_iovec` (`16` bytes: `0..8 iov_base`, `8..16 iov_len`).
pub const IOVEC_LP64_WIRE_LEN: usize = 16;

/// Maximum `cnt` of `user64_msghdr_x` descriptors accepted per `sendmsg_x` / `recvmsg_x` batch (`UIO_MAXIOV` batch bound).
pub const MAX_MSGHDR_X_BATCH: usize = 64;

/// Maximum `msg_iovlen` scatter-gather segments accepted per `user64_msghdr_x` descriptor.
pub const MAX_IOVEC_PER_MSG: usize = 16;

/// High-water mark (`256 KiB`) on aggregate payload bytes across a single `sendmsg_x` batch (`EMSGSIZE` above).
pub const MAX_SENDMSG_X_HWM_BYTES: usize = 262_144;

/// Scratch datagram buffer capacity (`64 KiB`) when draining `SOCK_DGRAM` packets from `rxnu-net`.
pub const MAX_SOCKET_DGRAM_SCRATCH_BYTES: usize = 65_536;

/// Darwin `MSG_DONTWAIT` non-blocking socket/batch I/O flag (`0x80` in `xnu/bsd/sys/socket.h`).
pub const MSG_DONTWAIT_DARWIN: i32 = 0x80;

/// Darwin `MSG_TRUNC` output flag (`0x10` in `xnu/bsd/sys/socket.h`) set when a datagram exceeds `msg_iov` capacity.
pub const MSG_TRUNC_DARWIN: i32 = 0x10;

/// Wire length in bytes of a Darwin NECP Network Agent `uuid_t` (`16` bytes).
pub const NETAGENT_UUID_LEN: usize = 16;

/// Maximum number of distinct NECP Network Agent UUID records tracked in `SockBatchNetagentSubsystem`.
pub const MAX_NETAGENTS: usize = 64;

/// Maximum UTF-8 byte length stored for a NECP Network Agent domain string.
pub const MAX_NETAGENT_DOMAIN_LEN: usize = 64;

/// Default NECP Network Agent domain assigned when an unregistered UUID is woken via `#490 netagent_trigger`.
pub const DEFAULT_NETAGENT_DOMAIN: &str = "com.apple.networkextension";

/// High-nibble endpoint namespace tag for `VfsEntry::Socket(sid)` keys in the batch packet queue (`"SO"`).
pub const ENDPOINT_TAG_SOCKET: u64 = 0x534F_0000_0000_0000;

/// High-nibble endpoint namespace tag for `VfsEntry::Vsock(vid)` keys in the batch packet queue (`"VS"`).
pub const ENDPOINT_TAG_VSOCK: u64 = 0x5653_0000_0000_0000;

/// Byte offsets within LP64 `struct user64_msghdr_x` (`56` bytes).
pub const MSGHDR_X_OFF_NAME: usize = 0;
pub const MSGHDR_X_OFF_NAMELEN: usize = 8;
pub const MSGHDR_X_OFF_IOV: usize = 16;
pub const MSGHDR_X_OFF_IOVLEN: usize = 24;
pub const MSGHDR_X_OFF_CONTROL: usize = 32;
pub const MSGHDR_X_OFF_CONTROLLEN: usize = 40;
pub const MSGHDR_X_OFF_FLAGS: usize = 44;
pub const MSGHDR_X_OFF_DATALEN: usize = 48;

/// Byte offsets within LP64 `struct user64_iovec` (`16` bytes).
pub const IOVEC_LP64_OFF_BASE: usize = 0;
pub const IOVEC_LP64_OFF_LEN: usize = 8;

/// Decoded 56-byte Darwin LP64 `struct user64_msghdr_x` (`xnu/bsd/sys/socket_private.h`):
/// - `[0..8]`   `msg_name` (`user_addr_t`)
/// - `[8..12]`  `msg_namelen` (`socklen_t`, followed by `[12..16]` 4-byte LP64 alignment pad)
/// - `[16..24]` `msg_iov` (`user_addr_t`)
/// - `[24..28]` `msg_iovlen` (`int`, followed by `[28..32]` 4-byte LP64 alignment pad)
/// - `[32..40]` `msg_control` (`user_addr_t`)
/// - `[40..44]` `msg_controllen` (`socklen_t`)
/// - `[44..48]` `msg_flags` (`int`)
/// - `[48..56]` `msg_datalen` (`user_size_t`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct User64MsghdrX {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub msg_iov: u64,
    pub msg_iovlen: i32,
    pub msg_control: u64,
    pub msg_controllen: u32,
    pub msg_flags: i32,
    pub msg_datalen: u64,
}

impl User64MsghdrX {
    /// Encodes `User64MsghdrX` into its exact 56-byte little-endian LP64 wire representation
    /// with deterministic zeroed alignment padding at `[12..16]` and `[28..32]`.
    #[inline]
    pub fn encode(&self) -> [u8; MSGHDR_X_WIRE_LEN] {
        let mut out = [0u8; MSGHDR_X_WIRE_LEN];
        out[MSGHDR_X_OFF_NAME..MSGHDR_X_OFF_NAME + 8]
            .copy_from_slice(&self.msg_name.to_le_bytes());
        out[MSGHDR_X_OFF_NAMELEN..MSGHDR_X_OFF_NAMELEN + 4]
            .copy_from_slice(&self.msg_namelen.to_le_bytes());
        out[MSGHDR_X_OFF_IOV..MSGHDR_X_OFF_IOV + 8]
            .copy_from_slice(&self.msg_iov.to_le_bytes());
        out[MSGHDR_X_OFF_IOVLEN..MSGHDR_X_OFF_IOVLEN + 4]
            .copy_from_slice(&self.msg_iovlen.to_le_bytes());
        out[MSGHDR_X_OFF_CONTROL..MSGHDR_X_OFF_CONTROL + 8]
            .copy_from_slice(&self.msg_control.to_le_bytes());
        out[MSGHDR_X_OFF_CONTROLLEN..MSGHDR_X_OFF_CONTROLLEN + 4]
            .copy_from_slice(&self.msg_controllen.to_le_bytes());
        out[MSGHDR_X_OFF_FLAGS..MSGHDR_X_OFF_FLAGS + 4]
            .copy_from_slice(&self.msg_flags.to_le_bytes());
        out[MSGHDR_X_OFF_DATALEN..MSGHDR_X_OFF_DATALEN + 8]
            .copy_from_slice(&self.msg_datalen.to_le_bytes());
        out
    }

    /// Decodes a 56-byte little-endian LP64 `struct user64_msghdr_x` slice.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MSGHDR_X_WIRE_LEN {
            return None;
        }
        let msg_name = u64::from_le_bytes([
            raw[MSGHDR_X_OFF_NAME],
            raw[MSGHDR_X_OFF_NAME + 1],
            raw[MSGHDR_X_OFF_NAME + 2],
            raw[MSGHDR_X_OFF_NAME + 3],
            raw[MSGHDR_X_OFF_NAME + 4],
            raw[MSGHDR_X_OFF_NAME + 5],
            raw[MSGHDR_X_OFF_NAME + 6],
            raw[MSGHDR_X_OFF_NAME + 7],
        ]);
        let msg_namelen = u32::from_le_bytes([
            raw[MSGHDR_X_OFF_NAMELEN],
            raw[MSGHDR_X_OFF_NAMELEN + 1],
            raw[MSGHDR_X_OFF_NAMELEN + 2],
            raw[MSGHDR_X_OFF_NAMELEN + 3],
        ]);
        let msg_iov = u64::from_le_bytes([
            raw[MSGHDR_X_OFF_IOV],
            raw[MSGHDR_X_OFF_IOV + 1],
            raw[MSGHDR_X_OFF_IOV + 2],
            raw[MSGHDR_X_OFF_IOV + 3],
            raw[MSGHDR_X_OFF_IOV + 4],
            raw[MSGHDR_X_OFF_IOV + 5],
            raw[MSGHDR_X_OFF_IOV + 6],
            raw[MSGHDR_X_OFF_IOV + 7],
        ]);
        let msg_iovlen = i32::from_le_bytes([
            raw[MSGHDR_X_OFF_IOVLEN],
            raw[MSGHDR_X_OFF_IOVLEN + 1],
            raw[MSGHDR_X_OFF_IOVLEN + 2],
            raw[MSGHDR_X_OFF_IOVLEN + 3],
        ]);
        let msg_control = u64::from_le_bytes([
            raw[MSGHDR_X_OFF_CONTROL],
            raw[MSGHDR_X_OFF_CONTROL + 1],
            raw[MSGHDR_X_OFF_CONTROL + 2],
            raw[MSGHDR_X_OFF_CONTROL + 3],
            raw[MSGHDR_X_OFF_CONTROL + 4],
            raw[MSGHDR_X_OFF_CONTROL + 5],
            raw[MSGHDR_X_OFF_CONTROL + 6],
            raw[MSGHDR_X_OFF_CONTROL + 7],
        ]);
        let msg_controllen = u32::from_le_bytes([
            raw[MSGHDR_X_OFF_CONTROLLEN],
            raw[MSGHDR_X_OFF_CONTROLLEN + 1],
            raw[MSGHDR_X_OFF_CONTROLLEN + 2],
            raw[MSGHDR_X_OFF_CONTROLLEN + 3],
        ]);
        let msg_flags = i32::from_le_bytes([
            raw[MSGHDR_X_OFF_FLAGS],
            raw[MSGHDR_X_OFF_FLAGS + 1],
            raw[MSGHDR_X_OFF_FLAGS + 2],
            raw[MSGHDR_X_OFF_FLAGS + 3],
        ]);
        let msg_datalen = u64::from_le_bytes([
            raw[MSGHDR_X_OFF_DATALEN],
            raw[MSGHDR_X_OFF_DATALEN + 1],
            raw[MSGHDR_X_OFF_DATALEN + 2],
            raw[MSGHDR_X_OFF_DATALEN + 3],
            raw[MSGHDR_X_OFF_DATALEN + 4],
            raw[MSGHDR_X_OFF_DATALEN + 5],
            raw[MSGHDR_X_OFF_DATALEN + 6],
            raw[MSGHDR_X_OFF_DATALEN + 7],
        ]);
        Some(Self {
            msg_name,
            msg_namelen,
            msg_iov,
            msg_iovlen,
            msg_control,
            msg_controllen,
            msg_flags,
            msg_datalen,
        })
    }

    /// Enforces XNU `socket_private.h` `sendmsg_x()` input invariant requiring zeroed
    /// address, control, flags, and `msg_datalen` fields on input descriptors.
    #[inline]
    pub const fn has_valid_sendmsg_x_zero_fields(&self) -> bool {
        self.msg_name == 0
            && self.msg_namelen == 0
            && self.msg_control == 0
            && self.msg_controllen == 0
            && self.msg_flags == 0
            && self.msg_datalen == 0
    }
}

/// Decoded 16-byte Darwin LP64 `struct user64_iovec` wire descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoVecLp64Wire {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl IoVecLp64Wire {
    #[inline]
    pub fn encode(&self) -> [u8; IOVEC_LP64_WIRE_LEN] {
        let mut out = [0u8; IOVEC_LP64_WIRE_LEN];
        out[IOVEC_LP64_OFF_BASE..IOVEC_LP64_OFF_BASE + 8]
            .copy_from_slice(&self.iov_base.to_le_bytes());
        out[IOVEC_LP64_OFF_LEN..IOVEC_LP64_OFF_LEN + 8]
            .copy_from_slice(&self.iov_len.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOVEC_LP64_WIRE_LEN {
            return None;
        }
        let iov_base = u64::from_le_bytes([
            raw[IOVEC_LP64_OFF_BASE],
            raw[IOVEC_LP64_OFF_BASE + 1],
            raw[IOVEC_LP64_OFF_BASE + 2],
            raw[IOVEC_LP64_OFF_BASE + 3],
            raw[IOVEC_LP64_OFF_BASE + 4],
            raw[IOVEC_LP64_OFF_BASE + 5],
            raw[IOVEC_LP64_OFF_BASE + 6],
            raw[IOVEC_LP64_OFF_BASE + 7],
        ]);
        let iov_len = u64::from_le_bytes([
            raw[IOVEC_LP64_OFF_LEN],
            raw[IOVEC_LP64_OFF_LEN + 1],
            raw[IOVEC_LP64_OFF_LEN + 2],
            raw[IOVEC_LP64_OFF_LEN + 3],
            raw[IOVEC_LP64_OFF_LEN + 4],
            raw[IOVEC_LP64_OFF_LEN + 5],
            raw[IOVEC_LP64_OFF_LEN + 6],
            raw[IOVEC_LP64_OFF_LEN + 7],
        ]);
        Some(Self { iov_base, iov_len })
    }
}
