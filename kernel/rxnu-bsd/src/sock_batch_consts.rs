#![forbid(unsafe_code)]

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

// ---------------------------------------------------------------------------
// Wave 27 Phase 166 — Darwin 25 `bsd/sys/{un,socketvar,mbuf,domain,protosw}.h` Parity
// Source: `xnu-12377.121.6`
// ---------------------------------------------------------------------------

/// `bsd/sys/un.h`: `SOL_LOCAL` level number and `LOCAL_PEER*` socket options.
pub const SOL_LOCAL: i32 = 0;
pub const LOCAL_PEERCRED: i32 = 0x001;
pub const LOCAL_PEERPID: i32 = 0x002;
pub const LOCAL_PEEREPID: i32 = 0x003;
pub const LOCAL_PEERUUID: i32 = 0x004;
pub const LOCAL_PEEREUUID: i32 = 0x005;
pub const LOCAL_PEERTOKEN: i32 = 0x006;

/// `bsd/sys/un.h`: `struct sockaddr_un.sun_path` length (`104` bytes).
pub const UNIX_SUN_PATH_LEN: usize = 104;
/// `bsd/sys/ucred.h`: `XUCRED_VERSION` (`0`).
pub const XUCRED_VERSION: u32 = 0;
/// `AF_UNIX` address family value (`1`).
pub const AF_UNIX_DARWIN: u8 = 1;

/// `bsd/sys/socketvar.h` socket state flags (`so_state`, lines 393-410).
pub const SS_NOFDREF: u32 = 0x0001;
pub const SS_ISCONNECTED: u32 = 0x0002;
pub const SS_ISCONNECTING: u32 = 0x0004;
pub const SS_ISDISCONNECTING: u32 = 0x0008;
pub const SS_CANTSENDMORE: u32 = 0x0010;
pub const SS_CANTRCVMORE: u32 = 0x0020;
pub const SS_RCVATMARK: u32 = 0x0040;
pub const SS_PRIV: u32 = 0x0080;
pub const SS_NBIO: u32 = 0x0100;
pub const SS_ASYNC: u32 = 0x0200;
pub const SS_ISCONFIRMING: u32 = 0x0400;
pub const SS_INCOMP: u32 = 0x0800;
pub const SS_COMP: u32 = 0x1000;
pub const SS_ISDISCONNECTED: u32 = 0x2000;
pub const SS_DRAINING: u32 = 0x4000;
pub const SS_DEFUNCT: u32 = 0x8000;

/// Compatibility aliases matching Darwin `so_state` bits (`xnu-12377.121.6/bsd/sys/socketvar.h`).
/// Note: Darwin 25 defines these under `SS_*` rather than FreeBSD's `SBS_*`.
pub const SBS_CANTSENDMORE: u32 = SS_CANTSENDMORE;
pub const SBS_CANTRCVMORE: u32 = SS_CANTRCVMORE;
pub const SBS_RCVATMARK: u32 = SS_RCVATMARK;

/// `bsd/sys/socketvar.h` socket buffer limits and flags (lines 193-214).
pub const SB_MAX: usize = 8192 * 1024;
pub const SB_MSIZE_ADJ: usize = 256;
pub const LOW_SB_MAX: usize = 2 * 9 * 1024;
pub const SB_LOCK: u32 = 0x1;
pub const SB_NOINTR: u32 = 0x2;
pub const SB_RECV: u32 = 0x4;
pub const SB_SEL: u32 = 0x8;
pub const SB_ASYNC: u32 = 0x10;
pub const SB_UPCALL: u32 = 0x20;
pub const SB_KNOTE: u32 = 0x40;
pub const SB_DROP: u32 = 0x80;
pub const SB_UNIX: u32 = 0x100;
pub const SB_USRSIZE: u32 = 0x200;
pub const SB_AUTOSIZE: u32 = 0x400;
pub const SB_TRIM: u32 = 0x800;
pub const SB_NOCOMPRESS: u32 = 0x1000;
pub const SB_SNDBYTE_CNT: u32 = 0x2000;
pub const SB_UPCALL_LOCK: u32 = 0x4000;
pub const SB_LIMITED: u32 = 0x8000;
pub const SB_KCTL: u32 = 0x10000;
pub const SB_SENDHEAD: u32 = 0x20000;

/// `bsd/{i386,arm}/param.h` mbuf and cluster byte sizes.
pub const MSIZE: usize = 256;
pub const MCLBYTES: usize = 2048;
pub const MBIGCLBYTES: usize = 4096;
pub const M16KCLBYTES: usize = 16384;

/// `bsd/sys/mbuf.h` mbuf & pkthdr flags (lines 724-741).
pub const M_EXT: u16 = 0x0001;
pub const M_PKTHDR: u16 = 0x0002;
pub const M_EOR: u16 = 0x0004;
pub const M_PROTO1: u16 = 0x0008;
pub const M_PROTO2: u16 = 0x0010;
pub const M_PROTO3: u16 = 0x0020;
pub const M_LOOP: u16 = 0x0040;
pub const M_PROTO5: u16 = 0x0080;
pub const M_BCAST: u16 = 0x0100;
pub const M_MCAST: u16 = 0x0200;
pub const M_FRAG: u16 = 0x0400;
pub const M_FIRSTFRAG: u16 = 0x0800;
pub const M_LASTFRAG: u16 = 0x1000;
pub const M_PROMISC: u16 = 0x2000;
pub const M_HASFCS: u16 = 0x4000;
pub const M_TAGHDR: u16 = 0x8000;

/// `bsd/sys/mbuf.h` mbuf types (`MT_FREE`..`MT_MAX`, lines 826-842).
pub const MT_FREE: u16 = 0;
pub const MT_DATA: u16 = 1;
pub const MT_HEADER: u16 = 2;
pub const MT_SOCKET: u16 = 3;
pub const MT_PCB: u16 = 4;
pub const MT_RTABLE: u16 = 5;
pub const MT_HTABLE: u16 = 6;
pub const MT_ATABLE: u16 = 7;
pub const MT_SONAME: u16 = 8;
pub const MT_SOOPTS: u16 = 10;
pub const MT_FTABLE: u16 = 11;
pub const MT_RIGHTS: u16 = 12;
pub const MT_IFADDR: u16 = 13;
pub const MT_CONTROL: u16 = 14;
pub const MT_OOBDATA: u16 = 15;
pub const MT_TAG: u16 = 16;
pub const MT_MAX: u16 = 32;

/// `bsd/sys/kpi_mbuf.h` `mbuf_how_t` allocation wait flags (lines 249-250).
pub const MBUF_WAITOK: u32 = 0;
pub const MBUF_DONTWAIT: u32 = 1;

/// `bsd/sys/domain.h` domain flags (lines 163-170).
pub const DOM_REENTRANT: u32 = 0x1;
pub const DOM_INITIALIZED: u32 = 0x2;
pub const DOM_ATTACHED: u32 = 0x4;
pub const DOM_OLD: u32 = 0x1000_0000;
pub const DOMF_USERFLAGS: u32 = DOM_REENTRANT;

/// `bsd/sys/protosw.h` protocol flags (`pr_flags`, lines 321-338).
pub const PR_ATOMIC: u32 = 0x01;
pub const PR_ADDR: u32 = 0x02;
pub const PR_CONNREQUIRED: u32 = 0x04;
pub const PR_WANTRCVD: u32 = 0x08;
pub const PR_RIGHTS: u32 = 0x10;
pub const PR_IMPLOPCL: u32 = 0x20;
pub const PR_LASTHDR: u32 = 0x40;
pub const PR_PROTOLOCK: u32 = 0x80;
pub const PR_PCBLOCK: u32 = 0x100;
pub const PR_DISPOSE: u32 = 0x200;
pub const PR_INITIALIZED: u32 = 0x400;
pub const PR_ATTACHED: u32 = 0x800;
pub const PR_MULTICONN: u32 = 0x1000;
pub const PR_EVCONNINFO: u32 = 0x2000;
pub const PR_PRECONN_WRITE: u32 = 0x4000;
pub const PR_DATA_IDEMPOTENT: u32 = 0x8000;
pub const PR_OLD: u32 = 0x1000_0000;

/// Parses a Darwin `struct sockaddr_un` wire slice and returns its `sun_path` bytes
/// (without any trailing NUL terminator). Returns `None` if `sun_len < 2`, `sun_len`
/// exceeds `bytes.len()` or `2 + UNIX_SUN_PATH_LEN`, or `sun_family != AF_UNIX (1)`.
#[inline]
pub fn parse_sockaddr_un_path(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 2 {
        return None;
    }
    let sun_len = bytes[0] as usize;
    let sun_family = bytes[1];
    if sun_family != AF_UNIX_DARWIN || sun_len < 2 || sun_len > bytes.len() {
        return None;
    }
    if sun_len > 2 + UNIX_SUN_PATH_LEN {
        return None;
    }
    let raw_path = &bytes[2..sun_len];
    let end = raw_path
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_path.len());
    Some(&raw_path[..end])
}
