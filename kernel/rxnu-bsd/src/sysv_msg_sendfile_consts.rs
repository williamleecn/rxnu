#![forbid(unsafe_code)]

//! Stage M97 (`v18.2.0`) — Darwin System V Message Queues (`#258 msgctl`, `#259 msgget`,
//! `#260 msgsnd`, `#261 msgrcv`, `#418 msgsnd_nocancel`, `#419 msgrcv_nocancel`), Zero-Copy
//! `#337 sendfile` (`sf_hdtr` Header/Trailer Scatter-Gather Framing), &
//! `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`) ABI Constants and LP64 Wire Codecs.

/// Darwin BSD `#258 msgctl(int msqid, int cmd, struct msqid_ds *buf)` syscall number.
pub const SYS_MSGCTL_NUM: u32 = 258;

/// Darwin BSD `#259 msgget(key_t key, int msgflg)` syscall number.
pub const SYS_MSGGET_NUM: u32 = 259;

/// Darwin BSD `#260 msgsnd(int msqid, const void *msgp, size_t msgsz, int msgflg)` syscall number.
pub const SYS_MSGSND_NUM: u32 = 260;

/// Darwin BSD `#261 msgrcv(int msqid, void *msgp, size_t msgsz, long msgtyp, int msgflg)` syscall number.
pub const SYS_MSGRCV_NUM: u32 = 261;

/// Darwin BSD `#337 sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags)` syscall number.
pub const SYS_SENDFILE_NUM: u32 = 337;

/// Darwin BSD `#418 msgsnd_nocancel` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_MSGSND_NOCANCEL_NUM: u32 = 418;

/// Darwin BSD `#419 msgrcv_nocancel` syscall number (`xnu/bsd/kern/syscalls.master`).
pub const SYS_MSGRCV_NOCANCEL_NUM: u32 = 419;

/// `CTL_KERN` leaf OID for `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`).
pub const KERN_SYSV_MSG_SENDFILE_SUMMARY_OID: i32 = 178;
pub const CTL_KERN_SYSV_MSG_SENDFILE_SUMMARY: i32 = KERN_SYSV_MSG_SENDFILE_SUMMARY_OID;

/// System V IPC private key sentinel (`xnu/bsd/sys/ipc.h`: `IPC_PRIVATE = 0`).
pub const IPC_PRIVATE: i32 = 0;

/// System V IPC creation & non-blocking flags (`xnu/bsd/sys/ipc.h`).
pub const IPC_CREAT: i32 = 0o01000;
pub const IPC_EXCL: i32 = 0o02000;
pub const IPC_NOWAIT: i32 = 0o04000;

/// System V IPC `msgctl` commands (`xnu/bsd/sys/ipc.h`).
pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;

/// System V `msgrcv` truncation-allowed flag (`xnu/bsd/sys/msg.h`: `MSG_NOERROR = 010000`).
pub const MSG_NOERROR: i32 = 0o10000;

/// Maximum payload byte length of a single System V message (`MSGMAX = 8192`).
pub const SYSV_MSG_MAX_SIZE: usize = 8192;

/// Default per-queue byte capacity (`MSGMNB = 65536`).
pub const SYSV_MSQ_DEFAULT_QBYTES: u64 = 65_536;

/// Maximum concurrent active System V message queues (`MSGMNI = 64`).
pub const SYSV_MAX_QUEUES: usize = 64;

/// Initial monotonic `msqid` allocated by `#259 msgget` (`>= 100`).
pub const SYSV_MSQID_BASE: i32 = 100;

/// LP64 wire length of the leading `long mtype` header in `struct mymsg` (`8` bytes).
pub const SYSV_MTYPE_WIRE_LEN: usize = 8;

/// Permission mode bitmask (`0o777`) stored in `ipc_perm.mode`.
pub const SYSV_PERM_MODE_MASK: u16 = 0o777;

/// LP64 wire size of Darwin `struct user64_msqid_ds` (`120` bytes in `xnu/bsd/sys/msg.h`).
pub const MSQID_DS64_WIRE_LEN: usize = 120;

/// LP64 wire size of Darwin `struct sf_hdtr` (`32` bytes in `xnu/bsd/sys/socket.h`).
pub const SF_HDTR64_WIRE_LEN: usize = 32;

/// LP64 wire size of a single `struct iovec` (`16` bytes: `[0..8] iov_base`, `[8..16] iov_len`).
pub const SENDFILE_IOVEC64_WIRE_LEN: usize = 16;

/// Maximum scatter-gather `iovec` descriptors accepted per `headers` or `trailers` array in `sf_hdtr`.
pub const SENDFILE_MAX_IOVECS: usize = 64;

/// High-water mark (`16 MiB`) on an assembled `sendfile` header + file + trailer frame.
pub const SENDFILE_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Exact 120-byte Darwin LP64 `struct user64_msqid_ds` (`xnu/bsd/sys/msg.h`):
/// - `[0..24]`   `msg_perm` (`uid: u32, gid: u32, cuid: u32, cgid: u32, mode: u16, seq: u16, key: i32`)
/// - `[24..32]`  `msg_first: u64`
/// - `[32..40]`  `msg_last: u64`
/// - `[40..48]`  `msg_cbytes: u64`
/// - `[48..56]`  `msg_qnum: u64`
/// - `[56..64]`  `msg_qbytes: u64`
/// - `[64..68]`  `msg_lspid: i32`
/// - `[68..72]`  `msg_lrpid: i32`
/// - `[72..80]`  `msg_stime: i64`
/// - `[80..84]`  `msg_pad1: i32`
/// - `[84..88]`  `_pad_a: i32`
/// - `[88..96]`  `msg_rtime: i64`
/// - `[96..104]` `msg_pad2: i64`
/// - `[104..112]` `msg_ctime: i64`
/// - `[112..120]` `msg_pad3: i64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MsqidDs64Wire {
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u16,
    pub seq: u16,
    pub key: i32,
    pub msg_first: u64,
    pub msg_last: u64,
    pub msg_cbytes: u64,
    pub msg_qnum: u64,
    pub msg_qbytes: u64,
    pub msg_lspid: i32,
    pub msg_lrpid: i32,
    pub msg_stime: i64,
    pub msg_pad1: i32,
    pub _pad_a: i32,
    pub msg_rtime: i64,
    pub msg_pad2: i64,
    pub msg_ctime: i64,
    pub msg_pad3: i64,
}

const _: () = assert!(core::mem::size_of::<MsqidDs64Wire>() == MSQID_DS64_WIRE_LEN);

impl MsqidDs64Wire {
    pub const SIZE: usize = MSQID_DS64_WIRE_LEN;

    /// Encodes `self` into the exact 120-byte little-endian Darwin LP64 `user64_msqid_ds` layout.
    #[inline]
    pub fn encode(&self) -> [u8; MSQID_DS64_WIRE_LEN] {
        let mut out = [0u8; MSQID_DS64_WIRE_LEN];
        out[0..4].copy_from_slice(&self.uid.to_le_bytes());
        out[4..8].copy_from_slice(&self.gid.to_le_bytes());
        out[8..12].copy_from_slice(&self.cuid.to_le_bytes());
        out[12..16].copy_from_slice(&self.cgid.to_le_bytes());
        out[16..18].copy_from_slice(&self.mode.to_le_bytes());
        out[18..20].copy_from_slice(&self.seq.to_le_bytes());
        out[20..24].copy_from_slice(&self.key.to_le_bytes());
        out[24..32].copy_from_slice(&self.msg_first.to_le_bytes());
        out[32..40].copy_from_slice(&self.msg_last.to_le_bytes());
        out[40..48].copy_from_slice(&self.msg_cbytes.to_le_bytes());
        out[48..56].copy_from_slice(&self.msg_qnum.to_le_bytes());
        out[56..64].copy_from_slice(&self.msg_qbytes.to_le_bytes());
        out[64..68].copy_from_slice(&self.msg_lspid.to_le_bytes());
        out[68..72].copy_from_slice(&self.msg_lrpid.to_le_bytes());
        out[72..80].copy_from_slice(&self.msg_stime.to_le_bytes());
        out[80..84].copy_from_slice(&self.msg_pad1.to_le_bytes());
        out[84..88].copy_from_slice(&self._pad_a.to_le_bytes());
        out[88..96].copy_from_slice(&self.msg_rtime.to_le_bytes());
        out[96..104].copy_from_slice(&self.msg_pad2.to_le_bytes());
        out[104..112].copy_from_slice(&self.msg_ctime.to_le_bytes());
        out[112..120].copy_from_slice(&self.msg_pad3.to_le_bytes());
        out
    }

    /// Decodes a 120-byte little-endian Darwin LP64 `user64_msqid_ds` wire slice.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MSQID_DS64_WIRE_LEN {
            return None;
        }
        Some(Self {
            uid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            gid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            cuid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cgid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mode: u16::from_le_bytes([raw[16], raw[17]]),
            seq: u16::from_le_bytes([raw[18], raw[19]]),
            key: i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            msg_first: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            msg_last: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            msg_cbytes: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            msg_qnum: u64::from_le_bytes([
                raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
            ]),
            msg_qbytes: u64::from_le_bytes([
                raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
            ]),
            msg_lspid: i32::from_le_bytes([raw[64], raw[65], raw[66], raw[67]]),
            msg_lrpid: i32::from_le_bytes([raw[68], raw[69], raw[70], raw[71]]),
            msg_stime: i64::from_le_bytes([
                raw[72], raw[73], raw[74], raw[75], raw[76], raw[77], raw[78], raw[79],
            ]),
            msg_pad1: i32::from_le_bytes([raw[80], raw[81], raw[82], raw[83]]),
            _pad_a: i32::from_le_bytes([raw[84], raw[85], raw[86], raw[87]]),
            msg_rtime: i64::from_le_bytes([
                raw[88], raw[89], raw[90], raw[91], raw[92], raw[93], raw[94], raw[95],
            ]),
            msg_pad2: i64::from_le_bytes([
                raw[96], raw[97], raw[98], raw[99], raw[100], raw[101], raw[102], raw[103],
            ]),
            msg_ctime: i64::from_le_bytes([
                raw[104], raw[105], raw[106], raw[107], raw[108], raw[109], raw[110], raw[111],
            ]),
            msg_pad3: i64::from_le_bytes([
                raw[112], raw[113], raw[114], raw[115], raw[116], raw[117], raw[118], raw[119],
            ]),
        })
    }
}

/// Exact 32-byte Darwin LP64 `struct sf_hdtr` (`xnu/bsd/sys/socket.h`):
/// - `[0..8]`   `headers_va: u64` (`struct iovec *headers`)
/// - `[8..12]`  `hdr_cnt: i32`
/// - `[12..16]` `_pad0: i32`
/// - `[16..24]` `trailers_va: u64` (`struct iovec *trailers`)
/// - `[24..28]` `trl_cnt: i32`
/// - `[28..32]` `_pad1: i32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SfHdtr64Wire {
    pub headers_va: u64,
    pub hdr_cnt: i32,
    pub _pad0: i32,
    pub trailers_va: u64,
    pub trl_cnt: i32,
    pub _pad1: i32,
}

const _: () = assert!(core::mem::size_of::<SfHdtr64Wire>() == SF_HDTR64_WIRE_LEN);

impl SfHdtr64Wire {
    pub const SIZE: usize = SF_HDTR64_WIRE_LEN;

    /// Encodes `self` into the exact 32-byte little-endian Darwin LP64 `struct sf_hdtr` layout.
    #[inline]
    pub fn encode(&self) -> [u8; SF_HDTR64_WIRE_LEN] {
        let mut out = [0u8; SF_HDTR64_WIRE_LEN];
        out[0..8].copy_from_slice(&self.headers_va.to_le_bytes());
        out[8..12].copy_from_slice(&self.hdr_cnt.to_le_bytes());
        out[12..16].copy_from_slice(&self._pad0.to_le_bytes());
        out[16..24].copy_from_slice(&self.trailers_va.to_le_bytes());
        out[24..28].copy_from_slice(&self.trl_cnt.to_le_bytes());
        out[28..32].copy_from_slice(&self._pad1.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian Darwin LP64 `struct sf_hdtr` wire slice.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SF_HDTR64_WIRE_LEN {
            return None;
        }
        Some(Self {
            headers_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            hdr_cnt: i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            _pad0: i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            trailers_va: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            trl_cnt: i32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            _pad1: i32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// Exact 16-byte Darwin LP64 `struct iovec` (`[0..8] iov_base: u64`, `[8..16] iov_len: u64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SendfileIoVec64Wire {
    pub iov_base: u64,
    pub iov_len: u64,
}

const _: () = assert!(core::mem::size_of::<SendfileIoVec64Wire>() == SENDFILE_IOVEC64_WIRE_LEN);

impl SendfileIoVec64Wire {
    pub const SIZE: usize = SENDFILE_IOVEC64_WIRE_LEN;

    #[inline]
    pub fn encode(&self) -> [u8; SENDFILE_IOVEC64_WIRE_LEN] {
        let mut out = [0u8; SENDFILE_IOVEC64_WIRE_LEN];
        out[0..8].copy_from_slice(&self.iov_base.to_le_bytes());
        out[8..16].copy_from_slice(&self.iov_len.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SENDFILE_IOVEC64_WIRE_LEN {
            return None;
        }
        Some(Self {
            iov_base: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            iov_len: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}
