#![forbid(unsafe_code)]

//! Stage M96 (`v18.1.0`) & Phase LVII (`M282a`, `v56.0.0` GA) — Darwin / POSIX Asynchronous I/O
//! (`xnu/bsd/sys/aio.h`, `xnu/bsd/kern/kern_aio.c`) Syscall Numbers (`#313..#320`, `#421`),
//! `CTL_KERN` Leaf OID (`sysctl kern.posix_aio_summary` `[1, 177]`), Mode/Opcode Constants,
//! `16 MiB` APFS Checkpoint Transfer Ceiling, and 80-Byte LP64 `struct aiocb` (`Aiocb64Wire`) Wire Codec.

/// Darwin BSD syscall `#313 aio_fsync(int op, struct aiocb *aiocbp)`.
pub const SYS_AIO_FSYNC_NUM: u32 = 313;

/// Darwin BSD syscall `#314 aio_return(struct aiocb *aiocbp)`.
pub const SYS_AIO_RETURN_NUM: u32 = 314;

/// Darwin BSD syscall `#315 aio_suspend(const struct aiocb *const list[], int nent, const struct timespec *timeoutp)`.
pub const SYS_AIO_SUSPEND_NUM: u32 = 315;

/// Darwin BSD syscall `#316 aio_cancel(int fd, struct aiocb *aiocbp)`.
pub const SYS_AIO_CANCEL_NUM: u32 = 316;

/// Darwin BSD syscall `#317 aio_error(const struct aiocb *aiocbp)`.
pub const SYS_AIO_ERROR_NUM: u32 = 317;

/// Darwin BSD syscall `#318 aio_read(struct aiocb *aiocbp)`.
pub const SYS_AIO_READ_NUM: u32 = 318;

/// Darwin BSD syscall `#319 aio_write(struct aiocb *aiocbp)`.
pub const SYS_AIO_WRITE_NUM: u32 = 319;

/// Darwin BSD syscall `#320 lio_listio(int mode, struct aiocb *const list[], int nent, struct sigevent *sigp)`.
pub const SYS_LIO_LISTIO_NUM: u32 = 320;

/// Darwin BSD syscall `#421 aio_suspend_nocancel(const struct aiocb *const list[], int nent, const struct timespec *timeoutp)`.
pub const SYS_AIO_SUSPEND_NOCANCEL_NUM: u32 = 421;

/// `CTL_KERN` leaf OID for `sysctl kern.posix_aio_summary` (`[1, 177]`).
pub const KERN_POSIX_AIO_SUMMARY_OID: i32 = 177;
pub const CTL_KERN_POSIX_AIO_SUMMARY: i32 = KERN_POSIX_AIO_SUMMARY_OID;

/// `aio_cancel()` return values verbatim from `xnu-12377.121.6/bsd/sys/aio.h` (lines 123-132).
pub const AIO_ALLDONE: i32 = 0x1;
pub const AIO_CANCELED: i32 = 0x2;
pub const AIO_NOTCANCELED: i32 = 0x4;

/// `lio_listio()` element operation codes (`aiocb.aio_lio_opcode`,
/// verbatim from `xnu-12377.121.6/bsd/sys/aio.h` lines 139-141).
pub const LIO_NOP: i32 = 0x0;
pub const LIO_READ: i32 = 0x1;
pub const LIO_WRITE: i32 = 0x2;

/// `lio_listio()` synchronization modes (`xnu/bsd/sys/aio.h`).
pub const LIO_NOWAIT: i32 = 0x1;
pub const LIO_WAIT: i32 = 0x2;

/// Darwin `_AIO_LISTIO_MAX` (`16`) maximum control blocks per `lio_listio` / `aio_suspend` call.
pub const AIO_LISTIO_MAX: usize = 16;

/// Maximum per-request synchronous transfer slice (`16 MiB` for `newfs_apfs` / `fsck_apfs` checkpoint rings).
pub const AIO_MAX_TRANSFER_LEN: usize = 16 * 1024 * 1024;

/// Darwin `fcntl.h` synchronization flags accepted by `#313 aio_fsync(op, aiocbp)`.
pub const O_SYNC_AIO: i32 = 0x0080;
pub const O_DSYNC_AIO: i32 = 0x400000;

/// Canonical LP64 Darwin `struct aiocb` wire size (`80` bytes).
pub const AIOCB64_WIRE_LEN: usize = 80;

/// Canonical LP64 pointer slot width (`8` bytes) inside `aiocblist[]`.
pub const AIO_PTR64_WIRE_LEN: usize = 8;

/// Canonical LP64 `struct timespec` wire size (`16` bytes: `tv_sec: i64, tv_nsec: i64`).
pub const AIO_TIMESPEC64_WIRE_LEN: usize = 16;

/// Nanoseconds per second bound (`1_000_000_000`) for `timespec.tv_nsec` validation.
pub const AIO_NSEC_PER_SEC: i64 = 1_000_000_000;

/// 80-byte LP64 Darwin `struct aiocb` (`xnu/bsd/sys/aio.h`) wire representation:
/// - `[0..4]`   `aio_fildes: i32`
/// - `[4..8]`   `_pad0: u32`
/// - `[8..16]`  `aio_offset: i64`
/// - `[16..24]` `aio_buf: u64`
/// - `[24..32]` `aio_nbytes: u64`
/// - `[32..36]` `aio_reqprio: i32`
/// - `[36..68]` `aio_sigevent: [u8; 32]`
/// - `[68..72]` `aio_lio_opcode: i32`
/// - `[72..80]` `_pad1: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aiocb64Wire {
    pub aio_fildes: i32,
    pub _pad0: u32,
    pub aio_offset: i64,
    pub aio_buf: u64,
    pub aio_nbytes: u64,
    pub aio_reqprio: i32,
    pub aio_sigevent: [u8; 32],
    pub aio_lio_opcode: i32,
    pub _pad1: u64,
}

const _: () = assert!(core::mem::size_of::<Aiocb64Wire>() == AIOCB64_WIRE_LEN);

impl Default for Aiocb64Wire {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl Aiocb64Wire {
    pub const SIZE: usize = AIOCB64_WIRE_LEN;

    /// Returns a zero-initialized 80-byte `Aiocb64Wire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            aio_fildes: 0,
            _pad0: 0,
            aio_offset: 0,
            aio_buf: 0,
            aio_nbytes: 0,
            aio_reqprio: 0,
            aio_sigevent: [0u8; 32],
            aio_lio_opcode: 0,
            _pad1: 0,
        }
    }

    /// Constructs an `Aiocb64Wire` for read/write/listio submission.
    #[inline]
    pub const fn new_rw(
        aio_fildes: i32,
        aio_offset: i64,
        aio_buf: u64,
        aio_nbytes: u64,
        aio_lio_opcode: i32,
    ) -> Self {
        Self {
            aio_fildes,
            _pad0: 0,
            aio_offset,
            aio_buf,
            aio_nbytes,
            aio_reqprio: 0,
            aio_sigevent: [0u8; 32],
            aio_lio_opcode,
            _pad1: 0,
        }
    }

    /// Encodes `self` into an 80-byte little-endian LP64 Darwin `struct aiocb` byte array.
    #[inline]
    pub fn encode(&self) -> [u8; 80] {
        let mut out = [0u8; AIOCB64_WIRE_LEN];
        out[0..4].copy_from_slice(&self.aio_fildes.to_le_bytes());
        out[4..8].copy_from_slice(&self._pad0.to_le_bytes());
        out[8..16].copy_from_slice(&self.aio_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.aio_buf.to_le_bytes());
        out[24..32].copy_from_slice(&self.aio_nbytes.to_le_bytes());
        out[32..36].copy_from_slice(&self.aio_reqprio.to_le_bytes());
        out[36..68].copy_from_slice(&self.aio_sigevent);
        out[68..72].copy_from_slice(&self.aio_lio_opcode.to_le_bytes());
        out[72..80].copy_from_slice(&self._pad1.to_le_bytes());
        out
    }

    /// Decodes an 80-byte little-endian LP64 Darwin `Aiocb64Wire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < AIOCB64_WIRE_LEN {
            return None;
        }
        let mut sigev = [0u8; 32];
        sigev.copy_from_slice(&raw[36..68]);
        Some(Self {
            aio_fildes: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            _pad0: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            aio_offset: i64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            aio_buf: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            aio_nbytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            aio_reqprio: i32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            aio_sigevent: sigev,
            aio_lio_opcode: i32::from_le_bytes([raw[68], raw[69], raw[70], raw[71]]),
            _pad1: u64::from_le_bytes([
                raw[72], raw[73], raw[74], raw[75], raw[76], raw[77], raw[78], raw[79],
            ]),
        })
    }
}

/// 16-byte LP64 `struct timespec` wire helper for `#315 aio_suspend` / `#421 aio_suspend_nocancel`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AioTimespec64Wire {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

const _: () = assert!(core::mem::size_of::<AioTimespec64Wire>() == AIO_TIMESPEC64_WIRE_LEN);

impl AioTimespec64Wire {
    /// Decodes a 16-byte LP64 `timespec` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < AIO_TIMESPEC64_WIRE_LEN {
            return None;
        }
        Some(Self {
            tv_sec: i64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            tv_nsec: i64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }

    /// Returns `true` iff `tv_sec >= 0` and `0 <= tv_nsec < 1_000_000_000`.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.tv_sec >= 0 && self.tv_nsec >= 0 && self.tv_nsec < AIO_NSEC_PER_SEC
    }
}

// ---------------------------------------------------------------------------
// Wave 26 Phase 160 — Darwin 25 `bsd/sys/signal.h` `SIGEV_*` & AIO Validators
// ---------------------------------------------------------------------------

/// `struct sigevent.sigev_notify` values verbatim from `xnu-12377.121.6/bsd/sys/signal.h`.
pub const SIGEV_NONE: i32 = 0;
pub const SIGEV_SIGNAL: i32 = 1;
pub const SIGEV_THREAD: i32 = 3;
pub const SIGEV_KEVENT: i32 = 4;

/// Returns `true` if `opcode` is a valid `lio_listio()` element opcode (`LIO_NOP`, `LIO_WRITE`, `LIO_READ`).
#[inline]
pub const fn is_valid_aio_lio_opcode(opcode: i32) -> bool {
    matches!(opcode, LIO_NOP | LIO_WRITE | LIO_READ)
}

/// Returns `true` if `mode` is a valid `lio_listio()` synchronization mode (`LIO_NOWAIT`, `LIO_WAIT`).
#[inline]
pub const fn is_valid_aio_lio_mode(mode: i32) -> bool {
    matches!(mode, LIO_NOWAIT | LIO_WAIT)
}

/// Returns `true` if `notify` is a valid Darwin `sigevent.sigev_notify` value (`bsd/sys/signal.h`).
#[inline]
pub const fn is_valid_darwin_sigev_notify(notify: i32) -> bool {
    matches!(notify, SIGEV_NONE | SIGEV_SIGNAL | SIGEV_THREAD | SIGEV_KEVENT)
}
