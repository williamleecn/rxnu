#![forbid(unsafe_code)]

//! `rxnu-bsd::ipc_tty` — 100% `#![forbid(unsafe_code)]` Anonymous POSIX Pipes (`pipe` `#42` with
//! dual reader/writer reference counting & `EPIPE`) and Multi-Instance Master/Slave Pseudo-Terminals
//! (`pty`: `/dev/ptmx` <-> `/dev/ttys000 .. /dev/ttys063`, `/dev/console`, `/dev/ttyv0`)
//! with complete 72-byte Darwin LP64 `struct termios` (`ICANON`, `ECHO`, `ISIG`, `VMIN`/`VTIME`,
//! `TIOCSCTTY`/`TIOCNOTTY`/`TIOCGPGRP`/`TIOCSPGRP`/`TIOCGWINSZ`/`TIOCSWINSZ`)!

mod pty_pair;

pub use self::pty_pair::PtyPair;
use crate::errno::{BsdResult, Errno};
pub use crate::tty_consts::*;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};

const PTY_HANDLE_SHARDS: usize = 16;

#[repr(align(64))]
struct AlignedPtyHandleShard(IrqRwLock<BTreeMap<u64, Weak<PtyPair>>>);

impl AlignedPtyHandleShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn pty_handle_shard_index(hid: u64) -> usize {
    let mut z = hid.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (PTY_HANDLE_SHARDS - 1)
}

pub(super) struct ShardedPtyHandleRegistry {
    shards: [AlignedPtyHandleShard; PTY_HANDLE_SHARDS],
}

impl ShardedPtyHandleRegistry {
    const fn new() -> Self {
        Self {
            shards: [
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
                AlignedPtyHandleShard::new(), AlignedPtyHandleShard::new(),
            ],
        }
    }

    #[inline]
    fn shard(&self, hid: u64) -> &IrqRwLock<BTreeMap<u64, Weak<PtyPair>>> {
        &self.shards[pty_handle_shard_index(hid)].0
    }

    #[inline]
    pub(super) fn get(&self, hid: u64) -> Option<Arc<PtyPair>> {
        self.shard(hid).read().get(&hid).and_then(Weak::upgrade)
    }

    /// Compatibility wrapper for `pty_pair.rs` (`PTY_HANDLE_REGISTRY.lock()`).
    #[inline]
    pub(super) fn lock(&self) -> PtyRegistryWriteProxy<'_> {
        PtyRegistryWriteProxy { reg: self }
    }
}

pub(super) struct PtyRegistryWriteProxy<'a> {
    reg: &'a ShardedPtyHandleRegistry,
}

impl PtyRegistryWriteProxy<'_> {
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.reg.shards.iter().map(|s| s.0.read().len()).sum()
    }

    #[inline]
    pub(super) fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&u64, &mut Weak<PtyPair>) -> bool,
    {
        for s in &self.reg.shards {
            s.0.write().retain(&mut f);
        }
    }

    #[inline]
    pub(super) fn insert(&mut self, hid: u64, weak: Weak<PtyPair>) {
        let mut shard = self.reg.shard(hid).write();
        if shard.len() >= 16 {
            shard.retain(|_, w| w.strong_count() > 0);
        }
        shard.insert(hid, weak);
    }
}

static NEXT_PIPE_HANDLE_ID: AtomicU64 = AtomicU64::new(0x5049_5045_0000);
pub(super) static NEXT_PTY_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static PTY_HANDLE_REGISTRY: ShardedPtyHandleRegistry = ShardedPtyHandleRegistry::new();

#[inline]
pub(super) fn insert_holder_pid(slots: &mut [u32; 4], overflow: &mut bool, pid: u32) {
    if pid == 0 || *overflow {
        return;
    }
    for s in slots.iter_mut() {
        if *s == pid {
            return;
        }
        if *s == 0 {
            *s = pid;
            return;
        }
    }
    *overflow = true;
}

/// Resolves a tagged PTY `EVFILT_READ` identifier (`"__pty_m:<id>"` or `"__pty_s:<id>"`)
/// to `(exact_readable_bytes, peer_closed_eof)` without locking `FdTable`.
pub fn poll_pty_evfilt_read(tag: &str) -> Option<(usize, bool)> {
    let (is_master, id_str) = if let Some(rest) = tag.strip_prefix("__pty_m:") {
        (true, rest)
    } else if let Some(rest) = tag.strip_prefix("__pty_s:") {
        (false, rest)
    } else {
        return None;
    };
    let hid = id_str.parse::<u64>().ok()?;
    let pty = PTY_HANDLE_REGISTRY.get(hid)?;
    if is_master {
        Some((pty.readable_master_bytes(), pty.is_slave_closed_eof()))
    } else {
        let peer_eof = pty.is_master_closed_eof();
        let rd = if peer_eof {
            pty.raw_slave_unread_bytes()
        } else {
            pty.readable_slave_bytes()
        };
        Some((rd, peer_eof))
    }
}

/// 72-byte Darwin `x86_64` LP64 `struct termios` wire layout (`xnu/bsd/sys/termios.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinTermios {
    pub c_iflag: u64,
    pub c_oflag: u64,
    pub c_cflag: u64,
    pub c_lflag: u64,
    pub c_cc: [u8; NCCS],
    pub c_ispeed: u64,
    pub c_ospeed: u64,
}

impl Default for DarwinTermios {
    fn default() -> Self {
        let mut cc = [POSIX_VDISABLE; NCCS];
        cc[VEOF] = 0x04;     // ^D
        cc[VERASE] = 0x7F;   // DEL (^?)
        cc[VWERASE] = 0x17;  // ^W
        cc[VKILL] = 0x15;    // ^U
        cc[VREPRINT] = 0x12; // ^R
        cc[VINTR] = 0x03;    // ^C
        cc[VQUIT] = 0x1C;    // ^\
        cc[VSUSP] = 0x1A;    // ^Z
        cc[VDSUSP] = 0x19;   // ^Y
        cc[VSTART] = 0x11;   // ^Q
        cc[VSTOP] = 0x13;    // ^S
        cc[VLNEXT] = 0x16;   // ^V
        cc[VDISCARD] = 0x0F; // ^O
        cc[VMIN] = 1;
        cc[VTIME] = 0;
        cc[VSTATUS] = 0x14;  // ^T
        Self {
            c_iflag: ICRNL | IXON | IXANY | IMAXBEL | IUTF8,
            c_oflag: OPOST | ONLCR,
            c_cflag: CS8 | CREAD | HUPCL,
            c_lflag: ECHOKE | ECHOE | ECHOK | ECHO | ECHOCTL | ISIG | ICANON | IEXTEN,
            c_cc: cc,
            c_ispeed: 115_200,
            c_ospeed: 115_200,
        }
    }
}

impl DarwinTermios {
    pub const SIZE: usize = 72;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.c_iflag.to_le_bytes());
        out[8..16].copy_from_slice(&self.c_oflag.to_le_bytes());
        out[16..24].copy_from_slice(&self.c_cflag.to_le_bytes());
        out[24..32].copy_from_slice(&self.c_lflag.to_le_bytes());
        out[32..52].copy_from_slice(&self.c_cc);
        out[56..64].copy_from_slice(&self.c_ispeed.to_le_bytes());
        out[64..72].copy_from_slice(&self.c_ospeed.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Einval);
        }
        let mut cc = [0u8; NCCS];
        cc.copy_from_slice(&b[32..52]);
        Ok(Self {
            c_iflag: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            c_oflag: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            c_cflag: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            c_lflag: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            c_cc: cc,
            c_ispeed: u64::from_le_bytes(b[56..64].try_into().unwrap()),
            c_ospeed: u64::from_le_bytes(b[64..72].try_into().unwrap()),
        })
    }

    /// 44-byte Darwin ILP32 `struct termios32` wire size (`xnu/bsd/sys/termios.h`).
    pub const SIZE_32: usize = 44;

    pub fn encode_32(&self) -> [u8; Self::SIZE_32] {
        let mut out = [0u8; Self::SIZE_32];
        out[0..4].copy_from_slice(&(self.c_iflag as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(self.c_oflag as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(self.c_cflag as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(self.c_lflag as u32).to_le_bytes());
        out[16..36].copy_from_slice(&self.c_cc);
        out[36..40].copy_from_slice(&(self.c_ispeed as u32).to_le_bytes());
        out[40..44].copy_from_slice(&(self.c_ospeed as u32).to_le_bytes());
        out
    }

    pub fn decode_32(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE_32 {
            return Err(Errno::Einval);
        }
        let mut cc = [0u8; NCCS];
        cc.copy_from_slice(&b[16..36]);
        Ok(Self {
            c_iflag: u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64,
            c_oflag: u32::from_le_bytes(b[4..8].try_into().unwrap()) as u64,
            c_cflag: u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64,
            c_lflag: u32::from_le_bytes(b[12..16].try_into().unwrap()) as u64,
            c_cc: cc,
            c_ispeed: u32::from_le_bytes(b[36..40].try_into().unwrap()) as u64,
            c_ospeed: u32::from_le_bytes(b[40..44].try_into().unwrap()) as u64,
        })
    }

    /// Applies Darwin `c_iflag` software input transformations (`ISTRIP`, `IGNCR`, `ICRNL`, `INLCR`)
    /// to a single byte. Returns `None` when `IGNCR` discards a carriage return.
    ///
    /// Order matches XNU/POSIX semantics:
    /// 1. `ISTRIP` clears bit 7 before CR/NL matching.
    /// 2. `IGNCR` discards `'\r'` (takes precedence over `ICRNL`).
    /// 3. `ICRNL` maps `'\r'` -> `'\n'`.
    /// 4. `INLCR` maps `'\n'` -> `'\r'` (single-pass; never re-maps an `ICRNL`-produced `'\n'`).
    #[inline]
    pub fn process_input_byte(&self, mut b: u8) -> Option<u8> {
        if (self.c_iflag & ISTRIP) != 0 {
            b &= 0x7F;
        }
        if b == b'\r' {
            if (self.c_iflag & IGNCR) != 0 {
                return None;
            }
            if (self.c_iflag & ICRNL) != 0 {
                return Some(b'\n');
            }
        } else if b == b'\n' && (self.c_iflag & INLCR) != 0 {
            return Some(b'\r');
        }
        Some(b)
    }

    /// Applies [`Self::process_input_byte`] across an entire input byte slice.
    pub fn process_input_slice(&self, src: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(src.len());
        for &b in src {
            if let Some(nb) = self.process_input_byte(b) {
                out.push(nb);
            }
        }
        out
    }
}

struct PipeInner {
    buf: VecDeque<u8>,
    readers_open: usize,
    writers_open: usize,
    reader_pids: [u32; 4],
    writer_pids: [u32; 4],
    pid_overflow: bool,
}

/// Thread-safe POSIX anonymous pipe buffer (`PIPE_BUF = 16384`, max buffered `256 KiB`)
/// with exact reader & writer `OpenFile` endpoint reference counting (`EOF` when `writers_open == 0`,
/// `Errno::Epipe` + `SIGPIPE` when `readers_open == 0`).
pub struct PipeBuffer {
    handle_id: u64,
    inner: IrqRwLock<PipeInner>,
    readable_bytes_atomic: AtomicUsize,
    open_writers_atomic: AtomicUsize,
    open_readers_atomic: AtomicUsize,
}

struct PipeInnerGuard<'a> {
    pipe: &'a PipeBuffer,
    guard: IrqRwWriteGuard<'a, PipeInner>,
}

impl Deref for PipeInnerGuard<'_> {
    type Target = PipeInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for PipeInnerGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for PipeInnerGuard<'_> {
    fn drop(&mut self) {
        self.pipe
            .readable_bytes_atomic
            .store(self.guard.buf.len(), Ordering::Release);
        self.pipe
            .open_writers_atomic
            .store(self.guard.writers_open, Ordering::Release);
        self.pipe
            .open_readers_atomic
            .store(self.guard.readers_open, Ordering::Release);
    }
}

impl PipeBuffer {
    pub const MAX_PIPE_BUFFER_BYTES: usize = 256 * 1024;

    #[inline]
    fn lock_inner_mut(&self) -> PipeInnerGuard<'_> {
        PipeInnerGuard {
            pipe: self,
            guard: self.inner.write(),
        }
    }

    #[inline]
    pub fn kernel_handle_id(&self) -> u64 {
        self.handle_id
    }

    pub fn new_unbound() -> Arc<Self> {
        Arc::new(Self {
            handle_id: NEXT_PIPE_HANDLE_ID.fetch_add(2, Ordering::Relaxed),
            inner: IrqRwLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 0,
                writers_open: 0,
                reader_pids: [0; 4],
                writer_pids: [0; 4],
                pid_overflow: false,
            }),
            readable_bytes_atomic: AtomicUsize::new(0),
            open_writers_atomic: AtomicUsize::new(0),
            open_readers_atomic: AtomicUsize::new(0),
        })
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            handle_id: NEXT_PIPE_HANDLE_ID.fetch_add(2, Ordering::Relaxed),
            inner: IrqRwLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 1,
                writers_open: 1,
                reader_pids: [0; 4],
                writer_pids: [0; 4],
                pid_overflow: false,
            }),
            readable_bytes_atomic: AtomicUsize::new(0),
            open_writers_atomic: AtomicUsize::new(1),
            open_readers_atomic: AtomicUsize::new(1),
        })
    }

    pub fn add_reader(&self) {
        self.lock_inner_mut().readers_open += 1;
    }

    pub fn remove_reader(&self) {
        let mut g = self.lock_inner_mut();
        g.readers_open = g.readers_open.saturating_sub(1);
        if g.readers_open == 0 {
            g.reader_pids = [0; 4];
        }
    }

    pub fn add_writer(&self) {
        self.lock_inner_mut().writers_open += 1;
    }

    pub fn remove_writer(&self) {
        let mut g = self.lock_inner_mut();
        g.writers_open = g.writers_open.saturating_sub(1);
        if g.writers_open == 0 {
            g.writer_pids = [0; 4];
        }
    }

    pub fn record_reader_pid(&self, pid: u32) {
        let mut g = self.inner.write();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.reader_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn record_writer_pid(&self, pid: u32) {
        let mut g = self.inner.write();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.writer_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn peer_reader_wake_pids(&self) -> Option<[u32; 4]> {
        let g = self.inner.read();
        if g.readers_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.reader_pids == [0; 4] {
            None
        } else {
            Some(g.reader_pids)
        }
    }

    pub fn peer_writer_wake_pids(&self) -> Option<[u32; 4]> {
        let g = self.inner.read();
        if g.writers_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.writer_pids == [0; 4] {
            None
        } else {
            Some(g.writer_pids)
        }
    }

    pub fn write(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.lock_inner_mut();
        if g.readers_open == 0 {
            return Err(Errno::Epipe);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let space = Self::MAX_PIPE_BUFFER_BYTES.saturating_sub(g.buf.len());
        if space == 0 {
            return Err(Errno::Eagain);
        }
        let take = src.len().min(space);
        for &b in &src[..take] {
            g.buf.push_back(b);
        }
        Ok(take)
    }

    pub fn read(&self, dst: &mut [u8]) -> BsdResult<usize> {
        let mut g = self.lock_inner_mut();
        if g.buf.is_empty() {
            if g.writers_open == 0 {
                return Ok(0);
            }
            return Err(Errno::Eagain);
        }
        let mut n = 0usize;
        while n < dst.len() {
            let Some(b) = g.buf.pop_front() else {
                break;
            };
            dst[n] = b;
            n += 1;
        }
        Ok(n)
    }

    #[inline]
    pub fn readable_bytes(&self) -> usize {
        self.readable_bytes_atomic.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_open_writers(&self) -> bool {
        self.open_writers_atomic.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub fn has_open_readers(&self) -> bool {
        self.open_readers_atomic.load(Ordering::Acquire) > 0
    }
}
