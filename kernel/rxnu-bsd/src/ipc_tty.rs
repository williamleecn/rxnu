//! `rxnu-bsd::ipc_tty` — 100% `#![forbid(unsafe_code)]` Anonymous POSIX Pipes (`pipe` `#42` with
//! dual reader/writer reference counting & `EPIPE`) and Multi-Instance Master/Slave Pseudo-Terminals
//! (`pty`: `/dev/ptmx` <-> `/dev/ttys000 .. /dev/ttys063`, `TIOCPTYGNAME`/`TIOCPTYGRANT`/`TIOCPTYUNLK`)
//! with full 72-byte Darwin `struct termios` (`ICANON`, `ECHO`, `ISIG`, `TIOCGPGRP`/`TIOCSPGRP`)!

use crate::errno::{BsdResult, Errno};
use crate::signal::{SIGINT, SIGTSTP};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

pub const TIOCGWINSZ: u64 = 0x4008_7468;   // Darwin `_IOR('t', 104, struct winsize)`
pub const TIOCSWINSZ: u64 = 0x8008_7467;   // Darwin `_IOW('t', 103, struct winsize)`
pub const TIOCGETA: u64 = 0x4048_7413;     // Darwin `_IOR('t', 19, struct termios)` (72B)
pub const TIOCSETA: u64 = 0x8048_7414;     // Darwin `_IOW('t', 20, struct termios)`
pub const TIOCSETAW: u64 = 0x8048_7415;    // Darwin `_IOW('t', 21, struct termios)`
pub const TIOCSETAF: u64 = 0x8048_7416;    // Darwin `_IOW('t', 22, struct termios)`
pub const TIOCGPGRP: u64 = 0x4004_7477;    // Darwin `_IOR('t', 119, int)`
pub const TIOCSPGRP: u64 = 0x8004_7476;    // Darwin `_IOW('t', 118, int)`
pub const TIOCSCTTY: u64 = 0x2000_7461;    // Darwin `_IO('t', 97)`
pub const TIOCPTYUNLK: u64 = 0x2000_7452;  // Darwin `_IO('t', 82)` (`unlockpt`)
pub const TIOCPTYGNAME: u64 = 0x8080_7453; // Darwin `_IOC(IOC_OUT, 't', 83, 128)` (`ptsname`)
pub const TIOCPTYGRANT: u64 = 0x2000_7454; // Darwin `_IO('t', 84)` (`grantpt`)

// Darwin `c_iflag`, `c_oflag`, `c_lflag` constants
pub const ICRNL: u64 = 0x0000_0100;
pub const ONLCR: u64 = 0x0000_0002;
pub const ECHO: u64 = 0x0000_0008;
pub const ISIG: u64 = 0x0000_0080;
pub const ICANON: u64 = 0x0000_0100;

/// 72-byte Darwin `x86_64` `struct termios` wire layout.
#[derive(Debug, Clone, Copy)]
pub struct DarwinTermios {
    pub c_iflag: u64,
    pub c_oflag: u64,
    pub c_cflag: u64,
    pub c_lflag: u64,
    pub c_cc: [u8; 20],
    pub c_ispeed: u64,
    pub c_ospeed: u64,
}

impl Default for DarwinTermios {
    fn default() -> Self {
        let mut cc = [0u8; 20];
        cc[0] = 0x04;  // VEOF (^D)
        cc[2] = 0x7F;  // VERASE (DEL)
        cc[8] = 0x03;  // VINTR (^C)
        cc[10] = 0x1A; // VSUSP (^Z)
        cc[16] = 1;    // VMIN
        Self {
            c_iflag: ICRNL,
            c_oflag: ONLCR,
            c_cflag: 0x0000_4B00,
            c_lflag: ECHO | ICANON | ISIG,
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
        let mut cc = [0u8; 20];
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
}

struct PipeInner {
    buf: VecDeque<u8>,
    readers_open: usize,
    writers_open: usize,
}

/// Thread-safe POSIX anonymous pipe buffer (`PIPE_BUF = 16384`, max buffered `256 KiB`)
/// with exact reader & writer `OpenFile` endpoint reference counting (`EOF` when `writers_open == 0`,
/// `Errno::Epipe` + `SIGPIPE` when `readers_open == 0`).
pub struct PipeBuffer {
    inner: IrqSpinLock<PipeInner>,
}

impl PipeBuffer {
    pub const MAX_PIPE_BUFFER_BYTES: usize = 256 * 1024;

    /// Creates an unbound `PipeBuffer` (`readers_open = 0`, `writers_open = 0`); wrapping its ends
    /// in `OpenFile::new(VfsEntry::PipeRead(..))` and `OpenFile::new(VfsEntry::PipeWrite(..))`
    /// increments each counter to `1` and decrements on `OpenFile::drop`.
    pub fn new_unbound() -> Arc<Self> {
        Arc::new(Self {
            inner: IrqSpinLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 0,
                writers_open: 0,
            }),
        })
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: IrqSpinLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 1,
                writers_open: 1,
            }),
        })
    }

    pub fn add_reader(&self) {
        self.inner.lock().readers_open += 1;
    }

    pub fn remove_reader(&self) {
        let mut g = self.inner.lock();
        g.readers_open = g.readers_open.saturating_sub(1);
    }

    pub fn add_writer(&self) {
        self.inner.lock().writers_open += 1;
    }

    pub fn remove_writer(&self) {
        let mut g = self.inner.lock();
        g.writers_open = g.writers_open.saturating_sub(1);
    }

    pub fn write(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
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
        let mut g = self.inner.lock();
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

    pub fn readable_bytes(&self) -> usize {
        self.inner.lock().buf.len()
    }

    pub fn has_open_writers(&self) -> bool {
        self.inner.lock().writers_open > 0
    }

    pub fn has_open_readers(&self) -> bool {
        self.inner.lock().readers_open > 0
    }
}

struct PtyInner {
    master_to_slave: VecDeque<u8>,
    slave_to_master: VecDeque<u8>,
    canon_line_buf: Vec<u8>,
    termios: DarwinTermios,
    fg_pgid: u32,
    rows: u16,
    cols: u16,
}

/// Multi-instance Master/Slave Pseudo-Terminal (`/dev/ptmx` <-> `/dev/ttys00N`) with full `termios`!
pub struct PtyPair {
    tty_index: u32,
    inner: IrqSpinLock<PtyInner>,
}

impl PtyPair {
    pub fn new() -> Arc<Self> {
        Self::new_with_index(0)
    }

    pub fn new_with_index(tty_index: u32) -> Arc<Self> {
        Arc::new(Self {
            tty_index,
            inner: IrqSpinLock::new(PtyInner {
                master_to_slave: VecDeque::with_capacity(1024),
                slave_to_master: VecDeque::with_capacity(1024),
                canon_line_buf: Vec::with_capacity(256),
                termios: DarwinTermios::default(),
                fg_pgid: 1,
                rows: 25,
                cols: 80,
            }),
        })
    }

    #[inline]
    pub const fn tty_index(&self) -> u32 {
        self.tty_index
    }

    pub fn slave_dev_path(&self) -> String {
        format!("/dev/ttys{:03}", self.tty_index)
    }

    pub fn slave_dev_name_128(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let p = self.slave_dev_path();
        let bytes = p.as_bytes();
        let copy_len = bytes.len().min(127);
        out[..copy_len].copy_from_slice(&bytes[..copy_len]);
        out
    }

    pub fn write_master_with_signals(&self, src: &[u8]) -> BsdResult<(usize, Vec<(u32, u32)>)> {
        let mut g = self.inner.lock();
        let mut generated_sigs = Vec::new();
        let icrnl = (g.termios.c_iflag & ICRNL) != 0;
        let onlcr = (g.termios.c_oflag & ONLCR) != 0;
        let echo = (g.termios.c_lflag & ECHO) != 0;
        let icanon = (g.termios.c_lflag & ICANON) != 0;
        let isig = (g.termios.c_lflag & ISIG) != 0;
        let fg = g.fg_pgid;

        for &b in src {
            if isig && b == 0x03 {
                g.canon_line_buf.clear();
                if echo {
                    g.slave_to_master.extend([b'^', b'C', b'\r', b'\n']);
                }
                generated_sigs.push((fg, SIGINT));
                continue;
            }
            if isig && b == 0x1A {
                if echo {
                    g.slave_to_master.extend([b'^', b'Z', b'\r', b'\n']);
                }
                generated_sigs.push((fg, SIGTSTP));
                continue;
            }

            let norm = if icrnl && b == b'\r' { b'\n' } else { b };
            if icanon {
                if norm == 0x08 || norm == 0x7F {
                    if g.canon_line_buf.pop().is_some() && echo {
                        g.slave_to_master.extend([0x08, b' ', 0x08]);
                    }
                    continue;
                }
                if echo {
                    if norm == b'\n' && onlcr {
                        g.slave_to_master.push_back(b'\r');
                    }
                    g.slave_to_master.push_back(norm);
                }
                if norm == 0x04 {
                    let flushed = core::mem::take(&mut g.canon_line_buf);
                    g.master_to_slave.extend(flushed);
                } else {
                    g.canon_line_buf.push(norm);
                    if norm == b'\n' {
                        let flushed = core::mem::take(&mut g.canon_line_buf);
                        g.master_to_slave.extend(flushed);
                    }
                }
            } else {
                g.master_to_slave.push_back(norm);
                if echo {
                    if norm == b'\n' && onlcr {
                        g.slave_to_master.push_back(b'\r');
                    }
                    g.slave_to_master.push_back(norm);
                }
            }
        }
        Ok((src.len(), generated_sigs))
    }

    pub fn write_master(&self, src: &[u8]) -> BsdResult<usize> {
        let (n, _) = self.write_master_with_signals(src)?;
        Ok(n)
    }

    pub fn read_master(&self, dst: &mut [u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        let mut n = 0usize;
        while n < dst.len() {
            let Some(b) = g.slave_to_master.pop_front() else {
                break;
            };
            dst[n] = b;
            n += 1;
        }
        Ok(n)
    }

    pub fn write_slave(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        let onlcr = (g.termios.c_oflag & ONLCR) != 0;
        for &b in src {
            if b == b'\n' && onlcr {
                g.slave_to_master.push_back(b'\r');
            }
            g.slave_to_master.push_back(b);
        }
        Ok(src.len())
    }

    pub fn read_slave(&self, dst: &mut [u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        let mut n = 0usize;
        while n < dst.len() {
            let Some(b) = g.master_to_slave.pop_front() else {
                break;
            };
            dst[n] = b;
            n += 1;
        }
        Ok(n)
    }

    pub fn readable_slave_bytes(&self) -> usize {
        self.inner.lock().master_to_slave.len()
    }

    pub fn readable_master_bytes(&self) -> usize {
        self.inner.lock().slave_to_master.len()
    }

    pub fn winsize_bytes(&self) -> [u8; 8] {
        let g = self.inner.lock();
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&g.rows.to_le_bytes());
        out[2..4].copy_from_slice(&g.cols.to_le_bytes());
        out
    }

    pub fn set_winsize_bytes(&self, b: &[u8]) -> BsdResult<()> {
        if b.len() < 4 {
            return Err(Errno::Einval);
        }
        let mut g = self.inner.lock();
        g.rows = u16::from_le_bytes([b[0], b[1]]).max(1);
        g.cols = u16::from_le_bytes([b[2], b[3]]).max(1);
        Ok(())
    }

    pub fn get_termios(&self) -> DarwinTermios {
        self.inner.lock().termios
    }

    pub fn set_termios(&self, t: DarwinTermios, flush_input: bool) {
        let mut g = self.inner.lock();
        if (t.c_lflag & ICANON) == 0 && !g.canon_line_buf.is_empty() {
            let rem = core::mem::take(&mut g.canon_line_buf);
            g.master_to_slave.extend(rem);
        }
        if flush_input {
            g.canon_line_buf.clear();
            g.master_to_slave.clear();
        }
        g.termios = t;
    }

    pub fn foreground_pgid(&self) -> u32 {
        self.inner.lock().fg_pgid
    }

    pub fn set_foreground_pgid(&self, pgid: u32) {
        self.inner.lock().fg_pgid = pgid;
    }
}
