//! `rxnu-bsd::ipc_tty` — 100% `#![forbid(unsafe_code)]` Anonymous POSIX Pipes (`pipe` `#42` with
//! dual reader/writer reference counting & `EPIPE`) and Multi-Instance Master/Slave Pseudo-Terminals
//! (`pty`: `/dev/ptmx` <-> `/dev/ttys000 .. /dev/ttys063`, `/dev/console`, `/dev/ttyv0`)
//! with complete 72-byte Darwin LP64 `struct termios` (`ICANON`, `ECHO`, `ISIG`, `VMIN`/`VTIME`,
//! `TIOCSCTTY`/`TIOCNOTTY`/`TIOCGPGRP`/`TIOCSPGRP`/`TIOCGWINSZ`/`TIOCSWINSZ`)!

use crate::errno::{BsdResult, Errno};
use crate::signal::{SIGINT, SIGQUIT, SIGTSTP};
pub use crate::tty_consts::*;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;

static NEXT_PIPE_HANDLE_ID: AtomicU64 = AtomicU64::new(0x5049_5045_0000);
static NEXT_PTY_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static PTY_HANDLE_REGISTRY: IrqSpinLock<BTreeMap<u64, Weak<PtyPair>>> =
    IrqSpinLock::new(BTreeMap::new());

#[inline]
fn insert_holder_pid(slots: &mut [u32; 4], overflow: &mut bool, pid: u32) {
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
    let pty = PTY_HANDLE_REGISTRY.lock().get(&hid).and_then(Weak::upgrade)?;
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
    inner: IrqSpinLock<PipeInner>,
}

impl PipeBuffer {
    pub const MAX_PIPE_BUFFER_BYTES: usize = 256 * 1024;

    #[inline]
    pub fn kernel_handle_id(&self) -> u64 {
        self.handle_id
    }

    pub fn new_unbound() -> Arc<Self> {
        Arc::new(Self {
            handle_id: NEXT_PIPE_HANDLE_ID.fetch_add(2, Ordering::Relaxed),
            inner: IrqSpinLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 0,
                writers_open: 0,
                reader_pids: [0; 4],
                writer_pids: [0; 4],
                pid_overflow: false,
            }),
        })
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            handle_id: NEXT_PIPE_HANDLE_ID.fetch_add(2, Ordering::Relaxed),
            inner: IrqSpinLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                readers_open: 1,
                writers_open: 1,
                reader_pids: [0; 4],
                writer_pids: [0; 4],
                pid_overflow: false,
            }),
        })
    }

    pub fn add_reader(&self) {
        self.inner.lock().readers_open += 1;
    }

    pub fn remove_reader(&self) {
        let mut g = self.inner.lock();
        g.readers_open = g.readers_open.saturating_sub(1);
        if g.readers_open == 0 {
            g.reader_pids = [0; 4];
        }
    }

    pub fn add_writer(&self) {
        self.inner.lock().writers_open += 1;
    }

    pub fn remove_writer(&self) {
        let mut g = self.inner.lock();
        g.writers_open = g.writers_open.saturating_sub(1);
        if g.writers_open == 0 {
            g.writer_pids = [0; 4];
        }
    }

    pub fn record_reader_pid(&self, pid: u32) {
        let mut g = self.inner.lock();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.reader_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn record_writer_pid(&self, pid: u32) {
        let mut g = self.inner.lock();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.writer_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn peer_reader_wake_pids(&self) -> Option<[u32; 4]> {
        let g = self.inner.lock();
        if g.readers_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.reader_pids == [0; 4] {
            None
        } else {
            Some(g.reader_pids)
        }
    }

    pub fn peer_writer_wake_pids(&self) -> Option<[u32; 4]> {
        let g = self.inner.lock();
        if g.writers_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.writer_pids == [0; 4] {
            None
        } else {
            Some(g.writer_pids)
        }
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
    controlling_sid: Option<u32>,
    rows: u16,
    cols: u16,
    xpixel: u16,
    ypixel: u16,
    masters_open: usize,
    slaves_open: usize,
    master_ever_opened: bool,
    slave_ever_opened: bool,
    pending_eof: usize,
    master_pids: [u32; 4],
    slave_pids: [u32; 4],
    pid_overflow: bool,
}

/// Multi-instance Master/Slave Pseudo-Terminal & Console Line Discipline with full `termios`!
pub struct PtyPair {
    handle_id: u64,
    tty_index: u32,
    inner: IrqSpinLock<PtyInner>,
}

impl PtyPair {
    pub fn new() -> Arc<Self> {
        Self::new_with_index(0)
    }

    pub fn new_with_index(tty_index: u32) -> Arc<Self> {
        Self::new_with_geometry(tty_index, 25, 80, 0, 0)
    }

    pub fn new_with_geometry(
        tty_index: u32,
        rows: u16,
        cols: u16,
        xpixel: u16,
        ypixel: u16,
    ) -> Arc<Self> {
        let handle_id = NEXT_PTY_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
        let pair = Arc::new(Self {
            handle_id,
            tty_index,
            inner: IrqSpinLock::new(PtyInner {
                master_to_slave: VecDeque::with_capacity(1024),
                slave_to_master: VecDeque::with_capacity(1024),
                canon_line_buf: Vec::with_capacity(256),
                termios: DarwinTermios::default(),
                fg_pgid: 0,
                controlling_sid: None,
                rows: rows.max(1),
                cols: cols.max(1),
                xpixel,
                ypixel,
                masters_open: 0,
                slaves_open: 0,
                master_ever_opened: false,
                slave_ever_opened: false,
                pending_eof: 0,
                master_pids: [0; 4],
                slave_pids: [0; 4],
                pid_overflow: false,
            }),
        });
        {
            let mut reg = PTY_HANDLE_REGISTRY.lock();
            if reg.len() >= 128 {
                reg.retain(|_, w| w.strong_count() > 0);
            }
            reg.insert(handle_id, Arc::downgrade(&pair));
        }
        pair
    }

    #[inline]
    pub const fn pty_handle_id(&self) -> u64 {
        self.handle_id
    }

    pub fn is_unused(&self) -> bool {
        let g = self.inner.lock();
        g.masters_open == 0 && g.slaves_open == 0
    }

    pub fn reset_for_reuse(&self) {
        let mut g = self.inner.lock();
        g.master_to_slave.clear();
        g.slave_to_master.clear();
        g.canon_line_buf.clear();
        g.termios = DarwinTermios::default();
        g.fg_pgid = 0;
        g.controlling_sid = None;
        g.rows = 25;
        g.cols = 80;
        g.xpixel = 0;
        g.ypixel = 0;
        g.masters_open = 0;
        g.slaves_open = 0;
        g.master_ever_opened = false;
        g.slave_ever_opened = false;
        g.pending_eof = 0;
        g.master_pids = [0; 4];
        g.slave_pids = [0; 4];
        g.pid_overflow = false;
    }

    pub fn record_master_pid(&self, pid: u32) {
        let mut g = self.inner.lock();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.master_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn record_slave_pid(&self, pid: u32) {
        let mut g = self.inner.lock();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.slave_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn peer_slave_wake_pids(&self, is_close: bool) -> Option<[u32; 4]> {
        let g = self.inner.lock();
        if is_close && g.masters_open <= 1 && g.fg_pgid > 1 {
            return None;
        }
        if g.slaves_open == 0 && g.masters_open <= 1 {
            return Some([0; 4]);
        }
        if g.pid_overflow {
            return None;
        }
        let mut out = g.slave_pids;
        let mut ov = false;
        if g.fg_pgid > 1 {
            insert_holder_pid(&mut out, &mut ov, g.fg_pgid);
        }
        if g.masters_open > 1 {
            for &mp in &g.master_pids {
                insert_holder_pid(&mut out, &mut ov, mp);
            }
        }
        if ov || (g.slaves_open > 0 && out == [0; 4]) {
            None
        } else {
            Some(out)
        }
    }

    pub fn peer_master_wake_pids(&self) -> Option<[u32; 4]> {
        let g = self.inner.lock();
        if g.masters_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.master_pids == [0; 4] {
            None
        } else {
            Some(g.master_pids)
        }
    }

    pub fn add_master(&self) {
        let mut g = self.inner.lock();
        g.masters_open = g.masters_open.saturating_add(1);
        g.master_ever_opened = true;
    }

    pub fn remove_master(&self) {
        let _ = self.remove_master_hup_pgid();
    }

    /// Decrements `masters_open` and returns `Some(fg_pgid)` when the last master closes
    /// and a valid foreground process group (`fg_pgid > 1`) should receive `SIGHUP` + `SIGCONT`.
    pub fn remove_master_hup_pgid(&self) -> Option<u32> {
        let mut g = self.inner.lock();
        let was_open = g.masters_open > 0;
        g.masters_open = g.masters_open.saturating_sub(1);
        if g.masters_open == 0 {
            g.master_pids = [0; 4];
        }
        if was_open && g.masters_open == 0 && g.fg_pgid > 1 {
            Some(g.fg_pgid)
        } else {
            None
        }
    }

    pub fn add_slave(&self) {
        let mut g = self.inner.lock();
        g.slaves_open = g.slaves_open.saturating_add(1);
        g.slave_ever_opened = true;
    }

    pub fn remove_slave(&self) {
        let mut g = self.inner.lock();
        g.slaves_open = g.slaves_open.saturating_sub(1);
        if g.slaves_open == 0 {
            g.slave_pids = [0; 4];
        }
    }

    pub fn is_slave_closed_eof(&self) -> bool {
        let g = self.inner.lock();
        g.slave_ever_opened && g.slaves_open == 0
    }

    pub fn is_master_closed_eof(&self) -> bool {
        let g = self.inner.lock();
        g.master_ever_opened && g.masters_open == 0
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
        let onlcr = (g.termios.c_oflag & OPOST) != 0 && (g.termios.c_oflag & ONLCR) != 0;
        let echo = (g.termios.c_lflag & ECHO) != 0;
        let echoctl = (g.termios.c_lflag & ECHOCTL) != 0;
        let icanon = (g.termios.c_lflag & ICANON) != 0;
        let isig = (g.termios.c_lflag & ISIG) != 0;
        let fg = g.fg_pgid;
        let cc_intr = g.termios.c_cc[VINTR];
        let cc_quit = g.termios.c_cc[VQUIT];
        let cc_susp = g.termios.c_cc[VSUSP];
        let cc_erase = g.termios.c_cc[VERASE];
        let cc_kill = g.termios.c_cc[VKILL];
        let cc_eof = g.termios.c_cc[VEOF];

        for &b in src {
            if isig && cc_intr != POSIX_VDISABLE && b == cc_intr {
                g.canon_line_buf.clear();
                if echo {
                    if echoctl {
                        g.slave_to_master.extend([b'^', b'C']);
                    }
                    g.slave_to_master.extend([b'\r', b'\n']);
                }
                if fg > 1 {
                    generated_sigs.push((fg, SIGINT));
                }
                continue;
            }
            if isig && cc_quit != POSIX_VDISABLE && b == cc_quit {
                g.canon_line_buf.clear();
                if echo {
                    if echoctl {
                        g.slave_to_master.extend([b'^', b'\\']);
                    }
                    g.slave_to_master.extend([b'\r', b'\n']);
                }
                if fg > 1 {
                    generated_sigs.push((fg, SIGQUIT));
                }
                continue;
            }
            if isig && cc_susp != POSIX_VDISABLE && b == cc_susp {
                if echo {
                    if echoctl {
                        g.slave_to_master.extend([b'^', b'Z']);
                    }
                    g.slave_to_master.extend([b'\r', b'\n']);
                }
                if fg > 1 {
                    generated_sigs.push((fg, SIGTSTP));
                }
                continue;
            }

            let norm = if icrnl && b == b'\r' { b'\n' } else { b };
            if icanon {
                let is_erase = norm == 0x08
                    || norm == 0x7F
                    || (cc_erase != POSIX_VDISABLE && norm == cc_erase);
                if is_erase {
                    if g.canon_line_buf.pop().is_some() && echo {
                        g.slave_to_master.extend([0x08, b' ', 0x08]);
                    }
                    continue;
                }
                if cc_kill != POSIX_VDISABLE && norm == cc_kill {
                    let count = g.canon_line_buf.len();
                    g.canon_line_buf.clear();
                    if echo {
                        for _ in 0..count {
                            g.slave_to_master.extend([0x08, b' ', 0x08]);
                        }
                    }
                    continue;
                }
                if cc_eof != POSIX_VDISABLE && norm == cc_eof {
                    if g.canon_line_buf.is_empty() {
                        g.pending_eof = g.pending_eof.saturating_add(1);
                    } else {
                        let flushed = core::mem::take(&mut g.canon_line_buf);
                        g.master_to_slave.extend(flushed);
                    }
                    continue;
                }
                if echo {
                    if norm == b'\n' && onlcr {
                        g.slave_to_master.push_back(b'\r');
                    }
                    g.slave_to_master.push_back(norm);
                }
                g.canon_line_buf.push(norm);
                if norm == b'\n' {
                    let flushed = core::mem::take(&mut g.canon_line_buf);
                    g.master_to_slave.extend(flushed);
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
        if dst.is_empty() {
            return Ok(0);
        }
        let mut g = self.inner.lock();
        if g.slave_to_master.is_empty() {
            if g.slave_ever_opened && g.slaves_open == 0 {
                return Ok(0);
            }
            if g.master_ever_opened || g.slaves_open > 0 {
                return Err(Errno::Eagain);
            }
            return Ok(0);
        }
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

    pub fn drain_echo_bytes(&self) -> Vec<u8> {
        let mut g = self.inner.lock();
        g.slave_to_master.drain(..).collect()
    }

    pub fn write_slave(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        let onlcr = (g.termios.c_oflag & OPOST) != 0 && (g.termios.c_oflag & ONLCR) != 0;
        for &b in src {
            if b == b'\n' && onlcr {
                g.slave_to_master.push_back(b'\r');
            }
            g.slave_to_master.push_back(b);
        }
        Ok(src.len())
    }

    pub fn read_slave(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut g = self.inner.lock();
        let icanon = (g.termios.c_lflag & ICANON) != 0;
        if g.master_to_slave.is_empty() {
            if g.pending_eof > 0 {
                g.pending_eof -= 1;
                return Ok(0);
            }
            if g.master_ever_opened && g.masters_open == 0 {
                return Ok(0);
            }
            if !icanon && g.termios.c_cc[VMIN] == 0 {
                return Ok(0);
            }
            if g.slave_ever_opened || g.masters_open > 0 {
                return Err(Errno::Eagain);
            }
            return Ok(0);
        }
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

    pub fn flush_queues(&self, rw_flags: i32) {
        let mut g = self.inner.lock();
        if rw_flags == 0 || (rw_flags & 1) != 0 {
            g.canon_line_buf.clear();
            g.master_to_slave.clear();
        }
        if rw_flags == 0 || (rw_flags & 2) != 0 {
            g.slave_to_master.clear();
        }
    }

    pub fn raw_slave_unread_bytes(&self) -> usize {
        self.inner.lock().master_to_slave.len()
    }

    pub fn readable_slave_bytes(&self) -> usize {
        let g = self.inner.lock();
        let len = g.master_to_slave.len();
        if len == 0 && g.pending_eof > 0 && !(g.master_ever_opened && g.masters_open == 0) {
            1
        } else {
            len
        }
    }

    pub fn readable_master_bytes(&self) -> usize {
        self.inner.lock().slave_to_master.len()
    }

    pub fn winsize_bytes(&self) -> [u8; 8] {
        let g = self.inner.lock();
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&g.rows.to_le_bytes());
        out[2..4].copy_from_slice(&g.cols.to_le_bytes());
        out[4..6].copy_from_slice(&g.xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&g.ypixel.to_le_bytes());
        out
    }

    /// Updates `struct winsize` (`rows, cols, xpixel, ypixel`) and returns `Some(fg_pgid)` if geometry changed (`SIGWINCH`).
    pub fn set_winsize_bytes(&self, b: &[u8]) -> BsdResult<Option<u32>> {
        if b.len() < 4 {
            return Err(Errno::Einval);
        }
        let mut g = self.inner.lock();
        let new_rows = u16::from_le_bytes([b[0], b[1]]).max(1);
        let new_cols = u16::from_le_bytes([b[2], b[3]]).max(1);
        let new_xpix = if b.len() >= 6 {
            u16::from_le_bytes([b[4], b[5]])
        } else {
            g.xpixel
        };
        let new_ypix = if b.len() >= 8 {
            u16::from_le_bytes([b[6], b[7]])
        } else {
            g.ypixel
        };
        let changed = new_rows != g.rows
            || new_cols != g.cols
            || new_xpix != g.xpixel
            || new_ypix != g.ypixel;
        g.rows = new_rows;
        g.cols = new_cols;
        g.xpixel = new_xpix;
        g.ypixel = new_ypix;
        Ok(if changed && g.fg_pgid > 1 {
            Some(g.fg_pgid)
        } else {
            None
        })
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
        let mut g = self.inner.lock();
        g.fg_pgid = pgid;
        if pgid > 1 {
            let mut ov = g.pid_overflow;
            insert_holder_pid(&mut g.slave_pids, &mut ov, pgid);
            g.pid_overflow = ov;
        }
    }

    pub fn controlling_session(&self) -> Option<u32> {
        self.inner.lock().controlling_sid
    }

    pub fn set_controlling_session(&self, sid: u32, pgid: u32) {
        let mut g = self.inner.lock();
        g.controlling_sid = Some(sid);
        let mut ov = g.pid_overflow;
        if sid > 1 {
            insert_holder_pid(&mut g.slave_pids, &mut ov, sid);
        }
        if pgid != 0 {
            g.fg_pgid = pgid;
            if pgid > 1 {
                insert_holder_pid(&mut g.slave_pids, &mut ov, pgid);
            }
        }
        g.pid_overflow = ov;
    }

    pub fn clear_controlling_session(&self, caller_sid: u32) {
        let mut g = self.inner.lock();
        if g.controlling_sid == Some(caller_sid) {
            g.controlling_sid = None;
        }
    }
}
