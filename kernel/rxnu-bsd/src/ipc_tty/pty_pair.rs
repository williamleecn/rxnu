#![forbid(unsafe_code)]

//! Multi-instance Master/Slave Pseudo-Terminal (`PtyPair`) & Console Line Discipline with full `termios`.

#[path = "pty_pair_ext.rs"]
mod pty_pair_ext;

use super::{insert_holder_pid, DarwinTermios, NEXT_PTY_HANDLE_ID, PTY_HANDLE_REGISTRY};
use crate::errno::BsdResult;
use crate::signal::{SIGINT, SIGQUIT, SIGTSTP};
use crate::tty_consts::*;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};

pub(super) struct PtyInner {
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
    inner: IrqRwLock<PtyInner>,
    master_readable_atomic: AtomicUsize,
    slave_readable_atomic: AtomicUsize,
    raw_slave_unread_atomic: AtomicUsize,
    master_count_atomic: AtomicUsize,
    slave_count_atomic: AtomicUsize,
    master_ever_opened_atomic: AtomicBool,
    slave_ever_opened_atomic: AtomicBool,
    modem_bits: AtomicU32,
    exclusive: AtomicBool,
}

pub(super) struct PtyInnerGuard<'a> {
    pair: &'a PtyPair,
    guard: IrqRwWriteGuard<'a, PtyInner>,
}

impl Deref for PtyInnerGuard<'_> {
    type Target = PtyInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for PtyInnerGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for PtyInnerGuard<'_> {
    fn drop(&mut self) {
        let g = &*self.guard;
        let raw_s = g.master_to_slave.len();
        let readable_s = if raw_s == 0
            && g.pending_eof > 0
            && !(g.master_ever_opened && g.masters_open == 0)
        {
            1
        } else {
            raw_s
        };
        self.pair
            .master_readable_atomic
            .store(g.slave_to_master.len(), Ordering::Release);
        self.pair
            .raw_slave_unread_atomic
            .store(raw_s, Ordering::Release);
        self.pair
            .slave_readable_atomic
            .store(readable_s, Ordering::Release);
        self.pair
            .master_count_atomic
            .store(g.masters_open, Ordering::Release);
        self.pair
            .slave_count_atomic
            .store(g.slaves_open, Ordering::Release);
        self.pair
            .master_ever_opened_atomic
            .store(g.master_ever_opened, Ordering::Release);
        self.pair
            .slave_ever_opened_atomic
            .store(g.slave_ever_opened, Ordering::Release);
    }
}

impl PtyPair {
    #[inline]
    pub(super) fn lock_inner_mut(&self) -> PtyInnerGuard<'_> {
        PtyInnerGuard {
            pair: self,
            guard: self.inner.write(),
        }
    }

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
            inner: IrqRwLock::new(PtyInner {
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
            master_readable_atomic: AtomicUsize::new(0),
            slave_readable_atomic: AtomicUsize::new(0),
            raw_slave_unread_atomic: AtomicUsize::new(0),
            master_count_atomic: AtomicUsize::new(0),
            slave_count_atomic: AtomicUsize::new(0),
            master_ever_opened_atomic: AtomicBool::new(false),
            slave_ever_opened_atomic: AtomicBool::new(false),
            modem_bits: AtomicU32::new(TIOCM_DEFAULT_ACTIVE),
            exclusive: AtomicBool::new(false),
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

    #[inline]
    pub fn is_unused(&self) -> bool {
        self.master_count_atomic.load(Ordering::Acquire) == 0
            && self.slave_count_atomic.load(Ordering::Acquire) == 0
    }

    pub fn reset_for_reuse(&self) {
        let mut g = self.lock_inner_mut();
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
        self.modem_bits.store(TIOCM_DEFAULT_ACTIVE, Ordering::Release);
        self.exclusive.store(false, Ordering::Release);
    }

    pub fn record_master_pid(&self, pid: u32) {
        let mut g = self.inner.write();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.master_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn record_slave_pid(&self, pid: u32) {
        let mut g = self.inner.write();
        let mut ov = g.pid_overflow;
        insert_holder_pid(&mut g.slave_pids, &mut ov, pid);
        g.pid_overflow = ov;
    }

    pub fn peer_slave_wake_pids(&self, is_close: bool) -> Option<[u32; 4]> {
        let g = self.inner.read();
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
        let g = self.inner.read();
        if g.masters_open == 0 {
            Some([0; 4])
        } else if g.pid_overflow || g.master_pids == [0; 4] {
            None
        } else {
            Some(g.master_pids)
        }
    }

    pub fn add_master(&self) {
        let mut g = self.lock_inner_mut();
        g.masters_open = g.masters_open.saturating_add(1);
        g.master_ever_opened = true;
    }

    pub fn remove_master(&self) {
        let _ = self.remove_master_hup_pgid();
    }

    /// Decrements `masters_open` and returns `Some(fg_pgid)` when the last master closes
    /// and a valid foreground process group (`fg_pgid > 1`) should receive `SIGHUP` + `SIGCONT`.
    pub fn remove_master_hup_pgid(&self) -> Option<u32> {
        let mut g = self.lock_inner_mut();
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
        let mut g = self.lock_inner_mut();
        g.slaves_open = g.slaves_open.saturating_add(1);
        g.slave_ever_opened = true;
    }

    pub fn remove_slave(&self) {
        let mut g = self.lock_inner_mut();
        g.slaves_open = g.slaves_open.saturating_sub(1);
        if g.slaves_open == 0 {
            g.slave_pids = [0; 4];
        }
    }

    #[inline]
    pub fn is_slave_closed_eof(&self) -> bool {
        self.slave_ever_opened_atomic.load(Ordering::Acquire)
            && self.slave_count_atomic.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub fn is_master_closed_eof(&self) -> bool {
        self.master_ever_opened_atomic.load(Ordering::Acquire)
            && self.master_count_atomic.load(Ordering::Acquire) == 0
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
        let mut g = self.lock_inner_mut();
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
}
