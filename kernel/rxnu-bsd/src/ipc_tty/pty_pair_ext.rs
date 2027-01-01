#![forbid(unsafe_code)]

//! `PtyPair` slave/master buffered read/write, queue flushing, `struct winsize` (`SIGWINCH`),
//! `DarwinTermios`, foreground process group, and controlling session operations.

use alloc::vec::Vec;

use core::sync::atomic::Ordering;
use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{insert_holder_pid, DarwinTermios};
use crate::tty_consts::*;

use super::PtyPair;

impl PtyPair {
    pub fn read_master(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut g = self.lock_inner_mut();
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
        let mut g = self.lock_inner_mut();
        g.slave_to_master.drain(..).collect()
    }

    pub fn write_slave(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.lock_inner_mut();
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
        let mut g = self.lock_inner_mut();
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
        let mut g = self.lock_inner_mut();
        if rw_flags == 0 || (rw_flags & 1) != 0 {
            g.canon_line_buf.clear();
            g.master_to_slave.clear();
        }
        if rw_flags == 0 || (rw_flags & 2) != 0 {
            g.slave_to_master.clear();
        }
    }

    #[inline]
    pub fn raw_slave_unread_bytes(&self) -> usize {
        self.raw_slave_unread_atomic.load(Ordering::Acquire)
    }

    #[inline]
    pub fn readable_slave_bytes(&self) -> usize {
        self.slave_readable_atomic.load(Ordering::Acquire)
    }

    #[inline]
    pub fn readable_master_bytes(&self) -> usize {
        self.master_readable_atomic.load(Ordering::Acquire)
    }

    pub fn winsize_bytes(&self) -> [u8; 8] {
        let g = self.inner.read();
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
        let mut g = self.inner.write();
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
        self.inner.read().termios
    }

    pub fn set_termios(&self, t: DarwinTermios, flush_input: bool) {
        let mut g = self.lock_inner_mut();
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
        self.inner.read().fg_pgid
    }

    pub fn set_foreground_pgid(&self, pgid: u32) {
        let mut g = self.inner.write();
        g.fg_pgid = pgid;
        if pgid > 1 {
            let mut ov = g.pid_overflow;
            insert_holder_pid(&mut g.slave_pids, &mut ov, pgid);
            g.pid_overflow = ov;
        }
    }

    pub fn controlling_session(&self) -> Option<u32> {
        self.inner.read().controlling_sid
    }

    pub fn set_controlling_session(&self, sid: u32, pgid: u32) {
        let mut g = self.inner.write();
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
        let mut g = self.inner.write();
        if g.controlling_sid == Some(caller_sid) {
            g.controlling_sid = None;
        }
    }

    #[inline]
    pub fn modem_bits(&self) -> u32 {
        self.modem_bits.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_modem_bits(&self, bits: u32) {
        self.modem_bits.store(bits, Ordering::Release);
    }

    #[inline]
    pub fn bis_modem_bits(&self, mask: u32) -> u32 {
        self.modem_bits.fetch_or(mask, Ordering::AcqRel) | mask
    }

    #[inline]
    pub fn bic_modem_bits(&self, mask: u32) -> u32 {
        self.modem_bits.fetch_and(!mask, Ordering::AcqRel) & !mask
    }

    #[inline]
    pub fn is_exclusive(&self) -> bool {
        self.exclusive.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_exclusive(&self, excl: bool) {
        self.exclusive.store(excl, Ordering::Release);
    }
}
