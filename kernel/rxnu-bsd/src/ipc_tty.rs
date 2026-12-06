//! `rxnu-bsd::ipc_tty` — 100% `#![forbid(unsafe_code)]` Anonymous POSIX Pipes (`pipe` `#42`)
//! and Master/Slave Pseudo-Terminal (`pty`: `/dev/ptmx` <-> `/dev/ttys000`) with line discipline!

use crate::errno::{BsdResult, Errno};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use rxnu_hal::sync::IrqSpinLock;

pub const TIOCGWINSZ: u64 = 0x4008_7468; // Darwin `_IOR('t', 104, struct winsize)`

struct PipeInner {
    buf: VecDeque<u8>,
    writers_open: usize,
}

/// Thread-safe POSIX anonymous pipe buffer (`PIPE_BUF = 16384`).
pub struct PipeBuffer {
    inner: IrqSpinLock<PipeInner>,
}

impl PipeBuffer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: IrqSpinLock::new(PipeInner {
                buf: VecDeque::with_capacity(4096),
                writers_open: 1,
            }),
        })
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
        for &b in src {
            g.buf.push_back(b);
        }
        Ok(src.len())
    }

    pub fn read(&self, dst: &mut [u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        if g.buf.is_empty() {
            if g.writers_open == 0 {
                return Ok(0); // EOF when all writers closed!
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
}

struct PtyInner {
    master_to_slave: VecDeque<u8>,
    slave_to_master: VecDeque<u8>,
    echo_enabled: bool,
    rows: u16,
    cols: u16,
}

/// Master/Slave Pseudo-Terminal (`/dev/ptmx` <-> `/dev/ttys000`) with ONLCR + ECHO line discipline!
pub struct PtyPair {
    inner: IrqSpinLock<PtyInner>,
}

impl PtyPair {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: IrqSpinLock::new(PtyInner {
                master_to_slave: VecDeque::with_capacity(1024),
                slave_to_master: VecDeque::with_capacity(1024),
                echo_enabled: true,
                rows: 25,
                cols: 80,
            }),
        })
    }

    /// Writes keystrokes from PTY Master (`/dev/ptmx`) into Slave input queue (with canonical echo!).
    pub fn write_master(&self, src: &[u8]) -> BsdResult<usize> {
        let mut g = self.inner.lock();
        for &b in src {
            let norm = if b == b'\r' { b'\n' } else { b };
            g.master_to_slave.push_back(norm);
            if g.echo_enabled {
                if norm == b'\n' {
                    g.slave_to_master.push_back(b'\r');
                }
                g.slave_to_master.push_back(norm);
            }
        }
        Ok(src.len())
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
        for &b in src {
            if b == b'\n' {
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

    pub fn winsize_bytes(&self) -> [u8; 8] {
        let g = self.inner.lock();
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&g.rows.to_le_bytes());
        out[2..4].copy_from_slice(&g.cols.to_le_bytes());
        out
    }
}
