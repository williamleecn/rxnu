#![forbid(unsafe_code)]

//! Stage M79 (`v14.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/hvc0` VFS Character/TTY
//! VirtIO Multi-Port Console Subsystem, Hardware PCIe `VirtioConsoleController` Bridge Hooks,
//! Bounded 16 KiB RX `VecDeque<u8>` Ring + Loopback Echo Mode, `TIOCGWINSZ`/`TIOCSWINSZ` &
//! `VCON_IOC_GET_INFO`/`VCON_IOC_SET_LOOPBACK` `ioctl` Handlers, and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 160]`).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::DarwinTermios;
use crate::proc::BsdProcess;
use crate::tty_consts::{
    TIOCCBRK, TIOCDRAIN, TIOCFLUSH, TIOCGETA, TIOCGETD, TIOCGPGRP, TIOCGWINSZ, TIOCNOTTY, TIOCOUTQ,
    TIOCSBRK, TIOCSCTTY, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSPGRP, TIOCSWINSZ,
};
pub use crate::vconsole_consts::*;

pub type HwVconsoleTxFn = fn(&[u8]) -> bool;
pub type HwVconsoleRxFn = fn() -> Option<Vec<u8>>;
pub type HwVconsoleDimsFn = fn() -> (u16, u16);

static GLOBAL_HW_VCONSOLE_TX_HOOK: IrqSpinLock<Option<HwVconsoleTxFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VCONSOLE_RX_HOOK: IrqSpinLock<Option<HwVconsoleRxFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VCONSOLE_DIMS_HOOK: IrqSpinLock<Option<HwVconsoleDimsFn>> = IrqSpinLock::new(None);

/// Global static `/dev/hvc0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_CONSOLE: VirtioConsoleSubsystem = VirtioConsoleSubsystem::new();

/// Registers live PCIe `1af4:1043` / `1af4:1003` `VirtioConsoleController` TX, RX, and geometry hooks.
pub fn register_hw_vconsole_hooks(
    tx_fn: Option<HwVconsoleTxFn>,
    rx_fn: Option<HwVconsoleRxFn>,
    dims_fn: Option<HwVconsoleDimsFn>,
) {
    *GLOBAL_HW_VCONSOLE_TX_HOOK.lock() = tx_fn;
    *GLOBAL_HW_VCONSOLE_RX_HOOK.lock() = rx_fn;
    *GLOBAL_HW_VCONSOLE_DIMS_HOOK.lock() = dims_fn;
}

/// Returns `true` when a live PCIe `VirtioConsoleController` TX bridge hook is registered.
#[inline]
pub fn has_hw_vconsole_pci() -> bool {
    GLOBAL_HW_VCONSOLE_TX_HOOK.lock().is_some()
}

struct VconsoleInner {
    rx_ring: VecDeque<u8>,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    max_ports: u32,
    hw_attached: bool,
    loopback_mode: bool,
    fg_pgid: u32,
    termios: Option<DarwinTermios>,
    snap: VconTelemetrySnapshot,
}

impl VconsoleInner {
    const fn new() -> Self {
        Self {
            rx_ring: VecDeque::new(),
            cols: DEFAULT_VCON_COLS,
            rows: DEFAULT_VCON_ROWS,
            xpixel: 0,
            ypixel: 0,
            max_ports: DEFAULT_VCON_MAX_PORTS,
            hw_attached: false,
            loopback_mode: false,
            fg_pgid: 1,
            termios: None,
            snap: VconTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn push_rx_bounded(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.rx_ring.len() >= MAX_VCON_RING_BYTES {
                let _ = self.rx_ring.pop_front();
            }
            self.rx_ring.push_back(b);
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> VconTelemetrySnapshot {
        let hw_online = self.hw_attached || hw_hook_present;
        let loopback_active = self.loopback_mode || !hw_online;
        self.snap.hw_pci = hw_online;
        self.snap.cols = self.cols;
        self.snap.rows = self.rows;
        self.snap.max_ports = self.max_ports;
        self.snap.loopback = loopback_active;
        self.snap
    }
}

pub struct VirtioConsoleSubsystem {
    telemetry_seqlock: SeqLock<VconTelemetrySnapshot>,
    inner: IrqSpinLock<VconsoleInner>,
}

impl Default for VirtioConsoleSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioConsoleSubsystem {
    /// Const-constructible `/dev/hvc0` console subsystem (`80x25`, `max_ports = 4`, automatic
    /// loopback fallback when `hw_online == false`, or explicit `set_loopback_mode(bool)`).
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(VconTelemetrySnapshot::initial()),
            inner: IrqSpinLock::new(VconsoleInner::new()),
        }
    }

    /// Marks PCIe `VirtioConsoleController` hardware attachment state and seeds initial geometry & port count.
    pub fn set_hw_attached(&self, attached: bool, cols: u16, rows: u16, max_ports: u32) {
        let hw_hook = has_hw_vconsole_pci();
        let mut g = self.inner.lock();
        g.hw_attached = attached;
        g.cols = if cols == 0 { DEFAULT_VCON_COLS } else { cols };
        g.rows = if rows == 0 { DEFAULT_VCON_ROWS } else { rows };
        g.max_ports = if max_ports == 0 {
            DEFAULT_VCON_MAX_PORTS
        } else {
            max_ports
        };
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `VirtioConsoleController` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.inner.lock().hw_attached || has_hw_vconsole_pci()
    }

    /// Explicitly enables or disables `/dev/hvc0` TX->RX ring loopback echo (`VCON_IOC_SET_LOOPBACK`).
    pub fn set_loopback_mode(&self, enabled: bool) {
        let hw_hook = has_hw_vconsole_pci();
        let mut g = self.inner.lock();
        g.loopback_mode = enabled;
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when `/dev/hvc0` writes echo into the RX ring (`loopback_mode || !hw_attached`).
    #[inline]
    pub fn loopback_mode(&self) -> bool {
        let hw_hook = has_hw_vconsole_pci();
        let g = self.inner.lock();
        let hw_online = g.hw_attached || hw_hook;
        g.loopback_mode || !hw_online
    }

    /// Current `(cols, rows)` terminal dimensions of `/dev/hvc0`.
    #[inline]
    pub fn cols_rows(&self) -> (u16, u16) {
        let g = self.inner.lock();
        (g.cols, g.rows)
    }

    /// Current `max_ports` reported for `/dev/hvc0`.
    #[inline]
    pub fn max_ports(&self) -> u32 {
        self.inner.lock().max_ports
    }

    /// Polls any inbound frames from the registered PCIe `VirtioConsoleController` RX hook into the 16 KiB RX ring.
    pub fn pump_hw_rx(&self) -> usize {
        let Some(rx_fn) = *GLOBAL_HW_VCONSOLE_RX_HOOK.lock() else {
            return 0;
        };
        let hw_hook = has_hw_vconsole_pci();
        let mut total_bytes = 0usize;
        while let Some(chunk) = rx_fn() {
            if chunk.is_empty() {
                break;
            }
            total_bytes = total_bytes.saturating_add(chunk.len());
            let mut g = self.inner.lock();
            g.push_rx_bounded(&chunk);
            g.snap.rx_frames = g.snap.rx_frames.saturating_add(1);
            g.snap.rx_bytes = g.snap.rx_bytes.saturating_add(chunk.len() as u64);
            let snap = g.sync_snapshot(hw_hook);
            self.telemetry_seqlock.write(snap);
        }
        total_bytes
    }

    /// Injects external inbound bytes directly into the bounded 16 KiB `/dev/hvc0` RX ring.
    pub fn inject_rx_bytes(&self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        let hw_hook = has_hw_vconsole_pci();
        let mut g = self.inner.lock();
        g.push_rx_bounded(data);
        g.snap.rx_frames = g.snap.rx_frames.saturating_add(1);
        g.snap.rx_bytes = g.snap.rx_bytes.saturating_add(data.len() as u64);
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
        data.len()
    }

    /// Clears buffered RX bytes in `/dev/hvc0`.
    pub fn clear_rx_ring(&self) {
        self.inner.lock().rx_ring.clear();
    }

    /// Transmits `data` via the PCIe VirtIO-Console HW hook when registered; if `loopback_mode` is
    /// enabled or `!hw_attached`, pushes `data` into the bounded 16 KiB RX `VecDeque<u8>` and
    /// publishes updated `SeqLock<VconTelemetrySnapshot>` counters.
    pub fn write_bytes(&self, data: &[u8]) -> BsdResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let hw_tx_opt = *GLOBAL_HW_VCONSOLE_TX_HOOK.lock();
        let hw_tx_ok = match hw_tx_opt {
            Some(tx_fn) => tx_fn(data),
            None => true,
        };

        let mut g = self.inner.lock();
        let hw_online = g.hw_attached || hw_tx_opt.is_some();
        let do_loopback = g.loopback_mode || !hw_online;
        if !hw_tx_ok && !do_loopback {
            return Err(Errno::Eio);
        }

        g.snap.tx_frames = g.snap.tx_frames.saturating_add(1);
        g.snap.tx_bytes = g.snap.tx_bytes.saturating_add(data.len() as u64);
        if do_loopback {
            g.push_rx_bounded(data);
            g.snap.rx_frames = g.snap.rx_frames.saturating_add(1);
            g.snap.rx_bytes = g.snap.rx_bytes.saturating_add(data.len() as u64);
        }
        let snap = g.sync_snapshot(hw_tx_opt.is_some());
        self.telemetry_seqlock.write(snap);
        Ok(data.len())
    }

    /// Polls the PCIe VirtIO-Console HW RX hook first, then drains up to `dst.len()` bytes from the
    /// `/dev/hvc0` RX ring (`Err(Errno::Eagain)` if empty and `nonblocking`, else `Ok(0)`).
    pub fn read_bytes(&self, dst: &mut [u8], nonblocking: bool) -> BsdResult<usize> {
        let _ = self.pump_hw_rx();
        if dst.is_empty() {
            return Ok(0);
        }
        let mut g = self.inner.lock();
        if g.rx_ring.is_empty() {
            return if nonblocking {
                Err(Errno::Eagain)
            } else {
                Ok(0)
            };
        }
        let take = dst.len().min(g.rx_ring.len());
        for slot in dst.iter_mut().take(take) {
            *slot = g.rx_ring.pop_front().unwrap_or(0);
        }
        Ok(take)
    }

    /// Returns `(rx_avail_bytes, writable = true)` for `kqueue` (`EVFILT_READ`/`EVFILT_WRITE`), `poll`, & `select`.
    pub fn poll_readiness(&self) -> (usize, bool) {
        let _ = self.pump_hw_rx();
        let rx_avail = self.inner.lock().rx_ring.len();
        (rx_avail, true)
    }

    /// Encodes Darwin 8-byte `struct winsize` (`ws_row, ws_col, ws_xpixel, ws_ypixel` little-endian).
    pub fn winsize_bytes(&self) -> [u8; VCON_WINSIZE_WIRE_LEN] {
        let g = self.inner.lock();
        let mut out = [0u8; VCON_WINSIZE_WIRE_LEN];
        out[0..2].copy_from_slice(&g.rows.to_le_bytes());
        out[2..4].copy_from_slice(&g.cols.to_le_bytes());
        out[4..6].copy_from_slice(&g.xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&g.ypixel.to_le_bytes());
        out
    }

    /// Decodes and applies Darwin 8-byte `struct winsize` (`ws_row, ws_col, ws_xpixel, ws_ypixel`).
    pub fn set_winsize_bytes(&self, raw8: &[u8]) -> BsdResult<()> {
        if raw8.len() < VCON_WINSIZE_WIRE_LEN {
            return Err(Errno::Einval);
        }
        let rows = u16::from_le_bytes([raw8[0], raw8[1]]);
        let cols = u16::from_le_bytes([raw8[2], raw8[3]]);
        if rows == 0 || cols == 0 {
            return Err(Errno::Einval);
        }
        let xpixel = u16::from_le_bytes([raw8[4], raw8[5]]);
        let ypixel = u16::from_le_bytes([raw8[6], raw8[7]]);

        let hw_hook = has_hw_vconsole_pci();
        let mut g = self.inner.lock();
        g.rows = rows;
        g.cols = cols;
        g.xpixel = xpixel;
        g.ypixel = ypixel;
        g.snap.winsize_ops = g.snap.winsize_ops.saturating_add(1);
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Builds the 16-byte `VconInfoWire` descriptor for `VCON_IOC_GET_INFO`.
    pub fn info_wire(&self) -> VconInfoWire {
        let dims_opt = *GLOBAL_HW_VCONSOLE_DIMS_HOOK.lock();
        let hw_hook = has_hw_vconsole_pci();
        let g = self.inner.lock();
        let (cols, rows) = if g.snap.winsize_ops == 0 && !g.hw_attached {
            if let Some(dims_fn) = dims_opt {
                let (hc, hr) = dims_fn();
                (
                    if hc > 0 { hc } else { g.cols },
                    if hr > 0 { hr } else { g.rows },
                )
            } else {
                (g.cols, g.rows)
            }
        } else {
            (g.cols, g.rows)
        };
        let hw_online = u32::from(g.hw_attached || hw_hook);
        VconInfoWire::new(
            cols,
            rows,
            g.max_ports,
            hw_online,
            VIRTIO_CONSOLE_VTD_DOMAIN,
        )
    }

    /// Encodes the 16-byte `VconInfoWire` payload for `VCON_IOC_GET_INFO` (`0x4010_5601`).
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; VCON_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Handles Darwin character/TTY `ioctl` commands on `/dev/hvc0` (`VCON_IOC_GET_INFO`,
    /// `VCON_IOC_SET_LOOPBACK`, `TIOCGWINSZ`, `TIOCSWINSZ`, and `termios` queries).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VCON_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VCON_IOC_SET_LOOPBACK => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let mode = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if mode > 1 {
                    return Err(Errno::Einval);
                }
                self.set_loopback_mode(mode == 1);
                Ok(0)
            }
            TIOCGWINSZ => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let ws = self.winsize_bytes();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &ws)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            TIOCSWINSZ => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCON_WINSIZE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                self.set_winsize_bytes(&raw)?;
                Ok(0)
            }
            TIOCGETA => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let t = self.inner.lock().termios.unwrap_or_default();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &t.encode())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            TIOCSETA | TIOCSETAW | TIOCSETAF => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, DarwinTermios::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let decoded = DarwinTermios::decode(&raw)?;
                let mut g = self.inner.lock();
                if cmd == TIOCSETAF {
                    g.rx_ring.clear();
                }
                g.termios = Some(decoded);
                Ok(0)
            }
            TIOCFLUSH => {
                self.clear_rx_ring();
                Ok(0)
            }
            TIOCOUTQ | TIOCGETD => {
                if arg_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg_va, &0i32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            TIOCGPGRP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let pgid = self.inner.lock().fg_pgid as i32;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &pgid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            TIOCSPGRP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if pgid <= 0 {
                    return Err(Errno::Einval);
                }
                self.inner.lock().fg_pgid = pgid as u32;
                Ok(0)
            }
            TIOCDRAIN | TIOCSCTTY | TIOCNOTTY | TIOCSBRK | TIOCCBRK | TIOCSETD => Ok(0),
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `VsockSubsystem::ioctl_dev_vsock(cmd, arg_va, proc)` argument ordering.
    #[inline]
    pub fn ioctl_dev_hvc0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VconTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 160]` (`kern.virtio_console_summary`).
    pub fn telemetry_summary(&self) -> String {
        let _ = self.pump_hw_rx();
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vconsole_pci();
        let loopback = snap.loopback || !hw_pci;
        snap.format_sysctl_summary(hw_pci, loopback, seq)
    }
}
