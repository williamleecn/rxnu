#![forbid(unsafe_code)]

//! `/dev/hvc0` character/TTY `ioctl` dispatcher and lock-free `SeqLock` telemetry
//! accessors (`sysctl [1, 160]`) for `VirtioConsoleSubsystem`.

use super::*;
use alloc::string::String;

use crate::proc::BsdProcess;
use crate::tty_consts::{
    TIOCCBRK, TIOCDRAIN, TIOCFLUSH, TIOCGETA, TIOCGETD, TIOCGPGRP, TIOCGWINSZ, TIOCNOTTY, TIOCOUTQ,
    TIOCSBRK, TIOCSCTTY, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSPGRP, TIOCSWINSZ,
};

impl VirtioConsoleSubsystem {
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
                let t = self.inner.read().termios.unwrap_or_default();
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
                let mut g = self.write_inner();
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
                let pgid = self.inner.read().fg_pgid as i32;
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
                self.write_inner().fg_pgid = pgid as u32;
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
