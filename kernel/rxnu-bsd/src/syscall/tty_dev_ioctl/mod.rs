//! Darwin Device, Pseudo-TTY, Disk, Unified Logging (`/dev/oslog`), & `/dev/fsevents` `SYS_IOCTL` (`#54`) Handler.
//! Extracted from `net_kq.rs` so all syscall modules remain well below the 700-line modularity ceiling.

mod dev_dispatch;

use super::*;
use crate::tty_consts::{
    FIODTYPE, TIOCEXCL, TIOCGETA_32, TIOCGSID, TIOCMBIC, TIOCMBIS, TIOCMGET, TIOCMODG,
    TIOCMODS, TIOCMSET, TIOCM_DEFAULT_ACTIVE, TIOCNXCL, TIOCSETAF_32, TIOCSETAW_32, TIOCSETA_32,
    TIOCSTART, TIOCSTAT, TIOCSTOP,
};
use core::sync::atomic::{AtomicBool, AtomicU32};

static CONSOLE_MODEM_BITS: AtomicU32 = AtomicU32::new(TIOCM_DEFAULT_ACTIVE);
static CONSOLE_EXCLUSIVE: AtomicBool = AtomicBool::new(false);

/// Darwin `<sys/filio.h>` (`xnu-12377.121.6/bsd/sys/filio.h`) generic descriptor ioctls.
pub const FIOASYNC: u64 = 0x8004_667D;  // `_IOW('f', 125, int)`
pub const FIOSETOWN: u64 = 0x8004_667C; // `_IOW('f', 124, int)`
pub const FIOGETOWN: u64 = 0x4004_667B; // `_IOR('f', 123, int)`

/// Darwin `<sys/fcntl.h>` `O_ASYNC` / `FASYNC` status flag toggled by `FIOASYNC`.
pub const O_ASYNC_DARWIN: i32 = 0x0040;

#[inline]
pub(super) fn is_generic_filio_cmd(cmd: u64) -> bool {
    matches!(
        cmd,
        FIOCLEX | FIONCLEX | FIONBIO | FIONREAD | FIODTYPE | FIOASYNC | FIOSETOWN | FIOGETOWN
    )
}

#[inline]
fn filio_get_owner(pid: u32, fd: i32) -> i32 {
    super::fs_ops::fs_stat_attr_fcntl::get_fd_owner_pgid(pid, fd)
}

#[inline]
fn filio_set_owner(pid: u32, fd: i32, owner: i32) {
    super::fs_ops::fs_stat_attr_fcntl::set_fd_owner_pgid(pid, fd, owner);
}

pub(super) fn handle_sys_ioctl(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: u64,
    arg_uptr: u64,
) -> BsdResult<i64> {
    if let Some(res) = dev_dispatch::try_handle_special_device_ioctl(proc, fd, cmd, arg_uptr) {
        return res;
    }

    match cmd {
        FIOCLEX => {
            proc.fds
                .lock()
                .set_cloexec_flags(fd, crate::vfs::FD_CLOEXEC)?;
            return Ok(0);
        }
        FIONCLEX => {
            proc.fds.lock().set_cloexec_flags(fd, 0)?;
            return Ok(0);
        }
        FIODTYPE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let dtype = proc.fds.lock().fiodtype_code(fd)?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &dtype.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            return Ok(0);
        }
        FIOASYNC => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let async_on = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
            let mut fg = proc.fds.lock();
            let cur = fg.get_fd_flags(fd)?;
            let next = if async_on {
                cur | O_ASYNC_DARWIN
            } else {
                cur & !O_ASYNC_DARWIN
            };
            fg.set_fd_flags(fd, next)?;
            return Ok(0);
        }
        FIOSETOWN => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let _ = proc.fds.lock().get_fd_flags(fd)?;
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let owner = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            filio_set_owner(proc.pid, fd, owner);
            return Ok(0);
        }
        FIOGETOWN => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let _ = proc.fds.lock().get_fd_flags(fd)?;
            let owner = filio_get_owner(proc.pid, fd);
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &owner.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            return Ok(0);
        }
        crate::ipc_tty::TIOCPTYGRANT | crate::ipc_tty::TIOCPTYUNLK => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            return Ok(0);
        }
        crate::ipc_tty::TIOCPTYGNAME => {
            let name128 = proc.fds.lock().ioctl_pty_slave_name_128(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &name128)
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        FIONBIO => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let nb = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
            let mut fg = proc.fds.lock();
            let cur = fg.get_fd_flags(fd)?;
            let next = if nb { cur | 0x0004 } else { cur & !0x0004 };
            fg.set_fd_flags(fd, next)?;
            return Ok(0);
        }
        FIONREAD => {
            pump_hw_network_io();
            let rd = proc.fds.lock().fionread_bytes(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &(rd as i32).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        TIOCSCTTY => {
            let (pty_opt, dev_path) = {
                let fg = proc.fds.lock();
                (fg.get_tty_pty(fd)?, fg.get_fd_path(fd).ok())
            };
            if let Some(pty) = pty_opt {
                pty.set_controlling_session(
                    proc.sid.load(Ordering::Acquire),
                    proc.pgid.load(Ordering::Acquire),
                );
            }
            *proc.ctty_dev.lock() = dev_path;
            crate::sched::smp_preempt::note_proc_classify_dirty();
            return Ok(0);
        }
        TIOCNOTTY => {
            let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
            if let Some(pty) = pty_opt {
                pty.clear_controlling_session(proc.sid.load(Ordering::Acquire));
            }
            *proc.ctty_dev.lock() = None;
            crate::sched::smp_preempt::note_proc_classify_dirty();
            return Ok(0);
        }
        TIOCFLUSH => {
            let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
            let rw = if arg_uptr != 0 {
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 4)
                    .map_err(Errno::from_kern_return)?;
                i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            } else {
                0
            };
            if let Some(pty) = pty_opt {
                pty.flush_queues(rw);
            }
            return Ok(0);
        }
        TIOCDRAIN | TIOCSBRK | TIOCCBRK | TIOCSETD | TIOCPKT | TIOCSTART | TIOCSTOP | TIOCSTAT => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            return Ok(0);
        }
        TIOCGETD => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        TIOCOUTQ => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        _ => {
            if let Some(res) = super::net_ioctl::try_handle_socket_ioctl(proc, fd, cmd, arg_uptr) {
                return res;
            }
        }
    }

    let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
    match cmd {
        TIOCGSID => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let sid = match pty_opt {
                Some(p) => p.controlling_session().or_else(|| {
                    (p.tty_index() >= 998).then(|| proc.sid.load(Ordering::Acquire))
                }),
                None => Some(proc.sid.load(Ordering::Acquire)),
            }
            .ok_or(Errno::Enotty)?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &(sid as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCGWINSZ => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let out = crate::macos_cli_top_ps::encode_safe_winsize_bytes(
                pty_opt.map(|pty| pty.winsize_bytes()),
            );
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSWINSZ => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 8)
                .map_err(Errno::from_kern_return)?;
            if let Some(pty) = pty_opt {
                if let Some(fg_pgid) = pty.set_winsize_bytes(&raw)? {
                    let _ = proc
                        .vfs
                        .signal_process_group(fg_pgid, crate::signal::SIGWINCH);
                }
            }
            Ok(0)
        }
        TIOCGETA => {
            let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &t.encode())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSETA | TIOCSETAW | TIOCSETAF => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, DarwinTermios::SIZE)
                .map_err(Errno::from_kern_return)?;
            let decoded = DarwinTermios::decode(&raw)?;
            if let Some(pty) = pty_opt {
                pty.set_termios(decoded, cmd == TIOCSETAF);
            }
            Ok(0)
        }
        TIOCGPGRP => {
            let caller_pg = proc.pgid.load(Ordering::Acquire);
            let fg = match pty_opt {
                Some(p) => {
                    let cur = p.foreground_pgid();
                    if (cur <= 1 || !proc.vfs.is_pgid_alive(cur)) && caller_pg > 1 {
                        p.set_foreground_pgid(caller_pg);
                        caller_pg
                    } else {
                        cur
                    }
                }
                None => caller_pg,
            };
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &(fg as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSPGRP => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if pgid <= 0 {
                return Err(Errno::Einval);
            }
            if let Some(pty) = pty_opt {
                pty.set_foreground_pgid(pgid as u32);
            }
            Ok(0)
        }
        TIOCEXCL => {
            match pty_opt {
                Some(p) => p.set_exclusive(true),
                None => CONSOLE_EXCLUSIVE.store(true, Ordering::Release),
            }
            Ok(0)
        }
        TIOCNXCL => {
            match pty_opt {
                Some(p) => p.set_exclusive(false),
                None => CONSOLE_EXCLUSIVE.store(false, Ordering::Release),
            }
            Ok(0)
        }
        TIOCMODG | TIOCMGET => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let bits = match pty_opt {
                Some(p) => p.modem_bits(),
                None => CONSOLE_MODEM_BITS.load(Ordering::Acquire),
            };
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &bits.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCMODS | TIOCMSET | TIOCMBIS | TIOCMBIC => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let val = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            match (pty_opt, cmd) {
                (Some(p), TIOCMODS | TIOCMSET) => p.set_modem_bits(val),
                (Some(p), TIOCMBIS) => {
                    let _ = p.bis_modem_bits(val);
                }
                (Some(p), TIOCMBIC) => {
                    let _ = p.bic_modem_bits(val);
                }
                (None, TIOCMODS | TIOCMSET) => {
                    CONSOLE_MODEM_BITS.store(val, Ordering::Release);
                }
                (None, TIOCMBIS) => {
                    CONSOLE_MODEM_BITS.fetch_or(val, Ordering::AcqRel);
                }
                (None, TIOCMBIC) => {
                    CONSOLE_MODEM_BITS.fetch_and(!val, Ordering::AcqRel);
                }
                _ => unreachable!(),
            }
            Ok(0)
        }
        TIOCGETA_32 => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &t.encode_32())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSETA_32 | TIOCSETAW_32 | TIOCSETAF_32 => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, DarwinTermios::SIZE_32)
                .map_err(Errno::from_kern_return)?;
            let decoded = DarwinTermios::decode_32(&raw)?;
            if let Some(pty) = pty_opt {
                pty.set_termios(decoded, cmd == TIOCSETAF_32);
            }
            Ok(0)
        }
        _ => Err(Errno::Enotty),
    }
}
