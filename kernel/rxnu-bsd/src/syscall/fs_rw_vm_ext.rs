//! Darwin Positional File I/O (`pread`/`pwrite`/`preadv`/`pwritev`, `truncate`/`ftruncate`) and
//! VM Range Management (`munmap`/`mprotect`/`madvise`/`mincore`/`mlock`/`munlock`/`msync`) Syscalls.

use super::super::*;
use super::{MAX_RW_TOTAL_BYTES, RW_CHUNK_BYTES};

/// Streams `[ubuf .. ubuf + total_len)` into `fd` at `start_off` in `64 KiB` chunks.
fn stream_fd_pwrite_from_user(
    proc: &BsdProcess,
    fd: i32,
    ubuf: u64,
    total_len: usize,
    start_off: usize,
    prior_written: usize,
) -> BsdResult<(usize, bool)> {
    let mut written = 0usize;
    while written < total_len {
        let chunk_len = (total_len - written).min(RW_CHUNK_BYTES);
        let rd_res = proc
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf.saturating_add(written as u64), chunk_len);
        let kbuf = match rd_res {
            Ok(b) => b,
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(Errno::from_kern_return(e)),
        };
        let pwr_res = proc
            .fds
            .lock()
            .pwrite(fd, &kbuf, start_off.saturating_add(written));
        let n = match pwr_res {
            Ok(v) => v,
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(e),
        };
        written += n;
        if n < chunk_len {
            return Ok((written, true));
        }
    }
    Ok((written, false))
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_fs_pread_pwrite_vm_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_MUNMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if (addr & 0xFFF) != 0 || len == 0 {
                    return Err(Errno::Einval);
                }
                let unmap_len = len.checked_add(0xFFF).ok_or(Errno::Einval)? & !0xFFF;
                let end = addr.checked_add(unmap_len as u64).ok_or(Errno::Einval)?;
                if end > 0x0000_8000_0000_0000 {
                    return Err(Errno::Einval);
                }
                let start = addr;
                crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                    proc, start, unmap_len,
                );
                proc.vfs
                    .phase25
                    .mach_vm_purgable
                    .on_range_unmapped(proc.pid, start, end);
                proc.task
                    .vm
                    .lock()
                    .unmap_range(start, unmap_len)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MPROTECT => {
                crate::syscall::mem_fs_sock_p68::handle_sys_mprotect_p68(proc, frame)
            }
            SYS_MADVISE => {
                crate::syscall::mem_fs_sock_p68::handle_sys_madvise_p68(proc, frame)
            }
            SYS_MINCORE => {
                crate::syscall::mem_fs_sock_p68::handle_sys_mincore_p68(proc, frame)
            }
            SYS_MLOCK => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_mlock(proc, frame),
            SYS_MUNLOCK => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_munlock(proc, frame),
            SYS_MSYNC | SYS_MSYNC_NOCANCEL => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                let ms_flags = frame.arg2_rdx as i32;
                if len == 0 || (addr & 0xFFF) != 0 || (ms_flags & !0x1F) != 0 || (ms_flags & 0x11) == 0x11 {
                    return Err(Errno::Einval);
                }
                let aligned = len.checked_add(0xFFF).ok_or(Errno::Einval)? & !0xFFF;
                let end = addr.checked_add(aligned as u64).ok_or(Errno::Einval)?;
                {
                    let vm = proc.task.vm.lock();
                    let mut p = addr;
                    while p < end {
                        p = vm.mapped_step_at(p).ok_or(Errno::Enomem)?;
                    }
                }
                crate::macos_cli_clang_git::flush_shared_file_mmaps_range(proc, Some((addr, len)));
                proc.vfs.flush_mounted_volumes()?;
                Ok(0)
            }

            SYS_FTRUNCATE => {
                crate::syscall::mem_fs_sock_p68::handle_sys_ftruncate_p68(proc, frame)
            }
            SYS_TRUNCATE => {
                crate::syscall::mem_fs_sock_p68::handle_sys_truncate_p68(proc, frame)
            }

            SYS_PREAD | SYS_PREAD_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES);
                let off = sig_poll_iov_p70::precheck_pread_pwrite(proc, fd, ubuf, len, frame.arg3_r10 as i64)?;
                if len == 0 {
                    let _ = { proc.fds.lock().pread(fd, &mut [], off) }?;
                    return Ok(0);
                }
                let mut kchunk = [0u8; 4096];
                let mut total = 0usize;
                while total < len {
                    let ask = (len - total).min(kchunk.len());
                    let prd_res = proc
                        .fds
                        .lock()
                        .pread(fd, &mut kchunk[..ask], off.saturating_add(total));
                    let n = match prd_res {
                        Ok(v) => v,
                        Err(_) if total > 0 => break,
                        Err(e) => return Err(e),
                    };
                    if n == 0 {
                        break;
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf.saturating_add(total as u64), &kchunk[..n])
                        .map_err(Errno::from_kern_return)?;
                    total += n;
                    if n < ask {
                        break;
                    }
                }
                Ok(total as i64)
            }

            SYS_PWRITE | SYS_PWRITE_NOCANCEL | SYS_GUARDED_PWRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (guard_opt, ubuf, total_len, off) = if num == SYS_GUARDED_PWRITE_NP {
                    if frame.arg1_rsi == 0 {
                        return Err(Errno::Einval);
                    }
                    let gb = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 8)
                        .map_err(Errno::from_kern_return)?;
                    (
                        Some(u64::from_le_bytes(gb.try_into().unwrap())),
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(MAX_RW_TOTAL_BYTES),
                        frame.arg4_r8 as usize,
                    )
                } else {
                    (
                        None,
                        frame.arg1_rsi,
                        (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES),
                        frame.arg3_r10 as usize,
                    )
                };
                let off = sig_poll_iov_p70::precheck_pread_pwrite(proc, fd, ubuf, total_len, off as i64)?;
                proc.fds.lock().check_write_syscall_guard(fd, guard_opt)?;
                if total_len == 0 {
                    let n = { proc.fds.lock().pwrite(fd, &[], off) }?;
                    return Ok(n as i64);
                }
                let (written, _) = stream_fd_pwrite_from_user(proc, fd, ubuf, total_len, off, 0)?;
                Ok(written as i64)
            }

            SYS_PREADV | SYS_PREADV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let raw_iovcnt = frame.arg2_rdx as i32;
                if (frame.arg3_r10 as i64) < 0 {
                    return Err(Errno::Einval);
                }
                let iovcnt = sig_poll_iov_p70::precheck_readv_writev(proc, fd, iov_va, raw_iovcnt)?.min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut kchunk = [0u8; 4096];
                let mut total = 0usize;
                let mut saw_nonempty = false;
                'iov_loop: for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let raw_ilen = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
                    let ilen = raw_ilen.min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    saw_nonempty = true;
                    let mut iov_done = 0usize;
                    while iov_done < ilen {
                        let ask = (ilen - iov_done).min(kchunk.len());
                        let prd_res = proc.fds.lock().pread(fd, &mut kchunk[..ask], off);
                        let n = match prd_res {
                            Ok(v) => v,
                            Err(_) if total > 0 => break 'iov_loop,
                            Err(e) => return Err(e),
                        };
                        if n > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(
                                    base.saturating_add(iov_done as u64),
                                    &kchunk[..n],
                                )
                                .map_err(Errno::from_kern_return)?;
                            off = off.saturating_add(n);
                            iov_done += n;
                            total += n;
                        }
                        if n < ask {
                            break 'iov_loop;
                        }
                    }
                    if raw_ilen > ilen {
                        break 'iov_loop;
                    }
                }
                if !saw_nonempty {
                    let _ = { proc.fds.lock().pread(fd, &mut [], off) }?;
                }
                Ok(total as i64)
            }
            SYS_PWRITEV | SYS_PWRITEV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                proc.fds.lock().check_write_syscall_guard(fd, None)?;
                let iov_va = frame.arg1_rsi;
                let raw_iovcnt = frame.arg2_rdx as i32;
                let raw_off = frame.arg3_r10 as i64;
                if raw_off < 0 {
                    return Err(Errno::Einval);
                }
                let iovcnt = sig_poll_iov_p70::precheck_readv_writev(proc, fd, iov_va, raw_iovcnt)?.min(64);
                let mut off = raw_off as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    let (n, stop) =
                        stream_fd_pwrite_from_user(proc, fd, base, ilen, off, total)?;
                    off = off.saturating_add(n);
                    total += n;
                    if stop {
                        break;
                    }
                }
                Ok(total as i64)
            }

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled { Some(res) } else { None }
    }
}
